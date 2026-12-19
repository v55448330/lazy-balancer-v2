package services

// 商业地址库（Lazy 地址库）的静态加密原语：信封格式、密钥派生、密封与解封。
//
// 信封布局：magic(8) | salt(16) | nonce(12) | AES-256-GCM 密文（含 16 字节 tag）。
// 密钥 = HKDF-SHA256(授权声明携带的商业内容密钥, salt, info+label)：每次密封换
// salt 与 nonce，同一份明文两次落盘的密文互不相同；label 同时进 HKDF 的 info 与
// GCM 的 AAD，一份密文换一个用途（换分级、换快照）都解不开。
//
// 这一层不碰文件与授权状态，只做字节变换；落点、缓存与密钥来源见
// lazysoft_tier.go（分级名单）、lazysoft_placement.go（投影落点）与
// lazysoft_projection_snapshot.go（投影快照）。

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

const (
	// commercialSealMagic 信封魔数，末字节是格式版本。
	commercialSealMagic = "LSSEAL\x00\x01"
	// commercialSealKeyLen 内容密钥与派生密钥的长度（AES-256）。
	commercialSealKeyLen = 32

	commercialSealSaltSize      = 16
	commercialSealNonceSize     = 12
	commercialSealTagSize       = 16
	commercialSealInfo          = "lazysoft-address-at-rest-v1|"
	commercialSealHeaderSize    = len(commercialSealMagic) + commercialSealSaltSize + commercialSealNonceSize
	commercialTierSealLabel     = "tier:"
	projectionSnapshotSealLabel = "projections"
)

var (
	// ErrCommercialContentKeyMissing 当前授权拿不到商业内容密钥（未激活、验签不通过，或
	// 声明不带密钥）：任何需要密封或解封的操作都必须在此止步，不得退回明文。
	ErrCommercialContentKeyMissing = errors.New("当前授权拿不到商业内容密钥（授权未激活、验签不通过或声明未携带密钥），商业地址库无法加密落盘")
	// ErrCommercialSealInvalid 密文不是合法信封，或密钥/用途不匹配、字节被改动。
	ErrCommercialSealInvalid = errors.New("商业地址库密文校验失败")
)

// sealCommercialTier 密封一个分级的名单文本。
func sealCommercialTier(source string, plaintext, contentKey []byte) ([]byte, error) {
	return sealBlob(commercialTierSealLabel+source, plaintext, contentKey)
}

// openCommercialTier 解封一个分级的名单文本；任何不匹配都返回 ErrCommercialSealInvalid
// 且不出明文。
func openCommercialTier(source string, envelope, contentKey []byte) ([]byte, error) {
	return openBlob(commercialTierSealLabel+source, envelope, contentKey)
}

// isCommercialSealEnvelope 报告字节是否以信封魔数开头（只看魔数，完整性由解封判定）。
func isCommercialSealEnvelope(blob []byte) bool {
	return bytes.HasPrefix(blob, []byte(commercialSealMagic))
}

func sealBlob(label string, plaintext, contentKey []byte) ([]byte, error) {
	salt := make([]byte, commercialSealSaltSize)
	nonce := make([]byte, commercialSealNonceSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	key, err := commercialSealKey(contentKey, salt, label)
	if err != nil {
		return nil, err
	}
	gcm, err := newSealGCM(key)
	if err != nil {
		return nil, err
	}
	envelope := make([]byte, 0, commercialSealHeaderSize+len(plaintext)+commercialSealTagSize)
	envelope = append(envelope, commercialSealMagic...)
	envelope = append(envelope, salt...)
	envelope = append(envelope, nonce...)
	return gcm.Seal(envelope, nonce, plaintext, sealAAD(label)), nil
}

func openBlob(label string, envelope, contentKey []byte) ([]byte, error) {
	if !isCommercialSealEnvelope(envelope) || len(envelope) < commercialSealHeaderSize+commercialSealTagSize {
		return nil, fmt.Errorf("%w：%s 不是完整的密封信封", ErrCommercialSealInvalid, label)
	}
	salt := envelope[len(commercialSealMagic) : len(commercialSealMagic)+commercialSealSaltSize]
	nonce := envelope[len(commercialSealMagic)+commercialSealSaltSize : commercialSealHeaderSize]
	key, err := commercialSealKey(contentKey, salt, label)
	if err != nil {
		return nil, err
	}
	gcm, err := newSealGCM(key)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce, envelope[commercialSealHeaderSize:], sealAAD(label))
	if err != nil {
		return nil, fmt.Errorf("%w：%s", ErrCommercialSealInvalid, label)
	}
	return plaintext, nil
}

// validateCommercialContentKey 内容密钥的形态门：不是 32 字节即视为拿不到密钥。
func validateCommercialContentKey(contentKey []byte) error {
	if len(contentKey) != commercialSealKeyLen {
		return ErrCommercialContentKeyMissing
	}
	return nil
}

// commercialSealKey 由内容密钥与每次密封的 salt 派生这一份密文专用的 AES 密钥。
func commercialSealKey(contentKey, salt []byte, label string) ([]byte, error) {
	if err := validateCommercialContentKey(contentKey); err != nil {
		return nil, err
	}
	if len(salt) != commercialSealSaltSize {
		return nil, ErrCommercialSealInvalid
	}
	key := make([]byte, commercialSealKeyLen)
	if _, err := io.ReadFull(hkdf.New(sha256.New, contentKey, salt, []byte(commercialSealInfo+label)), key); err != nil {
		return nil, err
	}
	return key, nil
}

func newSealGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealAAD 绑定信封格式与用途标签。
func sealAAD(label string) []byte {
	return append([]byte(commercialSealMagic), []byte(label)...)
}
