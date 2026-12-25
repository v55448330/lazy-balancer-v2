// Package lazysoftsig 校验 LazySoft 云端下发物（商业 IP 情报库、版本清单）的
// Ed25519 签名。
//
// 云端对「域前缀 + 规范载荷」的 SHA-256 摘要签名。摘要规则是协议的一部分：
// 规范字节在这里单源重建，任何一处偏差都会让合法下发物被拒，所以字符串编码
// 直接用 encoding/json（与签发侧同一编码器），不另写转义规则。
package lazysoftsig

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrSignatureInvalid 签名与载荷或公钥不匹配（含签名格式非法）。调用方一律
// 按验签失败处理，不得区分「格式错」与「不匹配」——两者对外都是不可信。
var ErrSignatureInvalid = errors.New("signature invalid")

// DefaultReleasePublicKeyB64 官方 Ed25519「发布清单专用」公钥（key id 6763b3f73f66）。
// 只用于校验自动更新的版本清单；授权、规则包与情报库用的是另一把根公钥——自动更新
// 与它们是不同的业务，钥匙分开（2026-12-26 用户裁定）。公钥可以公开；私钥不在节点侧。
const DefaultReleasePublicKeyB64 = "hS9dyANrd6Dj75Ex3yg/JGDJl4AHRvBwyqxMWM5VNWM="

// IPFeedManifest 参与 IP 情报库摘要的字段（与云端签发侧的字段集逐一对应）。
type IPFeedManifest struct {
	Version        string
	GeneratedAt    string
	Tier1CIDRs     []string
	Tier2CIDRs     []string
	WhitelistCIDRs []string
}

// IPFeedDigest 重建 IP 情报库清单的签名摘要。数组按给定顺序参与摘要——云端
// 签发前已排序，节点不得自行重排；nil 与空数组同形（都是 []）。
func IPFeedDigest(m IPFeedManifest) ([]byte, error) {
	var body strings.Builder
	body.WriteString(`{"version":`)
	body.WriteString(jsonString(m.Version))
	body.WriteString(`,"generated_at":`)
	body.WriteString(jsonString(m.GeneratedAt))
	body.WriteString(`,"tier1_cidrs":`)
	body.WriteString(jsonStringArray(m.Tier1CIDRs))
	body.WriteString(`,"tier2_cidrs":`)
	body.WriteString(jsonStringArray(m.Tier2CIDRs))
	body.WriteString(`,"whitelist_cidrs":`)
	body.WriteString(jsonStringArray(m.WhitelistCIDRs))
	body.WriteByte('}')
	sum := sha256.Sum256(append([]byte(ipFeedDomain), body.String()...))
	return sum[:], nil
}

// ReleaseDigest 重建版本清单的签名摘要。
func ReleaseDigest(channel, version, tag, imageRef, imageDigest string) []byte {
	payload := releaseDomain + channel + "|" + version + "|" + tag + "|" + imageRef + "|" + imageDigest
	sum := sha256.Sum256([]byte(payload))
	return sum[:]
}

// Verify 用公钥校验一个签名摘要；不匹配或签名格式非法均返回 ErrSignatureInvalid。
func Verify(public ed25519.PublicKey, digest []byte, signatureB64 string) error {
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signatureB64))
	if err != nil || len(signature) != ed25519.SignatureSize || len(public) != ed25519.PublicKeySize {
		return ErrSignatureInvalid
	}
	if !ed25519.Verify(public, digest, signature) {
		return ErrSignatureInvalid
	}
	return nil
}

// ParsePublicKey 解析 base64（标准编码）的 Ed25519 公钥，容忍首尾空白。
func ParsePublicKey(encoded string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("签名公钥不是合法的 base64")
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("签名公钥长度 %d 字节，应为 %d 字节", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

const (
	ipFeedDomain  = "lazysoft-ipfeed-v1:"
	releaseDomain = "lazysoft-release-v1:"
)

// jsonString 单个字符串的 JSON 编码（encoding/json 的字符串编码规则：
// 引号、反斜杠、控制字符与 < > & 均转义——与签发侧逐字节一致）。
func jsonString(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		return `""`
	}
	return string(encoded)
}

// jsonStringArray 字符串数组的 JSON 编码；nil 与空数组都编码为 []。
func jsonStringArray(values []string) string {
	if len(values) == 0 {
		return "[]"
	}
	var out strings.Builder
	out.WriteByte('[')
	for index, value := range values {
		if index > 0 {
			out.WriteByte(',')
		}
		out.WriteString(jsonString(value))
	}
	out.WriteByte(']')
	return out.String()
}
