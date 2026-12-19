package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

// TestLoad_lazysoftCloudURLMatchesIssuedCertificate 官方云端源必须与已签发证书的域名
// 一致：api.lazysoft.io 没有解析记录，节点按默认值连不上云端（授权激活、内容同步全挂）。
func TestLoad_lazysoftCloudURLMatchesIssuedCertificate(t *testing.T) {
	t.Setenv("JWT_SECRET", "test-secret")
	t.Setenv("LAZYSOFT_CLOUD_URL", "")

	loaded := loadForTest("")

	if loaded.LazySoftCloudURL != "https://cloud.lazysoft.io" {
		t.Fatalf("LazySoftCloudURL=%q, want https://cloud.lazysoft.io", loaded.LazySoftCloudURL)
	}
}

// TestLoad_lazysoftActivationHasProductionSafeDefaults 保证统一镜像的默认部署
// 能直接在线激活/离线导入，同时仍要求所有授权通过官方 Ed25519 信任锚验签。
func TestLoad_lazysoftActivationHasProductionSafeDefaults(t *testing.T) {
	// Given 未设置云端源或公钥的正常部署
	t.Setenv("JWT_SECRET", "test-secret")
	t.Setenv("LAZYSOFT_CLOUD_URL", "")
	t.Setenv("LAZYSOFT_PUBLIC_KEY", "")

	// When 加载配置
	loaded := loadForTest("")

	// Then 使用官方云端源与有效的内置公钥；环境变量仍可覆盖隔离测试信任锚。
	if loaded.LazySoftCloudURL != defaultLazySoftCloudURL {
		t.Fatalf("LazySoftCloudURL=%q, want %q", loaded.LazySoftCloudURL, defaultLazySoftCloudURL)
	}
	if loaded.LazySoftPublicKeyB64 != defaultLazySoftPublicKeyB64 {
		t.Fatalf("LazySoftPublicKeyB64=%q, want 内置官方公钥", loaded.LazySoftPublicKeyB64)
	}
	publicKey, err := base64.StdEncoding.DecodeString(loaded.LazySoftPublicKeyB64)
	if err != nil {
		t.Fatalf("内置公钥不是合法 base64: %v", err)
	}
	if len(publicKey) != ed25519.PublicKeySize {
		t.Fatalf("内置公钥长度=%d, want %d", len(publicKey), ed25519.PublicKeySize)
	}
	fingerprint := sha256.Sum256(publicKey)
	if keyID := hex.EncodeToString(fingerprint[:6]); keyID != "54c59cdcf393" {
		t.Fatalf("内置公钥 key id=%q, want 官方根 key id 54c59cdcf393", keyID)
	}
}
