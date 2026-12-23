package handlers

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// 启用 ACME 规则可在导入中携带 issued + 未来到期 + 空 PEM 的任务；渲染侧
// 无证书即不发射 TLS 策略，EnableRule 又走 Keep 不补签。
func TestValidateV2BackupCertJobs_rejectsIssuedWithoutMaterial(t *testing.T) {
	tables := map[string][]map[string]any{
		"lb_rules": {{
			"caddy_id": "lb_cert", "name": "cert", "protocol": "http",
			"enabled": true, "enable_tls": true, "tls_source": "acme_dns",
			"domain": "cert.example.com",
		}},
		"cert_jobs": {{
			"rule_id": "lb_cert", "domain": "cert.example.com", "status": "issued",
			"expires_at": "2099-01-01 00:00:00", "cert_pem": "", "key_pem": "",
		}},
	}
	_, err := validateV2BackupCertJobs(tables)
	if err == nil || !strings.Contains(err.Error(), "证书材料") {
		t.Fatalf("err=%v, want empty certificate material rejection", err)
	}
}

// certMaterialTestPair 生成可解析且配对的 PEM 证书/私钥（仅测试使用）。
func certMaterialTestPair(t *testing.T) (certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "cert.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func TestValidateV2BackupCertJobs_acceptsIssuedWithMaterialOrQueued(t *testing.T) {
	baseRule := map[string]any{
		"caddy_id": "lb_cert", "name": "cert", "protocol": "http",
		"enabled": true, "enable_tls": true, "tls_source": "acme_dns",
		"domain": "cert.example.com",
	}
	certPEM, keyPEM := certMaterialTestPair(t)
	cases := []struct {
		name string
		job  map[string]any
	}{
		{"issued with parsable pair", map[string]any{"rule_id": "lb_cert", "domain": "cert.example.com", "status": "issued", "cert_pem": certPEM, "key_pem": keyPEM}},
		{"queued will issue", map[string]any{"rule_id": "lb_cert", "domain": "cert.example.com", "status": "queued"}},
		{"failed will retry", map[string]any{"rule_id": "lb_cert", "domain": "cert.example.com", "status": "failed"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tables := map[string][]map[string]any{"lb_rules": {baseRule}, "cert_jobs": {tc.job}}
			if _, err := validateV2BackupCertJobs(tables); err != nil {
				t.Fatalf("unexpected rejection: %v", err)
			}
		})
	}
}

// 非空但不可用（损坏 PEM / 证书私钥不配对）的 issued 材料必须与空材料同样
// 被导入预检拒绝：非空但不可解析的材料落库后整条 TLS 规则不发布，未来
// expires_at 又会让续期扫描跳过修复（故障长期潜伏）。
func TestValidateV2BackupCertJobs_rejectsUnusableIssuedMaterial(t *testing.T) {
	certPEM, keyPEM := certMaterialTestPair(t)
	_, otherKeyPEM := certMaterialTestPair(t)
	baseRule := map[string]any{
		"caddy_id": "lb_cert", "name": "cert", "protocol": "http",
		"enabled": true, "enable_tls": true, "tls_source": "acme_dns",
		"domain": "cert.example.com",
	}
	cases := []struct {
		name    string
		cert    string
		key     string
		wantMsg string
	}{
		{"garbage pem", "CERT", "KEY", "不可解析"},
		{"cert not pem", "not-a-pem", keyPEM, "不可解析"},
		{"key not pem", certPEM, "not-a-pem", "不可解析"},
		{"mismatched pair", certPEM, otherKeyPEM, "不可解析"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tables := map[string][]map[string]any{
				"lb_rules": {baseRule},
				"cert_jobs": {map[string]any{
					"rule_id": "lb_cert", "domain": "cert.example.com", "status": "issued",
					"expires_at": "2099-01-01 00:00:00", "cert_pem": tc.cert, "key_pem": tc.key,
				}},
			}
			_, err := validateV2BackupCertJobs(tables)
			if err == nil {
				t.Fatalf("非空但不可用的 issued 材料（%s）必须被拒绝", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Fatalf("err=%v, want 含 %q", err, tc.wantMsg)
			}
		})
	}
}
