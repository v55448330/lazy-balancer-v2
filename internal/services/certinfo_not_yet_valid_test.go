package services

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"lazy-balancer-v2/internal/taskengine"
)

// 「证书尚未生效」提示的时区基准（audit167 A167-S03-P3-01）：同一张 NotBefore 在
// 未来的证书，手动路径按配置时区显示，ACME 回退路径此前显示不带标记的 UTC——
// 默认时区 Asia/Shanghai 下比同一张卡上的生效时间列早 8 小时。两条路径必须一致，
// 且都等于前端 NotBefore 列的显示值（UTC 墙钟串按配置时区换算）。

func notYetValidSelfSignedPEM(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(notAfter.Unix()),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestFormatRuleCertInfo_notYetValidHintUsesConfiguredZoneOnBothPaths(t *testing.T) {
	for _, zone := range []string{"Asia/Shanghai", "UTC"} {
		t.Run(zone, func(t *testing.T) {
			prev := CurrentLocation()
			if _, err := ConfigureLocation(zone); err != nil {
				t.Fatalf("configure location: %v", err)
			}
			t.Cleanup(func() {
				currentLocation.Store(prev)
				taskengine.SetLocation(prev)
			})
			const layout = "2006-01-02 15:04:05"
			now := time.Now().UTC().Truncate(time.Second)
			notBefore := now.Add(time.Hour)
			certPEM := notYetValidSelfSignedPEM(t, notBefore, notBefore.Add(24*time.Hour))
			// 前端同卡 NotBefore 列：formatDate(not_before) —— UTC 墙钟串按配置时区换算。
			columnShown := notBefore.In(CurrentLocation()).Format(layout)

			manual := FormatRuleCertInfo(certPEM, "manual", "example.com", "", 30, now)
			acme := ExpiredACMECertInfoFallback([]CertificateCandidate{{Domain: "example.com", Status: "issued", CertPEM: certPEM}}, "c1", "example.com", 30, now)

			// 结构化时间字段契约（UTC 墙钟）两条路径都不变
			if manual.NotBefore != notBefore.Format(layout) || acme.NotBefore != manual.NotBefore {
				t.Fatalf("结构化时间字段不是 UTC 墙钟: manual=%q acme=%q", manual.NotBefore, acme.NotBefore)
			}
			if want := "证书尚未生效（生效时间 " + columnShown + "）"; manual.Error != want {
				t.Errorf("manual 提示与 NotBefore 列不一致: %q ≠ %q", manual.Error, want)
			}
			if want := "ACME 证书尚未生效（生效时间 " + columnShown + "）"; acme.Error != want {
				t.Errorf("ACME 提示与同卡 NotBefore 列不一致: %q ≠ %q", acme.Error, want)
			}
			if acme.Status != "unknown" {
				t.Errorf("acme status=%q, want unknown", acme.Status)
			}
		})
	}
}
