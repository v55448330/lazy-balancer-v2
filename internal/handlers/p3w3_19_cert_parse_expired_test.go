package handlers

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func p3w3_19SelfSignedPEM(t *testing.T, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "manual-expiry.test"},
		DNSNames:     []string{"manual-expiry.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	return certPEM, keyPEM
}

func p3w3_19ParseCertData(t *testing.T, certPEM, keyPEM string) map[string]any {
	t.Helper()
	gin.SetMode(gin.TestMode)
	payload, err := json.Marshal(map[string]string{"cert_pem": certPEM, "key_pem": keyPEM})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	router := gin.New()
	router.POST("/certificates/parse", (&Handlers{}).ParseCertificate)
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/certificates/parse", bytes.NewReader(payload)))
	if rec.Code != http.StatusOK {
		t.Fatalf("/certificates/parse status=%d，期望 200，body=%s", rec.Code, rec.Body.String())
	}
	var envelope struct {
		Code int            `json:"code"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("解析响应 JSON 失败: %v", err)
	}
	return envelope.Data
}

// 正常对照：未过期证书返回 valid=true 与正剩余天数（基线可过）。
func TestParseCertificateValidCertControl(t *testing.T) {
	now := time.Now()
	certPEM, keyPEM := p3w3_19SelfSignedPEM(t, now.Add(-time.Hour), now.Add(72*time.Hour))
	data := p3w3_19ParseCertData(t, certPEM, keyPEM)
	if data["valid"] != true {
		t.Errorf("有效证书 valid=%v，期望 true", data["valid"])
	}
	days, ok := data["days_until_expiry"].(float64)
	if !ok || days < 1 {
		t.Errorf("有效证书 days_until_expiry=%v，期望 >=1 的数值", data["days_until_expiry"])
	}
}

// 过期 2 小时的手动证书：Go 整天截断 days_until_expiry=0，但响应必须显式给出
// expired=true（复用 CertificateExpiryStatus 口径），供 Rules.vue 传入结论单源；
// 未过期对照证书 expired=false。
func TestParseCertificateExplicitExpiredFlag(t *testing.T) {
	now := time.Now()

	expiredPEM, expiredKey := p3w3_19SelfSignedPEM(t, now.Add(-48*time.Hour), now.Add(-2*time.Hour))
	expiredData := p3w3_19ParseCertData(t, expiredPEM, expiredKey)
	if got, ok := expiredData["days_until_expiry"].(float64); !ok || got != 0 {
		t.Errorf("过期 2 小时证书 days_until_expiry=%v，期望截断为 0 的前置事实", expiredData["days_until_expiry"])
	}
	expFlag, present := expiredData["expired"]
	if !present {
		t.Fatalf("/certificates/parse 响应缺少显式 expired 布尔字段（data keys=%v）", p3w3_19MapKeys(expiredData))
	}
	if expFlag != true {
		t.Errorf("过期 2 小时证书 expired=%v，期望 true", expFlag)
	}

	validPEM, validKey := p3w3_19SelfSignedPEM(t, now.Add(-time.Hour), now.Add(72*time.Hour))
	validData := p3w3_19ParseCertData(t, validPEM, validKey)
	if v, present := validData["expired"]; !present || v != false {
		t.Errorf("未过期证书 expired=%v (present=%v)，期望显式 false", v, present)
	}
}

func p3w3_19MapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
