package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/services"
)

// 禁用规则行携带显式空串 tls_source + 完整 PEM 材料时不得物化孤儿私钥：
// restoreTable 对 JSON null 归位 'manual'（backupTableNullDefaults），显式空串
// 则原样落库 ”，导入事务的 normalizeRuleRowsForTransport 随后按
// COALESCE(tls_source,'manual')<>'manual' 清空该行证书列——物化谓词必须与该
// 清空谓词同口径，否则会给 DB 已不引用的行写出 .crt/.key（私钥长期驻留磁盘，
// 渲染零消费）。物化以真实磁盘文件验证：修复前空串行会落出孤儿 .key。
func TestCollectImportCertificates_emptyTLSSourceMatchesDBMaterialClear(t *testing.T) {
	certPEM, keyPEM, err := generateTestCert("empty-src.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	certDir := t.TempDir()
	t.Cleanup(services.SetCertDirForTest(certDir))

	rows := []map[string]any{
		// 禁用规则 + TLS 开启 + 显式空串来源 + 完整材料：DB 侧证书列被清空。
		{"caddy_id": "lb_empty_src", "name": "empty-src", "protocol": "http",
			"enabled": int64(0), "enable_tls": int64(1), "tls_source": "",
			"tls_cert": certPEM, "tls_key": keyPEM},
		// 正例：manual 源启用 TLS 行的材料仍须正常落盘。
		{"caddy_id": "lb_manual_keep", "name": "manual-keep", "protocol": "http",
			"enabled": int64(1), "enable_tls": int64(1), "tls_source": "manual",
			"tls_cert": certPEM, "tls_key": keyPEM},
	}
	certs, warnings := collectImportCertificates(rows)
	for _, cert := range certs {
		if cert.ruleID == "lb_empty_src" {
			t.Fatalf("显式空串 tls_source 行的证书列在库侧被清空，不得物化证书材料")
		}
	}
	if len(certs) != 1 || certs[0].ruleID != "lb_manual_keep" {
		t.Fatalf("certs=%+v, want 仅 manual 正例物化", certs)
	}
	for _, warning := range zhWarnings(warnings) {
		if strings.Contains(warning, "lb_empty_src") {
			t.Fatalf("库侧已清空材料的行不得进入证书质量警告: %s", warning)
		}
	}
	if err := materializeImportCertificates(certs); err != nil {
		t.Fatalf("物化正例失败: %v", err)
	}
	for _, name := range []string{"lb_empty_src.crt", "lb_empty_src.key"} {
		if _, err := os.Stat(filepath.Join(certDir, name)); err == nil {
			t.Fatalf("孤儿文件 %s 不应落盘（DB 已清空该行证书列）", name)
		}
	}
	for _, name := range []string{"lb_manual_keep.crt", "lb_manual_keep.key"} {
		if _, err := os.Stat(filepath.Join(certDir, name)); err != nil {
			t.Fatalf("正例文件 %s 应落盘: %v", name, err)
		}
	}
}

// JSON null 与缺键不随空串收紧：restoreTable 把 null 归位默认 'manual'
// （backupTableNullDefaults）、缺键落列默认 'manual'——库侧保留材料且渲染
// （availableCerts 按 COALESCE(tls_source,'manual')）照常消费，物化必须维持。
func TestCollectImportCertificates_nullOrAbsentTLSSourceStillMaterializes(t *testing.T) {
	certPEM, keyPEM, err := generateTestCert("null-src.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rows := []map[string]any{
		{"caddy_id": "lb_null_src", "name": "null-src", "protocol": "http",
			"enabled": int64(1), "enable_tls": int64(1), "tls_source": nil,
			"tls_cert": certPEM, "tls_key": keyPEM},
		{"caddy_id": "lb_absent_src", "name": "absent-src", "protocol": "http",
			"enabled": int64(1), "enable_tls": int64(1),
			"tls_cert": certPEM, "tls_key": keyPEM},
	}
	// 上面「null 归位 manual」的正确性依赖这张默认表的这一项：改掉它，
	// null 行的库侧材料会被清空而物化仍在进行（重新引入孤儿文件）。
	if got := backupTableNullDefaults["lb_rules"]["tls_source"]; got != "manual" {
		t.Fatalf("lb_rules.tls_source 的 null 归位默认=%q, want manual（物化谓词与之绑定）", got)
	}
	certs, _ := collectImportCertificates(rows)
	got := map[string]bool{}
	for _, cert := range certs {
		got[cert.ruleID] = true
	}
	if !got["lb_null_src"] || !got["lb_absent_src"] {
		t.Fatalf("certs=%+v, want null/缺键两行均维持物化（库侧归位 manual 保留材料）", certs)
	}
}

// 与 DB 清空谓词逐字对齐的其余「非 manual」形状：大小写不同的 "Manual"、
// acme_dns、非字符串值在库侧都会被 COALESCE(tls_source,'manual')<>'manual'
// 清空证书列，物化同口径跳过（不落孤儿材料、不进证书质量警告）。
func TestCollectImportCertificates_nonManualShapesSkipMaterialization(t *testing.T) {
	certPEM, keyPEM, err := generateTestCert("nonmanual.example.test", time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	rows := []map[string]any{
		{"caddy_id": "lb_caps", "name": "caps", "protocol": "http",
			"enabled": int64(1), "enable_tls": int64(1), "tls_source": "Manual",
			"tls_cert": certPEM, "tls_key": keyPEM},
		{"caddy_id": "lb_acme", "name": "acme", "protocol": "http",
			"enabled": int64(1), "enable_tls": int64(1), "tls_source": "acme_dns",
			"tls_cert": certPEM, "tls_key": keyPEM},
		{"caddy_id": "lb_typed", "name": "typed", "protocol": "http",
			"enabled": int64(1), "enable_tls": int64(1), "tls_source": 123,
			"tls_cert": certPEM, "tls_key": keyPEM},
	}
	certs, warnings := collectImportCertificates(rows)
	if len(certs) != 0 {
		t.Fatalf("非 manual 形状不得物化: %+v", certs)
	}
	for _, warning := range zhWarnings(warnings) {
		if strings.Contains(warning, "lb_caps") || strings.Contains(warning, "lb_acme") || strings.Contains(warning, "lb_typed") {
			t.Fatalf("库侧已清空材料的行不得进入证书质量警告: %s", warning)
		}
	}
}
