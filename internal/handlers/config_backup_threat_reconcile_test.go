package handlers

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// 直接传入含 security_threat_sources 的 tables（表已进入替换分支）时，
// 表里已不存在的源对应的本地 threat-*.iplist/.fast 必须一起收敛——
// 否则 DB 无记录而文件仍被 WAF 加载。纯 JSON 导入在准备阶段已剔除该表、
// 保留本地威胁源配置，不会携带该表进入本收敛分支。
func TestReconcileImportedThreatFiles_prunesDeletedSourcesWithoutPayload(t *testing.T) {
	dir := t.TempDir()
	restore := services.OverrideThreatWafDirForTest(dir)
	defer restore()
	for _, name := range []string{"threat-removed.iplist", "threat-removed.iplist.fast", "threat-kept.iplist"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("1.2.3.4\n"), 0o644); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	tables := map[string][]map[string]any{
		"security_threat_sources": {{"name": "kept", "version": "v1", "update_status": "success"}},
	}

	// When：纯 JSON 备份导入（无随包文件）
	warnings, changed := reconcileImportedThreatFiles(tables, nil, nil)

	// Then：已删源的两份本地文件收敛；保留源的文件不动（纯 JSON 不含文件内容，
	// 无法判定其是否与记录一致，不得据此删除）。
	for _, name := range []string{"threat-removed.iplist", "threat-removed.iplist.fast"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s 必须被删除（源已不在导入表内），err=%v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "threat-kept.iplist")); err != nil {
		t.Fatalf("保留源的本地文件不得删除: %v", err)
	}
	if !changed {
		t.Fatalf("删除残留文件必须报告 changed=true（否则调用方不登记文件已落地）")
	}
	for _, warning := range zhWarnings(warnings) {
		if warning != "" {
			t.Logf("warning: %s", warning)
		}
	}
}

// 表缺席=保留本地现状：不携带 security_threat_sources 的导入不得碰任何文件。
func TestReconcileImportedThreatFiles_keepsLocalFilesWhenTableAbsent(t *testing.T) {
	dir := t.TempDir()
	restore := services.OverrideThreatWafDirForTest(dir)
	defer restore()
	if err := os.WriteFile(filepath.Join(dir, "threat-legacy.iplist"), []byte("1.2.3.4\n"), 0o644); err != nil {
		t.Fatalf("seed local file: %v", err)
	}

	warnings, changed := reconcileImportedThreatFiles(map[string][]map[string]any{}, nil, nil)

	if changed || len(warnings) != 0 {
		t.Fatalf("表缺席时必须零动作，changed=%v warnings=%v", changed, warnings)
	}
	if _, err := os.Stat(filepath.Join(dir, "threat-legacy.iplist")); err != nil {
		t.Fatalf("表缺席时本地文件不得删除: %v", err)
	}
}

// 商业情报名单不在威胁源表里（云端任务维护的节点内容）：导入后的残留扫描
// 不得把它们当「源已删除」清掉。
func TestReconcileImportedThreatFiles_keepsCommercialListFiles(t *testing.T) {
	dir := t.TempDir()
	restore := services.OverrideThreatWafDirForTest(dir)
	defer restore()
	for _, name := range []string{"threat-kept.iplist", "threat-lazysoft_tier1.iplist", "threat-lazysoft_tier1.iplist.fast", "threat-lazysoft_tier2.iplist", "threat-removed.iplist"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("1.2.3.4\n"), 0o644); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	tables := map[string][]map[string]any{
		"security_threat_sources": {{"name": "kept", "version": "v1", "update_status": "success"}},
	}

	reconcileImportedThreatFiles(tables, nil, nil)

	for _, name := range []string{"threat-lazysoft_tier1.iplist", "threat-lazysoft_tier1.iplist.fast", "threat-lazysoft_tier2.iplist"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("商业情报名单 %s 不得随导入被删除: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "threat-removed.iplist")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("已删源的残留文件仍应删除: %v", err)
	}
}

// 备份包里若混入商业情报名单条目（付费内容不随配置备份迁移），导入忽略它，
// 不落盘也不因此拒绝整个备份。
func TestParseLbbak_ignoresCommercialThreatEntries(t *testing.T) {
	wafDir := t.TempDir()
	restore := services.OverrideThreatWafDirForTest(wafDir)
	t.Cleanup(restore)

	// 用生产组包入口构造一份「混入了商业条目」的备份包（模拟外来备份）。
	raw, err := buildLbbakPayloadWithThreatIplists([]byte(`{"version":2}`),
		&services.WafFileBundle{ThreatFiles: []models.ThreatFileEntry{{Name: "ustc"}, {Name: "lazysoft_tier1"}}},
		map[string][]byte{"ustc": []byte("192.0.2.0/24\n"), "lazysoft_tier1": []byte("203.0.113.0/24\n")})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := parseLbbak(raw)
	if err != nil {
		t.Fatalf("商业条目应被忽略而不是拒绝整个备份: %v", err)
	}
	if _, carried := payload.ThreatIplists["lazysoft_tier1"]; carried {
		t.Fatal("商业情报名单不得进入导入载荷")
	}
	if _, carried := payload.ThreatIplists["ustc"]; !carried {
		t.Fatal("威胁库条目应照常进入导入载荷")
	}
}
