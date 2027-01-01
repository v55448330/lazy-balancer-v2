package handlers

import (
	"os"
	"strings"
	"testing"
)

// 目标：纯 JSON 导入在软跳过准备阶段剔除威胁源表并保留本地源，生产与测试注释不得声称「纯 JSON 也会整表替换」。
func TestP3W3_09_ThreatCommentMatchesPlainJSONSkip(t *testing.T) {
	src, err := os.ReadFile("config_backup.go")
	if err != nil {
		t.Fatalf("read config_backup.go: %v", err)
	}
	text := string(src)
	anchor := "threatFileReconcile := sectionTables[\"security_crs_version\"]"
	idx := strings.Index(text, anchor)
	if idx < 0 {
		t.Fatal("未找到 threatFileReconcile 开关，锚点需同步维护")
	}
	lines := strings.Split(text[:idx], "\n")
	var comments []string
	for i := len(lines) - 1; i >= 0 && strings.HasPrefix(strings.TrimSpace(lines[i]), "//"); i-- {
		comments = append([]string{strings.TrimSpace(lines[i])}, comments...)
	}
	commentBlock := strings.Join(comments, "\n")
	if strings.Contains(commentBlock, "但表体仍会替换") {
		t.Errorf("config_backup.go threatFileReconcile 上方注释仍称纯 JSON 会替换源表：\n%s", commentBlock)
	}

	testRaw, err := os.ReadFile("config_backup_threat_reconcile_test.go")
	if err != nil {
		t.Fatalf("read config_backup_threat_reconcile_test.go: %v", err)
	}
	fnAnchor := "func TestReconcileImportedThreatFiles_prunesDeletedSourcesWithoutPayload"
	tIdx := strings.Index(string(testRaw), fnAnchor)
	if tIdx < 0 {
		t.Fatal("未找到 TestReconcileImportedThreatFiles_prunesDeletedSourcesWithoutPayload")
	}
	tStart := strings.LastIndex(string(testRaw)[:tIdx], "\n\n")
	if tStart < 0 {
		tStart = 0
	}
	tComment := string(testRaw)[tStart:tIdx]
	if strings.Contains(tComment, "同样会整表替换") {
		t.Errorf("测试头注释仍称纯 JSON 导入会整表替换 security_threat_sources：%s", strings.TrimSpace(tComment))
	}
}

// 正常对照：纯 JSON（payload==nil）剔除威胁源表并保留本地，lbbak（payload!=nil）保留该表进入替换链路。
func TestP3W3_09_PrepareSkipsKeepsLocalThreatSources(t *testing.T) {
	plain := &configBackup{Tables: map[string][]map[string]any{
		"security_threat_sources": {threatRowShared("firehol_l1")},
	}}
	warnings, err := prepareV2BackupSkips(plain, nil, map[string]bool{"security_crs_version": true})
	if err != nil {
		t.Fatalf("纯 JSON 准备失败: %v", err)
	}
	if _, carried := plain.Tables["security_threat_sources"]; carried {
		t.Fatal("纯 JSON 软跳过准备后 security_threat_sources 必须被剔除（保留本地表）")
	}
	hasWarn := false
	for _, w := range warnings {
		if w.key == "backup.importPlainJsonThreatSourcesKeptLocal" {
			hasWarn = true
		}
	}
	if !hasWarn {
		t.Fatal("纯 JSON 剔除威胁源表时应给出 importPlainJsonThreatSourcesKeptLocal 提示")
	}

	lbbak := &configBackup{Tables: map[string][]map[string]any{
		"security_threat_sources": {threatRowShared("firehol_l1")},
	}}
	if _, err := prepareV2BackupSkips(lbbak, &lbbakPayload{}, map[string]bool{"security_crs_version": true}); err != nil {
		t.Fatalf("lbbak 准备失败: %v", err)
	}
	if _, carried := lbbak.Tables["security_threat_sources"]; !carried {
		t.Fatal("lbbak 携带源表时应保留在 Tables 中进入全量替换")
	}
}
