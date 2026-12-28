package services

// 结构化 CRS 规则索引的解析与缓存重建测试（自 70fb0c37 恢复，剥离参数级
// 豁免部分）。索引消费方三条——GET /security/crs/rule-index 端点、保存侧
// 6 位 ID/组号存在性校验与 BuildCorazaDirectives 的混合展开/陈旧过滤，
// 各处必须命中同一份缓存。

import (
	"bytes"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// seedCRSRuleIndexFixture 在临时目录写入两个 CRS 形态的 conf 文件并覆盖
// CRSRuleIndexDir（导出的测试缝）。返回目录路径。
// 文件 A（排序靠前）：多行反斜杠续行形态，含单引号 msg（带转义引号）与
// 被注释掉的规则；文件 B：单行形态 + 双引号 msg + 与文件 A 重复的规则 ID。
func seedCRSRuleIndexFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	fileA := `# spam comment mentioning id:999999 that must be ignored
SecRule REQUEST_HEADERS:Accept "@rx ^.*$" \
    "id:920120,\
    phase:2,\
    pass,\
    msg:'User-Agent: Missing Accept\' Header',\
    tag:'protocol-structure'"

# SecRule REQUEST_URI "@rx ." "id:999998,phase:1,pass,msg:'commented out'"
SecRule &REQUEST_HEADERS:Accept "@eq 0" "id:920100,phase:1,log,deny,status:406,msg:'Request Missing an Accept Header'"
`
	if err := os.WriteFile(filepath.Join(dir, "REQUEST-920-PROTOCOL-ANOMALY.conf"), []byte(fileA), 0o644); err != nil {
		t.Fatalf("seed file A: %v", err)
	}
	fileB := `SecRule ARGS "@rx (?i)union.*select" "id:942100,phase:2,block,msg:\"SQL Injection Attack Detected\""
SecRule ARGS_NAMES "@rx ^id$" "id:942550,phase:2,pass,msg:'SQLi benchmark'"
SecRule ARGS "@rx dup" "id:920100,phase:2,pass,msg:'duplicate id keeps first msg'"
`
	if err := os.WriteFile(filepath.Join(dir, "REQUEST-942-APPLICATION-ATTACK-SQLI.conf"), []byte(fileB), 0o644); err != nil {
		t.Fatalf("seed file B: %v", err)
	}
	oldDir := CRSRuleIndexDir
	CRSRuleIndexDir = dir
	t.Cleanup(func() { CRSRuleIndexDir = oldDir })
	return dir
}

func findIndexEntry(t *testing.T, index *CRSRuleIndex, id string) *CRSRuleIndexEntry {
	t.Helper()
	for i := range index.Rules {
		if index.Rules[i].ID == id {
			return &index.Rules[i]
		}
	}
	return nil
}

func TestGetCRSRuleIndex_parsesAndSortsFixture(t *testing.T) {
	seedCRSRuleIndexFixture(t)

	index := GetCRSRuleIndex()

	// 排序：id 升序（字符串序对六位数字等价数值序）
	wantOrder := []string{"920100", "920120", "942100", "942550"}
	if len(index.Rules) != len(wantOrder) {
		t.Fatalf("rules = %+v, want %d entries", index.Rules, len(wantOrder))
	}
	for i, want := range wantOrder {
		if index.Rules[i].ID != want {
			t.Fatalf("rules[%d].ID = %q, want %q (full: %+v)", i, index.Rules[i].ID, want, index.Rules)
		}
	}

	// 多行续行形态：单引号 msg + 转义引号还原
	e := findIndexEntry(t, index, "920120")
	if e == nil {
		t.Fatalf("920120 missing: %+v", index.Rules)
	}
	if e.Msg != "User-Agent: Missing Accept' Header" {
		t.Fatalf("920120 msg = %q, want unescaped single-quote form", e.Msg)
	}
	if e.File != "REQUEST-920-PROTOCOL-ANOMALY.conf" || e.Category != CRSCategoryProtocolAnomalies {
		t.Fatalf("920120 file/category = (%q,%q), want (REQUEST-920-PROTOCOL-ANOMALY.conf, %s)", e.File, e.Category, CRSCategoryProtocolAnomalies)
	}

	// 单行形态：双引号 msg
	e = findIndexEntry(t, index, "942100")
	if e == nil {
		t.Fatalf("942100 missing: %+v", index.Rules)
	}
	if e.Msg != `SQL Injection Attack Detected` {
		t.Fatalf("942100 msg = %q, want double-quoted content", e.Msg)
	}
	if e.Category != CRSCategorySQLi {
		t.Fatalf("942100 category = %q, want %s", e.Category, CRSCategorySQLi)
	}

	// 注释行内的 id:999999/999998 必须被剔除
	if findIndexEntry(t, index, "999999") != nil || findIndexEntry(t, index, "999998") != nil {
		t.Fatalf("commented rule ids leaked into index: %+v", index.Rules)
	}

	// 重复 ID（920100 出现在 A、B 两文件）：保留首个 msg（文件名排序靠前的 A）
	e = findIndexEntry(t, index, "920100")
	if e == nil || e.Msg != "Request Missing an Accept Header" || e.File != "REQUEST-920-PROTOCOL-ANOMALY.conf" {
		t.Fatalf("duplicate id 920100 must keep first occurrence, got %+v", e)
	}

	// 存在性查询
	if !index.Has("942550") || index.Has("999999") {
		t.Fatalf("Has() lookup broken for 942550/999999")
	}
}

func TestGetCRSRuleIndex_cacheRebuildOnMtimeTouch(t *testing.T) {
	dir := seedCRSRuleIndexFixture(t)

	first := GetCRSRuleIndex()
	if findIndexEntry(t, first, "943100") != nil {
		t.Fatalf("fixture must not contain 943100: %+v", first.Rules)
	}

	// 改写文件内容（新增规则）并显式前移 mtime——mtime+size 进入缓存键，
	// 键变 → 重建；命中旧缓存则新规则不可见。
	path := filepath.Join(dir, "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf")
	content := `SecRule REQUEST_COOKIE "@rx sess" "id:943100,phase:2,pass,msg:'Session Fixation'"
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("append fixture: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatalf("bump mtime: %v", err)
	}

	second := GetCRSRuleIndex()
	if findIndexEntry(t, second, "943100") == nil {
		t.Fatalf("cache must rebuild on mtime/size change, 943100 missing: %+v", second.Rules)
	}

	// 同键命中缓存的稳定性：不改文件再取一次，两个指针必须共享同一份缓存实例。
	again := GetCRSRuleIndex()
	if again != second {
		t.Fatalf("unchanged key must hit cache (identity), got distinct instances")
	}
}

// 版本行分量鉴别力：文件统计量（数量/mtime/size/权限）完全不变，仅
// security_crs_version 行值变化 → 缓存键必须变化并重建（索引 Version 随之
// 更新）。键含版本行分量却对版本变化无动于衷时，CRS 更新后索引版本展示与
// 选组判定停留在旧代。
func TestGetCRSRuleIndex_cacheRebuildOnVersionRowChange(t *testing.T) {
	setupIsolatedDB(t)
	seedCRSRuleIndexFixture(t)
	if _, err := db.DB.Exec(`INSERT INTO security_crs_version (id, version) VALUES (1, 'v-test-1') ON CONFLICT(id) DO UPDATE SET version=excluded.version`); err != nil {
		t.Fatalf("seed crs version: %v", err)
	}

	first := GetCRSRuleIndex()
	if first.Version != "v-test-1" {
		t.Fatalf("index version=%q, want v-test-1", first.Version)
	}
	// 同键稳定性前置：再取一次必须命中同一实例。
	if again := GetCRSRuleIndex(); again != first {
		t.Fatal("unchanged key must hit cache (identity)")
	}

	// 仅改版本行，文件零变化。
	if _, err := db.DB.Exec(`UPDATE security_crs_version SET version='v-test-2' WHERE id=1`); err != nil {
		t.Fatalf("bump crs version: %v", err)
	}
	second := GetCRSRuleIndex()
	if second == first {
		t.Fatal("版本行变化必须触发重建（键含版本分量），实际命中旧缓存实例")
	}
	if second.Version != "v-test-2" {
		t.Fatalf("rebuild version=%q, want v-test-2", second.Version)
	}
	if findIndexEntry(t, second, "942100") == nil {
		t.Fatalf("重建不得丢规则: %+v", second.Rules)
	}
}

func TestGetCRSRuleIndex_missingDirYieldsEmptyRules(t *testing.T) {
	oldDir := CRSRuleIndexDir
	CRSRuleIndexDir = filepath.Join(t.TempDir(), "does-not-exist")
	t.Cleanup(func() { CRSRuleIndexDir = oldDir })

	index := GetCRSRuleIndex()
	if index == nil || index.Rules == nil || len(index.Rules) != 0 {
		t.Fatalf("missing dir must yield empty non-nil rules, got %+v", index)
	}
	if index.Has("942100") {
		t.Fatalf("empty index must not report any id")
	}
}

// 权限位纳入索引缓存键：chmod 致不可读后 count/mtime/size 不变，旧键会让
// 「读失败」被健康缓存掩盖（存在性/选组判定停留在旧代）。
func TestCRSRuleIndexCacheKey_includesMode(t *testing.T) {
	dir := t.TempDir()
	old := CRSRuleIndexDir
	CRSRuleIndexDir = dir
	t.Cleanup(func() { CRSRuleIndexDir = old })
	path := filepath.Join(dir, "REQUEST-900.conf")
	if err := os.WriteFile(path, []byte("SecRule 1"), 0o644); err != nil {
		t.Fatal(err)
	}
	first := crsRuleIndexCacheKey("v1")
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if second := crsRuleIndexCacheKey("v1"); second == first {
		t.Fatalf("权限变化必须改变缓存键（否则不可读故障命中健康缓存）: %q", first)
	}
}

// 单文件读失败不得静默：整份规则文件的 ID 会从索引消失（存在性 400/选组
// 静默少发射），必须留痕。
func TestBuildCRSRuleIndex_logsReadFailure(t *testing.T) {
	dir := t.TempDir()
	old := CRSRuleIndexDir
	CRSRuleIndexDir = dir
	t.Cleanup(func() { CRSRuleIndexDir = old })
	unreadable := filepath.Join(dir, "REQUEST-942-SQLI.conf")
	if err := os.WriteFile(unreadable, []byte(`SecRule X "@rx a" "id:942100,phase:2,deny,msg:'x'"`), 0o644); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root 忽略文件权限位，无法构造索引读失败")
	}
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadable, 0o644) })
	auditFailureLogMu.Lock()
	auditFailureLogTimes = map[string]time.Time{}
	auditFailureLogMu.Unlock()
	t.Cleanup(func() {
		auditFailureLogMu.Lock()
		auditFailureLogTimes = map[string]time.Time{}
		auditFailureLogMu.Unlock()
	})
	var logs bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(oldWriter) })

	index := buildCRSRuleIndex("v1")
	if index.Has("942100") {
		t.Fatal("读失败文件的规则不得出现在索引")
	}
	if out := logs.String(); !strings.Contains(out, "REQUEST-942-SQLI.conf") || !strings.Contains(out, "读取") {
		t.Fatalf("读失败必须按文件留痕，日志=%q", out)
	}
}

// 索引条目带规则原文（Raw）：用户在规则集页点击某条能看到它的 SecRule 全文
// （含续行与动作串），不用去容器里翻文件。原文 = 该指令块本身（去掉前导注释与空行）。
func TestParseCRSRuleFileContent_RawCarriesRuleText(t *testing.T) {
	content := "# some comment\n\nSecRule REQUEST_HEADERS:User-Agent \"@rx bot\" \\\n    \"id:910100,phase:1,deny,t:none,msg:'Bad bot',tag:'paranoia-level/1'\"\n\nSecRule ARGS \"@rx select\" \"id:942100,phase:2,pass,msg:'SQLi'\"\n"
	entries := parseCRSRuleFileContent(content)
	if len(entries) != 2 {
		t.Fatalf("entries=%d, want 2", len(entries))
	}
	raw := entries[0].Raw
	if !strings.HasPrefix(raw, "SecRule REQUEST_HEADERS:User-Agent") {
		t.Fatalf("raw 应以指令开头, got %q", raw)
	}
	if !strings.Contains(raw, "id:910100") || !strings.Contains(raw, "\\\n") {
		t.Fatalf("raw 应含 id 与续行符, got %q", raw)
	}
	if strings.Contains(raw, "# some comment") {
		t.Fatalf("raw 不含前导注释, got %q", raw)
	}
	// 单行规则：原文就是那一行。
	if entries[1].Raw != "SecRule ARGS \"@rx select\" \"id:942100,phase:2,pass,msg:'SQLi'\"" {
		t.Fatalf("单行规则原文字面不等: %q", entries[1].Raw)
	}
}

// 索引组装层必须带上 Raw（层间贯通）：解析层产出 Raw 后，buildCRSRuleIndex 重新组装
// 条目时曾丢掉它，接口返回 raw 为空——解析层单测全绿、接口层缺字段。
func TestBuildCRSRuleIndex_carriesRawFromParser(t *testing.T) {
	dir := t.TempDir()
	old := CRSRuleIndexDir
	CRSRuleIndexDir = dir
	t.Cleanup(func() { CRSRuleIndexDir = old })
	src := "# comment\nSecRule ARGS \"@rx select\" \\\n    \"id:942100,phase:2,deny,msg:'SQLi'\"\n"
	if err := os.WriteFile(filepath.Join(dir, "REQUEST-942-SQLI.conf"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	idx := buildCRSRuleIndex("test")
	e := idx.Find("942100")
	if e == nil {
		t.Fatal("942100 missing")
	}
	want := "SecRule ARGS \"@rx select\" \\\n    \"id:942100,phase:2,deny,msg:'SQLi'\""
	if e.Raw != want {
		t.Fatalf("raw 必须从解析层贯通到索引条目:\n got %q\nwant %q", e.Raw, want)
	}
	// JSON 形态也带 raw（接口层直接序列化索引条目）。
	b, _ := json.Marshal(e)
	if !strings.Contains(string(b), `"raw"`) {
		t.Fatalf("序列化应含 raw: %s", b)
	}
}
