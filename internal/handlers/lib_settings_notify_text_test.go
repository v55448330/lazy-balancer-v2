package handlers

// EvtLibSettingsChanged 的参数位 Fields["3"] 是通知正文模板
// 「用户 %s 变更了%s（%s）」的第三参——必须是面向用户的中文短语，不得回落
// 到处理函数英文名（如「UpdateCRSAutoUpdate」），英文标识符对用户无意义。
// 源码级钉：目录全扫本包全部非测试 .go 文件——发布点搬入新文件不再漏
// （旧字面量清单 security.go+crawlerlib.go 漏掉 security_threat.go/
// lib_source_flags.go 共 3 处）；命中计数门（want 10）防发布点消失/新增后
// 本门假绿。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	libSettingsNotifyPattern = regexp.MustCompile(`EvtLibSettingsChanged[^\n]*"3":\s*(?:fmt\.Sprintf\("%s",\s*)?"([^"]*)"`)
	hanPattern               = regexp.MustCompile(`\p{Han}`)
)

// libSettingsNotifyScanFiles 列出包目录全部非测试 Go 源文件（发布点全扫面）。
func libSettingsNotifyScanFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	var out []string
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		out = append(out, file)
	}
	if len(out) == 0 {
		t.Fatal("包目录未扫描到任何非测试 Go 源文件（扫描面失效）")
	}
	return out
}

func TestLibSettingsChangedNotifyParamIsChinesePhrase(t *testing.T) {
	total := 0
	for _, file := range libSettingsNotifyScanFiles(t) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		for _, m := range libSettingsNotifyPattern.FindAllStringSubmatch(string(raw), -1) {
			total++
			if value := m[1]; !hanPattern.MatchString(value) {
				t.Errorf("%s: EvtLibSettingsChanged 参数 %q 不是中文短语（用户可见正文不得用英文函数名）", file, value)
			}
		}
	}
	if total != 10 {
		t.Fatalf("扫描命中 %d 处 EvtLibSettingsChanged 参数位，want 10（目录全扫；发布点新增/消失须同步本门）", total)
	}
}
