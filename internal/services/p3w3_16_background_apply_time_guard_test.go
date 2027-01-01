package services

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 非零 at 时间基准下，选源必须按时间取最新，不受来源名字典序干扰。
func TestApplyFailureTimeOrderingDeterministicBasis(t *testing.T) {
	backgroundApplyStore.mu.Lock()
	old := backgroundApplyStore.failures
	backgroundApplyStore.failures = map[string]BackgroundApplyFailure{}
	backgroundApplyStore.mu.Unlock()
	t.Cleanup(func() {
		backgroundApplyStore.mu.Lock()
		backgroundApplyStore.failures = old
		backgroundApplyStore.mu.Unlock()
	})

	put := func(f BackgroundApplyFailure) {
		backgroundApplyStore.mu.Lock()
		backgroundApplyStore.failures[f.Source] = f
		backgroundApplyStore.mu.Unlock()
	}
	base := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	// 时间较旧的 Source 字典序更小：字典序规则会错选 AAA，时间比较才选 ZZZ。
	put(BackgroundApplyFailure{Source: "AAA", Message: "old", At: "2026-03-01 12:00:00", at: base})
	put(BackgroundApplyFailure{Source: "ZZZ", Message: "new", At: "2026-03-01 12:05:00", at: base.Add(5 * time.Minute)})
	if got := BackgroundApplyFailureSnapshot(); got == nil || got.Source != "ZZZ" {
		t.Fatalf("非零 at 下应选中时间最新的 ZZZ, got %+v", got)
	}
	// 时间序与字典序同向对照。
	put(BackgroundApplyFailure{Source: "AAA", Message: "newest", At: "2026-03-01 12:10:00", at: base.Add(10 * time.Minute)})
	if got := BackgroundApplyFailureSnapshot(); got == nil || got.Source != "AAA" || got.Message != "newest" {
		t.Fatalf("时间序与字典序同向时应选中 AAA/newest, got %+v", got)
	}
}

// 变异回归保护：把时间比较函数禁用（恒返回 0）后，快照选源测试集必须判红。
// 通过 -overlay 在临时目录注入变异副本，不触碰仓库文件。
func TestSnapshotTimeSelectionMutationResistance(t *testing.T) {
	if os.Getenv("P3W3_16_SNAP_CHILD") == "1" {
		t.Skip("子进程内跳过外层变异守卫")
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(wd, "applystatus.go")
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	const sig = "func compareBackgroundApplyTime(a, b BackgroundApplyFailure) int {"
	start := strings.Index(src, sig)
	if start < 0 {
		t.Fatalf("未找到 compareBackgroundApplyTime 定义")
	}
	endRel := strings.Index(src[start:], "\n}\n")
	if endRel < 0 {
		t.Fatal("未找到 compareBackgroundApplyTime 结束大括号")
	}
	end := start + endRel + len("\n}\n")
	mutated := src[:start] + sig + "\n\treturn 0\n}\n" + src[end:]
	mutDir := t.TempDir()
	mutFile := filepath.Join(mutDir, "applystatus.go")
	if err := os.WriteFile(mutFile, []byte(mutated), 0o644); err != nil {
		t.Fatal(err)
	}
	overlayJSON, err := json.Marshal(map[string]map[string]string{"Replace": {target: mutFile}})
	if err != nil {
		t.Fatal(err)
	}
	overlayFile := filepath.Join(mutDir, "overlay.json")
	if err := os.WriteFile(overlayFile, overlayJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	run := func(extra ...string) (bool, string) {
		args := []string{"test", "-count=1", "-timeout=90s", "-run", "^TestBackgroundApplyFailureSnapshot_", "-v"}
		args = append(args, extra...)
		args = append(args, ".")
		cmd := exec.Command("go", args...)
		cmd.Dir = wd
		cmd.Env = append(os.Environ(), "GOMAXPROCS=4", "P3W3_16_SNAP_CHILD=1")
		out, runErr := cmd.CombinedOutput()
		return runErr == nil, string(out)
	}

	if ok, out := run(); !ok {
		t.Fatalf("正常对照失败：未变异快照测试未通过\n%s", out)
	}
	if ok, out := run("-overlay=" + overlayFile); ok {
		t.Fatalf("时间比较被禁用（恒 return 0）后快照选源测试仍全部通过，未抓住时间比较失效回归:\n%s", out)
	}
}
