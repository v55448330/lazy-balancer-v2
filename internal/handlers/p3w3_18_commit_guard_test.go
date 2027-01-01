package handlers

// 提交失败文案单源守卫判别力自检：caddy.go 代码面回退引用 commitUncertainLabel
// 常量时守卫必须判红；未变异源码与仅注释提及常量的源码必须通过。

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func newCommitGuardFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"handlers.go", "securityiplists.go", "rules.go", "caddy.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func runCommitWordingGuard(t *testing.T, dir string) (int, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestCommitFailureWordingHasSingleSource$", "-test.v", "-test.timeout=60s")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOMAXPROCS=4")
	out, err := cmd.CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), string(out)
	}
	t.Fatalf("运行守卫子进程失败: %v\n%s", err, out)
	return -1, string(out)
}

func TestCommitWordingGuardRejectsConstantFallback(t *testing.T) {
	t.Run("正常对照_未变异源码守卫通过", func(t *testing.T) {
		dir := newCommitGuardFixture(t)
		code, out := runCommitWordingGuard(t, dir)
		if code != 0 {
			t.Fatalf("未变异基线守卫应通过，实得 exit=%d:\n%s", code, out)
		}
	})

	t.Run("正常对照_仅注释提及常量守卫不误报", func(t *testing.T) {
		dir := newCommitGuardFixture(t)
		path := filepath.Join(dir, "caddy.go")
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, []byte("\n// 此处注释提及 commitUncertainLabel 不属于代码引用\n")...), 0o644); err != nil {
			t.Fatal(err)
		}
		code, out := runCommitWordingGuard(t, dir)
		if code != 0 {
			t.Fatalf("仅注释提及常量不应判红，实得 exit=%d:\n%s", code, out)
		}
	})

	cases := []struct {
		name string
		old  string
	}{
		{
			name: "UpdateConfig提交失败回退中文常量",
			old:  `c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.commitResultUncertainWithDetail", err.Error()))`,
		},
		{
			name: "PutCaddyConfig提交失败回退中文常量",
			old:  `c.JSON(http.StatusInternalServerError, apimsg.Envelope(http.StatusInternalServerError, "common.commitResultUncertainWithDetailAsciiColon", err.Error()))`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := newCommitGuardFixture(t)
			path := filepath.Join(dir, "caddy.go")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			if !strings.Contains(src, tc.old) {
				t.Fatalf("夹具锚点缺失: %s", tc.old)
			}
			src = strings.Replace(src, tc.old,
				`c.JSON(http.StatusInternalServerError, models.APIResponse{Code: 500, Message: commitUncertainLabel})`, 1)
			if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			code, out := runCommitWordingGuard(t, dir)
			if code == 0 {
				t.Errorf("caddy.go 回退 commitUncertainLabel 常量未被守卫拦截（守卫 exit=0，期望非 0）:\n%s", out)
			}
		})
	}
}
