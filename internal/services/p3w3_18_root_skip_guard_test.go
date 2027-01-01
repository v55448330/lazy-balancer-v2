package services

// root 跳过守卫判别力自检：目标权限测试把 root 跳过块改成裸 Geteuid 调用
// （不再 t.Skip）时守卫必须判红；未变异源码必须通过。

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func newRootSkipGuardFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"crawlerbot_update_test.go", "crs_rule_index_test.go", "crsinstall_test.go"} {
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

func runRootSkipGuard(t *testing.T, dir string) (int, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestPermissionFailureTests_guardRootBeforeChmod$", "-test.v", "-test.timeout=60s")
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

func TestRootSkipGuardRejectsBareGeteuid(t *testing.T) {
	t.Run("正常对照_未变异源码守卫通过", func(t *testing.T) {
		dir := newRootSkipGuardFixture(t)
		code, out := runRootSkipGuard(t, dir)
		if code != 0 {
			t.Fatalf("未变异基线守卫应通过，实得 exit=%d:\n%s", code, out)
		}
	})

	cases := []struct {
		name string
		file string
		skip string
	}{
		{
			name: "索引读失败测试只剩裸Geteuid",
			file: "crs_rule_index_test.go",
			skip: "if os.Geteuid() == 0 {\n\t\tt.Skip(\"root 忽略文件权限位，无法构造索引读失败\")\n\t}",
		},
		{
			name: "拷贝读失败测试只剩裸Geteuid",
			file: "crsinstall_test.go",
			skip: "if os.Geteuid() == 0 {\n\t\tt.Skip(\"root 忽略文件权限位，无法构造拷贝读失败\")\n\t}",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := newRootSkipGuardFixture(t)
			path := filepath.Join(dir, tc.file)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			if !strings.Contains(src, tc.skip) {
				t.Fatalf("夹具锚点缺失 %s: %q", tc.file, tc.skip)
			}
			src = strings.Replace(src, tc.skip, "_ = os.Geteuid()", 1)
			if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
				t.Fatal(err)
			}
			code, out := runRootSkipGuard(t, dir)
			if code == 0 {
				t.Errorf("缺失 root t.Skip 分支未被守卫拦截（守卫 exit=0，期望非 0）:\n%s", out)
			}
		})
	}
}
