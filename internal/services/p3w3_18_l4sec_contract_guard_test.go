package services

// 契约守卫判别力自检：对模块侧 json tag 与渲染侧发射键的真实漂移，
// TestL4SecContract_moduleRegistrationsMatchRender 必须失败；未变异基线必须通过。
// 通过独立工作目录喂入夹具副本并直接调用测试二进制中的目标守卫，不触碰仓库文件。

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func newL4SecGuardFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	svcDir := filepath.Join(root, "internal", "services")
	modDir := filepath.Join(root, "caddyl4sec")
	for _, dir := range []string{svcDir, modDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"l4_security_render.go", "l4_tcp_notice.go"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(svcDir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(l4SecModuleDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(l4SecModuleDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(modDir, name), raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func rewriteFixtureFile(t *testing.T, path, old, new string, all bool) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	if !strings.Contains(src, old) {
		t.Fatalf("夹具锚点缺失 %s: %q", path, old)
	}
	if all {
		src = strings.ReplaceAll(src, old, new)
	} else {
		src = strings.Replace(src, old, new, 1)
	}
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
}

func runL4SecContractGuard(t *testing.T, root string) (int, string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestL4SecContract_moduleRegistrationsMatchRender$", "-test.v", "-test.timeout=60s")
	cmd.Dir = filepath.Join(root, "internal", "services")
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

func TestL4SecContractGuardRejectsKeyDrift(t *testing.T) {
	t.Run("正常对照_未变异源码守卫通过", func(t *testing.T) {
		root := newL4SecGuardFixture(t)
		code, out := runL4SecContractGuard(t, root)
		if code != 0 {
			t.Fatalf("未变异基线守卫应通过，实得 exit=%d:\n%s", code, out)
		}
	})

	cases := []struct {
		name   string
		mutate func(root string)
	}{
		{
			name: "模块countries标签改为geo_countries",
			mutate: func(root string) {
				rewriteFixtureFile(t, filepath.Join(root, "caddyl4sec", "geoip.go"),
					`json:"countries,omitempty"`, `json:"geo_countries,omitempty"`, false)
			},
		},
		{
			name: "模块reason标签改为event_reason",
			mutate: func(root string) {
				rewriteFixtureFile(t, filepath.Join(root, "caddyl4sec", "handler.go"),
					`json:"reason,omitempty"`, `json:"event_reason,omitempty"`, false)
			},
		},
		{
			name: "模块rule_caddy_id标签改为owner_rule_cid",
			mutate: func(root string) {
				rewriteFixtureFile(t, filepath.Join(root, "caddyl4sec", "handler.go"),
					`json:"rule_caddy_id,omitempty"`, `json:"owner_rule_cid,omitempty"`, false)
			},
		},
		{
			name: "渲染侧漏发policy_id键",
			mutate: func(root string) {
				rewriteFixtureFile(t, filepath.Join(root, "internal", "services", "l4_security_render.go"),
					`"policy_id":     policyID,`, ``, false)
			},
		},
		{
			name: "渲染侧rule_caddy_id键改名",
			mutate: func(root string) {
				rewriteFixtureFile(t, filepath.Join(root, "internal", "services", "l4_security_render.go"),
					`"rule_caddy_id": cid,`, `"owner_rule_cid": cid,`, true)
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newL4SecGuardFixture(t)
			tc.mutate(root)
			code, out := runL4SecContractGuard(t, root)
			if code == 0 {
				t.Errorf("键契约漂移未被契约守卫拦截（守卫 exit=0，期望非 0）:\n%s", out)
			}
		})
	}
}
