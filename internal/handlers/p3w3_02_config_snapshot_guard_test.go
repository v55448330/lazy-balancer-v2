package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func p3w3CfgCompileBin(t *testing.T, replace map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "handlers.test")
	args := []string{"test", "-c", "-o", bin}
	if len(replace) > 0 {
		overlayPath := filepath.Join(dir, "overlay.json")
		raw, err := json.Marshal(map[string]any{"Replace": replace})
		if err != nil {
			t.Fatalf("marshal overlay: %v", err)
		}
		if err := os.WriteFile(overlayPath, raw, 0644); err != nil {
			t.Fatalf("write overlay: %v", err)
		}
		args = append(args, "-overlay="+overlayPath)
	}
	args = append(args, ".")
	var lastOut string
	for attempt := range 5 {
		cmd := exec.Command("go", args...)
		cmd.Env = append(os.Environ(), "GOMAXPROCS=4")
		out, err := cmd.CombinedOutput()
		if err == nil {
			return bin
		}
		lastOut = string(out)
		if attempt < 4 {
			time.Sleep(10 * time.Second)
		}
	}
	t.Fatalf("编译 handlers 测试二进制失败: %s", lastOut)
	return ""
}

func p3w3CfgRunBin(t *testing.T, bin, cwd, runPat string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-test.run="+runPat, "-test.skip=^TestP3W3_02_", "-test.timeout=90s")
	cmd.Dir = cwd
	cmd.Env = append(os.Environ(), "GOMAXPROCS=4")
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else {
			t.Fatalf("运行 handlers 测试二进制失败: %v\n%s", err, out)
		}
	}
	s := string(out)
	if len(s) > 4000 {
		s = s[len(s)-4000:]
	}
	return code, s
}

func p3w3CfgSandbox(t *testing.T, pkgDir, srcName, mutSrcPath string) string {
	t.Helper()
	base := t.TempDir()
	intDir := filepath.Join(base, "internal")
	if err := os.MkdirAll(intDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(filepath.Dir(pkgDir), "services"), filepath.Join(intDir, "services")); err != nil {
		t.Fatal(err)
	}
	sand := filepath.Join(intDir, "handlers")
	if err := os.MkdirAll(sand, 0755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		src := filepath.Join(pkgDir, e.Name())
		dst := filepath.Join(sand, e.Name())
		if e.Name() == srcName {
			b, err := os.ReadFile(mutSrcPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dst, b, 0644); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Symlink(src, dst); err != nil {
			t.Fatal(err)
		}
	}
	return sand
}

func TestP3W3_02_ConfigSnapshotColumnOrderGuard(t *testing.T) {
	const runPat = "LoadConfigSnapshot|ConfigSnapshot"

	t.Run("正常对照_快照逐字段读取正确且既有守卫全绿", func(t *testing.T) {
		_ = newBackupTestHandlers(t)
		if _, err := db.DB.Exec(`UPDATE global_config SET http_read_timeout=111, http_write_timeout=222, http_idle_timeout=333, log_level='warn', caddy_log_level='error' WHERE id=1`); err != nil {
			t.Fatalf("seed distinct snapshot columns: %v", err)
		}
		snap, err := loadConfigSnapshot(t.Context())
		if err != nil {
			t.Fatalf("loadConfigSnapshot: %v", err)
		}
		if snap.HTTPReadTimeout != 111 || snap.HTTPWriteTimeout != 222 || snap.HTTPIdleTimeout != 333 || snap.LogLevel != "warn" || snap.CaddyLogLevel != "error" {
			t.Fatalf("快照字段串列: read=%d write=%d idle=%d log=%q caddyLog=%q", snap.HTTPReadTimeout, snap.HTTPWriteTimeout, snap.HTTPIdleTimeout, snap.LogLevel, snap.CaddyLogLevel)
		}

		pkgDir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		cleanBin := p3w3CfgCompileBin(t, nil)
		if code, out := p3w3CfgRunBin(t, cleanBin, pkgDir, runPat); code != 0 {
			t.Fatalf("基线代码下快照守卫测试未全绿: rc=%d\n%s", code, out)
		}
	})

	t.Run("目标_交换SELECT列序必须被现有守卫拦截", func(t *testing.T) {
		srcAbs, err := filepath.Abs("config_changes.go")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(srcAbs)
		if err != nil {
			t.Fatal(err)
		}
		anchor := "http_read_timeout, http_write_timeout, http_idle_timeout,"
		if strings.Count(string(raw), anchor) != 1 {
			t.Fatalf("SELECT 列锚点出现次数=%d，want 1", strings.Count(string(raw), anchor))
		}
		mutSrc := strings.Replace(string(raw), anchor, "http_write_timeout, http_read_timeout, http_idle_timeout,", 1)
		mutPath := filepath.Join(t.TempDir(), "config_changes.go")
		if err := os.WriteFile(mutPath, []byte(mutSrc), 0644); err != nil {
			t.Fatal(err)
		}
		pkgDir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		sand := p3w3CfgSandbox(t, pkgDir, "config_changes.go", mutPath)
		mutBin := p3w3CfgCompileBin(t, map[string]string{srcAbs: mutPath})
		code, out := p3w3CfgRunBin(t, mutBin, sand, runPat)
		if code == 0 {
			t.Fatalf("配置快照列序守卫缺口：交换 SELECT 的 http_read_timeout 与 http_write_timeout 列序而保持 Scan 顺序不变后，loadConfigSnapshot 读取串列，但现有 LoadConfigSnapshot/ConfigSnapshot 守卫测试仍全部 PASS（退出码=0），无任何测试变红")
		}
		_ = out
	})
}

func TestP3W3_02_PlanConfigFieldBindingGuard(t *testing.T) {
	const runPat = "PlanConfigChanges|ConfigFieldSections|CaddySectionKeys_matchUpdateSQL|FieldAffectsCaddy"

	t.Run("正常对照_单字段变更归因与Caddy重载标志正确", func(t *testing.T) {
		caddyLvl := "warn"
		planCaddy := planConfigChanges(models.UpdateConfigRequest{CaddyLogLevel: &caddyLvl}, configSnapshot{CaddyLogLevel: "info"})
		if !planCaddy.Changed || !planCaddy.AffectsCaddy || len(planCaddy.SectionChanges["Caddy配置"]) != 1 || planCaddy.SectionChanges["Caddy配置"][0] != "Caddy日志级别" {
			t.Fatalf("CaddyLogLevel 变更计划不符: %+v", planCaddy)
		}
		sysLvl := "debug"
		planLog := planConfigChanges(models.UpdateConfigRequest{LogLevel: &sysLvl}, configSnapshot{LogLevel: "info"})
		if !planLog.Changed || planLog.AffectsCaddy || len(planLog.SectionChanges["基础设置"]) != 1 || planLog.SectionChanges["基础设置"][0] != "系统日志级别" {
			t.Fatalf("LogLevel 变更计划不符: %+v", planLog)
		}

		pkgDir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		cleanBin := p3w3CfgCompileBin(t, nil)
		if code, out := p3w3CfgRunBin(t, cleanBin, pkgDir, runPat); code != 0 {
			t.Fatalf("基线代码下 planConfigChanges 守卫测试未全绿: rc=%d\n%s", code, out)
		}
	})

	t.Run("目标_交换add首参键必须被现有守卫拦截", func(t *testing.T) {
		srcAbs, err := filepath.Abs("config_changes.go")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(srcAbs)
		if err != nil {
			t.Fatal(err)
		}
		a := `add("log_level", "系统日志级别",`
		b := `add("timezone", "时区",`
		if strings.Count(string(raw), a) != 1 || strings.Count(string(raw), b) != 1 {
			t.Fatalf("add 锚点不唯一: a=%d b=%d", strings.Count(string(raw), a), strings.Count(string(raw), b))
		}
		mutSrc := strings.Replace(string(raw), a, `add("__p3w3_tmp_key__", "系统日志级别",`, 1)
		mutSrc = strings.Replace(mutSrc, b, `add("log_level", "时区",`, 1)
		mutSrc = strings.Replace(mutSrc, `add("__p3w3_tmp_key__", "系统日志级别",`, `add("timezone", "系统日志级别",`, 1)
		mutPath := filepath.Join(t.TempDir(), "config_changes.go")
		if err := os.WriteFile(mutPath, []byte(mutSrc), 0644); err != nil {
			t.Fatal(err)
		}
		pkgDir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		sand := p3w3CfgSandbox(t, pkgDir, "config_changes.go", mutPath)
		mutBin := p3w3CfgCompileBin(t, map[string]string{srcAbs: mutPath})
		code, _ := p3w3CfgRunBin(t, mutBin, sand, runPat)
		if code == 0 {
			t.Fatal("planConfigChanges 字段键与比较表达式绑定守卫缺口：交换 log_level 与 timezone 两行的 add 首参键后，字段归因到错误配置段且集合守卫全绿（退出码=0），没有任何测试失败")
		}
	})
}
