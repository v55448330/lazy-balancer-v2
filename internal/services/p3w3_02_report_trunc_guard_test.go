package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"lazy-balancer-v2/internal/models"
)

func p3w3SvcCompileTestBin(t *testing.T, replace map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	args := []string{"test", "-c", "-o", filepath.Join(dir, "svc.test")}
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
			return filepath.Join(dir, "svc.test")
		}
		lastOut = string(out)
		if attempt < 4 {
			time.Sleep(10 * time.Second)
		}
	}
	t.Fatalf("编译服务层测试二进制失败: %s", lastOut)
	return ""
}

func p3w3SvcRunBin(t *testing.T, bin string, cwd, runPat string) (int, string) {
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
			t.Fatalf("运行服务层测试二进制失败: %v\n%s", err, out)
		}
	}
	s := string(out)
	if len(s) > 4000 {
		s = s[len(s)-4000:]
	}
	return code, s
}

func p3w3SvcSandbox(t *testing.T, pkgDir, srcName, mutSrcPath string) string {
	t.Helper()
	base := t.TempDir()
	intDir := filepath.Join(base, "internal")
	sand := filepath.Join(intDir, filepath.Base(pkgDir))
	if err := os.MkdirAll(sand, 0755); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(filepath.Join(filepath.Dir(pkgDir), "services"), filepath.Join(intDir, "services"))
	entries, err := os.ReadDir(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		src := filepath.Join(pkgDir, e.Name())
		dst := filepath.Join(sand, e.Name())
		if e.Name() == srcName {
			if err := copyFileTo(mutSrcPath, dst); err != nil {
				t.Fatal(err)
			}
		} else if err := os.Symlink(src, dst); err != nil {
			t.Fatal(err)
		}
	}
	return sand
}

func copyFileTo(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0644)
}

func TestP3W3_02_ReportNodeLastSyncErrorBounded(t *testing.T) {
	t.Run("正常对照_短错误原样保留且跨边界与六万字节错误有界", func(t *testing.T) {
		svc, database := newClusterTestService(t)
		ctx := t.Context()

		insertNodeAt := func(name, ip string, port int) int {
			res, err := database.Exec(`INSERT INTO nodes (name,ip_address,port,is_approved,status) VALUES (?,?,?,1,'online')`, name, ip, port)
			if err != nil {
				t.Fatalf("insert node %s: %v", name, err)
			}
			id, err := res.LastInsertId()
			if err != nil {
				t.Fatalf("last insert id: %v", err)
			}
			return int(id)
		}
		nodeShort := insertNodeAt("slave-short-err", "10.31.0.11", 8000)
		shortMsg := "upstream sync timeout after 3 retries"
		if err := svc.ReportNode(ctx, nodeShort, models.ClusterReport{AppliedVersion: 1, LastSyncError: shortMsg}, time.Now()); err != nil {
			t.Fatalf("ReportNode short: %v", err)
		}
		assertStoredSyncError(t, database, nodeShort, shortMsg)

		nodeMid := insertNodeAt("slave-mid-err", "10.31.0.12", 8000)
		midMsg := strings.Repeat("x", 60000)
		if err := svc.ReportNode(ctx, nodeMid, models.ClusterReport{AppliedVersion: 1, LastSyncError: midMsg}, time.Now()); err != nil {
			t.Fatalf("ReportNode mid: %v", err)
		}
		storedMid := assertStoredSyncError(t, database, nodeMid, "")
		if len(storedMid) > 512 || !utf8.ValidString(storedMid) || !strings.HasPrefix(storedMid, "xx") {
			t.Fatalf("60000B 错误截断后 len=%d, want 1..512 且 UTF-8 合法并保留前缀", len(storedMid))
		}

		nodeCN := insertNodeAt("slave-cn-err", "10.31.0.13", 8000)
		cnMsg := strings.Repeat("a", 510) + "中文跨界后缀"
		if err := svc.ReportNode(ctx, nodeCN, models.ClusterReport{AppliedVersion: 1, LastSyncError: cnMsg}, time.Now()); err != nil {
			t.Fatalf("ReportNode cn: %v", err)
		}
		storedCN := assertStoredSyncError(t, database, nodeCN, "")
		if len(storedCN) > 512 || len(storedCN) == 0 || !utf8.ValidString(storedCN) || strings.Contains(storedCN, "中文") {
			t.Fatalf("跨界中文截断不合法: len=%d stored=%q", len(storedCN), storedCN)
		}
	})

	t.Run("目标_现有守卫必须拦截512阈值放宽到64K的变异", func(t *testing.T) {
		srcAbs, err := filepath.Abs("cluster_status.go")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(srcAbs)
		if err != nil {
			t.Fatal(err)
		}
		anchor := "if len(report.LastSyncError) > 512 {"
		if strings.Count(string(raw), anchor) != 1 {
			t.Fatalf("未唯一定位 512 字节截断条件锚点（出现 %d 次），请核对实现是否已改动", strings.Count(string(raw), anchor))
		}
		mutPath := filepath.Join(t.TempDir(), "cluster_status.go")
		mutSrc := strings.Replace(string(raw), anchor, "if len(report.LastSyncError) > 65536 {", 1)
		if err := os.WriteFile(mutPath, []byte(mutSrc), 0644); err != nil {
			t.Fatal(err)
		}

		pkgDir, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		sand := p3w3SvcSandbox(t, pkgDir, "cluster_status.go", mutPath)
		cleanBin := p3w3SvcCompileTestBin(t, nil)
		if code, out := p3w3SvcRunBin(t, cleanBin, sand, "ReportNode"); code != 0 {
			t.Fatalf("正常代码下 ReportNode 相关既有测试未全绿（无法作变异对照），rc=%d:\n%s", code, out)
		}

		mutBin := p3w3SvcCompileTestBin(t, map[string]string{srcAbs: mutPath})
		mutCode, mutOut := p3w3SvcRunBin(t, mutBin, sand, "ReportNode")
		if mutCode == 0 {
			t.Fatalf("512B 截断防线守卫缺口：把 ReportNode 截断条件阈值从 512 放宽到 65536 后，60000B 错误串可完整落库，但现有 ReportNode 测试仍全部 PASS（退出码=0）；期望既有守卫至少有用例失败。变异运行尾部输出：\n%s", mutOut)
		}
	})
}

func assertStoredSyncError(t *testing.T, database *sql.DB, nodeID int, wantExact string) string {
	t.Helper()
	var stored, healthJSON string
	if err := database.QueryRow(`SELECT COALESCE(last_sync_error,''), COALESCE(health_json,'') FROM nodes WHERE id=?`, nodeID).Scan(&stored, &healthJSON); err != nil {
		t.Fatalf("query node last_sync_error: %v", err)
	}
	if wantExact != "" {
		if stored != wantExact {
			t.Fatalf("短错误串必须原样落库，got %q want %q", stored, wantExact)
		}
		if !strings.Contains(healthJSON, wantExact) {
			t.Fatalf("health_json 未同步短错误串: %s", healthJSON)
		}
	} else if len(healthJSON) > 4096 {
		t.Fatalf("health_json 随超长错误串膨胀到 %d 字节，应有界", len(healthJSON))
	}
	return stored
}
