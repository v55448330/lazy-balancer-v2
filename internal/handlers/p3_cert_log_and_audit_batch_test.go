package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// 相邻轮转段拼接：前一段经 500 行裁剪丢失尾换行、或原文件末行本就无换行时，
// 拼接处必须补分隔换行，保证每一段的首尾行边界完整、不粘连成同一行。
func TestReadRotatedLogTailKeepsLineBoundariesAcrossSegments(t *testing.T) {
	t.Run("maxLines裁剪后末行不带换行仍与当前文件分隔", func(t *testing.T) {
		dir := t.TempDir()
		base := filepath.Join(dir, "certjob.log")
		var older strings.Builder
		for i := 1; i <= 600; i++ {
			fmt.Fprintf(&older, "2026-12-01T00:00:%02dZ old-line-%03d\n", i%60, i)
		}
		if err := os.WriteFile(base+".1", []byte(older.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		current := "2026-12-01T00:10:01Z cur-line-001\n2026-12-01T00:10:02Z cur-line-002\n"
		if err := os.WriteFile(base, []byte(current), 0o644); err != nil {
			t.Fatal(err)
		}

		content, truncated, err := readRotatedLogTail(base, 1, 128<<10, 500, 256<<10)
		if err != nil {
			t.Fatalf("readRotatedLogTail err=%v", err)
		}
		lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
		if len(lines) != 502 {
			t.Fatalf("拼接后真实行数=%d, want 502（500 条轮转末窗 + 2 条当前日志）, 末三行=%q truncated=%v", len(lines), lines[max(0, len(lines)-3):], truncated)
		}
		if !strings.HasSuffix(lines[499], "old-line-600") {
			t.Fatalf("lines[499]=%q, want 独立旧段末行 old-line-600（不得与下一段首行粘连）", lines[499])
		}
		if lines[500] != "2026-12-01T00:10:01Z cur-line-001" || lines[501] != "2026-12-01T00:10:02Z cur-line-002" {
			t.Fatalf("当前文件两行边界被破坏: %q / %q", lines[500], lines[501])
		}
		if len(content) > 256<<10 {
			t.Fatalf("拼接结果长度 %d 超出 budget", len(content))
		}
	})

	t.Run("上一段末行本身无换行符时拼接补分隔", func(t *testing.T) {
		dir := t.TempDir()
		base := filepath.Join(dir, "certjob.log")
		if err := os.WriteFile(base+".1", []byte("2026-12-01T00:09:59Z older-last-no-newline"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(base, []byte("2026-12-01T00:10:01Z current-first\n"), 0o644); err != nil {
			t.Fatal(err)
		}

		content, _, err := readRotatedLogTail(base, 1, 128<<10, 500, 256<<10)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSuffix(content, "\n"), "\n")
		if len(lines) != 2 || lines[0] != "2026-12-01T00:09:59Z older-last-no-newline" || lines[1] != "2026-12-01T00:10:01Z current-first" {
			t.Fatalf("无尾换行末段与下一段粘连: lines=%q", lines)
		}
	})
}

// 重试在 400 非法 ID 与 409 导入窗口被拒时，与删除任务及自身失败出口契约一致落失败留痕；
// 对照正常放行重试的成功留痕不受影响。
func TestRetryCertJobRejectedAttemptsAreRecorded(t *testing.T) {
	withIsolatedGlobal(t)
	h := newBackupTestHandlers(t)
	gin.SetMode(gin.TestMode)

	services.ResetCAQueueManagerForTest()
	services.InitCAQueueManager(func() error { return nil }, t.TempDir())
	services.GetCAQueueManager().Start()
	startCertQueueDispatchForTest(t)
	t.Cleanup(services.ResetCAQueueManagerForTest)

	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source,ca_provider_id)
		VALUES ('lb_p3retry','p3retry','http','p3retry.example.test',8080,1,1,'acme_dns',7);
		INSERT INTO ca_providers (id,name,provider,directory_url,enabled) VALUES (7,'p3retry CA','letsencrypt','https://invalid.example/directory',1);
		INSERT INTO cert_jobs (id,rule_id,domain,status,message,ca_provider_id,ca_available_after,updated_at)
		VALUES (1,'lb_p3retry','p3retry.example.test','waiting_ca','原等待消息',7,datetime('now','-1 hour'),datetime('now','-2 hours'))`); err != nil {
		t.Fatalf("seed job: %v", err)
	}

	router := gin.New()
	router.POST("/jobs/:id/retry", h.RetryCertJob)

	countRows := func(where string) int {
		t.Helper()
		var n int
		if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE ` + where).Scan(&n); err != nil {
			t.Fatalf("count rows: %v", err)
		}
		return n
	}

	for _, badID := range []string{"abc", "0", "-3"} {
		beforeAll := countRows(`action='重试失败' AND resource='证书任务'`)
		beforeReason := countRows(`action='重试失败' AND resource='证书任务' AND detail LIKE '%结果：任务标识无效%'`)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/jobs/"+badID+"/retry", nil))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("id=%q status=%d, want 400", badID, rec.Code)
		}
		if got := countRows(`action='重试失败' AND resource='证书任务'`); got != beforeAll+1 {
			t.Fatalf("非法 ID %q 被拒（400）后失败留痕行数 %d→%d, want 恰好 +1", badID, beforeAll, got)
		}
		if got := countRows(`action='重试失败' AND resource='证书任务' AND detail LIKE '%结果：任务标识无效%'`); got != beforeReason+1 {
			t.Fatalf("非法 ID %q 的留痕缺少「任务标识无效」归因（增量 %d, want +1）", badID, got-beforeReason)
		}
	}

	// 导入窗口 409 分支：拒绝重试、业务行不变，并落「配置导入进行中」失败留痕。
	closeImport := beginImportWindowForTest(t)
	before409All := countRows(`action='重试失败' AND resource='证书任务'`)
	before409Reason := countRows(`action='重试失败' AND resource='证书任务' AND detail LIKE '%结果：配置导入进行中%'`)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/jobs/1/retry", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("导入窗口内重试 status=%d, want 409（body=%s）", rec.Code, rec.Body.String())
	}
	if got := countRows(`action='重试失败' AND resource='证书任务'`); got != before409All+1 {
		t.Fatalf("导入窗口内被拒重试（409）失败留痕行数 %d→%d, want 恰好 +1", before409All, got)
	}
	if got := countRows(`action='重试失败' AND resource='证书任务' AND detail LIKE '%结果：配置导入进行中%'`); got != before409Reason+1 {
		t.Fatalf("409 被拒重试缺少「配置导入进行中」归因（增量 %d, want +1）", got-before409Reason)
	}
	var jobStatus, jobMessage string
	if err := db.DB.QueryRow(`SELECT status, COALESCE(message,'') FROM cert_jobs WHERE id=1`).Scan(&jobStatus, &jobMessage); err != nil {
		t.Fatal(err)
	}
	if jobStatus != "waiting_ca" || jobMessage != "原等待消息" {
		t.Fatalf("409 拒绝后任务行被改写: status=%q message=%q", jobStatus, jobMessage)
	}
	closeImport()

	// 对照：非导入窗口的合法重试放行且成功留痕已存在。
	beforeOK := countRows(`action='重试' AND resource='证书任务'`)
	okRec := httptest.NewRecorder()
	router.ServeHTTP(okRec, httptest.NewRequest(http.MethodPost, "/jobs/1/retry?force=true", nil))
	if okRec.Code != http.StatusOK {
		t.Fatalf("非导入窗口合法重试 status=%d body=%s, want 200", okRec.Code, okRec.Body.String())
	}
	if got := countRows(`action='重试' AND resource='证书任务'`); got != beforeOK+1 {
		t.Fatalf("合法重试成功留痕行数 %d→%d, want +1", beforeOK, got)
	}
}

// 备份目录权限收敛只去掉组/其他位，保留属主原有权限位，不把只读目录放宽出属主写权限。
func TestConvergeAutoBackupDirPermissionsKeepsOwnerReadOnly(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   os.FileMode
		want os.FileMode
	}{
		{"0555只读目录不新增属主写位", 0o555, 0o500},
		{"0550只读目录不新增属主写位", 0o550, 0o500},
		{"0500已收窄目录保持原样", 0o500, 0o500},
		{"0755目录只收窄组与其他位", 0o755, 0o700},
		{"0700目录保持0700", 0o700, 0o700},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "backup")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tc.in); err != nil {
				t.Fatal(err)
			}
			convergeAutoBackupDirPermissions(dir)
			info, err := os.Stat(dir)
			if err != nil {
				t.Fatal(err)
			}
			got := info.Mode().Perm()
			if tc.in&0o200 == 0 && got&0o200 != 0 {
				t.Fatalf("只读目录权限被放宽出属主写位: before=%04o after=%04o", tc.in, got)
			}
			if got != tc.want {
				t.Fatalf("权限收敛结果=%04o, want %04o（before=%04o，仅收窄组/其他位）", got, tc.want, tc.in)
			}
		})
	}
}
