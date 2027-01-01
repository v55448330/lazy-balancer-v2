package services

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// TestEnsureTenantKey_RecoversPrivateKeyWhenCloudWriteResponseLost 验证首次上传公钥已在云端落库
// 但响应丢失（502）时，调用方仍能拿到与该云端公钥配对的恢复私钥，而不是留下孤儿公钥。
func TestEnsureTenantKey_RecoversPrivateKeyWhenCloudWriteResponseLost(t *testing.T) {
	newGatewayMock := func(t *testing.T, failFirstPut bool) (*httptest.Server, func() string, func() []string) {
		t.Helper()
		var mu sync.Mutex
		var cloudPub string
		var putPubs []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/api/v1/edge/backups/tenant-key":
				mu.Lock()
				pub := cloudPub
				mu.Unlock()
				if pub == "" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"public_key_b64": pub})
			case r.Method == http.MethodPost && r.URL.Path == "/api/v1/edge/backups/tenant-key":
				var body struct {
					PublicKeyB64 string `json:"public_key_b64"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				mu.Lock()
				putPubs = append(putPubs, body.PublicKeyB64)
				if cloudPub != "" {
					mu.Unlock()
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"error":{"code":"backup_key_exists","message":"key already exists"}}`))
					return
				}
				// 云端首写获胜已提交公钥；首次响应网关 502 丢失，后续同公钥或异公钥 POST 均首写冲突。
				cloudPub = body.PublicKeyB64
				shouldFail := failFirstPut
				failFirstPut = false
				mu.Unlock()
				if shouldFail {
					w.WriteHeader(http.StatusBadGateway)
					_, _ = w.Write([]byte(`{"error":{"code":"bad_gateway","message":"upstream committed but gateway timed out"}}`))
					return
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return srv, func() string {
				mu.Lock()
				defer mu.Unlock()
				return cloudPub
			}, func() []string {
				mu.Lock()
				defer mu.Unlock()
				return append([]string(nil), putPubs...)
			}
	}

	t.Run("gateway_502_after_cloud_commit", func(t *testing.T) {
		// Given: 云端尚无租户公钥，首次 POST 会在云端写入公钥 A 后返回 502。
		srv, getCloudPub, getPutPubs := newGatewayMock(t, true)
		ConfigureLazySoftCloud(srv.URL, "")
		t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		dir := t.TempDir()
		SetCloudBackupDataDir(dir)
		t.Cleanup(func() { SetCloudBackupDataDir("") })
		ctx := context.TODO()

		// When: 用户首次点击恢复密钥失败后重试同一初始化操作。
		k1, c1, e1 := EnsureTenantKey(ctx)
		k2, c2, e2 := EnsureTenantKey(ctx)

		// Then: 两次机会内必须交付一把私钥，且其公钥等于云端已落库的公钥 A（未生成新钥覆盖）。
		cloudPub := getCloudPub()
		if cloudPub == "" {
			t.Fatal("前置条件未满足：云端未写入公钥")
		}
		var delivered string
		for _, candidate := range []struct {
			key     string
			created bool
			err     error
		}{{k1, c1, e1}, {k2, c2, e2}} {
			if candidate.err == nil && candidate.created && candidate.key != "" {
				delivered = candidate.key
				break
			}
		}
		if delivered == "" {
			t.Fatalf("云端已写入公钥 %s，但首次与重试均未交付对应恢复私钥：attempt1=(created=%v,err=%v,keyEmpty=%v) attempt2=(created=%v,err=%v,keyEmpty=%v)；私钥随 502 丢失且重试落入只显示一次",
				cloudPub, c1, e1, k1 == "", c2, e2, k2 == "")
		}
		priv, perr := ParseRecoveryKey(delivered)
		if perr != nil {
			t.Fatalf("交付的恢复密钥无法解析: %v", perr)
		}
		if gotPub := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()); gotPub != cloudPub {
			t.Fatalf("找回的私钥与云端公钥不配对: derivedPub=%s cloudPub=%s", gotPub, cloudPub)
		}
		for i, uploaded := range getPutPubs() {
			if uploaded != cloudPub {
				t.Fatalf("第 %d 次上传了另一把公钥 %s 覆盖了已提交的云端公钥 %s", i+1, uploaded, cloudPub)
			}
		}
		localRaw, readErr := os.ReadFile(filepath.Join(dir, "license", "tenant_pub"))
		if readErr != nil || strings.TrimSpace(string(localRaw)) != cloudPub {
			t.Fatalf("本地 tenant_pub 未与云端已生效公钥收敛: err=%v local=%q cloud=%s", readErr, strings.TrimSpace(string(localRaw)), cloudPub)
		}
	})

	t.Run("normal_first_generation_control", func(t *testing.T) {
		// Given: 云端无公钥且网络正常。
		srv, getCloudPub, getPutPubs := newGatewayMock(t, false)
		ConfigureLazySoftCloud(srv.URL, "")
		t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		SetCloudBackupDataDir(t.TempDir())
		t.Cleanup(func() { SetCloudBackupDataDir("") })

		// When: 正常首次生成，随后再次读取。
		key, created, err := EnsureTenantKey(context.TODO())
		if err != nil || !created || key == "" {
			t.Fatalf("正常首次生成失败: created=%v err=%v", created, err)
		}
		priv, err := ParseRecoveryKey(key)
		if err != nil {
			t.Fatalf("首次返回密钥不可解析: %v", err)
		}
		if base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()) != getCloudPub() {
			t.Fatal("首次返回私钥与云端公钥不配对")
		}
		again, createdAgain, errAgain := EnsureTenantKey(context.TODO())
		if errAgain != nil || createdAgain || again != "" {
			t.Fatalf("已确认生成后再次读取不应重复返回私钥: created=%v keyLen=%d err=%v", createdAgain, len(again), errAgain)
		}
		if got := len(getPutPubs()); got != 1 {
			t.Fatalf("正常流程只应上传一次公钥，实际 %d 次", got)
		}
	})
}

// TestRunCloudBackupTask_CancelledExportKeepsRunStateAndSchedule 验证导出阶段因运行上下文取消时
// 不把取消记成导出失败、不推进 last_run_at，原到期槽仍到期；正常成功导出照常推进 last_run_at。
func TestRunCloudBackupTask_CancelledExportKeepsRunStateAndSchedule(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	useCloudBackupCloud(t, cloud)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	if err := SetCloudBackupSettings(true, DefaultCloudBackupPlan()); err != nil {
		t.Fatal(err)
	}
	if _, created, err := EnsureTenantKey(context.TODO()); err != nil || !created {
		t.Fatalf("准备租户恢复公钥失败: created=%v err=%v", created, err)
	}

	t.Run("export_cancelled_by_context", func(t *testing.T) {
		// Given: 已有历史成功水位，本次运行在导出器内被取消（模拟导入排空或停机）。
		priorRun := time.Now().UTC().Add(-2 * time.Hour).Format(crsTimeLayout)
		if _, err := db.DB.Exec(`UPDATE lazysoft_cloud_backup_state SET last_run_at=?, last_result='success', last_error_key='' WHERE id=1`, priorRun); err != nil {
			t.Fatal(err)
		}
		before, err := CloudBackupRunState()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		slotBefore, okBefore := nextCloudBackupSlot(now)
		if !okBefore {
			t.Fatal("前置条件：应有可推算的下一云备份槽")
		}

		ctx, cancel := context.WithCancel(context.TODO())
		defer cancel()
		SetCloudBackupExporter(func(c context.Context, _ string) ([]byte, []string, error) {
			cancel()
			<-c.Done()
			return nil, nil, c.Err()
		})
		t.Cleanup(func() { SetCloudBackupExporter(nil) })

		// When: 执行云备份任务。
		runErr := runCloudBackupTask(taskengine.RunContext{Ctx: ctx, Trigger: "manual"})

		// Then: 返回取消错误，且运行态逐字段不变、下一槽仍指向原到期槽。
		if runErr == nil {
			t.Error("被取消的导出应返回非空错误")
		}
		after, stateErr := CloudBackupRunState()
		if stateErr != nil {
			t.Errorf("读取运行态失败: %v", stateErr)
		} else {
			if after != before {
				t.Errorf("导出被取消后运行态被改写: before=%+v after=%+v（取消不得记为导出失败或推进 last_run_at）", before, after)
			}
			if after.LastResult == "failed" && after.LastErrorKey == CloudBackupErrorExport {
				t.Errorf("导出取消被误记为导出失败: %+v", after)
			}
		}
		slotAfter, okAfter := nextCloudBackupSlot(now)
		if okAfter != okBefore || !slotAfter.Equal(slotBefore) {
			t.Errorf("取消后下一到期槽漂移: before=(%s,%v) after=(%s,%v)", slotBefore, okBefore, slotAfter, okAfter)
		}
	})

	t.Run("normal_success_advances_last_run_control", func(t *testing.T) {
		// Given: 水位停在一个明确的过去时刻，导出器正常返回。
		if _, err := db.DB.Exec(`UPDATE lazysoft_cloud_backup_state SET last_run_at=?, last_result='success', last_error_key='' WHERE id=1`, "2020-01-01 00:00:00"); err != nil {
			t.Fatal(err)
		}
		SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) {
			return []byte("normal-backup-payload"), []string{"rules"}, nil
		})
		t.Cleanup(func() { SetCloudBackupExporter(nil) })

		// When: 执行一次未被取消的云备份。
		if err := runCloudBackupTask(taskengine.RunContext{Ctx: context.TODO(), Trigger: "manual"}); err != nil {
			t.Fatalf("正常云备份失败: %v", err)
		}

		// Then: last_result=success 且 last_run_at 推进。
		after, err := CloudBackupRunState()
		if err != nil || after.LastResult != "success" || after.LastRunAt == "2020-01-01 00:00:00" || after.LastRunAt == "" {
			t.Fatalf("正常成功导出未推进 last_run_at: state=%+v err=%v", after, err)
		}
	})
}

// TestMaybeRefreshCRSI18nZhAsync_RespectsCloudServiceSwitch 验证云服务关闭时不后台拉取云端翻译、
// 不推进刷新节流时间戳，本地缓存照常可读；重新开启后恢复拉取。
func TestMaybeRefreshCRSI18nZhAsync_RespectsCloudServiceSwitch(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-crs"})

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/crs-i18n/zh") {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"crs_version":"v-remote","messages":{"msg-1001":"本地已缓存的规则标题","msg-2002":"云端刷新的规则标题"}}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	ConfigureLazySoftCloud(srv.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	// Given: 本地磁盘已有缓存翻译，随后管理员关闭云服务开关。
	cachePath := filepath.Join(t.TempDir(), "crs-i18n-zh.json")
	localSnap := `{"crs_version":"v-local","messages":{"msg-1001":"本地已缓存的规则标题"}}`
	if err := os.WriteFile(cachePath, []byte(localSnap), 0o644); err != nil {
		t.Fatal(err)
	}
	crsI18nMu.Lock()
	oldPath, oldMem, oldVer, oldLoaded, oldLast := crsI18nPath, crsI18nMem, crsI18nMemVer, crsI18nLoaded, crsI18nLastFetch
	crsI18nPath = cachePath
	crsI18nLoaded = false
	crsI18nLastFetch = time.Time{}
	crsI18nMu.Unlock()
	t.Cleanup(func() {
		crsI18nMu.Lock()
		crsI18nPath, crsI18nMem, crsI18nMemVer, crsI18nLoaded, crsI18nLastFetch = oldPath, oldMem, oldVer, oldLoaded, oldLast
		crsI18nMu.Unlock()
	})

	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
	if CloudOptIn() || CloudOutboundAllowed() {
		t.Fatal("前置条件：云服务开关应已关闭")
	}
	if got := CachedCRSI18nZh()["msg-1001"]; got != "本地已缓存的规则标题" {
		t.Fatalf("本地缓存翻译未加载: %q", got)
	}

	t.Run("cloud_disabled_blocks_fetch", func(t *testing.T) {
		// When: 打开安全事件/规则说明翻译入口触发后台刷新。
		MaybeRefreshCRSI18nZhAsync("v-remote")
		time.Sleep(300 * time.Millisecond)

		// Then: 云端请求数为 0，节流时间戳未推进，本地缓存照常返回。
		if got := hits.Load(); got != 0 {
			t.Errorf("云服务关闭后仍向云端发起翻译拉取请求: count=%d, want 0", got)
		}
		crsI18nMu.Lock()
		lastFetch := crsI18nLastFetch
		crsI18nMu.Unlock()
		if !lastFetch.IsZero() {
			t.Errorf("云服务关闭期间推进了翻译刷新节流时间戳: %v", lastFetch)
		}
		if got := CachedCRSI18nZh()["msg-1001"]; got != "本地已缓存的规则标题" {
			t.Errorf("关闭云服务后本地缓存翻译不可用: %q", got)
		}
	})

	t.Run("cloud_reenabled_fetch_control", func(t *testing.T) {
		// Given/When: 重新开启云服务（不手动清节流状态），再次进入翻译加载入口。
		if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
			t.Fatalf("重新开启云服务失败: %v", err)
		}
		MaybeRefreshCRSI18nZhAsync("v-remote")
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && hits.Load() == 0 {
			time.Sleep(20 * time.Millisecond)
		}
		// Then: 恢复向云端拉取翻译。
		if hits.Load() == 0 {
			t.Error("重新开启云服务后未恢复翻译拉取")
		}
	})
}
