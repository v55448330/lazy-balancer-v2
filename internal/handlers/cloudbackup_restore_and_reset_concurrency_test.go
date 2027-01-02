package handlers

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// TestCloudBackupRestore_FailureLeavesNoUnmarkedRestoreRecord 验证云备份还原在 409 并发冲突与
// 校验失败时不会留下无失败标记的「还原」记录，正常还原成功时才记录正常「还原」。
func TestCloudBackupRestore_FailureLeavesNoUnmarkedRestoreRecord(t *testing.T) {
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-restore-1"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	services.SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { services.SetCloudBackupDataDir("") })

	type cloudObject struct {
		raw []byte
		key string
	}
	var objMu sync.Mutex
	objects := map[string]cloudObject{}
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/edge/backups/") && strings.HasSuffix(r.URL.Path, "/download") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/edge/backups/"), "/download")
			objMu.Lock()
			obj, ok := objects[id]
			objMu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(obj.raw)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(cloud.Close)
	services.ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })

	sealObject := func(t *testing.T, plaintext []byte) cloudObject {
		t.Helper()
		devicePriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tenantPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		header, chunks, err := services.SealCloudBackup(plaintext, services.CloudBackupMeta{
			NodeID: "node-src", TenantID: "tenant-1", LBVersion: "v9.9.9-test", Sections: []string{"users"},
		}, devicePriv, tenantPriv.PublicKey())
		if err != nil {
			t.Fatalf("加密测试备份失败: %v", err)
		}
		return cloudObject{raw: services.EncodeCloudBackup(header, chunks), key: services.FormatRecoveryKey(tenantPriv)}
	}

	validBackupJSON := buildBackup(t, backupFixtureOptions{
		FillAll:          true,
		Tables:           map[string][]map[string]any{"users": {{"id": 7, "username": "enabled-admin", "password_hash": "hash", "role": "admin", "is_enabled": true, "password_version": 12}}},
		EmptyConfigIfNil: true,
	})

	router.POST("/api/v1/settings/cloud-backup/restore", h.CloudBackupRestore)
	callRestore := func(id string) (int, string) {
		obj := func() cloudObject {
			objMu.Lock()
			defer objMu.Unlock()
			return objects[id]
		}()
		body, _ := json.Marshal(map[string]string{"backup_id": id, "recovery_key": obj.key})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/cloud-backup/restore", strings.NewReader(string(body)))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	maxRowID := func(t *testing.T) int64 {
		t.Helper()
		var id int64
		if err := db.AuditDB.QueryRow(`SELECT COALESCE(MAX(id),0) FROM audit_log`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	type rowView struct{ Action, Resource, Detail string }
	newRows := func(t *testing.T, since int64) []rowView {
		t.Helper()
		rs, err := db.AuditDB.Query(`SELECT action, COALESCE(resource,''), COALESCE(detail,'') FROM audit_log WHERE id > ? ORDER BY id`, since)
		if err != nil {
			t.Fatal(err)
		}
		defer rs.Close()
		var out []rowView
		for rs.Next() {
			var v rowView
			if err := rs.Scan(&v.Action, &v.Resource, &v.Detail); err != nil {
				t.Fatal(err)
			}
			out = append(out, v)
		}
		return out
	}
	unmarkedSuccessLike := func(rows []rowView) []rowView {
		var bad []rowView
		for _, r := range rows {
			if r.Action == "还原" && !strings.Contains(r.Detail, "失败") && !strings.Contains(r.Detail, "拒绝") && !strings.Contains(r.Detail, "未执行") {
				bad = append(bad, r)
			}
		}
		return bad
	}

	t.Run("concurrent_import_409_conflict", func(t *testing.T) {
		// Given: 已存在有效云备份，且另一导入会话正持有导入会话锁。
		objMu.Lock()
		objects["bk-409"] = sealObject(t, []byte(validBackupJSON))
		objMu.Unlock()
		since := maxRowID(t)
		configImportBeginMu.Lock()
		code, respBody := callRestore("bk-409")
		configImportBeginMu.Unlock()

		// When/Then: 接口返回 409，且本次不写无失败标记的「还原」审计行。
		if code != http.StatusConflict {
			t.Errorf("并发导入窗口内还原应返回 409，实际 %d body=%s", code, respBody)
		}
		rows := newRows(t, since)
		if bad := unmarkedSuccessLike(rows); len(bad) > 0 {
			t.Errorf("409 并发拒绝却写入无失败标记的「还原」审计记录: %+v（本次全部新审计行: %+v）", bad, rows)
		}
	})

	t.Run("invalid_backup_400_failure", func(t *testing.T) {
		// Given: 云端备份密文可解但明文不是合法备份。
		objMu.Lock()
		objects["bk-bad"] = sealObject(t, []byte("not-a-valid-lbbak-or-json"))
		objMu.Unlock()
		since := maxRowID(t)

		// When: 调用云备份还原。
		code, respBody := callRestore("bk-bad")

		// Then: 返回 400 且不写无失败标记的「还原」审计行（失败审计如「还原失败」允许存在）。
		if code != http.StatusBadRequest {
			t.Errorf("损坏备份还原应返回 400，实际 %d body=%s", code, respBody)
		}
		rows := newRows(t, since)
		if bad := unmarkedSuccessLike(rows); len(bad) > 0 {
			t.Errorf("还原校验失败却写入无失败标记的「还原」审计记录: %+v（本次全部新审计行: %+v）", bad, rows)
		}
	})

	t.Run("normal_restore_success_control", func(t *testing.T) {
		// Given: 一份可正常导入的有效云备份，且当前无并发导入。
		objMu.Lock()
		objects["bk-ok"] = sealObject(t, []byte(validBackupJSON))
		objMu.Unlock()
		since := maxRowID(t)

		// When: 执行还原。
		code, respBody := callRestore("bk-ok")

		// Then: 返回 200 且写入正常「还原」成功审计。
		if code != http.StatusOK {
			t.Fatalf("正常云备份还原应 200，实际 %d body=%s", code, respBody)
		}
		rows := newRows(t, since)
		found := false
		for _, r := range rows {
			if r.Action == "还原" && strings.Contains(r.Detail, "成功") {
				found = true
			}
		}
		if !found {
			t.Errorf("正常还原成功缺少「还原」成功审计记录: %+v", rows)
		}
	})
}

// TestCloudBackupRecoveryKeyReset_ConcurrentResetsKeepSingleEffectiveKey 验证并发确认重置恢复密钥时
// 不会出现两个请求都拿 200 与新密钥但本地与云端公钥分裂的状态。
func TestCloudBackupRecoveryKeyReset_ConcurrentResetsKeepSingleEffectiveKey(t *testing.T) {
	preserveCloudBackupLastResetState(t)
	router, h, rec := setupLicenseTest(t)
	rec.token = "tok-reset-concurrent"
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	h.cfg.DataDir = dir
	services.SetCloudBackupDataDir(dir)
	t.Cleanup(func() { services.SetCloudBackupDataDir("") })

	initialPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	initialPub := base64.StdEncoding.EncodeToString(initialPriv.PublicKey().Bytes())
	pubPath := filepath.Join(dir, "license", "tenant_pub")
	if err := os.MkdirAll(filepath.Dir(pubPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, []byte(initialPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	cloudPub := initialPub
	rotateCalls := 0
	firstAtCloud := make(chan struct{})
	secondAtCloud := make(chan struct{})
	releaseFirst := make(chan struct{})
	var secondOnce sync.Once

	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/edge/backups/tenant-key/rotate" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body struct {
			PublicKeyB64 string `json:"public_key_b64"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		rotateCalls++
		n := rotateCalls
		mu.Unlock()

		if n == 1 {
			close(firstAtCloud)
			// 第一把公钥的云端提交被人为推迟，直到第二把公钥已提交后才落库。
			select {
			case <-releaseFirst:
			case <-time.After(3 * time.Second):
			}
			mu.Lock()
			cloudPub = body.PublicKeyB64
			mu.Unlock()
		} else {
			mu.Lock()
			cloudPub = body.PublicKeyB64
			mu.Unlock()
			secondOnce.Do(func() { close(secondAtCloud) })
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	t.Cleanup(cloud.Close)
	services.ConfigureLazySoftCloud(cloud.URL, "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })

	router.POST("/api/v1/settings/cloud-backup/recovery-key/reset", h.CloudBackupRecoveryKeyReset)
	type resetResult struct {
		status int
		key    string
		body   string
	}
	doOne := func() resetResult {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/cloud-backup/recovery-key/reset", strings.NewReader(`{"confirm":true}`))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		out := resetResult{status: w.Code, body: w.Body.String()}
		var envelope struct {
			Data struct {
				RecoveryKey string `json:"recovery_key"`
			} `json:"data"`
		}
		if json.Unmarshal(w.Body.Bytes(), &envelope) == nil {
			out.key = envelope.Data.RecoveryKey
		}
		return out
	}

	// Given: 两个管理员会话几乎同时确认重置恢复密钥。
	ch1 := make(chan resetResult, 1)
	ch2 := make(chan resetResult, 1)
	go func() { ch1 <- doOne() }()
	select {
	case <-firstAtCloud:
	case <-time.After(5 * time.Second):
		close(releaseFirst)
		t.Fatal("第一个重置请求未到达云端轮换接口")
	}
	go func() { ch2 <- doOne() }()

	// When: 在第一个请求仍在云端提交前放行并发请求，随后放开第一个请求完成。
	select {
	case <-secondAtCloud:
	case <-time.After(200 * time.Millisecond):
	}
	close(releaseFirst)

	var r1, r2 resetResult
	select {
	case r1 = <-ch1:
	case <-time.After(10 * time.Second):
		t.Fatal("第一个重置请求超时未完成")
	}
	select {
	case r2 = <-ch2:
	case <-time.After(10 * time.Second):
		t.Fatal("第二个重置请求超时未完成")
	}

	// Then: 非 200 只能是明确 409；若有多个 200 则必须交付完全相同的密钥；且最终本地公钥等于云端公钥。
	results := []resetResult{r1, r2}
	var okResults []resetResult
	for i, r := range results {
		if r.status == http.StatusOK {
			okResults = append(okResults, r)
		} else if r.status != http.StatusConflict {
			t.Errorf("请求 %d 返回非 200 也非 409: status=%d body=%s", i+1, r.status, r.body)
		}
	}
	if len(okResults) == 0 {
		t.Errorf("两个并发重置全部失败（无 200）: r1=%+v r2=%+v", r1, r2)
	}
	if len(okResults) > 1 {
		distinct := map[string]bool{}
		for _, r := range okResults {
			distinct[r.key] = true
		}
		if len(distinct) > 1 {
			t.Errorf("并发重置出现多个 200 却交付不同恢复密钥: count=%d keys=%v", len(okResults), distinct)
		}
	}
	localRaw, readErr := os.ReadFile(pubPath)
	if readErr != nil {
		t.Fatalf("读取本地 tenant_pub 失败: %v", readErr)
	}
	localPub := strings.TrimSpace(string(localRaw))
	mu.Lock()
	finalCloudPub := cloudPub
	mu.Unlock()
	if localPub != finalCloudPub {
		t.Errorf("本地与云端公钥分裂: localPub=%s cloudPub=%s（两个请求返回码分别为 %d、%d）", localPub, finalCloudPub, r1.status, r2.status)
	}
	matchedAnyOK := false
	for _, r := range okResults {
		priv, perr := services.ParseRecoveryKey(r.key)
		if perr == nil && base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()) == finalCloudPub {
			matchedAnyOK = true
		}
	}
	if len(okResults) > 0 && !matchedAnyOK {
		t.Errorf("没有任何一个 200 返回的私钥能对应最终云端公钥 %s", finalCloudPub)
	}
}
