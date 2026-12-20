package services

// 云备份：节点侧加密、云端零知识。数据密钥随机生成，分别用节点设备密钥与租户
// 恢复密钥各包装一份；明文按 8 MiB 分块独立加密；上传走 init → 分块 → complete；
// 恢复时上传节点凭设备密钥，其他节点凭恢复密钥。

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

func testKeys(t *testing.T) (device, tenant *ecdh.PrivateKey) {
	t.Helper()
	device, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tenant, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return device, tenant
}

func TestSealCloudBackup_roundTripsWithDeviceAndRecoveryKeys(t *testing.T) {
	device, tenant := testKeys(t)
	plaintext := []byte(strings.Repeat("lbbak-", 1<<20)) // 6 MiB，跨两个分块

	header, chunks, err := SealCloudBackup(plaintext, CloudBackupMeta{NodeID: "node-1", LBVersion: "2.4.6", Sections: []string{"rules", "security"}}, device, tenant.PublicKey())
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if header.Format != "lbcbackup" || header.Version != 1 || header.ChunkCount != 1 || len(chunks) != 1 || header.PlaintextSize != int64(len(plaintext)) {
		t.Fatalf("分块与头不符: count=%d len=%d size=%d header=%+v", header.ChunkCount, len(chunks), len(plaintext), header.PlaintextSize)
	}
	for _, chunk := range chunks {
		if bytes.Contains(chunk, []byte("lbbak-")) {
			t.Fatal("密文里不得出现明文")
		}
	}

	// 上传节点：凭设备密钥恢复
	got, err := OpenCloudBackup(header, chunks, device, "")
	if err != nil {
		t.Fatalf("open with device key: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("设备密钥恢复的明文不一致")
	}

	// 其他节点：凭恢复密钥恢复
	other, _ := testKeys(t)
	recovery := FormatRecoveryKey(tenant)
	got, err = OpenCloudBackup(header, chunks, other, recovery)
	if err != nil {
		t.Fatalf("open with recovery key: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("恢复密钥恢复的明文不一致")
	}
}

func TestSealCloudBackup_crossChunkBoundaries(t *testing.T) {
	device, tenant := testKeys(t)
	for _, size := range []int{0, 1, cloudBackupChunkSize - 1, cloudBackupChunkSize, cloudBackupChunkSize + 1, 3*cloudBackupChunkSize + 5} {
		plaintext := bytes.Repeat([]byte{0x5a}, size)
		header, chunks, err := SealCloudBackup(plaintext, CloudBackupMeta{}, device, tenant.PublicKey())
		if err != nil {
			t.Fatalf("size %d seal: %v", size, err)
		}
		if len(chunks) != header.ChunkCount || header.ChunkCount != (size+cloudBackupChunkSize-1)/cloudBackupChunkSize {
			t.Fatalf("size %d：分块数不符 header=%d len=%d", size, header.ChunkCount, len(chunks))
		}
		got, err := OpenCloudBackup(header, chunks, device, "")
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("size %d：恢复不一致 err=%v", size, err)
		}
	}
}

func TestSealCloudBackup_wrongKeyAndTamperedChunkFail(t *testing.T) {
	device, tenant := testKeys(t)
	plaintext := bytes.Repeat([]byte("x"), cloudBackupChunkSize+10)
	header, chunks, err := SealCloudBackup(plaintext, CloudBackupMeta{}, device, tenant.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	// 错误的恢复密钥
	wrong, _ := testKeys(t)
	if _, err := OpenCloudBackup(header, chunks, wrong, FormatRecoveryKey(wrong)); err == nil {
		t.Fatal("错误的恢复密钥不得解开")
	}
	// 既没有设备密钥也没有恢复密钥
	if _, err := OpenCloudBackup(header, chunks, wrong, ""); err == nil {
		t.Fatal("没有可用密钥时不得解开")
	}

	// 篡改第二块
	tampered := append([][]byte{}, chunks...)
	corrupted := append([]byte(nil), tampered[1]...)
	corrupted[len(corrupted)/2] ^= 0x01
	tampered[1] = corrupted
	_, err = OpenCloudBackup(header, tampered, device, "")
	var chunkErr *CloudBackupChunkError
	if err == nil || !errors.As(err, &chunkErr) || chunkErr.Index != 1 {
		t.Fatalf("篡改第二块应报块序号 1，实际 %v", err)
	}

	// 头被改写（段数不符）
	changed := header
	changed.ChunkCount++
	if _, err := OpenCloudBackup(changed, chunks, device, ""); err == nil {
		t.Fatal("头被改写后不得解开")
	}
}

func TestRecoveryKey_formatRoundTripAndRejectsGarbage(t *testing.T) {
	_, tenant := testKeys(t)
	formatted := FormatRecoveryKey(tenant)
	if strings.ContainsAny(formatted, "= ") || len(strings.Split(formatted, "-")) != 13 {
		t.Fatalf("恢复密钥应为 13 组 base32: %q", formatted)
	}
	priv, err := ParseRecoveryKey(strings.ToLower(formatted))
	if err != nil {
		t.Fatalf("小写也应可解析: %v", err)
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), tenant.PublicKey().Bytes()) {
		t.Fatal("解析出的密钥与原公钥不一致")
	}
	for _, bad := range []string{"", "not-a-key", "AAAA-BBBB"} {
		if _, err := ParseRecoveryKey(bad); err == nil {
			t.Fatalf("%q 不应被接受", bad)
		}
	}
}

func TestEncodeCloudBackup_frameRoundTrip(t *testing.T) {
	device, tenant := testKeys(t)
	header, chunks, err := SealCloudBackup([]byte("hello"), CloudBackupMeta{NodeID: "n"}, device, tenant.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	raw := EncodeCloudBackup(header, chunks)
	decodedHeader, decodedChunks, err := DecodeCloudBackup(raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if decodedHeader.PlaintextSHA256 != header.PlaintextSHA256 || len(decodedChunks) != len(chunks) {
		t.Fatalf("帧解码不一致: %+v", decodedHeader)
	}
	if _, _, err := DecodeCloudBackup(raw[:len(raw)-3]); err == nil {
		t.Fatal("截断的下载体必须报错")
	}
}

// cloudBackupCloud 假云端：按契约实现 init / 分块 / complete / 列表 / 下载 / 租户密钥。
type cloudBackupCloud struct {
	mu           sync.Mutex
	uploads      map[string]*backupUploadRecord
	objects      []LazySoftCloudBackup
	stored       map[string][]byte
	tenantKey    string
	putCalls     int
	lastInit     LazySoftCloudBackupInit
	lastComplete string
	status       int
}

type backupUploadRecord struct {
	meta   LazySoftCloudBackupInit
	chunks map[int][]byte
}

func (c *cloudBackupCloud) handler(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer tok-1" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/api/v1/edge/backups")
	if c.status != 0 && path == "/init" {
		w.WriteHeader(c.status)
		_, _ = w.Write([]byte(`{"error":{"code":"backup_quota_exceeded","message":"quota"}}`))
		return
	}
	switch {
	case path == "/tenant-key" && r.Method == http.MethodGet:
		if c.tenantKey == "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"public_key_b64": c.tenantKey})
	case path == "/tenant-key" && r.Method == http.MethodPost:
		var body struct {
			PublicKeyB64 string `json:"public_key_b64"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		c.tenantKey = body.PublicKeyB64
		c.putCalls++
		w.WriteHeader(http.StatusNoContent)
	case path == "/init" && r.Method == http.MethodPost:
		var init LazySoftCloudBackupInit
		_ = json.NewDecoder(r.Body).Decode(&init)
		c.lastInit = init
		uploadID := "up-1"
		c.uploads[uploadID] = &backupUploadRecord{meta: init, chunks: map[int][]byte{}}
		_ = json.NewEncoder(w).Encode(LazySoftCloudBackupInitAck{UploadID: uploadID, ChunkSize: cloudBackupChunkSize})
	case strings.HasPrefix(path, "/up-1/chunks/") && r.Method == http.MethodPut:
		raw, _ := io.ReadAll(r.Body)
		var index int
		_, _ = fmt.Sscanf(path, "/up-1/chunks/%d", &index)
		c.uploads["up-1"].chunks[index] = raw
		_ = json.NewEncoder(w).Encode(map[string]int{"received": len(raw)})
	case path == "/up-1/complete" && r.Method == http.MethodPost:
		var body struct {
			SHA256 string `json:"sha256"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		c.lastComplete = body.SHA256
		record := c.uploads["up-1"]
		ordered := make([][]byte, 0, len(record.chunks))
		for i := range len(record.chunks) {
			ordered = append(ordered, record.chunks[i])
		}
		// 下载体 = 头 + 逐块密文（与真实云端同一帧格式）
		assembled := EncodeCloudBackup(record.meta.Header, ordered)
		c.stored["bk-1"] = assembled
		c.objects = []LazySoftCloudBackup{{ID: "bk-1", NodeID: record.meta.NodeID, Size: int64(len(assembled)), SHA256: body.SHA256, LBVersion: record.meta.LBVersion}}
		_ = json.NewEncoder(w).Encode(LazySoftCloudBackupCompleteAck{BackupID: "bk-1"})
	case path == "" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(map[string]any{"items": c.objects})
	case path == "/bk-1/download" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(c.stored["bk-1"])
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func useCloudBackupCloud(t *testing.T, cloud *cloudBackupCloud) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(cloud.handler))
	t.Cleanup(server.Close)
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
}

func TestEnsureTenantKey_recoveryKeyReturnedOnlyWhenCreated(t *testing.T) {
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	useCloudBackupCloud(t, cloud)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	dir := t.TempDir()
	SetCloudBackupDataDir(dir)
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	ctx := context.Background()

	// Given: 云端还没有租户密钥 → 本次生成并只返回一次
	recovery, created, err := EnsureTenantKey(ctx)
	if err != nil || !created || recovery == "" {
		t.Fatalf("首次应创建并返回恢复密钥: created=%v err=%v", created, err)
	}
	if _, err := ParseRecoveryKey(recovery); err != nil {
		t.Fatalf("返回的恢复密钥应可解析: %v", err)
	}
	if _, err := ecdh.X25519().NewPublicKey(decodeB64(t, cloud.tenantKey)); err != nil {
		t.Fatalf("云端应收到合法公钥: %v", err)
	}

	// When: 再次请求 → 云端已有密钥，不再返回
	again, created, err := EnsureTenantKey(ctx)
	if err != nil || created || again != "" {
		t.Fatalf("已存在时不得再返回恢复密钥: created=%v key=%q err=%v", created, again, err)
	}
	if cloud.putCalls != 1 {
		t.Fatalf("公钥只应上传一次，实际 %d 次", cloud.putCalls)
	}
}

func TestRunCloudBackupTask_sealsUploadsAndRecordsState(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	useCloudBackupCloud(t, cloud)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	dir := t.TempDir()
	SetCloudBackupDataDir(dir)
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	export := []byte("LBBAK-EXPORT-CONTENT")
	SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) { return export, []string{"rules"}, nil })
	t.Cleanup(func() { SetCloudBackupExporter(nil) })
	if err := SetCloudBackupSettings(true, DefaultCloudBackupPlan()); err != nil {
		t.Fatal(err)
	}
	if _, created, err := EnsureTenantKey(context.Background()); err != nil || !created {
		t.Fatalf("explicit tenant-key setup: created=%v err=%v", created, err)
	}

	if err := runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err != nil {
		t.Fatalf("run: %v", err)
	}

	// 云端收到的是密文，且能被本节点的设备密钥解开
	if bytes.Contains(cloud.stored["bk-1"], export) {
		t.Fatal("上传到云端的不得是明文")
	}
	header, chunks, err := DecodeCloudBackup(cloud.stored["bk-1"])
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	device, err := loadOrCreateDeviceKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, err := OpenCloudBackup(header, chunks, device, "")
	if err != nil || !bytes.Equal(got, export) {
		t.Fatalf("设备密钥应能解开上传的备份: %v", err)
	}
	if cloud.lastInit.LBVersion == "" || len(cloud.lastInit.Sections) != 1 || cloud.lastInit.Size <= 0 {
		t.Fatalf("init 应带版本、分区与大小: %+v", cloud.lastInit)
	}
	state, err := CloudBackupRunState()
	if err != nil {
		t.Fatal(err)
	}
	if state.LastRunAt == "" || state.LastResult != "success" || cloudBackupLastRunAt() != state.LastRunAt {
		t.Fatalf("应记录最近一次成功备份: %+v", state)
	}
	if !strings.Contains(readTaskLog(t, CloudBackupTaskID), "已上传") {
		t.Fatal("任务日志应写明已上传")
	}
}

// 「立即备份」与本地页签同口径：计划开关只管定时，手动触发按已保存的计划备份一次并留痕。
func TestRunCloudBackupTask_manualRunIgnoresPlanSwitch(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	useCloudBackupCloud(t, cloud)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	exporterCalls := 0
	SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) {
		exporterCalls++
		return []byte("x"), []string{"rules"}, nil
	})
	t.Cleanup(func() { SetCloudBackupExporter(nil) })
	if err := SetCloudBackupSettings(false, DefaultCloudBackupPlan()); err != nil {
		t.Fatal(err)
	}
	if _, created, err := EnsureTenantKey(context.Background()); err != nil || !created {
		t.Fatalf("explicit tenant-key setup: created=%v err=%v", created, err)
	}

	// When: 开关关闭时手动触发
	err := runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"})

	// Then: 照常备份并留痕，计划开关保持关闭
	if err != nil {
		t.Fatalf("开关关闭时手动备份不应跳过: %v", err)
	}
	if exporterCalls != 1 {
		t.Fatalf("导出器应被调用一次，实际 %d", exporterCalls)
	}
	state, err := CloudBackupRunState()
	if err != nil || state.LastRunAt == "" || state.LastResult != "success" {
		t.Fatalf("手动备份应记录成功: %+v err=%v", state, err)
	}
	if on, _, err := CloudBackupSettings(); err != nil || on {
		t.Fatalf("手动备份不得打开计划开关: on=%v err=%v", on, err)
	}
	if !strings.Contains(readTaskLog(t, CloudBackupTaskID), "计划开关未开启") {
		t.Fatal("任务日志应说明这是开关关闭下的手动备份")
	}
}

func TestRunCloudBackupTask_skipsWhenDisabledCommunityOrFrozen(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	useCloudBackupCloud(t, cloud)
	exporterCalls := 0
	SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) { exporterCalls++; return []byte("x"), nil, nil })
	t.Cleanup(func() { SetCloudBackupExporter(nil) })
	// 定时触发（auto）受计划开关与授权约束；手动触发只看授权，另见 manualRunIgnoresPlanSwitch。
	scheduled := func() error {
		return runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "auto"})
	}

	// Given: 开关关闭
	if enabled, known := CloudBackupEnabledState(); !known || enabled {
		t.Fatalf("默认应关闭: %v %v", enabled, known)
	}
	if err := scheduled(); !errors.Is(err, taskengine.ErrTaskSkipped) {
		t.Fatalf("开关关闭时定时触发应跳过，实际: %v", err)
	}
	// When: 社区版即使开关为开。服务层不再允许没有云端通道的节点打开云备份
	// （离线授权节点同理），所以开关直接写库，验证任务体的纵深门。
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	if err := SetCloudBackupSettings(true, DefaultCloudBackupPlan()); !errors.Is(err, ErrCloudServicesDisabled) {
		t.Fatalf("社区版不得打开云备份，实际: %v", err)
	}
	if _, err := db.GetDB().Exec(`UPDATE global_config SET cloud_backup_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := scheduled(); !errors.Is(err, taskengine.ErrTaskSkipped) {
		t.Fatalf("社区版定时触发应跳过，实际: %v", err)
	}
	// 手动触发同样只认授权：社区版手动触发也跳过（任务体自身不越权，不依赖接口门）。
	if err := runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); !errors.Is(err, taskengine.ErrTaskSkipped) {
		t.Fatalf("社区版手动触发应跳过，实际: %v", err)
	}
	// When: 专业版但内容冻结不影响备份（备份不是云端下发的內容）
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1", frozen: true})
	SetCloudBackupDataDir(t.TempDir())
	if _, created, err := EnsureTenantKey(context.Background()); err != nil || !created {
		t.Fatalf("explicit tenant-key setup: created=%v err=%v", created, err)
	}
	if err := runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"}); err != nil {
		t.Fatalf("冻结不影响云备份: %v", err)
	}
	if exporterCalls != 1 {
		t.Fatalf("导出器应只被调用一次，实际 %d", exporterCalls)
	}
}

// 失败原因要如实：准备密钥阶段云端连不上是「与云端通信失败」，不得记成「密钥不可用」
// （面板按这个键提示用户，键错了会把人引去查密钥）。
func TestRunCloudBackupTask_cloudUnreachableReportsCloudFailure(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	// 把云端地址换成一个已关闭的端口：连接被拒，走传输层失败。
	closed := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closed.URL
	closed.Close()
	ConfigureLazySoftCloud(closedURL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) { return []byte("x"), nil, nil })
	t.Cleanup(func() { SetCloudBackupExporter(nil) })
	if err := SetCloudBackupSettings(true, DefaultCloudBackupPlan()); err != nil {
		t.Fatal(err)
	}

	err := runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"})
	if err == nil {
		t.Fatal("云端不可达时备份应失败")
	}
	state, _ := CloudBackupRunState()
	if state.LastResult != "failed" || state.LastErrorKey != CloudBackupErrorCloud {
		t.Fatalf("原因应是「与云端通信失败」: %+v", state)
	}
}

// 运行被取消（关停、手动停止）没有结论：不得把运行态改写成失败——那会让「上次备份」显示一次
// 并不存在的失败，面板也会按失败原因去提示。
func TestRunCloudBackupTask_cancelledRunLeavesRunStateUntouched(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	newTaskLogDir(t)
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// 云端在租户公钥查询途中收到取消（关停 / 手动停止）。
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		cloud.handler(w, r)
	}))
	t.Cleanup(server.Close)
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) { return []byte("x"), nil, nil })
	t.Cleanup(func() { SetCloudBackupExporter(nil) })
	if err := SetCloudBackupSettings(true, DefaultCloudBackupPlan()); err != nil {
		t.Fatal(err)
	}
	setCloudBackupLastRun(t, time.Date(2026, 12, 20, 1, 2, 3, 0, time.UTC))
	before, _ := CloudBackupRunState()

	err := runCloudBackupTask(taskengine.RunContext{Ctx: ctx, Trigger: "manual"})
	if err == nil {
		t.Fatal("被取消的运行应返回错误")
	}
	after, _ := CloudBackupRunState()
	if after != before {
		t.Fatalf("被取消的运行不得改写运行态: before=%+v after=%+v", before, after)
	}
}

func TestRunCloudBackupTask_quotaErrorIsReportedWithStableKey(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	cloud := &cloudBackupCloud{uploads: map[string]*backupUploadRecord{}, stored: map[string][]byte{}, status: http.StatusRequestEntityTooLarge}
	useCloudBackupCloud(t, cloud)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	SetCloudBackupDataDir(t.TempDir())
	t.Cleanup(func() { SetCloudBackupDataDir("") })
	SetCloudBackupExporter(func(context.Context, string) ([]byte, []string, error) { return []byte("x"), nil, nil })
	t.Cleanup(func() { SetCloudBackupExporter(nil) })
	if err := SetCloudBackupSettings(true, DefaultCloudBackupPlan()); err != nil {
		t.Fatal(err)
	}
	if _, created, err := EnsureTenantKey(context.Background()); err != nil || !created {
		t.Fatalf("explicit tenant-key setup: created=%v err=%v", created, err)
	}

	err := runCloudBackupTask(taskengine.RunContext{Ctx: context.Background(), Trigger: "manual"})
	if !errors.Is(err, ErrCloudBackupQuotaExceeded) {
		t.Fatalf("配额超限应报稳定错误: %v", err)
	}
	state, _ := CloudBackupRunState()
	if state.LastResult != "failed" || state.LastErrorKey != "cloudbackup.quotaExceeded" {
		t.Fatalf("失败应落稳定键: %+v", state)
	}
}

func decodeB64(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	return raw
}
