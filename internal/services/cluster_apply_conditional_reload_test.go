package services

// 从端 applySnapshot 尾段此前无条件
// CaddyOpLock{ApplyConfigForce}——主节点排程列/状态列等纯簿记变更（版本行
// next_update/update_status/last_checked 族，不进节哈希，经
// snapshotSecurityVersionRowsDiffer 差分门控重放） bump 快照版本后，从端渲染
// 输入零变化也整轮 /load（Caddy 全量 provision 重放）。修复=渲染数据未变跳过
// /load：三节哈希跳过 + WAF 数据文件无变化 + 证书轴无变化 + 无重载失败补偿
// 标记（标记在=上轮重载失败，本轮必须强制重载，304 补偿通道的语义终点；
// 标记由事务内「记录同步状态」清空，须在事务前捕获）。last_good 兼容：渲染
// 未变则既有 last_good 仍是当前运行配置的准确快照。

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/models"

	"lazy-balancer-v2/internal/db"
)

// seedConditionalReloadRows 播种条件重载用例的基线行。种子不含 security 表行——
// 安全节经 JSON 文本列回放存在字节归一差异（applySecurityTables 的
// snapshotJSONText 通道），回放后重建哈希与记账哈希分叉会走漂移重放而非哈希
// 跳过，干扰「无变化」形态。users/rules 节经显式列回放，往返哈希稳定
// （生产漂移守卫依赖的同一不变式）。
func seedConditionalReloadRows(t *testing.T, database *sql.DB) {
	t.Helper()
	for _, stmt := range []string{
		`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_dg','dg','http','dg.example',80,1)`,
		`INSERT INTO upstreams (rule_id,host,port,weight,enabled) VALUES ('lb_dg','127.0.0.1',8080,1,1)`,
		`INSERT INTO path_rules (rule_id,sort_order,match_type,path) VALUES ('lb_dg',0,'prefix','/api')`,
		`INSERT INTO users (id,username,password_hash,role,is_enabled,last_login) VALUES (1,'admin','h','admin',1,datetime('now'))`,
		`INSERT INTO api_keys (name,key_hash,key_prefix,created_by,is_enabled,last_used) VALUES ('k','kh','kp',1,1,datetime('now'))`,
		`INSERT INTO security_crs_version (id,version) VALUES (1,'v4.0.0') ON CONFLICT(id) DO UPDATE SET version=excluded.version`,
		`INSERT INTO security_ip2region_version (id,version) VALUES (1,'v3.17.0') ON CONFLICT(id) DO UPDATE SET version=excluded.version`,
	} {
		if _, err := database.Exec(stmt); err != nil {
			t.Fatalf("seed %q: %v", stmt, err)
		}
	}
}

func TestSyncService_applySnapshot_skipsReloadWhenOnlyBookkeepingChanges(t *testing.T) {
	service, database := newClusterTestService(t)
	if _, err := database.Exec("UPDATE global_config SET is_master=0 WHERE id=1"); err != nil {
		t.Fatalf("set slave mode: %v", err)
	}
	var mu sync.Mutex
	loads := 0
	caddyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/load" {
			mu.Lock()
			loads++
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer caddyServer.Close()
	syncService := NewSyncService(database, &config.Config{CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))
	seedConditionalReloadRows(t, database)
	loadCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return loads
	}
	// 基准快照取本地规范构建（与 applySnapshot 的 previous 同源）——载荷即
	// 从端重建口径，二次应用时节判定走「哈希一致」而非漂移重放。
	base, err := service.clusterSnapshotBypassingCache(context.Background())
	if err != nil {
		t.Fatalf("build canonical snapshot: %v", err)
	}
	withVersion := func(v int) models.ClusterSnapshot {
		snap := base
		snap.Version = v
		return snap
	}

	// Given 首轮应用（v7：节哈希记账为空，全节首次应用）——必须 /load。
	if err := syncService.applySnapshot(context.Background(), withVersion(7)); err != nil {
		t.Fatalf("apply v7: %v", err)
	}
	if got := loadCount(); got != 1 {
		t.Fatalf("首轮应用后 /load 次数=%d, want 1（全节首次应用必须重载）", got)
	}

	// When v8 节载荷逐字节相同、仅版本/簿记推进（版本行排程列变化为载体）。
	v8 := withVersion(8)
	v8.SecurityCRSVersion = append([]models.ClusterSecurityCRSVersion{}, base.SecurityCRSVersion...)
	if len(v8.SecurityCRSVersion) > 0 {
		v8.SecurityCRSVersion[0].NextUpdate = "2026-10-06 04:00:00"
		v8.SecurityCRSVersion[0].LastChecked = "2026-10-05 04:00:00"
	}
	if err := syncService.applySnapshot(context.Background(), v8); err != nil {
		t.Fatalf("apply v8: %v", err)
	}
	// Then 不发生 /load（渲染输入零变化）。
	if got := loadCount(); got != 1 {
		t.Fatalf("仅簿记变化的快照应用后 /load 次数=%d, want 1（渲染输入无变化应跳过重载）", got)
	}

	// When v9 载荷不变但重载失败补偿标记在（上轮 apply 后 /load 失败的 304 补偿轮）。
	if _, err := database.Exec("UPDATE global_config SET last_sync_error=? WHERE id=1",
		encodeSyncError("apply_ok_reload_failed: probe", models.SyncErrorCodeApplyFailed)); err != nil {
		t.Fatalf("seed reload failure marker: %v", err)
	}
	if err := syncService.applySnapshot(context.Background(), withVersion(9)); err != nil {
		t.Fatalf("apply v9: %v", err)
	}
	// Then 补偿标记击穿跳过——必须 /load（304 漂移守卫兼容）。
	if got := loadCount(); got != 2 {
		t.Fatalf("补偿标记在时 /load 次数=%d, want 2（标记在必须强制重载）", got)
	}

	// When v10 渲染输入真实变化（新增规则→rules 节哈希变化）。
	v10 := withVersion(10)
	v10.Rules = append(append([]models.LbRule{}, base.Rules...),
		models.LbRule{CaddyID: "lb_reload_pin", Name: "pin", Protocol: "http", Domain: "pin.example.com", ListenPort: 8081, Enabled: true})
	v10.SectionHashes = ComputeSnapshotSectionHashes(&v10)
	if err := syncService.applySnapshot(context.Background(), v10); err != nil {
		t.Fatalf("apply v10: %v", err)
	}
	// Then 规则变化仍重载（回归钉）。
	if got := loadCount(); got != 3 {
		t.Fatalf("规则变化后 /load 次数=%d, want 3（渲染输入变化必须重载）", got)
	}
}

// reloadFactorFixture 为条件重载因子矩阵搭建「主节点文件树 + 从端文件树 +
// 可计数的 Caddy /load 计数」环境：从端每次 apply 都走真实 WAF 落盘与证书
// 物化路径，因子变化只能来自被测分量。
type reloadFactorFixture struct {
	t        *testing.T
	service  *SyncService
	slaveCRS string
	slaveXdb string
	slaveWaf string
	base     models.ClusterSnapshot
	wafRef   *models.ClusterWafFilesRef
	bundle   WafFileBundle
	server   *httptest.Server
	mu       sync.Mutex
	loads    int
	version  int
}

// reloadFixtureDefaultXdb 默认夹具的占位 xdb（不可装载；对应「主端不带 v6 库」的
// 既有用例形态）。
const reloadFixtureDefaultXdb = "XDB-MASTER-1"

func newReloadFactorFixture(t *testing.T) *reloadFactorFixture {
	t.Helper()
	return newReloadFactorFixtureWithXdb(t, reloadFixtureDefaultXdb)
}

// newReloadFactorFixtureWithXdb 与 newReloadFactorFixture 同构，仅主节点 xdb 内容
// 可指定：需要「从端在役 searcher 真实装载」的用例传真实 xdb 字节。
func newReloadFactorFixtureWithXdb(t *testing.T, masterXdbPayload string) *reloadFactorFixture {
	t.Helper()
	fixture := &reloadFactorFixture{t: t}
	clusterService, database := newClusterTestService(t)
	if _, err := database.Exec("UPDATE global_config SET is_master=0 WHERE id=1"); err != nil {
		t.Fatalf("set slave mode: %v", err)
	}

	// 主节点文件树：CRS 规则树 + VERSION、IP2Region 库、单个威胁源 .fast。
	masterTree := t.TempDir()
	masterCRS := filepath.Join(masterTree, "crs")
	masterXdb := filepath.Join(masterTree, "ip2region.xdb")
	masterWaf := filepath.Join(masterTree, "waf")
	if err := os.MkdirAll(filepath.Join(masterCRS, "rules"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(masterWaf, 0755); err != nil {
		t.Fatal(err)
	}
	for path, payload := range map[string]string{
		filepath.Join(masterCRS, "rules", "a.conf"):         "SecRule ARGS 1",
		filepath.Join(masterCRS, "VERSION"):                 "v4.0.0\n",
		masterXdb:                                           masterXdbPayload,
		filepath.Join(masterWaf, "threat-ustc.iplist.fast"): "MASTER-FAST-1",
	} {
		if err := os.WriteFile(path, []byte(payload), 0644); err != nil {
			t.Fatal(err)
		}
	}
	restoreMasterPaths := OverrideWafLivePathsForTest(masterCRS, masterXdb)
	restoreMasterWaf := OverrideThreatWafDirForTest(masterWaf)
	// 指定了 xdb 内容的用例同时让主端带上 v6 库：从端经同步收敛后文件态不漂移，
	// 才能复现「仅开关行变化」的生产稳态。
	oldV6Live, oldV6Dist := ip2regionV6LivePath, ip2regionV6DistPath
	masterV6 := filepath.Join(masterTree, "ip2region_v6.xdb")
	if masterXdbPayload != reloadFixtureDefaultXdb {
		writeTestXDBV6(t, masterV6, defaultV6TestSegments())
	}
	ip2regionV6LivePath, ip2regionV6DistPath = masterV6, filepath.Join(masterTree, "missing-dist-v6.xdb")
	restoreMasterV6 := func() { ip2regionV6LivePath, ip2regionV6DistPath = oldV6Live, oldV6Dist }
	t.Cleanup(restoreMasterV6) // 中途 Fatal 也还原
	bundle := BuildWafFileBundle()
	ref := BuildWafFileRef()
	restoreMasterV6()
	restoreMasterWaf()
	restoreMasterPaths()
	if bundle == nil || ref == nil {
		t.Fatal("主节点 WAF bundle/ref 构建失败")
	}
	fixture.bundle, fixture.wafRef = *bundle, ref

	// 从端文件树：空 CRS / 空 xdb / 空威胁目录。
	slaveTree := t.TempDir()
	fixture.slaveCRS = filepath.Join(slaveTree, "crs")
	fixture.slaveXdb = filepath.Join(slaveTree, "ip2region.xdb")
	fixture.slaveWaf = filepath.Join(slaveTree, "waf")
	if err := os.MkdirAll(fixture.slaveCRS, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fixture.slaveWaf, 0755); err != nil {
		t.Fatal(err)
	}
	restoreSlavePaths := OverrideWafLivePathsForTest(fixture.slaveCRS, fixture.slaveXdb)
	restoreSlaveWaf := OverrideThreatWafDirForTest(fixture.slaveWaf)
	restoreCertDir := SetCertDirForTest(filepath.Join(slaveTree, "certs"))
	t.Cleanup(func() {
		// 仅开关行的用例会真实装载 searcher：不卸载则残留到后续用例，每轮 apply 都
		// 判过期并多一次 /load（乱序下既有「无变化不重载」断言判红）。
		ResetIP2RegionSearcherForTest()
		restoreCertDir()
		restoreSlaveWaf()
		restoreSlavePaths()
	})

	fixture.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/cluster/sync/waf-files" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"data": fixture.bundle})
	}))
	t.Cleanup(fixture.server.Close)
	if _, err := database.Exec("UPDATE global_config SET master_url=?, cluster_token=? WHERE id=1", fixture.server.URL, "probe-token"); err != nil {
		t.Fatalf("seed master endpoint: %v", err)
	}

	caddyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/load" {
			fixture.mu.Lock()
			fixture.loads++
			fixture.mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(caddyServer.Close)
	fixture.service = NewSyncService(database, &config.Config{CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))

	base, err := clusterService.clusterSnapshotBypassingCache(context.Background())
	if err != nil {
		t.Fatalf("build canonical snapshot: %v", err)
	}
	base.WafFiles = ref
	fixture.base = base
	return fixture
}

func (fixture *reloadFactorFixture) loadCount() int {
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	return fixture.loads
}

// apply 以递增版本重放快照；mutate 用于只改动被测分量。
func (fixture *reloadFactorFixture) apply(mutate func(*models.ClusterSnapshot)) {
	fixture.t.Helper()
	fixture.version++
	snapshot := fixture.base
	snapshot.Version = fixture.version
	snapshot.WafFiles = fixture.wafRef
	if mutate != nil {
		mutate(&snapshot)
	}
	if err := fixture.service.applySnapshot(context.Background(), snapshot); err != nil {
		fixture.t.Fatalf("apply v%d: %v", fixture.version, err)
	}
}

// 条件重载的每个 OR 因子都必须有「仅该因子变化 → /load+1」的独立用例：
// 此前只覆盖 renderInputsChanged 与 reloadCompensation，删除证书轴与
// CRS/xdb/威胁库四条文件态因子后其余 apply 用例全绿——回归会让证书轮换或
// 安全数据更新后 Caddy 继续使用旧文件。
func TestSyncService_applySnapshot_reloadsOnEachConditionalFactor(t *testing.T) {
	fixture := newReloadFactorFixture(t)

	// 首轮全节首次应用必须重载。
	fixture.apply(nil)
	if got := fixture.loadCount(); got != 1 {
		t.Fatalf("首轮 apply 后 /load=%d, want 1", got)
	}
	// 全因子无变化：不重载。
	fixture.apply(nil)
	if got := fixture.loadCount(); got != 1 {
		t.Fatalf("全因子无变化的 apply 后 /load=%d, want 1", got)
	}

	// 因子：CRS 数据文件变化（JSON 节载荷不变）。
	if err := os.WriteFile(filepath.Join(fixture.slaveCRS, "rules", "a.conf"), []byte("TAMPERED"), 0644); err != nil {
		t.Fatal(err)
	}
	fixture.apply(nil)
	if got := fixture.loadCount(); got != 2 {
		t.Fatalf("CRS 文件变化后 /load=%d, want 2（crsChanged 是条件重载因子）", got)
	}

	// 因子：IP2Region 数据文件变化。
	if err := os.WriteFile(fixture.slaveXdb, []byte("XDB-TAMPERED"), 0644); err != nil {
		t.Fatal(err)
	}
	fixture.apply(nil)
	if got := fixture.loadCount(); got != 3 {
		t.Fatalf("IP2Region 文件变化后 /load=%d, want 3（xdbChanged 是条件重载因子）", got)
	}

	// 因子：威胁库名单文件变化。
	if err := os.WriteFile(filepath.Join(fixture.slaveWaf, "threat-ustc.iplist.fast"), []byte("TAMPERED-FAST"), 0644); err != nil {
		t.Fatal(err)
	}
	fixture.apply(nil)
	if got := fixture.loadCount(); got != 4 {
		t.Fatalf("威胁库文件变化后 /load=%d, want 4（threatChanged 是条件重载因子）", got)
	}
}

// 证书轴单独一条用例：证书文件路径确定性意味着内容轮换时渲染 JSON 字节不变，
// certsChanged 是唯一信号（删除该因子后其余 apply 用例全绿，证书过期不会重载）。
func TestSyncService_applySnapshot_reloadsOnCertAxisChanges(t *testing.T) {
	fixture := newReloadFactorFixture(t)
	certPEM := func(marker string) models.ClusterCertificate {
		return models.ClusterCertificate{
			RuleID:  "lb_factor_cert",
			Domain:  "factor.example.com",
			CertPEM: "-----BEGIN CERTIFICATE-----\n" + marker + "\n-----END CERTIFICATE-----\n",
			KeyPEM:  "KEY-A-" + marker + "\n",
		}
	}
	fixture.apply(nil)
	if got := fixture.loadCount(); got != 1 {
		t.Fatalf("首轮 apply 后 /load=%d, want 1", got)
	}
	// 新增证书（生效面从无到有）。
	fixture.apply(func(snapshot *models.ClusterSnapshot) {
		snapshot.Certs = []models.ClusterCertificate{certPEM("CERT-A")}
	})
	if got := fixture.loadCount(); got != 2 {
		t.Fatalf("证书新增后 /load=%d, want 2（证书轴是条件重载因子）", got)
	}
	// 证书内容轮换（路径不变、JSON 不变）。
	fixture.apply(func(snapshot *models.ClusterSnapshot) {
		snapshot.Certs = []models.ClusterCertificate{certPEM("CERT-B")}
	})
	if got := fixture.loadCount(); got != 3 {
		t.Fatalf("证书内容变更后 /load=%d, want 3（内容轮换必须强制重载）", got)
	}
}

// 品牌文件是派生状态（branding.json 不是节哈希的输入，只有镜像列
// branding_json 属 users 节）：304 补偿重拉轮三节哈希可能全一致，若「本轮
// 实际写出品牌文件」不并入重载判据，默认站点内嵌的落地文案会滞留旧值——
// 快照事务已清空 last_sync_error，品牌节又不在漂移口径内，没有第二次自愈。
// 本用例钉住补偿轮写出即重载且 /load 载荷携带新落地文案；文件已一致时
// 仍按「渲染输入无变化」跳过重载（反向回归）。
func TestSyncService_applySnapshot_reloadsWhenBrandingFileRewrittenInCompensationRound(t *testing.T) {
	service, database := newClusterTestService(t)
	if _, err := database.Exec("UPDATE global_config SET is_master=0 WHERE id=1"); err != nil {
		t.Fatalf("set slave mode: %v", err)
	}
	defer SetDefaultLandingBody(DefaultLandingText)
	const landing = "补偿轮新落地文案"
	branding := `{"app_name":"gw","landing_text":"` + landing + `"}`
	if _, err := database.Exec("UPDATE global_config SET branding_json=? WHERE id=1", branding); err != nil {
		t.Fatalf("seed branding mirror: %v", err)
	}
	// 种子与前一条用例同口径（seedConditionalReloadRows）。
	seedConditionalReloadRows(t, database)
	dataDir := t.TempDir()
	var mu sync.Mutex
	loads := 0
	var lastBody string
	caddyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/load" {
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			loads++
			lastBody = string(raw)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer caddyServer.Close()
	syncService := NewSyncService(database, &config.Config{DataDir: dataDir, CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))
	loadCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return loads
	}
	loadPayload := func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastBody
	}
	base, err := service.clusterSnapshotBypassingCache(context.Background())
	if err != nil {
		t.Fatalf("build canonical snapshot: %v", err)
	}
	if base.BasicSettings.BrandingJSON == nil || *base.BasicSettings.BrandingJSON != branding {
		t.Fatalf("canonical snapshot branding=%v, want mirror value", base.BasicSettings.BrandingJSON)
	}
	withVersion := func(v int) models.ClusterSnapshot {
		snap := base
		snap.Version = v
		return snap
	}
	brandingPath := filepath.Join(dataDir, "branding.json")
	assertBrandingFile := func() {
		t.Helper()
		raw, readErr := os.ReadFile(brandingPath)
		if readErr != nil {
			t.Fatalf("read branding file: %v", readErr)
		}
		if string(raw) != branding {
			t.Fatalf("branding file=%q, want mirror content %q", raw, branding)
		}
	}
	seedBrandingFailureMarker := func() {
		t.Helper()
		if _, execErr := database.Exec("UPDATE global_config SET last_sync_error=? WHERE id=1",
			encodeSyncError(syncBrandingFailureMarkerPrefix+": 品牌配置落盘失败（数据库已应用，文件未收敛，下轮同步重试）", models.SyncErrorCodeApplyFailed)); execErr != nil {
			t.Fatalf("seed branding failure marker: %v", execErr)
		}
	}

	// Given 首轮应用：全节首次应用 → 品牌文件落盘 + /load（基准）。
	if err := syncService.applySnapshot(context.Background(), withVersion(7)); err != nil {
		t.Fatalf("apply v7: %v", err)
	}
	if got := loadCount(); got != 1 {
		t.Fatalf("首轮应用后 /load=%d, want 1", got)
	}
	assertBrandingFile()
	if payload := loadPayload(); !strings.Contains(payload, landing) {
		t.Fatalf("/load 载荷未携带新落地文案")
	}

	// When 模拟上轮品牌落盘失败：文件停在旧内容，标记留在 last_sync_error，
	// 本轮 304 补偿重拉（版本推进但三节载荷逐字节相同）。
	if err := os.WriteFile(brandingPath, []byte(`{"app_name":"old","landing_text":"旧文案"}`), 0o644); err != nil {
		t.Fatalf("simulate stale branding file: %v", err)
	}
	seedBrandingFailureMarker()
	if err := syncService.applySnapshot(context.Background(), withVersion(8)); err != nil {
		t.Fatalf("apply v8 (compensation): %v", err)
	}
	// Then 品牌文件收敛且必须重载——默认站点落地文案随之更新。
	assertBrandingFile()
	if got := loadCount(); got != 2 {
		t.Fatalf("补偿轮 /load=%d, want 2（本轮写出品牌文件必须重载）", got)
	}
	if payload := loadPayload(); !strings.Contains(payload, landing) {
		t.Fatalf("补偿轮 /load 载荷未携带新落地文案")
	}
	var stored string
	if err := database.QueryRow("SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		t.Fatalf("read last_sync_error: %v", err)
	}
	if stored != "" {
		t.Fatalf("last_sync_error=%q, want cleared after branding write succeeded", stored)
	}

	// When 下一轮三节仍全跳过、品牌文件已一致（无需写出）。
	seedBrandingFailureMarker()
	if err := syncService.applySnapshot(context.Background(), withVersion(9)); err != nil {
		t.Fatalf("apply v9: %v", err)
	}
	// Then 反向回归：只读一致文件不算渲染输入变化，仍跳过重载
	// （重试标记本身不属于「文件已变」，补偿轮的唯一语义是重试落盘）。
	assertBrandingFile()
	if got := loadCount(); got != 2 {
		t.Fatalf("品牌文件已一致时 /load=%d, want 2（不得为无变化重试重载）", got)
	}
}

// 从节点同步后必须与主节点一致——数据、面板运行态、生成的配置三面同时到达，不靠
// 节拍对账。IP2Region 的 v4 与 v6 是同一套逻辑：在役 searcher 按哪些库构造的，与
// 「现在应该是哪些」不一致，同步落盘这一刻就重建，并把 Caddy 重载算进去（xdb_v6_path
// 是渲染面键：只有开关行变化、文件未变时，此前所有重载判据都不命中，从端 Caddy 停在
// 旧开关直到下一次无关变更或重启）。
func TestSyncService_applySnapshot_convergesIP2RegionWhenOnlyFlagRowChanges(t *testing.T) {
	fixture := newReloadFactorFixtureWithXdb(t, string(buildTestXDB(t, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|0|广东省|深圳市|电信"},
		{startIP: 0x0A000000, endIP: 0x0AFFFFFF, region: "中国|0|广东省|广州市|电信"},
		{startIP: 0x72727200, endIP: 0x727272FF, region: "中国|0|江苏省|南京市|电信"},
	})))
	oldOverride := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = nil
	t.Cleanup(func() { ip2RegionV6EnabledOverride = oldOverride })
	slaveTree := filepath.Dir(fixture.slaveXdb)
	v6Live := filepath.Join(slaveTree, "ip2region_v6.xdb")
	withIP2RegionV6Paths(t, v6Live, filepath.Join(slaveTree, "missing-dist-v6.xdb"))
	if _, err := fixture.service.db.Exec(`UPDATE security_ip2region_version SET v6_enabled=0 WHERE id=1`); err != nil {
		t.Fatalf("seed v6 flag: %v", err)
	}

	// Given 文件已收敛、在役 searcher 已按真实库装载（开关关闭）
	fixture.apply(nil)
	fixture.apply(nil)
	if got := fixture.loadCount(); got != 1 {
		t.Fatalf("前置：两次 apply 后 /load=%d, want 1", got)
	}
	// 本地预置此前开启时已落盘的 v6 库文件（v6 开关关闭时同步引用省略 v6 不删除本地文件）
	writeTestXDBV6(t, v6Live, defaultV6TestSegments())
	if IP2RegionSourceStale() {
		t.Fatalf("前置：文件收敛后在役 searcher 不应过期（来源 %+v）", ip2regionApplied.Load())
	}
	// 生产稳态：文件已收敛，下面的同步轮不会进入 WAF 文件分支（漂移门关闭）
	if fixture.service.wafFilesDrifted(context.Background()) {
		t.Fatal("前置不成立：文件态仍漂移——仅开关行的场景必须在不漂移时复现")
	}
	if _, err := os.Stat(v6Live); err != nil {
		t.Fatalf("前置：v6 库应已经同步落盘 %s: %v", v6Live, err)
	}
	const v6Probe = "240e:56:4000:8000::1"
	if got := LookupRegion(v6Probe); got != "" {
		t.Fatalf("前置：开关关闭却能查到 IPv6 %q", got)
	}
	setSnapshotFlag := func(on bool) {
		t.Helper()
		rows := fixture.base.SecurityIP2RegionVersion
		if len(rows) == 0 {
			rows = []models.ClusterSecurityIP2RegionVersion{{ID: 1}}
			fixture.base.SecurityIP2RegionVersion = rows
		}
		rows[0].V6Enabled = on
	}

	treeRebuilds := 0
	oldTree := rebuildRegionTreeCacheAfterConverge
	rebuildRegionTreeCacheAfterConverge = func() { treeRebuilds++ }
	t.Cleanup(func() { rebuildRegionTreeCacheAfterConverge = oldTree })

	// When 主节点只翻转了开关行（文件、节哈希、证书、品牌都没变）
	setSnapshotFlag(true)
	fixture.apply(nil)
	// Then 同步这一刻：Caddy 重载（渲染面拿到新开关）+ 面板 searcher 已按新开关重建
	if got := fixture.loadCount(); got != 2 {
		t.Fatalf("仅开关行变化的同步后 /load=%d, want 2（xdb_v6_path 是渲染面键，从端 Caddy 停在旧开关）", got)
	}
	if IP2RegionSourceStale() {
		t.Fatalf("同步后面板 searcher 仍是旧开关形态（来源 %+v）", ip2regionApplied.Load())
	}
	if got := LookupRegion(v6Probe); got == "" {
		t.Fatal("同步后面板 IPv6 查询仍为空（searcher 未重建，等 30s 节拍才收敛）")
	}
	// 地域树是 v4+v6 并集口径：开关翻转后必须随 searcher 一起重建（选项树/校验端）
	if treeRebuilds != 1 {
		t.Fatalf("同步收敛后地域树缓存重建次数=%d, want 1", treeRebuilds)
	}

	// 关闭方向对称
	setSnapshotFlag(false)
	fixture.apply(nil)
	if treeRebuilds != 2 {
		t.Fatalf("关闭方向同步后地域树缓存重建次数=%d, want 2", treeRebuilds)
	}
	if got := fixture.loadCount(); got != 3 {
		t.Fatalf("开关改回关闭的同步后 /load=%d, want 3", got)
	}
	if got := LookupRegion(v6Probe); got != "" {
		t.Fatalf("开关关闭同步后面板仍能查到 IPv6 %q", got)
	}
	// 再来一轮无变化：不重载（已收敛，不是每轮都重载）
	fixture.apply(nil)
	if got := fixture.loadCount(); got != 3 {
		t.Fatalf("已收敛后无变化的 apply 仍重载：/load=%d, want 3", got)
	}
	if treeRebuilds != 2 {
		t.Fatalf("已收敛后无变化的 apply 仍重建地域树：次数=%d, want 2", treeRebuilds)
	}
}

// 只读降级节点（从节点、live 存在但损坏、按 dist 只读装载）：什么都没变时不得恒判
// 过期（否则节拍每 30 秒读一遍坏文件并刷失败告警，开关变化时也无法重建）。
func TestIP2RegionSourceStale_slaveWithCorruptLiveIsNotPermanentlyStale(t *testing.T) {
	setupIsolatedDB(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	oldOverride := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = nil
	t.Cleanup(func() { ip2RegionV6EnabledOverride = oldOverride })

	dir := t.TempDir()
	live := filepath.Join(dir, "live.xdb")
	dist := filepath.Join(dir, "dist.xdb")
	writeTestXDB(t, dist, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|0|广东省|深圳市|电信"},
		{startIP: 0x72727200, endIP: 0x727272FF, region: "中国|0|江苏省|南京市|电信"},
	})
	if err := os.WriteFile(live, []byte("corrupt-live"), 0o644); err != nil {
		t.Fatal(err)
	}
	v6 := filepath.Join(dir, "ip2region_v6.xdb")
	writeTestXDBV6(t, v6, defaultV6TestSegments())
	withIP2RegionPaths(t, live, dist)
	withIP2RegionV6Paths(t, v6, filepath.Join(dir, "missing-dist-v6.xdb"))
	InitIP2Region()
	if got := LookupRegion("1.2.3.66"); got == "" {
		t.Fatalf("前置：从节点应按 dist 只读装载并能查询，实际为空（来源 %q）", ip2regionSearcherSource)
	}
	if IP2RegionSourceStale() {
		t.Fatalf("live 损坏的只读降级节点被判过期（来源 %+v，现状 %+v）", ip2regionApplied.Load(), currentIP2RegionSourceState())
	}
	// 回归形状：开关改开后能按新形态重建（回落 dist + v6），仍不恒判过期
	if _, err := db.DB.Exec(`UPDATE security_ip2region_version SET v6_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	RefreshIP2RegionOnce()
	const v6Probe = "240e:56:4000:8000::1"
	if got := LookupRegion(v6Probe); got == "" {
		t.Fatal("live 损坏的降级节点开关改开后未重建（IPv6 查询为空）")
	}
	if got := LookupRegion("1.2.3.66"); got == "" {
		t.Fatal("重建后 v4 查询变空")
	}
	if IP2RegionSourceStale() {
		t.Fatalf("重建后仍恒判过期（来源 %+v）", ip2regionApplied.Load())
	}
	// live 被换成好文件：自动回到 live
	writeTestXDB(t, live, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|0|浙江省|杭州市|电信"},
		{startIP: 0x72727200, endIP: 0x727272FF, region: "中国|0|江苏省|南京市|电信"},
	})
	if !IP2RegionSourceStale() {
		t.Fatal("live 修复后应判过期（回到 live）")
	}
	RefreshIP2RegionOnce()
	if ip2regionSearcherSource != live || IP2RegionSourceStale() {
		t.Fatalf("live 修复后未回到 live：来源 %q stale=%v", ip2regionSearcherSource, IP2RegionSourceStale())
	}
}

// 运行期 live 被损坏（不经启动降级）：对账重建要认出「live 存在但不可装载」，按回落
// 来源重建并停止判过期，而不是每拍读一遍坏文件、永久失败。
func TestConvergeIP2RegionSource_fallsBackWhenLiveBreaksAtRuntime(t *testing.T) {
	setupIsolatedDB(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	oldOverride := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = nil
	t.Cleanup(func() { ip2RegionV6EnabledOverride = oldOverride })

	dir := t.TempDir()
	live := filepath.Join(dir, "live.xdb")
	dist := filepath.Join(dir, "dist.xdb")
	writeTestXDB(t, dist, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|0|广东省|深圳市|电信"},
		{startIP: 0x72727200, endIP: 0x727272FF, region: "中国|0|江苏省|南京市|电信"},
	})
	writeTestXDB(t, live, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|0|浙江省|杭州市|电信"},
		{startIP: 0x72727200, endIP: 0x727272FF, region: "中国|0|江苏省|南京市|电信"},
	})
	withIP2RegionPaths(t, live, dist)
	InitIP2Region()
	if IP2RegionSourceStale() || LookupRegion("1.2.3.66") == "" {
		t.Fatalf("前置不成立：live 可装载时应稳定（stale=%v）", IP2RegionSourceStale())
	}

	// When 运行期 live 被写坏
	if err := os.WriteFile(live, []byte("broken-at-runtime"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !IP2RegionSourceStale() {
		t.Fatal("live 被改写后应判过期")
	}
	// Then 对账按回落来源重建并停止判过期；面板查询恢复（dist 内容）
	RefreshIP2RegionOnce()
	if IP2RegionSourceStale() {
		t.Fatalf("live 损坏后对账仍恒判过期（来源 %+v）", ip2regionApplied.Load())
	}
	if got := LookupRegion("1.2.3.66"); got != "中国|0|广东省|深圳市|电信" {
		t.Fatalf("未按 dist 回落重建: %q", got)
	}
	RefreshIP2RegionOnce()
	if ip2regionSearcherSource != dist || IP2RegionSourceStale() {
		t.Fatalf("第二拍不应反复重建：来源 %q stale=%v", ip2regionSearcherSource, IP2RegionSourceStale())
	}
}

// live 打不开是瞬时失败（权限/fd/卷异常）而不是内容损坏：不得记成「不可装载」把
// 好文件永久钉在回落来源上；文件打得开时才记录，故障消失后下一拍要回到回落来源并稳定。
func TestConvergeIP2RegionSource_transientOpenFailureIsNotRecordedAsUnloadable(t *testing.T) {
	setupIsolatedDB(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	oldOverride := ip2RegionV6EnabledOverride
	ip2RegionV6EnabledOverride = nil
	t.Cleanup(func() { ip2RegionV6EnabledOverride = oldOverride })

	dir := t.TempDir()
	live := filepath.Join(dir, "live.xdb")
	dist := filepath.Join(dir, "dist.xdb")
	writeTestXDB(t, dist, []xdbSegment{
		{startIP: 0x01020300, endIP: 0x010203FF, region: "中国|0|广东省|深圳市|电信"},
		{startIP: 0x72727200, endIP: 0x727272FF, region: "中国|0|江苏省|南京市|电信"},
	})
	if err := os.WriteFile(live, []byte("corrupt-live"), 0o644); err != nil {
		t.Fatal(err)
	}
	withIP2RegionPaths(t, live, dist)
	InitIP2Region() // 启动只读降级：按 dist 装载并记下坏 live 的状态
	if IP2RegionSourceStale() {
		t.Fatalf("前置不成立：启动降级后不应判过期")
	}
	if ip2regionUnloadableLive.Load() == nil {
		t.Fatal("前置不成立：启动降级应记下坏 live 的状态")
	}

	// Given 坏 live 被原位改写（状态变化 → 判过期），且此刻「打不开」是瞬时故障
	if err := os.WriteFile(live, []byte("corrupt-live-rewritten"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !IP2RegionSourceStale() {
		t.Fatal("前置不成立：live 改写后应判过期")
	}
	oldOpenable := ip2RegionLiveOpenable
	ip2RegionLiveOpenable = func() bool { return false }
	t.Cleanup(func() { ip2RegionLiveOpenable = oldOpenable })
	ip2regionUnloadableLive.Store(nil)

	// When 带着瞬时打开失败做一次重建（失败）
	if err := ConvergeIP2RegionSource(); err == nil {
		t.Fatal("前置不成立：live 打不开时重建应失败")
	}
	if ip2regionUnloadableLive.Load() != nil {
		t.Fatal("瞬时打开失败被记成了「live 不可装载」——故障消失后也不会再按 live 重试")
	}
	// Then 故障消失：下一拍识别出内容损坏，按回落来源重建并稳定
	ip2RegionLiveOpenable = oldOpenable
	RefreshIP2RegionOnce()
	if ip2regionSearcherSource != dist || IP2RegionSourceStale() {
		t.Fatalf("故障消失后未按回落来源收敛：来源 %q stale=%v", ip2regionSearcherSource, IP2RegionSourceStale())
	}
	if got := LookupRegion("1.2.3.66"); got != "中国|0|广东省|深圳市|电信" {
		t.Fatalf("回落后查询=%q", got)
	}
}
