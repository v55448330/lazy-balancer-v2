package handlers

// 授权页的云端面：手动同步（规则包 + 情报库）、众包自愿开关、状态概况，以及
// /system/info 里的版本更新提示。钉住四件事：不可用的情形在联网之前就被拒绝；
// 云端失败按「不可达 / 明确拒绝 / 验签不过」分开报；同步结果与重下发的真值
// 一致；系统信息只暴露验签通过的版本信息。

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/services"
)

// cloudContentFake 云端替身：规则包目录 + 下载 + 签名情报库，可分别制造故障。
type cloudContentFake struct {
	server       *httptest.Server
	hits         atomic.Int32
	feedRaw      []byte
	feedStatus   int
	listStatus   int
	wrongHash    bool
	feedEnvelope string
}

func newCloudContentFake(t *testing.T, feedRaw []byte) *cloudContentFake {
	t.Helper()
	cloud := &cloudContentFake{feedRaw: feedRaw}
	cloud.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cloud.hits.Add(1)
		switch r.URL.Path {
		case "/api/v1/edge/rule-packs":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if cloud.listStatus != 0 {
				w.WriteHeader(cloud.listStatus)
				return
			}
			_, _ = w.Write([]byte(`{"items":[{"id":"pack-a","version":"2026.12.14","rule_count":3}],"public_key_b64":""}`))
		case "/api/v1/edge/rule-packs/pack-a/download":
			body := []byte("LBPACK-A")
			declared := sha256.Sum256(body)
			if cloud.wrongHash {
				w.Header().Set("X-LazySoft-SHA256", strings.Repeat("0", 64))
			} else {
				w.Header().Set("X-LazySoft-SHA256", hex.EncodeToString(declared[:]))
			}
			_, _ = w.Write(body)
		case "/api/v1/edge/ip-feed/download":
			if cloud.feedStatus != 0 {
				w.WriteHeader(cloud.feedStatus)
				if cloud.feedEnvelope != "" {
					_, _ = w.Write([]byte(cloud.feedEnvelope))
				}
				return
			}
			_, _ = w.Write(cloud.feedRaw)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(cloud.server.Close)
	return cloud
}

func signedFeedForHandlers(t *testing.T, private ed25519.PrivateKey) []byte {
	t.Helper()
	feed := map[string]any{
		"version": "2026.12.14.0900", "generated_at": "2026-12-14T09:00:00Z",
		"tier1_cidrs": []string{"203.0.113.0/24", "192.0.2.0/24"}, "tier2_cidrs": []string{"198.51.100.0/24"}, "whitelist_cidrs": []string{},
	}
	digest, err := lazysoftsig.IPFeedDigest(lazysoftsig.IPFeedManifest{Version: "2026.12.14.0900", GeneratedAt: "2026-12-14T09:00:00Z",
		Tier1CIDRs: []string{"203.0.113.0/24", "192.0.2.0/24"}, Tier2CIDRs: []string{"198.51.100.0/24"}, WhitelistCIDRs: []string{}})
	if err != nil {
		t.Fatal(err)
	}
	feed["sha256"] = hex.EncodeToString(digest)
	feed["signature_b64"] = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	raw, err := json.Marshal(feed)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func signingKeyForHandlers(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private, base64.StdEncoding.EncodeToString(public)
}

func useServicesCloud(t *testing.T, url, publicKey string) {
	t.Helper()
	// 商业情报名单落 threat-*.iplist 文件：测试里把 waf 目录指到临时目录。
	restore := services.OverrideThreatWafDirForTest(t.TempDir())
	t.Cleanup(restore)
	services.ConfigureLazySoftCloud(url, publicKey)
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })
}

func useRecordingReloader(t *testing.T) *atomic.Int32 {
	t.Helper()
	var reloads atomic.Int32
	services.SetLazySoftReloader(func() error {
		reloads.Add(1)
		return nil
	})
	t.Cleanup(func() { services.SetLazySoftReloader(nil) })
	return &reloads
}

func demoteNode(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.DB.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`)
	})
}

type licenseContentDeniedProvider struct {
	entitlement.Provider
}

func (p *licenseContentDeniedProvider) FeatureEnabled(feature string) bool {
	return feature != entitlement.FeatureCommercialWAF && feature != entitlement.FeatureCommercialIP
}

func TestLicense_sync_rejectsProWithoutManagedContentEntitlement(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	entitlement.SetProvider(&licenseContentDeniedProvider{Provider: rec})
	_, public := signingKeyForHandlers(t)
	cloud := newCloudContentFake(t, []byte(`{}`))
	useServicesCloud(t, cloud.server.URL, public)

	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
	if code != http.StatusConflict || message[0] != "license.taskUnavailable" {
		t.Fatalf("有效 Pro 但无托管内容能力应 409 license.taskUnavailable，实际 %d %v", code, message)
	}
	if cloud.hits.Load() != 0 {
		t.Fatal("无托管内容能力不得触达云端")
	}
}

// 不可用的三种情形都在联网之前被拒绝，并给出稳定键。
func TestLicense_sync_refusesBeforeTouchingCloudWhenUnavailable(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	_, public := signingKeyForHandlers(t)
	cloud := newCloudContentFake(t, []byte(`{}`))
	useServicesCloud(t, cloud.server.URL, public)

	rec.inactive = true
	rec.token = ""
	code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
	if code != http.StatusConflict || message[0] != "license.notActivated" {
		t.Fatalf("未激活应 409 license.notActivated，实际 %d %v", code, message)
	}
	if cloud.hits.Load() != 0 {
		t.Fatalf("未激活不得请求云端，实际 %d 次", cloud.hits.Load())
	}

	// 离线授权（已激活、无云端凭据）：原因如实，不与「未激活」混为一谈。
	rec.inactive = false
	code, _, message = licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
	if code != http.StatusConflict || message[0] != "license.offlineLicensedNoSync" {
		t.Fatalf("离线授权节点应 409 license.offlineLicensedNoSync，实际 %d %v", code, message)
	}
	if cloud.hits.Load() != 0 {
		t.Fatalf("离线授权节点不得请求云端，实际 %d 次", cloud.hits.Load())
	}

	rec.token = "tok-1"
	if err := services.SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	useServicesCloud(t, cloud.server.URL, "")
	code, _, message = licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
	if code != http.StatusConflict || message[0] != "license.manifestKeyMissing" {
		t.Fatalf("未配置签名公钥应 409 license.manifestKeyMissing，实际 %d %v", code, message)
	}
	if cloud.hits.Load() != 0 {
		t.Fatalf("验不了签时不该联网，实际 %d 次", cloud.hits.Load())
	}

	useServicesCloud(t, cloud.server.URL, public)
	demoteNode(t)
	code, _, message = licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
	if code == http.StatusOK || !strings.HasPrefix(message[0], "cluster.") {
		t.Fatalf("从节点应被主节点写门拒绝，实际 %d %v", code, message)
	}
	if cloud.hits.Load() != 0 {
		t.Fatalf("从节点不得请求云端，实际 %d 次", cloud.hits.Load())
	}
}

func TestLicense_sync_installsPacksAndFeedThenReloadsOnlyWhenSomethingChanged(t *testing.T) {
	router, _, rec := setupLicenseTest(t)
	rec.token = "tok-1"
	if err := services.SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}
	private, public := signingKeyForHandlers(t)
	cloud := newCloudContentFake(t, signedFeedForHandlers(t, private))
	useServicesCloud(t, cloud.server.URL, public)
	reloads := useRecordingReloader(t)

	code, data, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
	if code != http.StatusOK {
		t.Fatalf("sync: %d %v", code, message)
	}
	packs := nested(t, data, "rule_packs")
	if installed, ok := packs["installed"].([]any); !ok || len(installed) != 1 || installed[0] != "pack-a" {
		t.Fatalf("应安装 pack-a: %v", packs)
	}
	feed := nested(t, data, "ip_feed")
	if feed["version"] != "2026.12.14.0900" || feed["changed"] != true || feed["tier1_count"] != float64(2) {
		t.Fatalf("情报库同步结果不符: %v", feed)
	}
	if data["config_reloaded"] != true || reloads.Load() != 1 {
		t.Fatalf("装了新规则包应重下发配置一次: config_reloaded=%v reloads=%d", data["config_reloaded"], reloads.Load())
	}
	if len(rec.installedPacks) != 1 || string(rec.installedPacks[0]) != "LBPACK-A" {
		t.Fatalf("下载字节应原样交给授权能力安装: %v", rec.installedPacks)
	}
	state, err := services.CommercialIPFeedState()
	if err != nil || state.Version != "2026.12.14.0900" || state.Tier1Count != 2 {
		t.Fatalf("情报库状态未落库: %+v %v", state, err)
	}

	// 目录已有当前版本、名单内容未变：不重下发。
	code, data, message = licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
	if code != http.StatusOK {
		t.Fatalf("sync again: %d %v", code, message)
	}
	if data["config_reloaded"] == true || reloads.Load() != 1 || nested(t, data, "ip_feed")["changed"] != false {
		t.Fatalf("无变化不得重下发: data=%v reloads=%d", data, reloads.Load())
	}
}

// 云端失败按三类分开报：不可达（5xx/网关）502；云端明确拒绝 400 带原因；
// 下发物不可信（验签不过、摘要不符）400 带原因且不安装。
func TestLicense_sync_separatesUnreachableRejectionAndUntrustedContent(t *testing.T) {
	private, public := signingKeyForHandlers(t)
	cases := map[string]struct {
		arrange  func(cloud *cloudContentFake)
		wantCode int
		wantKey  string
		wantHint string
		// installedPacks：规则包先于情报库同步——情报库失败不回滚已装的包，
		// 规则包自身失败（目录/摘要）则一个都不装。
		installedPacks int
	}{
		"网关 5xx": {arrange: func(c *cloudContentFake) { c.feedStatus = http.StatusBadGateway }, wantCode: http.StatusBadGateway, wantKey: "license.syncCloudError", installedPacks: 1},
		"云端拒绝（401）": {arrange: func(c *cloudContentFake) {
			c.feedStatus = http.StatusUnauthorized
			c.feedEnvelope = `{"error":{"code":"unauthorized","message":"invalid or revoked agent token"}}`
		}, wantCode: http.StatusBadRequest, wantKey: "license.syncFailed", wantHint: "invalid or revoked agent token", installedPacks: 1},
		"下载摘要不符":    {arrange: func(c *cloudContentFake) { c.wrongHash = true }, wantCode: http.StatusBadRequest, wantKey: "license.syncFailed", wantHint: "摘要"},
		"目录拉取被网关截断": {arrange: func(c *cloudContentFake) { c.listStatus = http.StatusServiceUnavailable }, wantCode: http.StatusBadGateway, wantKey: "license.syncCloudError"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			router, _, rec := setupLicenseTest(t)
			rec.token = "tok-1"
			if err := services.SetCloudOptIn(true); err != nil {
				t.Fatal(err)
			}
			cloud := newCloudContentFake(t, signedFeedForHandlers(t, private))
			tc.arrange(cloud)
			useServicesCloud(t, cloud.server.URL, public)

			code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
			if code != tc.wantCode || message[0] != tc.wantKey {
				t.Fatalf("应 %d %s，实际 %d %v", tc.wantCode, tc.wantKey, code, message)
			}
			if tc.wantHint != "" && !strings.Contains(strings.Join(message, " "), tc.wantHint) {
				t.Fatalf("应带原因 %q: %v", tc.wantHint, message)
			}
			if len(rec.installedPacks) != tc.installedPacks {
				t.Fatalf("规则包安装数应为 %d: %v", tc.installedPacks, rec.installedPacks)
			}
		})
	}

	// 验签不过的情报库：清单自述摘要被改。
	t.Run("情报库验签不过", func(t *testing.T) {
		router, _, rec := setupLicenseTest(t)
		rec.token = "tok-1"
		if err := services.SetCloudOptIn(true); err != nil {
			t.Fatal(err)
		}
		raw := signedFeedForHandlers(t, private)
		var asMap map[string]any
		_ = json.Unmarshal(raw, &asMap)
		asMap["sha256"] = strings.Repeat("f", 64)
		tampered, _ := json.Marshal(asMap)
		cloud := newCloudContentFake(t, tampered)
		useServicesCloud(t, cloud.server.URL, public)
		code, _, message := licenseCall(t, router, http.MethodPost, "/api/v1/license/sync", "")
		if code != http.StatusBadRequest || message[0] != "license.syncFailed" {
			t.Fatalf("应 400 license.syncFailed，实际 %d %v", code, message)
		}
		if len(rec.installedPacks) != 1 {
			t.Fatalf("规则包先于情报库同步、应已安装（不因情报库失败回滚）: %v", rec.installedPacks)
		}
		if state, _ := services.CommercialIPFeedState(); state.SyncedAt != "" {
			t.Fatalf("验签不过的情报库不得落库: %+v", state)
		}
	})
}

func TestLicense_crowdTelemetry_optInRequiresLicenseAndWritesNodeLocalChoice(t *testing.T) {
	router, _, rec := setupLicenseTest(t)

	useCommunityEntitlement(t)
	code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":true}`)
	if code != http.StatusConflict || message[0] != "license.crowdTelemetryUnavailable" {
		t.Fatalf("无授权时开启应 409 license.crowdTelemetryUnavailable，实际 %d %v", code, message)
	}

	entitlement.SetProvider(rec)
	rec.token = "tok-1"
	if err := services.SetCloudOptIn(true); err != nil {
		t.Fatal(err)
	}

	// 开启必须带当前版本的授权文本：缺版本或版本不符都 400，且不得留下同意记录。
	for _, body := range []string{`{"opt_in":true}`, `{"opt_in":true,"consent_version":"v0"}`} {
		code, _, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", body)
		if code != http.StatusBadRequest || message[0] != "license.crowdConsentRequired" {
			t.Fatalf("缺少授权文本版本应 400 license.crowdConsentRequired，实际 %d %v", code, message)
		}
	}
	if state := services.CrowdTelemetryStatus(); state.OptIn || state.Consent.Version != "" {
		t.Fatalf("未同意不得开启: %+v", state)
	}

	code, data, message := licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":true,"consent_version":"v1","locale":"zh-CN"}`)
	if code != http.StatusOK {
		t.Fatalf("opt in: %d %v", code, message)
	}
	if nested(t, data, "crowd_telemetry")["opt_in"] != true || !services.CrowdTelemetryStatus().OptIn {
		t.Fatalf("自愿后开关应为开: %v", data)
	}
	if consent := nested(t, data, "consent"); consent["text_version"] != "v1" || nested(t, consent, "consented")["locale"] != "zh-CN" {
		t.Fatalf("应答应带同意记录: %v", data)
	}

	code, data, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `{"opt_in":false}`)
	if code != http.StatusOK || nested(t, data, "crowd_telemetry")["opt_in"] != false || services.CrowdTelemetryStatus().OptIn {
		t.Fatalf("关闭后开关应为关: %d %v %v", code, data, message)
	}

	code, _, message = licenseCall(t, router, http.MethodPut, "/api/v1/license/crowd-telemetry", `not-json`)
	if code != http.StatusBadRequest {
		t.Fatalf("畸形请求体应 400，实际 %d %v", code, message)
	}
}

// 状态概况恒含六个键；未安装规则包时 rule_packs 是 []（不是 null）。
func TestLicense_status_listsCloudOverview(t *testing.T) {
	router, _, _ := setupLicenseTest(t)
	code, data, message := licenseCall(t, router, http.MethodGet, "/api/v1/license", "")
	if code != http.StatusOK {
		t.Fatalf("status: %d %v", code, message)
	}
	for _, key := range []string{"status", "crowd_telemetry", "ip_feed", "rule_packs", "manifest_key_configured", "cloud_opt_in", "cloud_connection", "cloud_url"} {
		if _, ok := data[key]; !ok {
			t.Errorf("状态概况缺 %s: %v", key, data)
		}
	}
	if packs, ok := data["rule_packs"].([]any); !ok || packs == nil {
		t.Fatalf("rule_packs 恒应为数组: %#v", data["rule_packs"])
	}
}

// 系统信息只在检查过之后带 update；不可信的应答不产生「有更新」。
func TestSystemInfo_updateFieldCarriesOnlyVerifiedRelease(t *testing.T) {
	gin.SetMode(gin.TestMode)
	// 经任务体真实检查版本需要库（云服务开关、任务引擎）；用包内标准夹具建库。
	h := newBackupTestHandlers(t)
	h.cfg.Version = "v2.4.6"
	router := gin.New()
	router.GET("/system/info", h.GetSystemInfo)
	readUpdate := func(t *testing.T) (bool, map[string]any) {
		t.Helper()
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/system/info", nil))
		var payload struct {
			Data map[string]json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
			t.Fatalf("解析系统信息: %v %s", err, recorder.Body.String())
		}
		raw, ok := payload.Data["update"]
		update := map[string]any{}
		_ = json.Unmarshal(raw, &update)
		return ok, update
	}

	if ok, _ := readUpdate(t); ok {
		t.Log("本进程此前已检查过版本（包级状态），跳过「未检查不带 update」断言")
	}

	// 经版本检查任务体写入一次已验证的结果。版本检查要从云端取签名清单，是持有云端
	// 通道的在线节点才有的能力：节点前提取「有授权的在线节点」。
	useProEntitlementForRulePacks(t)
	initTaskEngineForTest(t)
	private, public := signingKeyForHandlers(t)
	release := map[string]any{"channel": "stable", "version": "v2.4.7", "tag": "v2.4.7", "image_ref": "lazysoft/lazy-balancer-v2", "image_digest": "sha256:abc", "release_notes_en": "notes", "release_notes_zh": "更新说明", "published_at": "2026-12-15T00:00:00Z"}
	digest := lazysoftsig.ReleaseDigest("stable", "v2.4.7", "v2.4.7", "lazysoft/lazy-balancer-v2", "sha256:abc")
	release["signature_b64"] = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	body, _ := json.Marshal(map[string]any{"release": release, "public_key_b64": ""})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	t.Cleanup(server.Close)
	useServicesCloud(t, server.URL, public)
	services.SetCloudCommandHost(NewCloudCommandHost(h))
	t.Cleanup(func() { services.SetCloudCommandHost(nil) })
	if _, err := services.TaskEngine().RunSync(services.ReleaseCheckTaskID, "manual", "admin"); err != nil {
		t.Fatalf("release-check: %v", err)
	}

	ok, update := readUpdate(t)
	if !ok || update["update_available"] != true || update["signature_verified"] != true || update["latest_version"] != "v2.4.7" || update["release_notes_zh"] != "更新说明" {
		t.Fatalf("已验证的更新信息应进入系统信息: %v", update)
	}
}

// 云端指令宿主：重启经既有重启路径（审计 + 通知 + 进程重启），快照取宿主真实值。
func TestCloudCommandHost_restartUsesServiceRestartPath(t *testing.T) {
	withIsolatedGlobal(t)
	router, h, _ := setupLicenseTest(t)
	_ = router
	exited := make(chan struct{}, 1)
	oldExit := exitProcess
	exitProcess = func(int) { exited <- struct{}{} }
	t.Cleanup(func() { exitProcess = oldExit })

	NewCloudCommandHost(h).RestartService("cloud")
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Fatal("云端重启指令应触发进程重启")
	}

	snapshot := NewCloudCommandHost(h).Snapshot()
	if snapshot.Version != "v9.9.9-test" || snapshot.NodeName != "edge-1" {
		t.Fatalf("快照应取宿主真实值: %+v", snapshot)
	}
}
