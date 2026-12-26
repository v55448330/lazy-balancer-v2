package handlers

import (
	"crypto/ed25519"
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

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/services/appupgrade"
	"lazy-balancer-v2/internal/taskengine"
)

func setupAppUpgradeHandlerTest(t *testing.T) (*Handlers, *appUpgradeCatalog, *taskengine.Engine) {
	t.Helper()
	h := newBackupTestHandlers(t)
	// 「检查升级」的唯一来源是官网版本目录（2026-12-21 约定）：不配云服务、
	// 不授专业版——无授权节点同样可以检查与升级，这些用例就按这个前提搭。
	services.ConfigureLazySoftCloud("", "")
	t.Cleanup(func() { services.ConfigureLazySoftCloud("", "") })
	h.cfg.DataDir = t.TempDir()
	h.cfg.Version = "v2.4.6"
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	h.cfg.LazySoftReleaseKeyB64 = public
	catalog := startAppUpgradeCatalog(t, private)
	catalog.serve(catalog.stable("v2.5.0"))
	service, err := appupgrade.NewService(appupgrade.Config{DataDir: h.cfg.DataDir, CurrentVersion: h.cfg.Version, ContainerName: "lazy-balancer", PublicKeyB64: public, CatalogURL: catalog.url})
	if err != nil {
		t.Fatal(err)
	}
	services.SetAppUpgradeService(service)
	t.Cleanup(func() { services.SetAppUpgradeService(nil) })
	// 运行形态门（2026-12-20 约定）：这些用例验证签名清单校验与统一任务
	// 生命周期，前提是 compose 形态（守护心跳新鲜）；形态本身由本文件的
	// runtime-shape 用例专测。
	writeGuardianHeartbeatForTest(t, filepath.Join(h.cfg.DataDir, "app-upgrades"))
	engine := taskengine.NewEngine(taskengine.Options{})
	if err := engine.Register(taskengine.Descriptor{ID: services.AppUpgradeTaskID, Family: "system", Name: "应用版本升级", Kind: taskengine.KindOneshot, RunsOn: taskengine.RoleMasterOnly, Run: services.RunAppUpgradeTask}); err != nil {
		t.Fatal(err)
	}
	engine.SetRole(true)
	previousEngine := services.TaskEngine()
	services.SetTaskEngineForTest(engine)
	t.Cleanup(func() { services.SetTaskEngineForTest(previousEngine); engine.Stop() })
	return h, catalog, engine
}

// appUpgradeCatalog 是 handler 用例的官网目录假服务：条目可按用例替换，也可以
// 切成故障应答。签名密钥与节点内置公钥成对（setup 里同时配置）。
type appUpgradeCatalog struct {
	url string
	key ed25519.PrivateKey
	mu  sync.Mutex
	// entries 当前目录的全部条目；nil = 目录不可用（应答 500）。
	entries []map[string]any
}

func startAppUpgradeCatalog(t *testing.T, key ed25519.PrivateKey) *appUpgradeCatalog {
	t.Helper()
	catalog := &appUpgradeCatalog{key: key}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		catalog.mu.Lock()
		defer catalog.mu.Unlock()
		if catalog.entries == nil {
			http.Error(w, "catalog down", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"source": "site", "updated_at": "2026-12-20T00:00:00Z", "versions": catalog.entries})
	}))
	t.Cleanup(srv.Close)
	catalog.url = srv.URL + "/versions.json"
	return catalog
}

// entry 造一条已签名、带更新主题与说明的目录条目。
func (c *appUpgradeCatalog) entry(channel, version string) map[string]any {
	imageRef := "registry.example.test/lazysoft/lazy-balancer:" + version
	digest := lazysoftsig.ReleaseDigest(channel, version, version, imageRef, "sha256:"+strings.Repeat("a", 64))
	return map[string]any{
		"channel": channel, "version": version, "tag": version, "date": "2026-12-20",
		"theme": "主题甲、主题乙。", "notes": []string{"新增：页面·功能甲"},
		"image_ref": imageRef, "image_digest": "sha256:" + strings.Repeat("a", 64),
		"signature_b64": base64.StdEncoding.EncodeToString(ed25519.Sign(c.key, digest)),
	}
}

func (c *appUpgradeCatalog) stable(version string) map[string]any { return c.entry("stable", version) }
func (c *appUpgradeCatalog) beta(version string) map[string]any   { return c.entry("beta", version) }

// unsigned 去掉签名字段（发版时漏了签发那一步的目录条目）。
func (c *appUpgradeCatalog) unsigned(entry map[string]any) map[string]any {
	for _, field := range []string{"tag", "image_ref", "image_digest", "signature_b64"} {
		delete(entry, field)
	}
	return entry
}

func (c *appUpgradeCatalog) serve(entries ...map[string]any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = entries
}

// fail 让目录不可用。
func (c *appUpgradeCatalog) fail() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = nil
}

func newAppUpgradeRouter(h *Handlers) *gin.Engine {
	router := gin.New()
	router.POST("/upgrade/check", h.CheckAppUpgrade)
	router.POST("/upgrade", func(c *gin.Context) { c.Set("username", "admin"); h.StartAppUpgrade(c) })
	router.GET("/upgrade", h.GetAppUpgrade)
	return router
}

// runCheck 调一次「检查升级」，返回状态码、响应体与解码后的结论。
func runCheck(t *testing.T, router *gin.Engine) (int, string, appupgrade.CheckResult) {
	t.Helper()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/upgrade/check", nil))
	body := response.Body.String()
	var envelope models.APIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("检查升级响应不是合法信封: %d %s", response.Code, body)
	}
	var result appupgrade.CheckResult
	if response.Code == http.StatusOK {
		raw, _ := json.Marshal(envelope.Data)
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatalf("检查升级结论形状不符: %s", body)
		}
	}
	return response.Code, body, result
}

// Given 部署方把版本目录指到内网镜像（LAZYSOFT_CATALOG_URL → h.cfg.LazySoftCatalogURL），
// 面板从未初始化过升级服务。
// When 用户点「检查升级」。
// Then 升级服务按配置的镜像地址取目录（不是写死的官网地址）；验签仍用节点内置公钥，
// 镜像目录里的已签名版本得到 Ready 的结论。
func TestCheckAppUpgrade_readsCatalogFromConfiguredMirror(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	services.SetAppUpgradeService(nil)
	// 宿主配置：与生产加载器给出的口径一致（容器名恒有；镜像地址来自环境变量）。
	h.cfg.AppUpgradeContainerName = "lazy-balancer"
	h.cfg.LazySoftCatalogURL = catalog.url
	catalog.serve(catalog.stable("v2.5.0"))

	code, body, result := runCheck(t, newAppUpgradeRouter(h))

	if code != http.StatusOK || len(result.Options) != 1 || result.Options[0].Version != "v2.5.0" {
		t.Fatalf("应从配置的镜像目录取到可选项: status=%d body=%s", code, body)
	}
	if !result.Options[0].Preflight.Ready {
		t.Fatalf("镜像目录里的已签名版本应得到 Ready 的结论（验签公钥不变）: %s", body)
	}
}

// Given 节点同时配了两把钥匙：授权 / 规则库用的根公钥（LazySoftPublicKeyB64）与发布清单专用公钥
// （LazySoftReleaseKeyB64）；目录条目由专用密钥签发（2026-12-26 约定：自动更新的清单只由专用密钥签）。
// When 用户点「检查升级」。
// Then 验签只看专用公钥：专用公钥配对 → Ready；只有根公钥配对 → 该版本不可在线升级（签名检查项 failed、不签发令牌）。
func TestCheckAppUpgrade_verifiesCatalogWithReleaseKeyNotRootKey(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	services.SetAppUpgradeService(nil)
	h.cfg.AppUpgradeContainerName = "lazy-balancer"
	h.cfg.LazySoftCatalogURL = catalog.url
	catalog.serve(catalog.stable("v2.5.0"))
	_, rootPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic := base64.StdEncoding.EncodeToString(rootPrivate.Public().(ed25519.PublicKey))
	releasePublic := base64.StdEncoding.EncodeToString(catalog.key.Public().(ed25519.PublicKey))

	// 专用公钥与目录签名配对、根公钥是另一把：验签通过。
	h.cfg.LazySoftPublicKeyB64, h.cfg.LazySoftReleaseKeyB64 = rootPublic, releasePublic
	_, body, result := runCheck(t, newAppUpgradeRouter(h))
	if len(result.Options) != 1 || !result.Options[0].Preflight.Ready {
		t.Fatalf("目录由专用密钥签发，专用公钥配对应得到 Ready: %s", body)
	}

	// 根公钥与目录签名配对、专用公钥是另一把：验签失败——两把钥匙各管各的业务。
	// 上一步按第一份配置建好的升级服务被缓存成了全局服务，先清掉，让这一步按新配置重建。
	services.SetAppUpgradeService(nil)
	h.cfg.LazySoftPublicKeyB64, h.cfg.LazySoftReleaseKeyB64 = releasePublic, rootPublic
	code, body, result := runCheck(t, newAppUpgradeRouter(h))
	report := result.Options[0].Preflight
	if code != http.StatusOK || len(result.Options) != 1 || report.Ready || report.PreflightToken != "" {
		t.Fatalf("根公钥不应验过发布清单：不得 Ready、不得签发令牌: %s", body)
	}
	if !strings.Contains(body, `"key":"upgrade.checkSignedManifest","status":"failed"`) {
		t.Fatalf("签名检查项应为 failed: %s", body)
	}
}

// Given 官网目录里正式版与 beta 都有比当前版本新的已签名版本；节点没有云服务、没有专业版授权。
// When 用户点「检查升级」。
// Then 列出两个可选项（正式版在前），各自带更新说明、升级结论与绑定到自己清单的令牌；不暴露签名字段。
func TestCheckAppUpgrade_listsSignedNewerVersionsWithTokens(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	catalog.serve(catalog.beta("v2.5.1-beta"), catalog.stable("v2.5.0"))
	router := newAppUpgradeRouter(h)

	code, body, result := runCheck(t, router)

	if code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, body)
	}
	if result.CurrentVersion != "v2.4.6" || len(result.Options) != 2 {
		t.Fatalf("结论应为当前版本 + 两个可选项: %s", body)
	}
	stable, beta := result.Options[0], result.Options[1]
	if stable.Channel != "stable" || stable.Version != "v2.5.0" || beta.Channel != "beta" || beta.Version != "v2.5.1-beta" {
		t.Fatalf("可选项顺序与内容不符（正式版在前）: %s", body)
	}
	for _, option := range result.Options {
		if option.Theme != "主题甲、主题乙。" || len(option.Notes) != 1 {
			t.Fatalf("可选项应带更新主题与说明: %s", body)
		}
		if !option.Preflight.Ready || len(option.Preflight.PreflightToken) != 64 {
			t.Fatalf("已签名的新版本应得到 Ready 的结论与令牌: %s", body)
		}
	}
	for _, wanted := range []string{"upgrade.checkSignedManifest", "sha256:", "upgrade.downtimeNotice"} {
		if !strings.Contains(body, wanted) {
			t.Fatalf("检查结论缺少 %q: %s", wanted, body)
		}
	}
	if strings.Contains(body, "signature_b64") {
		t.Fatalf("检查结论不需要暴露签名载荷: %s", body)
	}
}

// Given 官网目录取不到。
// When 用户点「检查升级」。
// Then 502 + 稳定键 upgrade.catalogUnavailable（界面走顶部提示），不给任何可选项。
func TestCheckAppUpgrade_catalogUnreachableIsReportedByStableKey(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	catalog.fail()

	code, body, _ := runCheck(t, newAppUpgradeRouter(h))

	if code != http.StatusBadGateway {
		t.Fatalf("status=%d body=%s", code, body)
	}
	if !strings.Contains(body, `"error_key":"upgrade.catalogUnavailable"`) {
		t.Fatalf("目录取不到必须以稳定键报告: %s", body)
	}
	// 信封的 message_key / message 必须与稳定键同一语义：按文档生成客户端的人读到的是
	// 「暂时无法获取版本信息」，不是套话「请求参数无效」。
	if !strings.Contains(body, `"message_key":"upgrade.catalogUnavailable"`) || strings.Contains(body, "invalidRequestParams") {
		t.Fatalf("信封必须用升级域稳定键作 message_key: %s", body)
	}
	if strings.Contains(body, `"preflight_token":"`) && !strings.Contains(body, `"preflight_token":""`) {
		t.Fatalf("目录都取不到时不得签发令牌: %s", body)
	}
}

// Given 目录里没有任何比当前版本新的版本。
// When 用户点「检查升级」。
// Then 409 + 稳定键 upgrade.noNewerVersion：界面据此显示「当前已是最新」，不按故障报。
func TestCheckAppUpgrade_upToDateIsNoNewerVersion(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	catalog.serve(catalog.stable("v2.4.6"), catalog.beta("v2.4.6-beta"))

	code, body, _ := runCheck(t, newAppUpgradeRouter(h))

	if code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", code, body)
	}
	if !strings.Contains(body, `"error_key":"upgrade.noNewerVersion"`) {
		t.Fatalf("已是最新必须以稳定键报告: %s", body)
	}
	if !strings.Contains(body, `"message_key":"upgrade.noNewerVersion"`) || !strings.Contains(body, `"message":"当前已是最新版本"`) {
		t.Fatalf("信封必须用升级域稳定键作 message_key，message 取目录母本: %s", body)
	}
}

// TestCheckAppUpgrade_publishesAvailableEvent 检查到可升级版本时发
// upgrade.available（版本列表正式版在前、测试版在后，没有的不列）。
func TestCheckAppUpgrade_publishesAvailableEvent(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	catalog.serve(catalog.beta("v2.5.1-beta"), catalog.stable("v2.5.0"))
	router := newAppUpgradeRouter(h)

	published := capturePublishedEvents(t, func() {
		code, body, _ := runCheck(t, router)
		if code != http.StatusOK {
			t.Fatalf("status=%d body=%s", code, body)
		}
	})
	if published != 1 {
		t.Fatalf("有可升级版本时发布 %d 条事件, want 1（upgrade.available）", published)
	}
}

// TestCheckAppUpgrade_upToDatePublishesNothing 无可升级版本（含已是最新）不发事件。
func TestCheckAppUpgrade_upToDatePublishesNothing(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	catalog.serve(catalog.stable("v2.4.6"), catalog.beta("v2.4.6-beta"))
	router := newAppUpgradeRouter(h)

	published := capturePublishedEvents(t, func() {
		code, _, _ := runCheck(t, router)
		if code != http.StatusConflict {
			t.Fatalf("已是最新应按 409 稳定键报告")
		}
	})
	if published != 0 {
		t.Fatalf("无可升级版本发布 %d 条事件, want 0", published)
	}
}

// Given 一次升级启动。
// When 构造触发审计上下文。
// Then 审计明细点名目标版本与通道——事后要知道这次装的是哪个版本、哪个通道。
func TestAppUpgradeTriggerAuditContext_namesTargetVersion(t *testing.T) {
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	c.Request = httptest.NewRequest(http.MethodPost, "/upgrade", nil)
	actx := appUpgradeTriggerAuditContext(c, appupgrade.Manifest{Channel: appupgrade.ChannelBeta, Version: "v2.5.0", Tag: "v2.5.0"})
	text := actx.Detail.Text()
	if !strings.Contains(text, "手动触发任务 应用版本升级") || !strings.Contains(text, "v2.5.0") || !strings.Contains(text, "beta") {
		t.Fatalf("审计明细必须同时点名手动触发与目标版本/通道: %q", text)
	}
	if !strings.Contains(actx.Detail.Key(), "audit.appUpgradeTarget") {
		t.Fatalf("目标版本必须是带键的明细片段（前端按界面语言渲染）: %q", actx.Detail.Key())
	}
}

// 本节点升级的成功触发审计必须用专用审计上下文（appUpgradeTriggerAuditContext）：
// 明细在「手动触发任务」之外点名目标版本与通道——事后要知道这一次装的是哪个版本。
// 从节点路径（集群升级工单）已用同一上下文。
func TestStartAppUpgrade_successAuditNamesTargetVersion(t *testing.T) {
	h, _, _ := setupAppUpgradeHandlerTest(t)
	router := newAppUpgradeRouter(h)

	_, _, result := runCheck(t, router)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/upgrade", strings.NewReader(`{"preflight_token":"`+result.Options[0].Preflight.PreflightToken+`"}`)))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}

	// 审计在异步触发回调落库——轮询等稳定。
	deadline := time.Now().Add(3 * time.Second)
	for {
		var detailKey, detailParams string
		err := db.AuditDB.QueryRow(`SELECT detail_key, detail_params FROM audit_log WHERE action=? AND resource=?`, "触发", "系统").Scan(&detailKey, &detailParams)
		if err == nil && strings.Contains(detailKey, "audit.appUpgradeTarget") {
			if !strings.Contains(detailParams, result.Options[0].Version) || !strings.Contains(detailParams, result.Options[0].Channel) {
				t.Fatalf("目标版本/通道必须进审计参数: key=%q params=%q", detailKey, detailParams)
			}
			return
		}
		if time.Now().After(deadline) {
			if err != nil {
				t.Fatalf("成功触发审计未落库: %v", err)
			}
			t.Fatalf("成功触发审计未点名目标版本/通道: key=%q params=%q", detailKey, detailParams)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Given 目录里有更高的版本，但条目没有写入签名字段。
// When 用户点「检查升级」。
// Then 200：仍列出该版本与更新说明（手工升级入口），升级结论不 Ready、签名检查项 failed、不签发令牌。
func TestCheckAppUpgrade_unsignedNewerEntryIsANotReadyOption(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	catalog.serve(catalog.unsigned(catalog.stable("v2.5.0")))

	code, body, result := runCheck(t, newAppUpgradeRouter(h))

	if code != http.StatusOK {
		t.Fatalf("未签名的新版本是一个「不可在线升级」的选项，不是故障: %d %s", code, body)
	}
	if len(result.Options) != 1 || result.Options[0].Version != "v2.5.0" || len(result.Options[0].Notes) != 1 {
		t.Fatalf("仍要告诉用户有新版本与更新说明: %s", body)
	}
	report := result.Options[0].Preflight
	if report.Ready || report.PreflightToken != "" {
		t.Fatalf("不得 Ready、不得签发令牌: %s", body)
	}
	if !strings.Contains(body, `"key":"upgrade.checkSignedManifest","status":"failed"`) {
		t.Fatalf("签名检查项应为 failed: %s", body)
	}
}

// Given 节点从未检查过升级。
// When 读取升级状态。
// Then last_check 为 null（显式键，不是缺字段）——前端据此显示「尚未检查」。
//
// Given 用户点过一次「检查升级」并发现有新版本 / 已是最新。
// When 再读取升级状态。
// Then last_check 带出检查时间、结论与当时发现的各通道版本——「版本检查」行以落盘记录为准。
func TestGetAppUpgrade_includesLastCheckRecord(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	router := newAppUpgradeRouter(h)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/upgrade", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"last_check":null`) {
		t.Fatalf("从未检查过时 last_check 必须是显式的 null: %s", response.Body.String())
	}

	catalog.serve(catalog.stable("v2.5.0"))
	if code, body, _ := runCheck(t, router); code != http.StatusOK {
		t.Fatalf("检查应发现有新版本: status=%d body=%s", code, body)
	}
	var available struct {
		Data struct {
			LastCheck appupgrade.LastCheck `json:"last_check"`
		} `json:"data"`
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/upgrade", nil))
	if err := json.Unmarshal(response.Body.Bytes(), &available); err != nil {
		t.Fatalf("decode: %v body=%s", err, response.Body.String())
	}
	record := available.Data.LastCheck
	if record.Result != appupgrade.LastCheckResultAvailable || record.StableVersion != "v2.5.0" || record.BetaVersion != "" || record.CurrentVersion != h.cfg.Version || record.CheckedAt == "" {
		t.Fatalf("有新版本时的检查结论应原样带出: %+v", record)
	}

	// 目录里只剩不高于当前版本的条目 = 已是最新（空目录按「目录不可用」处理，检查失败不动已有记录）。
	catalog.serve(catalog.stable("v2.4.6"), catalog.beta("v2.4.6-beta"))
	if code, _, _ := runCheck(t, router); code != http.StatusConflict {
		t.Fatalf("没有更高的版本时应以 409 noNewerVersion 报告: status=%d", code)
	}
	response = httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/upgrade", nil))
	if err := json.Unmarshal(response.Body.Bytes(), &available); err != nil {
		t.Fatalf("decode: %v body=%s", err, response.Body.String())
	}
	if record := available.Data.LastCheck; record.Result != appupgrade.LastCheckResultLatest || record.StableVersion != "" || record.CheckedAt == "" {
		t.Fatalf("已是最新也是一次完成的检查，结论应为 latest 且带检查时间: %+v", record)
	}
}

// Given 单容器形态（没有守护心跳）。
// When 读升级状态。
// Then 响应带 runtime_shape=non-compose：前端据此在用户点检查之前就说明不能自动升级；不再携带任何预置的版本结论。
func TestGetAppUpgrade_reportsRuntimeShape(t *testing.T) {
	h, _, _ := setupAppUpgradeHandlerTest(t)
	if err := os.Remove(appupgrade.GuardianHeartbeatPath(filepath.Join(h.cfg.DataDir, "app-upgrades"))); err != nil {
		t.Fatal(err)
	}
	router := newAppUpgradeRouter(h)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/upgrade", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if !strings.Contains(response.Body.String(), `"runtime_shape":"non-compose"`) {
		t.Fatalf("status response must carry runtime_shape=non-compose: %s", response.Body.String())
	}
	if strings.Contains(response.Body.String(), `"release"`) {
		t.Fatalf("status response must not carry a stored release (the only source is a user-triggered check): %s", response.Body.String())
	}
}

func TestStartAppUpgrade_rejectsArbitraryImageSelection(t *testing.T) {
	h, _, _ := setupAppUpgradeHandlerTest(t)
	router := newAppUpgradeRouter(h)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/upgrade", strings.NewReader(`{"image":"attacker.invalid/ignored:latest"}`)))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("arbitrary image selection status=%d body=%s", response.Code, response.Body.String())
	}
	if status, err := services.CurrentAppUpgradeService().Status(); err != nil || status.ID != "" {
		t.Fatalf("rejected request created a plan: status=%+v err=%v", status, err)
	}
}

func TestStartAppUpgrade_createsConsistentBackupAndRunsUnifiedTask(t *testing.T) {
	h, _, engine := setupAppUpgradeHandlerTest(t)
	router := newAppUpgradeRouter(h)

	_, _, result := runCheck(t, router)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/upgrade", strings.NewReader(`{"preflight_token":"`+result.Options[0].Preflight.PreflightToken+`"}`)))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	service := services.CurrentAppUpgradeService()
	deadline := time.Now().Add(2 * time.Second)
	for {
		status, err := service.Status()
		if err != nil {
			t.Fatal(err)
		}
		if status.Stage == appupgrade.StageAwaitingUpdater {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("task did not hand off plan: %+v", status)
		}
		time.Sleep(5 * time.Millisecond)
	}
	status, _ := service.Status()
	if status.ID == "" || !status.HelperRequired {
		t.Fatalf("handoff status=%+v", status)
	}
	if engine.LatestRun(services.AppUpgradeTaskID) == nil {
		t.Fatal("upgrade did not create a unified task_runs record")
	}
	request, err := os.ReadFile(filepath.Join(service.Root(), "jobs", status.ID, "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(request), "registry.example.test/lazysoft/lazy-balancer") {
		t.Fatal("plan did not preserve the reviewed signed image")
	}
	backup, err := os.Stat(filepath.Join(service.Root(), "jobs", status.ID, "backup.lbbak"))
	if err != nil || backup.Size() == 0 {
		t.Fatalf("consistent backup missing: %v", err)
	}
}

// Given 检查列出了正式版与 beta 两个可选项。
// When 用户选 beta 并开始升级。
// Then 落盘的是 beta 那份清单：令牌与清单一一对应，选哪个通道就升到哪个。
func TestStartAppUpgrade_startsTheChosenChannel(t *testing.T) {
	h, catalog, _ := setupAppUpgradeHandlerTest(t)
	catalog.serve(catalog.stable("v2.5.0"), catalog.beta("v2.5.1-beta"))
	router := newAppUpgradeRouter(h)

	_, _, result := runCheck(t, router)
	beta := result.Options[1]
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/upgrade", strings.NewReader(`{"preflight_token":"`+beta.Preflight.PreflightToken+`"}`)))
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}

	service := services.CurrentAppUpgradeService()
	status, err := service.Status()
	if err != nil || status.TargetVersion != "v2.5.1-beta" {
		t.Fatalf("计划的目标版本应是所选 beta: %+v err=%v", status, err)
	}
	request, err := os.ReadFile(filepath.Join(service.Root(), "jobs", status.ID, "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(request), `"channel":"beta"`) || !strings.Contains(string(request), `"version":"v2.5.1-beta"`) {
		t.Fatalf("落盘清单不是所选的 beta: %s", request)
	}
}

// writeGuardianHeartbeatForTest 在升级服务的数据根目录（DataDir/app-upgrades）写入
// 新鲜守护心跳（compose 前提）。心跳相对升级服务根目录的路径与生产一致。
func writeGuardianHeartbeatForTest(t *testing.T, upgradeRoot string) {
	t.Helper()
	path := appupgrade.GuardianHeartbeatPath(upgradeRoot)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Given 单容器形态。
// When 绕过前端直接调用启动接口。
// Then 检查给出不 Ready 的结论；拒绝、不排队，任务引擎里没有升级任务被触发。
func TestStartAppUpgrade_refusesNonComposeShape(t *testing.T) {
	h, _, engine := setupAppUpgradeHandlerTest(t)
	if err := os.Remove(appupgrade.GuardianHeartbeatPath(filepath.Join(h.cfg.DataDir, "app-upgrades"))); err != nil {
		t.Fatal(err)
	}
	router := newAppUpgradeRouter(h)

	code, body, result := runCheck(t, router)
	// 检查返回的是「不 Ready 的结论」而不是故障，且仍告诉用户有新版本。
	if code != http.StatusOK || len(result.Options) != 1 || result.Options[0].Version != "v2.5.0" {
		t.Fatalf("non-compose check must still list the newer version: %d %s", code, body)
	}
	report := result.Options[0].Preflight
	if report.Ready || report.PreflightToken != "" || report.RuntimeShape != appupgrade.ShapeNonCompose {
		t.Fatalf("non-compose must not be ready and must name the runtime shape: %s", body)
	}

	// 直接拿一个伪造令牌调启动接口：形态门必须先于一切落盘。
	start := httptest.NewRecorder()
	router.ServeHTTP(start, httptest.NewRequest(http.MethodPost, "/upgrade", strings.NewReader(`{"preflight_token":"forged"}`)))
	if start.Code == http.StatusOK {
		t.Fatalf("non-compose start must not succeed: %s", start.Body.String())
	}
	if run := engine.LatestRun(services.AppUpgradeTaskID); run != nil {
		t.Fatalf("non-compose start must not trigger the upgrade task: %+v", run)
	}
}

// Given 配置指明本节点容器名为 lazy-balancer-slave（从节点）。
// When 接口层装配节点升级服务。
// Then 写进升级请求的容器名取自配置，不再是写死的 lazy-balancer。
func TestUpgradeService_usesConfiguredContainerName(t *testing.T) {
	services.SetAppUpgradeService(nil)
	t.Cleanup(func() { services.SetAppUpgradeService(nil) })
	h := newBackupTestHandlers(t)
	h.cfg.DataDir = t.TempDir()
	h.cfg.Version = "v2.5.2-beta"
	h.cfg.AppUpgradeContainerName = "lazy-balancer-slave"

	service, err := h.upgradeService()
	if err != nil {
		t.Fatal(err)
	}
	if service.ContainerName() != "lazy-balancer-slave" {
		t.Fatalf("container name = %q, want the configured slave container", service.ContainerName())
	}
}
