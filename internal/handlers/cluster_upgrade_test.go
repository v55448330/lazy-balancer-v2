package handlers

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/services/appupgrade"
	"lazy-balancer-v2/internal/taskengine"
)

// 主节点面板「升级版本」（2026-12-21 约定）：主节点把官网目录里的签名清单经集群服务控制
// 通道交给从节点；从节点自己验签、校验形态后经自己的守护容器升级。以下用例覆盖两侧。

func signedUpgradeManifest(t *testing.T, private ed25519.PrivateKey, version, digestHex string) models.ClusterUpgradeManifest {
	t.Helper()
	manifest := models.ClusterUpgradeManifest{Channel: "stable", Version: version, Tag: version,
		ImageRef: "registry.example.test/lazysoft/lazy-balancer", ImageDigest: "sha256:" + digestHex, PublishedAt: "2026-12-25"}
	digest := lazysoftsig.ReleaseDigest(manifest.Channel, manifest.Version, manifest.Tag, manifest.ImageRef, manifest.ImageDigest)
	manifest.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	return manifest
}

// newUpgradeCapableSlave 把测试库切到从节点角色，并给它一个可升级的本地环境：内置公钥、
// compose 形态（守护心跳新鲜）、以从节点角色注册了升级任务的引擎。返回公钥的 base64。
func newUpgradeCapableSlave(t *testing.T, nodeID int, clusterToken string) (string, ed25519.PrivateKey, *appupgrade.Service) {
	t.Helper()
	becomeSlave(t, nodeID, clusterToken)
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	publicB64 := base64.StdEncoding.EncodeToString(public)
	dataDir := t.TempDir()
	writeGuardianHeartbeatForTest(t, filepath.Join(dataDir, "app-upgrades"))
	service, err := appupgrade.NewService(appupgrade.Config{DataDir: dataDir, CurrentVersion: "v2.4.6", ContainerName: "lazy-balancer-slave", PublicKeyB64: publicB64})
	if err != nil {
		t.Fatal(err)
	}
	services.SetAppUpgradeService(service)
	t.Cleanup(func() { services.SetAppUpgradeService(nil) })
	engine := taskengine.NewEngine(taskengine.Options{})
	if err := engine.Register(taskengine.Descriptor{ID: services.AppUpgradeTaskID, Family: "system", Name: "应用版本升级",
		Kind: taskengine.KindOneshot, RunsOn: taskengine.RoleAny, Run: services.RunAppUpgradeTask}); err != nil {
		t.Fatal(err)
	}
	engine.SetRole(false)
	previousEngine := services.TaskEngine()
	services.SetTaskEngineForTest(engine)
	t.Cleanup(func() { services.SetTaskEngineForTest(previousEngine); engine.Stop() })
	return publicB64, private, service
}

func postServiceControlUpgrade(router *gin.Engine, ticket, operator string, manifest *models.ClusterUpgradeManifest) *httptest.ResponseRecorder {
	body, _ := json.Marshal(models.ClusterServiceControlRequest{Action: models.ClusterServiceActionUpgrade, Ticket: ticket, Operator: operator, Manifest: manifest})
	request := httptest.NewRequest(http.MethodPost, "/service-control", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder
}

func postUpgradeJSON(router *gin.Engine, path, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder
}

// Given 从节点（v2.4.6、compose 形态）收到主节点签发的一次性工单与一份签名清单。
// When 执行服务控制的 upgrade 动作。
// Then 从节点自己验签、按本机配置排队升级（与面板上的升级同一条流水线），同步应答已排队；
// 审计点名目标版本与主节点侧操作人；同一张工单重放被拒且不会再排一次。
func TestClusterServiceControl_upgrade_verifiesManifestAndQueuesLocalUpgrade(t *testing.T) {
	withIsolatedGlobal(t)
	setupClusterServiceControlDB(t)
	const clusterToken = "lb_cluster_ctl-upgrade"
	seedControlNode(t, clusterToken, nil)
	ticket := issueControlTicketOnTestDB(t, 21, clusterToken, models.ClusterServiceActionUpgrade)
	publicB64, private, service := newUpgradeCapableSlave(t, 21, clusterToken)
	_, router := newSlaveTestHandler(&config.Config{DataDir: filepath.Dir(service.Root()), Version: "v2.4.6",
		LazySoftReleaseKeyB64: publicB64, AppUpgradeContainerName: "lazy-balancer-slave"})

	manifest := signedUpgradeManifest(t, private, "v2.5.0", strings.Repeat("a", 64))
	response := postServiceControlUpgrade(router, ticket, "admin-x", &manifest)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"queued":true`) || !strings.Contains(response.Body.String(), `"target_version":"v2.5.0"`) {
		t.Fatalf("upgrade handoff: status=%d body=%s", response.Code, response.Body.String())
	}

	// 计划落盘并交给任务引擎；请求里写的是从节点自己配置的容器名。
	deadline := time.Now().Add(2 * time.Second)
	var status appupgrade.Status
	for {
		status, _ = service.Status()
		if status.ID != "" && status.Stage == appupgrade.StageAwaitingUpdater {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slave did not hand the plan to its updater: %+v", status)
		}
		time.Sleep(5 * time.Millisecond)
	}
	request, err := os.ReadFile(filepath.Join(service.Root(), "jobs", status.ID, "request.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(request), `"container_name":"lazy-balancer-slave"`) || !strings.Contains(string(request), "registry.example.test/lazysoft/lazy-balancer") {
		t.Fatalf("plan request must name the slave container and the signed image: %s", request)
	}

	// 操作人记在审计行的用户列（主节点侧实际操作人），目标版本记在明细里。
	var auditUser, auditDetail string
	if err := db.AuditDB.QueryRow("SELECT username, detail FROM audit_log WHERE action='服务控制' AND resource='节点服务' ORDER BY id DESC LIMIT 1").Scan(&auditUser, &auditDetail); err != nil {
		t.Fatal(err)
	}
	if auditUser != "admin-x" || !strings.Contains(auditDetail, "v2.5.0") {
		t.Fatalf("slave audit must name the target version and the master-side operator: user=%q detail=%q", auditUser, auditDetail)
	}

	if replay := postServiceControlUpgrade(router, ticket, "admin-x", &manifest); replay.Code != http.StatusUnauthorized {
		t.Fatalf("ticket replay: status=%d body=%s", replay.Code, replay.Body.String())
	}
}

// Given 工单有效，但清单在签名之后被改动。
// When 执行 upgrade。
// Then 从节点按自己的验签结论拒绝（稳定键 manifestSignatureInvalid），不留任何计划——它不信任主节点的判断。
func TestClusterServiceControl_upgrade_refusesTamperedManifestWithoutQueuing(t *testing.T) {
	withIsolatedGlobal(t)
	setupClusterServiceControlDB(t)
	const clusterToken = "lb_cluster_ctl-upgrade-tampered"
	seedControlNode(t, clusterToken, nil)
	ticket := issueControlTicketOnTestDB(t, 21, clusterToken, models.ClusterServiceActionUpgrade)
	publicB64, private, service := newUpgradeCapableSlave(t, 21, clusterToken)
	_, router := newSlaveTestHandler(&config.Config{DataDir: filepath.Dir(service.Root()), Version: "v2.4.6", LazySoftReleaseKeyB64: publicB64})

	manifest := signedUpgradeManifest(t, private, "v2.5.0", strings.Repeat("a", 64))
	manifest.ImageDigest = "sha256:" + strings.Repeat("c", 64)
	response := postServiceControlUpgrade(router, ticket, "", &manifest)
	if response.Code == http.StatusOK || !strings.Contains(response.Body.String(), `"error_key":"upgrade.manifestSignatureInvalid"`) {
		t.Fatalf("tampered manifest: status=%d body=%s", response.Code, response.Body.String())
	}
	if plan, _ := service.Status(); plan.ID != "" {
		t.Fatalf("tampered manifest must not leave a plan behind: %+v", plan)
	}
}

// Given 工单有效但请求没有带清单。
// When 执行 upgrade。
// Then 拒绝（升级请求缺少签名清单），不排队。
func TestClusterServiceControl_upgrade_withoutManifestIsRejected(t *testing.T) {
	withIsolatedGlobal(t)
	setupClusterServiceControlDB(t)
	const clusterToken = "lb_cluster_ctl-upgrade-bare"
	seedControlNode(t, clusterToken, nil)
	ticket := issueControlTicketOnTestDB(t, 21, clusterToken, models.ClusterServiceActionUpgrade)
	publicB64, _, service := newUpgradeCapableSlave(t, 21, clusterToken)
	_, router := newSlaveTestHandler(&config.Config{DataDir: filepath.Dir(service.Root()), Version: "v2.4.6", LazySoftReleaseKeyB64: publicB64})

	response := postServiceControlUpgrade(router, ticket, "", nil)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "cluster.upgradeManifestRequired") {
		t.Fatalf("manifest-less upgrade: status=%d body=%s", response.Code, response.Body.String())
	}
	if plan, _ := service.Status(); plan.ID != "" {
		t.Fatalf("manifest-less upgrade must not queue anything: %+v", plan)
	}
}

// Given 通用的服务控制端点（重启 / 重载）。
// When 有人把动作写成 upgrade。
// Then 拒绝：升级只走专用端点，清单由主节点从目录取，浏览器不能自带。
func TestControlClusterNodeService_rejectsUpgradeAction(t *testing.T) {
	withIsolatedGlobal(t)
	setupClusterServiceControlDB(t)
	const clusterToken = "lb_cluster_ctl-generic"
	seedControlNode(t, clusterToken, nil)
	handler := &Handlers{cfg: &config.Config{DataDir: t.TempDir()}, clusterService: services.NewClusterService(db.DB, "")}
	router := gin.New()
	router.POST("/cluster/nodes/:id/service", handler.ControlClusterNodeService)

	response := postUpgradeJSON(router, "/cluster/nodes/21/service", `{"action":"upgrade"}`)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("generic service control must not accept upgrade: status=%d body=%s", response.Code, response.Body.String())
	}
}

// Given 从节点已上报版本 v2.4.6 与 compose 形态，官网目录里有 v2.5.0。
// When 主节点面板替它检查升级，然后选 v2.5.0 开始升级。
// Then 检查只按从节点的版本筛选；启动只收通道与版本，清单由主节点从目录取、随工单交给从节点；
// 从节点的拒绝按稳定键原样中继；主节点审计点名目标版本。
func TestClusterNodeUpgrade_checkListsNewerVersionsForTheSlaveAndStartHandsSignedManifestToIt(t *testing.T) {
	withIsolatedGlobal(t)
	setupClusterServiceControlDB(t)
	const clusterToken = "lb_cluster_ctl-node-upgrade"
	type slaveCall struct {
		req models.ClusterServiceControlRequest
		raw string
	}
	calls := make(chan slaveCall, 8)
	slaveStatus, slaveBody := http.StatusOK, `{"code":0,"message":"升级已排队，目标版本 v2.5.0","data":{"queued":true,"target_version":"v2.5.0"}}`
	slave := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req models.ClusterServiceControlRequest
		_ = json.Unmarshal(raw, &req)
		calls <- slaveCall{req: req, raw: string(raw)}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(slaveStatus)
		_, _ = w.Write([]byte(slaveBody))
	}))
	t.Cleanup(slave.Close)
	seedControlNode(t, clusterToken, map[string]any{"access_url": slave.URL})
	if _, err := db.DB.Exec(`UPDATE nodes SET status='online',health_json=? WHERE id=21`, `{"lb_version":"v2.4.6","app_upgrade":{"runtime_shape":"compose"}}`); err != nil {
		t.Fatal(err)
	}

	// 主节点的升级服务指向官网目录假服务；主节点自己是更高的版本，不得影响替从节点筛选。
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	publicB64 := base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	catalog := startAppUpgradeCatalog(t, private)
	entry := catalog.stable("v2.5.0")
	catalog.serve(entry)
	service, err := appupgrade.NewService(appupgrade.Config{DataDir: t.TempDir(), CurrentVersion: "v9.9.9", ContainerName: "lazy-balancer",
		PublicKeyB64: publicB64, CatalogURL: catalog.url})
	if err != nil {
		t.Fatal(err)
	}
	services.SetAppUpgradeService(service)
	t.Cleanup(func() { services.SetAppUpgradeService(nil) })
	oldFactory := clusterServiceControlClientFactory
	clusterServiceControlClientFactory = func(string) *http.Client {
		return &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	t.Cleanup(func() { clusterServiceControlClientFactory = oldFactory })
	handler := &Handlers{cfg: &config.Config{DataDir: t.TempDir(), Version: "v9.9.9", LazySoftReleaseKeyB64: publicB64},
		clusterService: services.NewClusterService(db.DB, "")}
	router := gin.New()
	router.POST("/cluster/nodes/:id/app-upgrade/check", handler.CheckClusterNodeUpgrade)
	router.POST("/cluster/nodes/:id/app-upgrade", handler.UpgradeClusterNode)

	// 检查：按从节点的版本列出可选版本，形态取它上报的值。
	recorder := postUpgradeJSON(router, "/cluster/nodes/21/app-upgrade/check", `{}`)
	body := recorder.Body.String()
	if recorder.Code != http.StatusOK || !strings.Contains(body, `"current_version":"v2.4.6"`) || !strings.Contains(body, `"version":"v2.5.0"`) ||
		!strings.Contains(body, `"runtime_shape":"compose"`) || !strings.Contains(body, `"ready":true`) {
		t.Fatalf("check: status=%d body=%s", recorder.Code, body)
	}

	// 启动：浏览器只报通道与版本。
	recorder = postUpgradeJSON(router, "/cluster/nodes/21/app-upgrade", `{"channel":"stable","version":"v2.5.0"}`)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"queued":true`) {
		t.Fatalf("start: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	select {
	case call := <-calls:
		if call.req.Action != models.ClusterServiceActionUpgrade || call.req.Ticket == "" || call.req.Manifest == nil {
			t.Fatalf("slave call = %+v raw=%s", call.req, call.raw)
		}
		if call.req.Manifest.Version != "v2.5.0" || call.req.Manifest.SignatureB64 != entry["signature_b64"] || call.req.Manifest.ImageDigest != entry["image_digest"] {
			t.Fatalf("slave must receive the catalog's signed manifest verbatim: %+v", call.req.Manifest)
		}
		if strings.Contains(call.raw, "preflight_token") {
			t.Fatalf("the master's preflight token must not travel to the slave: %s", call.raw)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("slave never received the upgrade ticket")
	}

	// 浏览器不能替从节点挑镜像。
	if recorder = postUpgradeJSON(router, "/cluster/nodes/21/app-upgrade", `{"channel":"stable","version":"v2.5.0","image_ref":"evil.example/x"}`); recorder.Code != http.StatusBadRequest {
		t.Fatalf("browser-supplied image facts must be rejected: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	// 不在可选范围内的版本：拒绝，且不签发工单。
	if recorder = postUpgradeJSON(router, "/cluster/nodes/21/app-upgrade", `{"channel":"stable","version":"v9.9.9"}`); recorder.Code != http.StatusConflict {
		t.Fatalf("a version outside the offered options must be refused: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// 从节点拒绝（稳定键）原样中继：界面按同一个键说明原因。
	slaveStatus, slaveBody = http.StatusBadGateway, `{"code":502,"message":"版本清单验签失败","message_key":"upgrade.manifestSignatureInvalid","data":{"error_key":"upgrade.manifestSignatureInvalid"}}`
	recorder = postUpgradeJSON(router, "/cluster/nodes/21/app-upgrade", `{"channel":"stable","version":"v2.5.0"}`)
	if recorder.Code != http.StatusBadGateway || !strings.Contains(recorder.Body.String(), `"error_key":"upgrade.manifestSignatureInvalid"`) {
		t.Fatalf("slave refusal must be relayed with its stable key: status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	// 主节点审计点名目标版本。
	rows, err := db.AuditDB.Query("SELECT detail FROM audit_log WHERE resource='节点服务' AND detail LIKE '%v2.5.0%'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal("master audit must record the target version of the node upgrade")
	}
}

// TestClusterNodeUpgrade_checkPublishesAvailableForTheSlave 主节点替从节点检查到
// 可升级版本时同样发 upgrade.available（节点名取认证行标签）。
func TestClusterNodeUpgrade_checkPublishesAvailableForTheSlave(t *testing.T) {
	withIsolatedGlobal(t)
	setupClusterServiceControlDB(t)
	const clusterToken = "lb_cluster_ctl-node-avail"
	seedControlNode(t, clusterToken, nil)
	if _, err := db.DB.Exec(`UPDATE nodes SET status='online',health_json=? WHERE id=21`, `{"lb_version":"v2.4.6","app_upgrade":{"runtime_shape":"compose"}}`); err != nil {
		t.Fatal(err)
	}
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	publicB64 := base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	catalog := startAppUpgradeCatalog(t, private)
	catalog.serve(catalog.stable("v2.5.0"))
	service, err := appupgrade.NewService(appupgrade.Config{DataDir: t.TempDir(), CurrentVersion: "v9.9.9", ContainerName: "lazy-balancer",
		PublicKeyB64: publicB64, CatalogURL: catalog.url})
	if err != nil {
		t.Fatal(err)
	}
	services.SetAppUpgradeService(service)
	t.Cleanup(func() { services.SetAppUpgradeService(nil) })
	handler := &Handlers{cfg: &config.Config{DataDir: t.TempDir(), Version: "v9.9.9", LazySoftReleaseKeyB64: publicB64},
		clusterService: services.NewClusterService(db.DB, "")}
	router := gin.New()
	router.POST("/cluster/nodes/:id/app-upgrade/check", handler.CheckClusterNodeUpgrade)

	published := capturePublishedEvents(t, func() {
		recorder := postUpgradeJSON(router, "/cluster/nodes/21/app-upgrade/check", `{}`)
		if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"version":"v2.5.0"`) {
			t.Fatalf("check: status=%d body=%s", recorder.Code, recorder.Body.String())
		}
	})
	if published != 1 {
		t.Fatalf("替从节点检查到可升级版本应发 1 条事件, got %d", published)
	}
}

// Given 从节点还没上报过版本。
// When 主节点替它检查升级。
// Then 明确拒绝（从节点尚未上报版本），不拿主节点自己的版本去比。
func TestClusterNodeUpgrade_checkRefusesWhenTheSlaveVersionIsUnknown(t *testing.T) {
	withIsolatedGlobal(t)
	setupClusterServiceControlDB(t)
	const clusterToken = "lb_cluster_ctl-node-unknown"
	seedControlNode(t, clusterToken, nil)
	public, _, _ := ed25519.GenerateKey(rand.Reader)
	service, err := appupgrade.NewService(appupgrade.Config{DataDir: t.TempDir(), CurrentVersion: "v9.9.9", ContainerName: "lazy-balancer",
		PublicKeyB64: base64.StdEncoding.EncodeToString(public), CatalogURL: "http://127.0.0.1:9/versions.json"})
	if err != nil {
		t.Fatal(err)
	}
	services.SetAppUpgradeService(service)
	t.Cleanup(func() { services.SetAppUpgradeService(nil) })
	handler := &Handlers{cfg: &config.Config{DataDir: t.TempDir(), Version: "v9.9.9"}, clusterService: services.NewClusterService(db.DB, "")}
	router := gin.New()
	router.POST("/cluster/nodes/:id/app-upgrade/check", handler.CheckClusterNodeUpgrade)

	recorder := postUpgradeJSON(router, "/cluster/nodes/21/app-upgrade/check", `{}`)
	if recorder.Code != http.StatusConflict || !strings.Contains(recorder.Body.String(), "cluster.nodeVersionUnknown") {
		t.Fatalf("unknown slave version: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
}

// 读取节点事实失败（节点不存在 / 版本未知 / 读取失败）时主节点审计同样留痕：
// 端点自述「所有失败路径留主节点审计（与通用服务控制端点同口径）」，这三条
// 路径此前直接返回、零审计。
func TestUpgradeClusterNode_factsFailureLeavesMasterAudit(t *testing.T) {
	withIsolatedGlobal(t)
	setupClusterServiceControlDB(t)
	const clusterToken = "lb_cluster_ctl-facts-audit"
	seedControlNode(t, clusterToken, nil)
	handler := &Handlers{cfg: &config.Config{DataDir: t.TempDir(), Version: "v9.9.9"}, clusterService: services.NewClusterService(db.DB, "")}
	router := gin.New()
	router.POST("/cluster/nodes/:id/app-upgrade", handler.UpgradeClusterNode)

	tests := []struct {
		name       string
		prepare    func(t *testing.T)
		path       string
		wantStatus int
	}{
		{name: "missing node", path: "/cluster/nodes/999/app-upgrade", wantStatus: http.StatusNotFound},
		{name: "version unknown", path: "/cluster/nodes/21/app-upgrade", wantStatus: http.StatusConflict},
		{name: "read failure", prepare: func(t *testing.T) {
			if _, err := db.DB.Exec(`DROP TABLE nodes`); err != nil {
				t.Fatal(err)
			}
		}, path: "/cluster/nodes/21/app-upgrade", wantStatus: http.StatusInternalServerError},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.prepare != nil {
				test.prepare(t)
			}
			before := countNodeServiceAuditForTest(t)
			recorder := postUpgradeJSON(router, test.path, `{"channel":"stable","version":"v2.5.0"}`)
			if recorder.Code != test.wantStatus {
				t.Fatalf("%s: status=%d body=%s, want %d", test.name, recorder.Code, recorder.Body.String(), test.wantStatus)
			}
			if got := countNodeServiceAuditForTest(t); got != before+1 {
				t.Fatalf("%s: 读取节点事实失败必须留恰好一条主节点审计: before=%d after=%d", test.name, before, got)
			}
		})
	}
}

func countNodeServiceAuditForTest(t *testing.T) int {
	t.Helper()
	var n int
	if err := db.AuditDB.QueryRow(`SELECT COUNT(*) FROM audit_log WHERE action='服务控制' AND resource='节点服务'`).Scan(&n); err != nil {
		t.Fatalf("count audit: %v", err)
	}
	return n
}
