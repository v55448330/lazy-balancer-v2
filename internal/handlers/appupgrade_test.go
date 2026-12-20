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
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/services/appupgrade"
	"lazy-balancer-v2/internal/taskengine"
)

func setupAppUpgradeHandlerTest(t *testing.T) (*Handlers, ed25519.PrivateKey, *taskengine.Engine) {
	t.Helper()
	h := newBackupTestHandlers(t)
	// 在线升级从云端取签名清单，是持有云端通道的在线节点才有的能力；这些用例验证的是
	// 签名清单的校验与绑定，所以节点前提取「有授权的在线节点」，不涉及未授权节点能否升级。
	useProEntitlementForRulePacks(t)
	h.cfg.DataDir = t.TempDir()
	h.cfg.Version = "v2.4.6"
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))
	h.cfg.LazySoftPublicKeyB64 = public
	service, err := appupgrade.NewService(appupgrade.Config{DataDir: h.cfg.DataDir, CurrentVersion: h.cfg.Version, Channel: "stable", ContainerName: "lazy-balancer", PublicKeyB64: public})
	if err != nil {
		t.Fatal(err)
	}
	services.SetAppUpgradeService(service)
	t.Cleanup(func() { services.SetAppUpgradeService(nil) })
	engine := taskengine.NewEngine(taskengine.Options{})
	if err := engine.Register(taskengine.Descriptor{ID: services.AppUpgradeTaskID, Family: "system", Name: "应用版本升级", Kind: taskengine.KindOneshot, RunsOn: taskengine.RoleMasterOnly, Run: services.RunAppUpgradeTask}); err != nil {
		t.Fatal(err)
	}
	engine.SetRole(true)
	previousEngine := services.TaskEngine()
	services.SetTaskEngineForTest(engine)
	t.Cleanup(func() { services.SetTaskEngineForTest(previousEngine); engine.Stop() })
	return h, private, engine
}

func serveAppUpgradeCloud(t *testing.T, h *Handlers, private ed25519.PrivateKey, version string) {
	t.Helper()
	manifest := appupgrade.Manifest{Channel: "stable", Version: version, Tag: version, ImageRef: "registry.example.test/lazysoft/lazy-balancer:" + version, ImageDigest: "sha256:" + strings.Repeat("a", 64)}
	digest := lazysoftsig.ReleaseDigest(manifest.Channel, manifest.Version, manifest.Tag, manifest.ImageRef, manifest.ImageDigest)
	manifest.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"release": manifest})
	}))
	services.ConfigureLazySoftCloud(cloud.URL, h.cfg.LazySoftPublicKeyB64)
	t.Cleanup(func() { cloud.Close(); services.ConfigureLazySoftCloud("", "") })
}

func TestPreflightAppUpgrade_returnsSignedDigestPreview(t *testing.T) {
	// Given a reachable signed channel and no active job.
	h, private, _ := setupAppUpgradeHandlerTest(t)
	serveAppUpgradeCloud(t, h, private, "v2.5.0")
	router := gin.New()
	router.POST("/upgrade/preflight", h.PreflightAppUpgrade)

	// When preflighting without supplying an image or command.
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/upgrade/preflight", nil))

	// Then only the authenticated target and language-neutral checks are returned.
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var envelope models.APIResponse
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	body := response.Body.String()
	for _, wanted := range []string{"upgrade.checkSignedManifest", "sha256:", "v2.5.0", "upgrade.downtimeNotice"} {
		if !strings.Contains(body, wanted) {
			t.Fatalf("preflight missing %q: %s", wanted, body)
		}
	}
	if strings.Contains(body, "signature_b64") {
		t.Fatal("preflight does not need to expose the signature payload")
	}
}

func TestStartAppUpgrade_rejectsArbitraryImageSelection(t *testing.T) {
	h, private, _ := setupAppUpgradeHandlerTest(t)
	serveAppUpgradeCloud(t, h, private, "v2.5.0")
	router := gin.New()
	router.POST("/upgrade", func(c *gin.Context) { c.Set("username", "admin"); h.StartAppUpgrade(c) })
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
	h, private, engine := setupAppUpgradeHandlerTest(t)
	serveAppUpgradeCloud(t, h, private, "v2.5.0")
	router := gin.New()
	router.POST("/upgrade/preflight", h.PreflightAppUpgrade)
	router.POST("/upgrade", func(c *gin.Context) { c.Set("username", "admin"); h.StartAppUpgrade(c) })
	preflightResponse := httptest.NewRecorder()
	router.ServeHTTP(preflightResponse, httptest.NewRequest(http.MethodPost, "/upgrade/preflight", nil))
	var preflightEnvelope struct {
		Data appupgrade.Preflight `json:"data"`
	}
	if err := json.Unmarshal(preflightResponse.Body.Bytes(), &preflightEnvelope); err != nil {
		t.Fatal(err)
	}
	if preflightEnvelope.Data.PreflightToken == "" {
		t.Fatal("preflight must bind confirmation to the reviewed signed manifest")
	}

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/upgrade", strings.NewReader(`{"preflight_token":"`+preflightEnvelope.Data.PreflightToken+`"}`)))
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
