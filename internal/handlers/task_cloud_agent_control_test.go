package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/services"

	"github.com/gin-gonic/gin"
)

func TestControlSystemTask_cloudAgentStartRestartRequireEligibility(t *testing.T) {
	initTaskEngineForTest(t)
	gin.SetMode(gin.TestMode)
	h := &Handlers{}
	router := gin.New()
	router.POST("/system/tasks/:id/control", h.ControlSystemTask)

	// Given a community build with no cloud-agent eligibility.
	for _, action := range []string{"start", "restart"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/system/tasks/cloud-agent/control", strings.NewReader(`{"action":"`+action+`"}`)))
		if response.Code != http.StatusConflict {
			t.Errorf("%s status=%d body=%s, want 409", action, response.Code, response.Body.String())
		}
		if meta, _ := services.TaskEngine().Lookup("cloud-agent"); meta.LoopOn {
			t.Errorf("%s left cloud-agent loop_on=true", action)
		}
	}
	if _, found := taskLoopPrefRow(t, "cloud-agent"); found {
		t.Fatal("unauthorized control must not persist an enabled preference")
	}
}

func TestToggleSystemTask_cloudAgentStartRechecksEligibility(t *testing.T) {
	withIsolatedGlobal(t)
	initTaskEngineForTest(t)
	useProEntitlementForRulePacks(t)
	services.SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { services.SetCloudAgentRun(nil) })
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if err := services.RecordTaskLoopPref("cloud-agent", false); err != nil {
		t.Fatal(err)
	}
	router, _ := taskMonitorRouter()
	previous := beforeSystemTaskStart
	beforeSystemTaskStart = func() {
		// Simulate opt-out landing after the handler's initial admission check.
		if err := services.WithdrawCloudOptIn(); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeSystemTaskStart = previous })

	// When opt-out wins the interleaving, the stale manual start must not reopen the daemon.
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/system/tasks/cloud-agent/toggle", strings.NewReader(`{"enabled":true}`)))
	if response.Code != http.StatusConflict {
		t.Fatalf("toggle status=%d body=%s, want 409", response.Code, response.Body.String())
	}
	if meta, _ := services.TaskEngine().Lookup("cloud-agent"); meta.LoopOn {
		t.Fatal("stale manual start reopened cloud-agent after opt-out")
	}
	if enabled, found := taskLoopPrefRow(t, "cloud-agent"); !found || enabled != 0 {
		t.Fatalf("rejected toggle must restore the prior enabled=0 preference: enabled=%v found=%v", enabled, found)
	}
}

func TestControlSystemTask_cloudAgentRejectedStartRestoresAbsentPreference(t *testing.T) {
	withIsolatedGlobal(t)
	initTaskEngineForTest(t)
	useProEntitlementForRulePacks(t)
	services.SetCloudAgentRun(func(ctx context.Context) error { <-ctx.Done(); return nil })
	t.Cleanup(func() { services.SetCloudAgentRun(nil) })
	if err := services.ConsentCloudOptIn(services.CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	gin.SetMode(gin.TestMode)
	h := &Handlers{}
	router := gin.New()
	router.POST("/system/tasks/:id/control", h.ControlSystemTask)
	previous := beforeSystemTaskStart
	beforeSystemTaskStart = func() {
		if err := services.WithdrawCloudOptIn(); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { beforeSystemTaskStart = previous })

	// Given no prior preference row. A rejected start must remove the row written by the attempt.
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/system/tasks/cloud-agent/control", strings.NewReader(`{"action":"start"}`)))
	if response.Code != http.StatusConflict {
		t.Fatalf("control status=%d body=%s, want 409", response.Code, response.Body.String())
	}
	if _, found := taskLoopPrefRow(t, "cloud-agent"); found {
		t.Fatal("rejected control left an enabled preference behind instead of restoring absence")
	}
}

func TestToggleSystemTask_serializesPreferenceLifecycle(t *testing.T) {
	withIsolatedGlobal(t)
	initTaskEngineForTest(t)
	router, _ := taskMonitorRouter()
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	previous := beforeSystemTaskStart
	beforeSystemTaskStart = func() {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
	}
	t.Cleanup(func() { beforeSystemTaskStart = previous })

	serve := func(body string) <-chan *httptest.ResponseRecorder {
		out := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/system/tasks/maintenance-retention/toggle", strings.NewReader(body)))
			out <- response
		}()
		return out
	}
	first := serve(`{"enabled":true}`)
	<-entered
	second := serve(`{"enabled":false}`)
	select {
	case <-second:
		t.Fatal("second control completed while the first preference lifecycle was still in flight")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	for _, response := range []<-chan *httptest.ResponseRecorder{first, second} {
		if got := <-response; got.Code != http.StatusOK {
			t.Fatalf("serialized control status=%d body=%s", got.Code, got.Body.String())
		}
	}
	if enabled, found := taskLoopPrefRow(t, "maintenance-retention"); !found || enabled != 0 {
		t.Fatalf("later stop preference was overwritten: enabled=%d found=%v", enabled, found)
	}
}

func TestToggleSystemTask_startLoopIfFailureUsesEngineStoppedResponse(t *testing.T) {
	withIsolatedGlobal(t)
	initTaskEngineForTest(t)
	if err := services.RecordTaskLoopPref("maintenance-retention", false); err != nil {
		t.Fatal(err)
	}
	router, _ := taskMonitorRouter()
	previous := beforeSystemTaskStart
	beforeSystemTaskStart = func() {
		services.TaskEngine().StopWithTimeout(time.Millisecond)
	}
	t.Cleanup(func() { beforeSystemTaskStart = previous })

	// When engine shutdown wins the interleaving, the response is 503, not an entitlement error.
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/system/tasks/maintenance-retention/toggle", strings.NewReader(`{"enabled":true}`)))
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("toggle status=%d body=%s, want 503", response.Code, response.Body.String())
	}
	if enabled, found := taskLoopPrefRow(t, "maintenance-retention"); !found || enabled != 0 {
		t.Fatalf("engine-stopped start must restore enabled=0: enabled=%v found=%v", enabled, found)
	}
}
