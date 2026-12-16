package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/services"
)

type taskAdmissionEntitlementProvider struct {
	entitlement.Provider
}

func (p *taskAdmissionEntitlementProvider) Status() entitlement.Status {
	return entitlement.Status{Edition: "pro", Active: true, Features: entitlement.AllFeatures}
}

func (p *taskAdmissionEntitlementProvider) FeatureEnabled(string) bool { return true }

func decodeTaskAdmissionResponse(t *testing.T, response *httptest.ResponseRecorder) (messageKey string) {
	t.Helper()
	var body struct {
		MessageKey string `json:"message_key"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatalf("解析响应 %s: %v", response.Body.String(), err)
	}
	return body.MessageKey
}

// 通用任务监控的 Run 与调度 Start 都必须先过同一授权准入门，不能靠
// loop_on 的自动对账间接保护云端任务。
func TestTaskWriteHandlers_rejectUnentitledProTasks(t *testing.T) {
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	router, _ := taskMonitorRouter()
	ids := []string{
		services.CommercialIPFeedTaskID,
		services.RulePackUpdateTaskID,
		services.RuleStatsReportTaskID,
		services.LicenseExpiryCheckTaskID,
		services.ReleaseCheckTaskID,
	}
	for _, id := range ids {
		t.Run("trigger "+id, func(t *testing.T) {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/system/tasks/"+id+"/trigger", nil))
			if response.Code != http.StatusConflict || decodeTaskAdmissionResponse(t, response) != "license.taskUnavailable" {
				t.Fatalf("未获权手动触发 status=%d body=%s, want 409 license.taskUnavailable", response.Code, response.Body.String())
			}
			var runs int
			if err := db.DB.QueryRow(`SELECT COUNT(*) FROM task_runs WHERE task_id=? AND trigger='manual'`, id).Scan(&runs); err != nil {
				t.Fatal(err)
			}
			if runs != 0 {
				t.Fatalf("同步 admission 拒绝不应先落 running 行，实际 %d 行", runs)
			}
		})
		t.Run("start "+id, func(t *testing.T) {
			te := services.TaskEngine()
			te.StopLoop(id)
			response := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodPost, "/system/tasks/"+id+"/toggle", strings.NewReader(`{"enabled":true}`))
			router.ServeHTTP(response, request)
			if response.Code != http.StatusConflict || decodeTaskAdmissionResponse(t, response) != "license.taskUnavailable" {
				t.Fatalf("未获权恢复调度 status=%d body=%s, want 409 license.taskUnavailable", response.Code, response.Body.String())
			}
			if meta, _ := te.Lookup(id); meta.LoopOn {
				t.Fatal("未获权 Start 不得开启调度")
			}
			if enabled, found := taskLoopPrefRow(t, id); found && enabled != 0 {
				t.Fatalf("未获权 Start 不得落 enabled=1 偏好: enabled=%d found=%v", enabled, found)
			}
		})
	}
}

// 获权用户的显式 Start 仍必须可用，并保留既有偏好持久化语义。
func TestToggleSystemTask_entitledUserStartStillWorks(t *testing.T) {
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	provider := &taskAdmissionEntitlementProvider{Provider: entitlement.Current()}
	entitlement.SetProvider(provider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	router, _ := taskMonitorRouter()
	te := services.TaskEngine()
	te.StopLoop(services.ReleaseCheckTaskID)

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/system/tasks/"+services.ReleaseCheckTaskID+"/toggle", strings.NewReader(`{"enabled":true}`))
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("获权 Start status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	if meta, _ := te.Lookup(services.ReleaseCheckTaskID); !meta.LoopOn {
		t.Fatal("获权用户显式 Start 必须开启调度")
	}
	if enabled, found := taskLoopPrefRow(t, services.ReleaseCheckTaskID); !found || enabled != 1 {
		t.Fatalf("获权 Start 应保存 enabled=1: enabled=%d found=%v", enabled, found)
	}
}
