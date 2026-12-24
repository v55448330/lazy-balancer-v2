package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	router, _ := taskMonitorRouter()
	// 规则命中统计已并入 cloud-agent 子步骤（2026-12-23 任务聚合）：无独立调度面
	// 与手动触发，授权准入用例只剩托管内容更新任务。
	ids := []string{
		services.RulePackUpdateTaskID,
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

// 授权到期检查是免费的失权清理 housekeeping（已并入 expiry-check 合并轮）：
// Community 也可手动触发与恢复调度；触发执行后整轮以 success 落定（授权子步骤
// 静默跳过属轮内稳态，证书巡检等其余子步骤真实执行），Start 则真实开启并持久化
// 用户偏好。
func TestTaskWriteHandlers_allowExpiryCheckHousekeepingWithoutEntitlement(t *testing.T) {
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	router, _ := taskMonitorRouter()
	id := "expiry-check"

	// Trigger：准入放行并返回 200 running；合并轮真实执行后落 manual 终态行。
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/system/tasks/"+id+"/trigger", nil))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"running"`) {
		t.Fatalf("housekeeping Trigger status=%d body=%s, want 200 running", response.Code, response.Body.String())
	}
	deadline := time.Now().Add(3 * time.Second)
	var trigger, status string
	for {
		err := db.DB.QueryRow(`SELECT COALESCE(trigger,''),COALESCE(status,'') FROM task_runs WHERE task_id=? ORDER BY id DESC LIMIT 1`, id).Scan(&trigger, &status)
		if err == nil && trigger == "manual" && status != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("housekeeping 未落定 manual 终态: trigger=%q status=%q err=%v", trigger, status, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status != "success" {
		t.Fatalf("社区节点到期检查轮 status=%q, want success（授权子步骤跳过属稳态，其余子步骤真实执行）", status)
	}

	// Start：从停止态恢复必须返回 200、loop_on=true，并落 enabled=1 偏好。
	te := services.TaskEngine()
	te.StopLoop(id)
	response = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/system/tasks/"+id+"/toggle", strings.NewReader(`{"enabled":true}`))
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("housekeeping Start status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	if meta, _ := te.Lookup(id); !meta.LoopOn {
		t.Fatal("housekeeping Start 必须真实开启调度")
	}
	if enabled, found := taskLoopPrefRow(t, id); !found || enabled != 1 {
		t.Fatalf("housekeeping Start 必须落 enabled=1 偏好: enabled=%d found=%v", enabled, found)
	}

	// Stop：强制安全任务返回稳定冲突键，运行态与既有 enabled=1 偏好均不变。
	response = httptest.NewRecorder()
	request = httptest.NewRequest(http.MethodPost, "/system/tasks/"+id+"/toggle", strings.NewReader(`{"enabled":false}`))
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || decodeTaskAdmissionResponse(t, response) != "system.taskMandatorySafety" {
		t.Fatalf("强制安全任务 Stop status=%d body=%s, want 409 system.taskMandatorySafety", response.Code, response.Body.String())
	}
	if meta, _ := te.Lookup(id); !meta.LoopOn {
		t.Fatal("被拒绝的 Stop 不得停止强制安全任务")
	}
	if enabled, found := taskLoopPrefRow(t, id); !found || enabled != 1 {
		t.Fatalf("被拒绝的 Stop 不得改写偏好: enabled=%d found=%v", enabled, found)
	}
}

// 获权用户的显式 Start 仍必须可用，并保留既有偏好持久化语义。
func TestToggleSystemTask_entitledUserStartStillWorks(t *testing.T) {
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	provider := &taskAdmissionEntitlementProvider{Provider: entitlement.Current()}
	entitlement.SetProvider(provider)
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	router, _ := taskMonitorRouter()
	te := services.TaskEngine()
	// 规则命中统计已并入 cloud-agent 子步骤（2026-12-23 任务聚合）：获权显式
	// Start 用例改用 rule-pack-update（同为授权驱动的默认关闭任务）。
	te.StopLoop(services.RulePackUpdateTaskID)

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/system/tasks/"+services.RulePackUpdateTaskID+"/toggle", strings.NewReader(`{"enabled":true}`))
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("获权 Start status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	if meta, _ := te.Lookup(services.RulePackUpdateTaskID); !meta.LoopOn {
		t.Fatal("获权用户显式 Start 必须开启调度")
	}
	if enabled, found := taskLoopPrefRow(t, services.RulePackUpdateTaskID); !found || enabled != 1 {
		t.Fatalf("获权 Start 应保存 enabled=1: enabled=%d found=%v", enabled, found)
	}
}
