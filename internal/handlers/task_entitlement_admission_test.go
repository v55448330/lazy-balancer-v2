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
func TestTaskWriteHandlers_mandatorySafetyTaskCannotBeStopped(t *testing.T) {
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	router, _ := taskMonitorRouter()
	// 强制安全任务 = 运行态巡检（授权到期检查与失权收敛是它的小时级子步骤）。
	// 社区节点（无授权）同样默认运行：失权收敛必须越过授权门执行。
	id := services.RuntimeConfigRefreshTaskID
	if meta, ok := services.TaskEngine().Lookup(id); !ok || !meta.LoopOn {
		t.Fatalf("强制安全任务 %s 必须默认运行: %+v", id, meta)
	}

	// Stop：返回稳定冲突键，运行态不变，也不落停止偏好。
	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/system/tasks/"+id+"/toggle", strings.NewReader(`{"enabled":false}`))
	router.ServeHTTP(response, request)
	if response.Code != http.StatusConflict || decodeTaskAdmissionResponse(t, response) != "system.taskMandatorySafety" {
		t.Fatalf("强制安全任务 Stop status=%d body=%s, want 409 system.taskMandatorySafety", response.Code, response.Body.String())
	}
	if meta, _ := services.TaskEngine().Lookup(id); !meta.LoopOn {
		t.Fatal("被拒绝的 Stop 不得停止强制安全任务")
	}
	if enabled, found := taskLoopPrefRow(t, id); found && enabled != 1 {
		t.Fatalf("被拒绝的 Stop 不得落停止偏好: enabled=%d found=%v", enabled, found)
	}

	// 任务视图里该行带 mandatory_safety，且只有它一行带。
	list := httptest.NewRecorder()
	router.ServeHTTP(list, httptest.NewRequest(http.MethodGet, "/system/tasks", nil))
	if list.Code != http.StatusOK {
		t.Fatalf("GET /system/tasks status=%d body=%s", list.Code, list.Body.String())
	}
	if n := strings.Count(list.Body.String(), `"mandatory_safety":true`); n != 1 {
		t.Fatalf("mandatory_safety=true 的行数=%d, want 1（仅运行态巡检）", n)
	}
}

// 强制安全任务的「停止」路不止调度开关一条：control 的 stop / restart 同样会
// StopLoop（restart 内部先停），且会把停止落进节点本地偏好——重启后仍是停的。
// 实测记录：toggle 守住了，control 没守，隔离实例上一发 control stop 就把运行态巡检
// 停成了 idle。三条路必须同一把锁：stop / restart → 409 同键；start 放行（否则被
// 停掉的强制任务永远起不来）；普通任务三者不受影响。
func TestControlSystemTask_mandatorySafetyTaskCannotBeStopped(t *testing.T) {
	newBackupTestHandlers(t)
	initTaskEngineForTest(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })
	router, _ := taskMonitorRouter()
	id := services.RuntimeConfigRefreshTaskID
	if meta, ok := services.TaskEngine().Lookup(id); !ok || !meta.LoopOn {
		t.Fatalf("强制安全任务 %s 必须默认运行: %+v", id, meta)
	}

	control := func(taskID, action string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/system/tasks/"+taskID+"/control", strings.NewReader(`{"action":"`+action+`"}`)))
		return response
	}

	for _, action := range []string{"stop", "restart"} {
		response := control(id, action)
		if response.Code != http.StatusConflict || decodeTaskAdmissionResponse(t, response) != "system.taskMandatorySafety" {
			t.Fatalf("强制安全任务 control %s status=%d body=%s, want 409 system.taskMandatorySafety", action, response.Code, response.Body.String())
		}
		if meta, _ := services.TaskEngine().Lookup(id); !meta.LoopOn {
			t.Fatalf("被拒绝的 control %s 不得停止强制安全任务", action)
		}
		if enabled, found := taskLoopPrefRow(t, id); found && enabled != 1 {
			t.Fatalf("被拒绝的 control %s 不得落停止偏好: enabled=%d found=%v", action, enabled, found)
		}
	}

	// start 放行：强制任务被意外停掉后，这是唯一能把它拉回来的入口。
	if response := control(id, "start"); response.Code != http.StatusOK {
		t.Fatalf("强制安全任务 control start status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	if meta, _ := services.TaskEngine().Lookup(id); !meta.LoopOn {
		t.Fatal("control start 后强制安全任务必须运行")
	}

	// 普通常驻任务不受影响：stop 仍可用（随后恢复）。
	plain := "cert-issuance"
	if meta, ok := services.TaskEngine().Lookup(plain); !ok || !meta.Controllable {
		t.Fatalf("对照任务 %s 必须存在且可控: %+v", plain, meta)
	}
	if response := control(plain, "stop"); response.Code != http.StatusOK {
		t.Fatalf("普通任务 control stop status=%d body=%s, want 200", response.Code, response.Body.String())
	}
	if meta, _ := services.TaskEngine().Lookup(plain); meta.LoopOn {
		t.Fatal("普通任务 control stop 后必须已停止")
	}
	if response := control(plain, "start"); response.Code != http.StatusOK {
		t.Fatalf("普通任务 control start status=%d body=%s, want 200", response.Code, response.Body.String())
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
