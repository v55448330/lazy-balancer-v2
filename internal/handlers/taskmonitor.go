package handlers

// 任务监控 handlers（v2.3.4）：GET /system/tasks 全员可见（从节点只读视图）；
// trigger/toggle/cancel 为管理员操作（adminOnly+readOnlyGuard 路由组）。
// 操作映射到各任务族既有入口（manager StartUpdate/SetAutoUpdate/CancelRunning），
// 本层零新状态。

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/taskengine"
)

// msgInvalidJobID 畸形 cert-job ID 的 400 词条键（zh/en 见 catalog_manual.go）。
const msgInvalidJobID = "system.taskIdInvalid"

// ListSystemTasks 聚合全部任务族状态（全员可见）。
func (h *Handlers) ListSystemTasks(c *gin.Context) {
	tasks, certJobsTruncated := services.CollectSystemTasks()
	if tasks == nil {
		tasks = []services.TaskInfo{}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"tasks": tasks, "cert_jobs_truncated": certJobsTruncated}})
}

// requireMasterNode 主节点门（写操作镜像 StartCRSUpdate 口径）。
// 角色查询失败（DB 故障/迁移窗口）≠ 从节点——查询失败响亮 500，
// 403「仅允许在主节点执行」会把排障方向指向集群角色（与 requireMaster 及
// requireAutoBackupMaster 的 ② 先例同形）。
func requireMasterNode(c *gin.Context) bool {
	database := db.DB
	if database == nil {
		c.JSON(http.StatusInternalServerError, clusterErrorKeyedResponse(http.StatusInternalServerError, "cluster.roleQueryFailed", nil))
		return false
	}
	// 角色读脱离客户端生命周期（与 GetSystemInfo 同口径）：请求 ctx 已取消
	// 时 RoleOf 会把「客户端断开」误报成角色查询失败——响亮 500 + 每条请求
	// 一条 error 日志把排障指向集群角色，实际只是前端超时/关页。
	roleCtx, cancel := context.WithTimeout(context.WithoutCancel(c.Request.Context()), 2*time.Second)
	isMaster, err := services.RoleOf(roleCtx, database)
	cancel()
	return requireMasterResult(c, isMaster, err, masterGateOptions{
		queryFailure:    "节点角色查询失败",
		queryFailureKey: "cluster.roleQueryFailed",
		forbidden:       "该操作仅允许在主节点执行",
		forbiddenKey:    "cluster.masterOnlyOperation",
	})
}

// triggerAuditContext 预取异步触发审计上下文（gin.Context 在 handler 返回后
// 池化复用——goroutine 只能消费快照）。api_key 详情与审计 IP 的取法与
// recordAudit 同口径（中间件 audit_ip 优先）。
func triggerAuditContext(c *gin.Context, family, name string) services.TriggerAuditContext {
	var detail services.AuditDetail
	if c.GetString("auth_type") == "api_key" {
		detail = services.AppendAuditDetail(services.AuditTextDetail("audit.taskManualTrigger", name), services.AuditTextPart("audit.authMethodApiKey"), services.AuditTextPart("audit.apiKeyPart", c.GetInt("api_key_id"), c.GetString("api_key_name")))
	}
	ip := c.GetString("audit_ip")
	if ip == "" {
		ip = c.ClientIP()
	}
	return services.TriggerAuditContext{
		Operator: auditOperator(c),
		IP:       ip,
		Family:   family,
		Name:     name,
		Detail:   detail,
	}
}

// respondTaskTriggerAdmissionError 统一同步 admission 的 HTTP 映射。
// 审计由触发服务/调用方按既有单记口径处理，本 helper 只写响应。
func respondTaskTriggerAdmissionError(c *gin.Context, err error) {
	if errors.Is(err, services.ErrLazySoftContentFrozen) {
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.contentUpdateExpired"))
		return
	}
	if errors.Is(err, services.ErrCloudServicesDisabled) {
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.cloudServicesOff"))
		return
	}
	if errors.Is(err, services.ErrTaskNotEntitled) {
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "license.taskUnavailable"))
		return
	}
	if errors.Is(err, taskengine.ErrNotMaster) {
		c.JSON(http.StatusForbidden, apimsg.Envelope(403, "system.taskTriggerRejected", apimsg.ErrMsg(err)))
		return
	}
	if errors.Is(err, taskengine.ErrAlreadyRunning) || errors.Is(err, taskengine.ErrSchedulingPaused) {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "system.taskTriggerRejected", apimsg.ErrMsg(err)))
		return
	}
	// 引擎已停止（IsStopped 预检之后才停止的关停竞态窗）：与 toggle/cancel/
	// control 的 503「任务引擎已停止」同口径——同一事实不得在 trigger 面漂移
	// 成 409（admission 拒绝不是任务状态冲突）。
	if errors.Is(err, taskengine.ErrEngineStopped) {
		respondTaskEngineStopped(c)
		return
	}
	c.JSON(http.StatusServiceUnavailable, apimsg.Envelope(503, "system.taskTriggerFailed", apimsg.ErrMsg(err)))
}

// respondTaskEngineUnavailable 任务引擎未装配的统一响应。引擎缺失属「服务
// 暂不可用」而非内部错误——与触发/启停/取消路径的 503 同口径，
// 全仓单一出口（库更新触发端点此前 500，与任务监控 503
// 形成家族状态码漂移）。
func respondTaskEngineUnavailable(c *gin.Context) {
	c.JSON(http.StatusServiceUnavailable, apimsg.Envelope(503, "system.taskEngineNotInitialized"))
}

// respondTaskEngineStopped 引擎已停止（关停窗口/测试装配/嵌入形态）时的统一
// 响应：调度写端点在已停引擎上调用 StartLoop/StopLoop 均为 no-op，回 200 与
// 「已恢复/已停止」文案是假信号（只有偏好落库、下次启动才生效）。
func respondTaskEngineStopped(c *gin.Context) {
	c.JSON(http.StatusServiceUnavailable, apimsg.Envelope(503, "system.taskEngineStopped"))
}

// TriggerSystemTask 手动触发（admin；仅排程/队列类任务族）。
func (h *Handlers) TriggerSystemTask(c *gin.Context) {
	// 导入窗口 409（与 toggle/cancel/control 同门）：导入/还原期间协调器做
	// PauseScheduling 的系统性排空，窗口内放行到引擎只会被 admission 拒绝并
	// 产出误导性的「触发失败」审计——显式拒绝让客户端拿到文档登记的
	// import_in_progress 码（cert-job 分支经重试核心内部同门，此处先行拦截）。
	if configImportBusy() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "system.taskTriggerBlockedByImport"))
		return
	}
	id := c.Param("id")
	if !requireMasterNode(c) {
		return
	}
	// cert-job 行触发分支（2026-10-11 约定）：证书队列行视为触发任务——
	// 可自动调度（签发守护消费）即可手动调度（证书可重签发）。复用重试核心
	//（在途 409/退役 409/冷却 429/规则禁用 409 同一门），审计「重试」归人。
	if strings.HasPrefix(id, "cert-job:") {
		jobID, ok := parseCertJobTaskID(id)
		if !ok || jobID > int64(^uint(0)>>1) {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, msgInvalidJobID))
			return
		}
		h.retryCertJobByID(c, int(jobID))
		return
	}
	// 终态：触发全经任务引擎（CanTrigger 语义族——单飞/主节点门/历史统一）
	if te := services.TaskEngine(); te != nil {
		// 已停止引擎：admission 恒 ErrEngineStopped，此前并入 409 Conflict，与
		// toggle/cancel/control 的 503「任务引擎已停止」成为同一事实的两种状态码
		// （违文档 §4.3 写端点状态码统一），且会补记一条误导性「触发失败」审计。
		if te.IsStopped() {
			respondTaskEngineStopped(c)
			return
		}
		if m, ok := te.Lookup(id); ok { // 单任务元数据（免全量 DescribeAll）
			if !m.CanTrigger {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "system.taskTriggerNotSupported"))
				return
			}
			if err := services.CheckTaskEntitlement(id); err != nil {
				respondTaskTriggerAdmissionError(c, err)
				return
			}
			// v2.0：单飞由引擎 CAS 强制；在跑任务同步 409
			// （曾异步吞错恒 200+apidocs 409 不可达——双击假成功）
			if te.IsTaskInFlight(id) {
				c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.taskRunningRetryLater"))
				return
			}
			// 触发与审计统一走 services.TriggerTaskAsync（单源）——
			// 「触发」审计只在 Trigger 成功后记录（非自记族），并发双击败者
			// 拿 ErrAlreadyRunning 静默、skipped 终态静默、真失败记补偿审计。
			// gin.Context 在 handler 返回后池化复用：审计上下文必须在此预取。
			// 同步预占位：暂停/停止/角色拒绝必须在写响应前返回 409/503，
			// 不能先 200 再在 goroutine 里吞错。
			actx := triggerAuditContext(c, "任务监控", m.Name)
			if err := services.TriggerTaskAsync(te, id, actx); err != nil {
				respondTaskTriggerAdmissionError(c, err)
				return
			}
			notify.Publish(notify.Event{Type: notify.EvtTaskManualAction, Fields: map[string]string{"1": c.GetString("username"), "2": m.Name, "3": "手动触发"}})
			c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"status": "running", "trigger": "manual"}})
			return
		}
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "system.taskNotFound"))
		return
	}
	// 无引擎时统一 503（回退 switch 删除）。
	respondTaskEngineUnavailable(c)
}

// taskControlMu 串行化用户任务控制的偏好快照、写入、启动与失败回滚。
// 管理操作频率低，短临界区可避免失败请求用过期快照覆盖另一请求的新偏好。
var taskControlMu sync.Mutex

// beforeSystemTaskStart 是启动竞态测试缝（生产 no-op），落在实际启动调用之前。
var beforeSystemTaskStart = func() {}

func rejectSystemTaskStart(c *gin.Context, te *taskengine.Engine, id string, previousEnabled, previousFound bool) {
	if err := services.RestoreTaskLoopPref(id, previousEnabled, previousFound); err != nil {
		services.Logf("error", "任务调度偏好回滚失败: %v", err)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.taskPreferenceRollbackFailed"))
		return
	}
	if te.IsStopped() {
		respondTaskEngineStopped(c)
		return
	}
	// StartLoopIf 只因准入回调返回 false 而失败：把真实准入原因交给统一映射
	// （授权不含该能力 / 云服务已关闭 / 内容冻结各有稳定键）。
	if admissionErr := services.CheckTaskEntitlement(id); admissionErr != nil {
		respondTaskTriggerAdmissionError(c, admissionErr)
		return
	}
	respondTaskTriggerAdmissionError(c, services.ErrTaskNotEntitled)
}

// ToggleSystemTask 调度开关（admin；body {"enabled": bool}）。
// v2.0：统一路由引擎循环开关（StartLoop/StopLoop）——Kind 决定语义：
// 定时/循环=停止/恢复调度；常驻=启停自管理循环；
// 触发=不可调度（前端显示禁用开关）。
func (h *Handlers) ToggleSystemTask(c *gin.Context) {
	if configImportBusy() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "system.taskScheduleToggleBlockedByImport"))
		return
	}
	id := c.Param("id")
	if !requireMasterNode(c) {
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	// 族性补守卫(taskmonitor 全文件 JSON 端点此前均无 body 上限)
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil || req.Enabled == nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "system.taskToggleEnabledRequired"))
		return
	}
	if te := services.TaskEngine(); te != nil {
		// 已停止引擎：StartLoop/StopLoop 恒 no-op，200「已恢复/已停止」与
		// 审计留痕都是假信号（只有偏好落库，下次启动才生效）——统一 503。
		if te.IsStopped() {
			respondTaskEngineStopped(c)
			return
		}
		if m, ok := te.Lookup(id); ok {
			taskControlMu.Lock()
			defer taskControlMu.Unlock()
			if m.Kind == taskengine.KindOneshot {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "system.taskNotSchedulableTriggerOnly"))
				return
			}
			if services.IsMandatorySafetyTask(id) && !*req.Enabled {
				c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "system.taskMandatorySafety"))
				return
			}
			// 业务驱动任务（自动更新/自动备份/自动封禁）只能由对应业务页开关
			// 修改；引擎只同步 loop_on，禁止在任务监控反写业务配置或另开第二入口。
			if services.IsBusinessDrivenTask(id) {
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "system.taskToggleControlledByFeaturePage"))
				return
			}
			if *req.Enabled {
				// 云代理的调度开关就是「连云端」这件事本身：准入与保持谓词都用完整准入
				// （授权 + 凭据 + 云服务开关），用户在并发窗口里关闭云服务时不得重新拉起。
				// 其余任务开调度只看授权——能不能连上云端由执行面的出站门拦。
				if err := services.CheckTaskAdmissionForScheduleToggle(id); err != nil {
					respondTaskTriggerAdmissionError(c, err)
					return
				}
			}
			previousEnabled, previousFound, preferenceErr := services.TaskLoopPreference(id)
			if preferenceErr != nil {
				services.Logf("error", "任务调度偏好读取失败: %v", preferenceErr)
				c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.taskPreferenceSaveFailed"))
				return
			}
			// 用户显式启停落节点本地偏好（重启后不得按默认清单复活）。
			// 先持久化再切换内存态：写失败时调度状态必须原样保留并响亮
			// 500——此前先切换再吞 WARN，响应仍 200 且偏好零行，重启后按
			// 默认清单复活与用户意图相反。
			if err := services.RecordTaskLoopPref(id, *req.Enabled); err != nil {
				c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.taskPreferenceSaveFailedStateUnchanged", apimsg.ErrMsg(err)))
				return
			}
			if *req.Enabled {
				beforeSystemTaskStart()
				if !te.StartLoopIf(id, func() bool { return services.CheckTaskAdmissionForScheduleToggle(id) == nil }) {
					rejectSystemTaskStart(c, te, id, previousEnabled, previousFound)
					return
				}
			} else {
				te.StopLoop(id)
			}
			if *req.Enabled {
				recordAudit(c, "恢复", "任务监控", services.AuditRawDetail(m.Name+" 调度") /* audit-detail raw */)
				notify.Publish(notify.Event{Type: notify.EvtTaskManualAction, Fields: map[string]string{"1": c.GetString("username"), "2": m.Name, "3": "恢复调度"}})
				c.JSON(http.StatusOK, apimsg.Envelope(0, "system.taskScheduleResumed", m.Name))
			} else {
				recordAudit(c, "停止", "任务监控", services.AuditRawDetail(m.Name+" 调度") /* audit-detail raw */)
				notify.Publish(notify.Event{Type: notify.EvtTaskManualAction, Fields: map[string]string{"1": c.GetString("username"), "2": m.Name, "3": "停止调度"}})
				c.JSON(http.StatusOK, apimsg.Envelope(0, "system.taskScheduleStopped", m.Name))
			}
			return
		}
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "system.taskNotFound"))
		return
	}
	// 无引擎时统一 503（回退 switch 删除）。
	respondTaskEngineUnavailable(c)
}

// CancelSystemTask 取消运行中任务（admin；仅 Cancelable 声明族）。
// 引擎路径经 te.Cancel（Cancelable+CancelHook 元数据路由），
// 不再硬编码三族清单；无引擎回退（测试环境）直调 manager。
func (h *Handlers) CancelSystemTask(c *gin.Context) {
	// 配置导入窗口 409（与 trigger/toggle/control 同门同序——先于主节点门）：
	// 导入/还原期间协调器执行 PauseScheduling+CancelInFlightRuns+WaitInFlightRuns
	// 的系统性排空；此时命中的 auto 轮若被用户取消，Cancel 走
	// consumeCancelledSlotLocked 消费已到期槽——与「导入排空不消费槽（恢复后
	// 补跑）」语义相反，回滚后该族自动更新会推迟到下一排程槽。
	if configImportBusy() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "system.taskCancelBlockedByImport"))
		return
	}
	id := c.Param("id")
	if !requireMasterNode(c) {
		return
	}
	// 取消与 Trigger/Toggle/Control 共用集群写门；引擎 RunsOn 另管执行角色。
	if te := services.TaskEngine(); te != nil {
		// 已停止引擎：Cancel 恒 false，409「任务未在运行」会把「引擎已停止」
		// 误报成任务状态问题——与 toggle/control 同口径统一 503。
		if te.IsStopped() {
			respondTaskEngineStopped(c)
			return
		}
		m, ok := te.Lookup(id)
		if !ok {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "system.taskNotFound"))
			return
		}
		// 不可取消的任务（描述符 Cancelable=false）：拒绝原因是「任务不支持
		// 取消」而非「任务未在运行」——后者与监控页同时显示的「运行中」自相
		// 矛盾，会让运维反复点取消并怀疑状态失真。零副作用：不记取消审计、
		// 不发事件。
		if !m.Cancelable {
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "system.taskCancelNotSupported"))
			return
		}
		if !te.Cancel(id) {
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "system.taskNotRunningOrNotCancelable"))
			return
		}
		// 文案中性化：可取消族含 crs/ip2region（检查→拉取→安装/重载），
		// 硬编码「下载阶段」会让审计台账与真实中断阶段不一致。
		recordAudit(c, "取消", "任务监控", services.AuditRawDetail("手动取消任务 "+id+"（当前阶段中断，已完成部分保留）") /* audit-detail raw */)
		notify.Publish(notify.Event{Type: notify.EvtTaskManualAction, Fields: map[string]string{"1": c.GetString("username"), "2": m.Name, "3": "取消运行"}})
		c.JSON(http.StatusOK, apimsg.Envelope(0, "system.taskCancelRequested"))
		return
	}
	// 无引擎时统一 503（回退 switch 删除）。
	respondTaskEngineUnavailable(c)
}

// ControlSystemTask 常驻循环启停（admin；body {"action":"start|stop|restart"}）。
// 现形态——Controllable = Kind==Daemon（引擎元数据驱动），Kind=daemon 恒可控；
// 可控族清单以 GET /system/tasks 下发的 controllable 字段为准，不在注释/文档
// 硬编码任务 ID。Periodic 族（autoban 等）启停走 toggle 端点，本端点
// 对其恒 400。v2.0 前「Continuous 族可控」注释已随四类型标准作废。
func (h *Handlers) ControlSystemTask(c *gin.Context) {
	if configImportBusy() {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "system.taskStartStopBlockedByImport"))
		return
	}
	id := c.Param("id")
	if !requireMasterNode(c) {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil || (req.Action != "start" && req.Action != "stop" && req.Action != "restart") {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "system.taskControlActionInvalid"))
		return
	}
	te := services.TaskEngine()
	if te == nil {
		respondTaskEngineUnavailable(c)
		return
	}
	// 已停止引擎：Start/Stop/Restart 全是 no-op——200「已启动/已重启」是假
	// 信号，统一 503（与 toggle 同口径）。
	if te.IsStopped() {
		respondTaskEngineStopped(c)
		return
	}
	m, ok := te.Lookup(id)
	if !ok {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "system.taskNotFound"))
		return
	}
	if !m.Controllable {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "system.taskStartStopNotSupported"))
		return
	}
	taskControlMu.Lock()
	defer taskControlMu.Unlock()
	// 强制安全任务不可停：stop 与 restart（内部先 StopLoop）同样会把它停下并落
	// 停止偏好——与调度开关（ToggleSystemTask）同一把锁、同一个键。start 放行：
	// 它是被意外停掉后唯一能拉回来的入口。判定必须在偏好落库之前，拒绝不得写脏偏好。
	if services.IsMandatorySafetyTask(id) && req.Action != "start" {
		c.JSON(http.StatusConflict, apimsg.Envelope(http.StatusConflict, "system.taskMandatorySafety"))
		return
	}
	if req.Action != "stop" {
		if err := services.CheckTaskEntitlement(id); err != nil {
			respondTaskTriggerAdmissionError(c, err)
			return
		}
	}
	previousEnabled, previousFound, preferenceErr := services.TaskLoopPreference(id)
	if preferenceErr != nil {
		services.Logf("error", "任务调度偏好读取失败: %v", preferenceErr)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.taskPreferenceSaveFailed"))
		return
	}
	// 用户显式启停落节点本地偏好；restart 的终态为运行。与 toggle 同口径：
	// 先持久化再动作——写失败即 500 且内存态不动（否则「已重启」是假信号，
	// 重启后偏好仍是旧值）。
	if err := services.RecordTaskLoopPref(id, req.Action != "stop"); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.taskPreferenceSaveFailedStateUnchanged", apimsg.ErrMsg(err)))
		return
	}
	switch req.Action {
	case "start":
		beforeSystemTaskStart()
		if !te.StartLoopIf(id, func() bool { return services.CheckTaskEntitlement(id) == nil }) {
			rejectSystemTaskStart(c, te, id, previousEnabled, previousFound)
			return
		}
	case "stop":
		te.StopLoop(id)
	case "restart":
		te.StopLoop(id)
		beforeSystemTaskStart()
		if !te.StartLoopIf(id, func() bool { return services.CheckTaskEntitlement(id) == nil }) {
			rejectSystemTaskStart(c, te, id, previousEnabled, previousFound)
			return
		}
	}
	switch req.Action {
	case "start":
		recordAudit(c, "启动", "任务监控", services.AuditRawDetail("常驻任务 "+id+" 启动") /* audit-detail raw */)
		notify.Publish(notify.Event{Type: notify.EvtTaskManualAction, Fields: map[string]string{"1": c.GetString("username"), "2": m.Name, "3": "启动"}})
		c.JSON(http.StatusOK, apimsg.Envelope(0, "system.taskStarted", id))
	case "stop":
		recordAudit(c, "停止", "任务监控", services.AuditRawDetail("常驻任务 "+id+" 停止") /* audit-detail raw */)
		notify.Publish(notify.Event{Type: notify.EvtTaskManualAction, Fields: map[string]string{"1": c.GetString("username"), "2": m.Name, "3": "停止"}})
		c.JSON(http.StatusOK, apimsg.Envelope(0, "system.taskStopped", id))
	default:
		recordAudit(c, "重启", "任务监控", services.AuditRawDetail("常驻任务 "+id+" 重启") /* audit-detail raw */)
		notify.Publish(notify.Event{Type: notify.EvtTaskManualAction, Fields: map[string]string{"1": c.GetString("username"), "2": m.Name, "3": "重启"}})
		c.JSON(http.StatusOK, apimsg.Envelope(0, "system.taskRestarted", id))
	}
}

// GetSystemTaskHistory 任务运行历史（task_runs，时间倒序）。
// cert-job:<id> 动态行与 logs/trigger 同族：无引擎 task_runs 记录，历史即
// cert_jobs 行本身（在册签发记录：创建/更新/终态与消息），按 RunRecord 同形
// 返回，API 消费端不再需要为动态行单独走 /certificates/jobs/:id。
func (h *Handlers) GetSystemTaskHistory(c *gin.Context) {
	id := c.Param("id")
	limit := 50
	if strings.HasPrefix(id, "cert-job:") {
		h.certJobRunHistory(c, id)
		return
	}
	if te := services.TaskEngine(); te != nil {
		if _, ok := te.Lookup(id); !ok {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "system.taskNotFound"))
			return
		}
		// 残留 running 行归一在引擎 History/LatestRun 内完成（与列表同一判定
		// 与文案）——列表把该行呈现为失败/已中断，历史不得仍称「运行中」。
		runs := te.History(id, limit)
		if runs == nil {
			runs = []taskengine.RunRecord{}
		}
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"runs": runs}})
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"runs": []struct{}{}}})
}

// certJobRunHistory 把 cert_jobs 单行映射为 RunRecord 形状的历史（与面板
// 前端对 cert-job 行的展示映射同口径：started_at=created_at、
// finished_at=updated_at、duration=两者差、trigger=queue）。cert_jobs 时间戳
// 为 UTC（RFC3339），统一转配置时区墙串——与引擎族 started_at 的展示口径一致。
// status 经 services.CertJobTaskResult 映射为引擎结果词表（与列表
// last_run.result 单源同口径）：业务态直通会让前端结果列恒显「未知」。
func (h *Handlers) certJobRunHistory(c *gin.Context, taskID string) {
	jobID, ok := parseCertJobTaskID(taskID)
	if !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, msgInvalidJobID))
		return
	}
	// 库句柄缺失属「服务暂不可用」而非任务不存在——与 requireMasterNode
	// 的角色读失败同口径 500；裸用 db.DB 会 nil 解引用 panic（gin.Recovery
	// 兜成 500 + 栈噪声）。
	database := db.DB
	if database == nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.databaseNotInitialized"))
		return
	}
	var status, message, messageKey, messageParams string
	var createdAt, updatedAt sql.NullString
	if err := database.QueryRow(`SELECT status, COALESCE(message,''), COALESCE(message_key,''), COALESCE(message_params,''), created_at, updated_at FROM cert_jobs WHERE id=?`, jobID).
		Scan(&status, &message, &messageKey, &messageParams, &createdAt, &updatedAt); dbQueryNotFoundKey(c, err, "system.taskNotFound", "certJobRunHistory query job") {
		return
	}
	// 时间口径与任务监控列表同源（services.CertJobRunTimes）：started=created_at、
	// finished=updated_at、duration=两者差；缺失或不可解析保持零值（不得在
	// 本层另写一份映射——列表与历史曾各自映射导致同一行时间语义冲突）。
	// 非终态 running 行仍在在途/退避重试中：完成时间与耗时置空，不伪装已完成的终态记录。
	startedAt, finishedAt, durationMs := services.CertJobRunTimes(createdAt.String, updatedAt.String)
	runStatus := services.CertJobTaskResult(status)
	if runStatus == "running" {
		finishedAt = ""
		durationMs = 0
	}
	// 键化三元组随历史行下发（与列表 last_run 同形；任务消息键化契约
	// certjob_message.go「后端只下发稳定键 + 参数」）：详情面板与历史表走
	// 同一 storedMessageText 渲染，英文界面同一弹框语言一致。无键行 omitempty
	// 不下发键字段——前端回落 message 原文（引擎族历史行同形态）。
	run := struct {
		taskengine.RunRecord
		MessageKey    string   `json:"message_key,omitempty"`
		MessageParams []string `json:"message_params,omitempty"`
	}{
		RunRecord: taskengine.RunRecord{
			ID:         int64(jobID),
			TaskID:     taskID,
			Family:     "cert-job",
			Trigger:    "queue",
			Status:     runStatus,
			Message:    message,
			StartedAt:  startedAt,
			FinishedAt: finishedAt,
			DurationMs: durationMs,
		},
		MessageKey:    messageKey,
		MessageParams: services.ParseJobMessageParams(messageParams),
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"runs": []any{run}}})
}

// GetSystemTaskStats24hSeries 24h 分小时桶成功/失败序列（全员可见）——
// 任务监控「近 24 小时执行」卡片时间序列图数据源（2026-10-11 约定方案 A）。
func (h *Handlers) GetSystemTaskStats24hSeries(c *gin.Context) {
	if te := services.TaskEngine(); te != nil {
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"series": te.Stats24hHourlySeries()}})
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"series": []taskengine.TaskHourlyStat{}}})
}

// GetSystemTaskLogs 任务文本日志（统一任务引擎管理——tasks/{id}.log；
// 更新族含分阶段流水 tee）。
func (h *Handlers) GetSystemTaskLogs(c *gin.Context) {
	id := c.Param("id")
	path, err := systemTaskLogPath(id)
	if err != nil {
		// 本路由属业务读面（全部登录用户可读）——原始 DB/驱动错误只入库内
		// 日志，对外保持 500 + 固定文案（不泄露 schema/驱动/挂载路径）。
		services.Logf("error", "任务日志路径解析失败（%s）: %v", id, err)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.taskLogPathResolveFailed"))
		return
	}
	if path == "" {
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"content": ""}})
		return
	}
	// 尾部 256KB（日志弹框消费口径，防超长载荷）：分段读，绝不整文件读入
	// 内存。读取策略与证书任务日志共用 readRotatedLogTail（同尺度、同残行
	// 口径、同「总长 ≤ 预算」硬保证），本端点只提供阶段归因与文案。
	// 原始文件系统错误只入库内日志（业务读面对全部登录用户可见，不泄露
	// 挂载路径/权限细节），对外固定文案 + 保留 500 语义（不改为 404/200，
	// 避免与「任务不存在」混淆）。
	const tail = 256 << 10
	keep := 1 // 普通任务写侧 RotateTaskLogBeforeWrite(..., 1)
	if strings.HasPrefix(id, "cert-job:") {
		keep = certJobLogMaxRotatedBackups
	}
	content, truncated, readErr := readRotatedLogTail(path, keep, tail, 0, tail)
	if readErr != nil {
		services.Logf("error", "任务日志读取失败（%s, %s）: %v", id, "read", readErr)
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.taskLogReadFailed"))
		return
	}
	// 截断只以 truncated 布尔披露（与证书任务日志端点同形态）——提示行由消费端
	// 渲染：内容本体是纯日志，不得混入任何语种的提示行（英文界面/机器消费方会
	// 把提示行当日志正文；本地化只能在有语言上下文的渲染层做）。
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"content": content, "truncated": truncated}})
}
