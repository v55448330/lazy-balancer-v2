package handlers

// 场景防护三接口（计划第 4 节；契约 local://scenario-api-contract.md）：
//   - GET  /security/scenarios          场景防护页视图（business 组，只读可用）
//   - PUT  /security/scenarios/apply    提交意图（?dry_run=true 只算不写）
//   - POST /security/scenarios/:key/reset 该场景托管策略恢复标准
//
// 写路径纪律：导入窗口 409 fast-fail（rejectWriteDuringImport）→ 服务层
// ApplySecurityScenarios/ResetSecurityScenario 自取 CaddyOpLock（handler 不得
// 预持 caddyOpMu——服务层内部再取同锁=重入死锁）；重载经启动装配注入的
// services.SetSecurityScenarioReloader 回调（自取锁变体，cmd/server/main.go）；
// dry_run=true 走预览类接口口径：零写入、零重载、零审计、零通知。稳定码
// （notices/actions）与 ValidationError 稳定键由服务层单源持有，本层只做信封
// 映射。审计动作词/通知动作词按调用点字面量直写（audit_vocabulary 与界面文案
// 守卫的既有口径：审计与通知正文是内容层，响应面走键化信封）。

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"lazy-balancer-v2/internal/db"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
)

// scenarioKeyUnknownStableKey 未知场景键的稳定消息键（internal/i18n/
// catalog_manual.go 登记；服务层 ResetSecurityScenario 以此值返回校验错误）。
// :key 未知=资源不存在 → 404，同既有未找到口径的键化信封形态。
const scenarioKeyUnknownStableKey = "security.scenarioKeyUnknown"

// ListSecurityScenarios 场景防护页视图（纯读；目录/意图/强度/规模/状态/站点/
// 冲突）。视图字段形状由 services 视图层测试逐项钉住，本层只透传。
func (h *Handlers) ListSecurityScenarios(c *gin.Context) {
	view, err := services.GetSecurityScenarioView()
	if err != nil {
		var keyed *services.ValidationError
		if errors.As(err, &keyed) {
			c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: view})
}

// PreviewSecurityScenarioScale 场景规模实际生效阈值预览（纯内存只读计算：
// 零写库、零重载、零审计、零通知；business GET 只读组，只读 Key/从节点可用）。
// 查询参数：key（默认 cc）；level（可选强度档覆盖）；params（可选场景参数草稿 JSON 对象，
// 整体替换 intent.params[key] 后按模板同一函数计算四档真实阈值）。
func (h *Handlers) PreviewSecurityScenarioScale(c *gin.Context) {
	key := strings.TrimSpace(c.Query("key"))
	if key == "" {
		key = models.SecurityScenarioCC
	}
	intent, err := services.LoadSecurityScenarioIntent()
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	intent = intent.Normalized()
	if level := strings.TrimSpace(c.Query("level")); level != "" {
		intent.LevelOverrides[key] = level
	}
	if rawParams := strings.TrimSpace(c.Query("params")); rawParams != "" {
		var pm map[string]json.RawMessage
		if json.Unmarshal([]byte(rawParams), &pm) != nil || pm == nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
			return
		}
		b, mErr := json.Marshal(pm)
		if mErr != nil {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
			return
		}
		intent.Params[key] = b
	}
	items, err := services.ScenarioScaleEffectivePreview(key, intent)
	if err != nil {
		var keyed *services.ValidationError
		if errors.As(err, &keyed) {
			c.JSON(http.StatusBadRequest, serviceErrResponse(http.StatusBadRequest, err))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"key": key, "items": items}})
}

// GetSecurityScenarioAutotune 查询智能流量预估建议、档位分布、近 7 天曲线与最近 3 次调整记录（只读组）。
func (h *Handlers) GetSecurityScenarioAutotune(c *gin.Context) {
	view, err := services.GetTrafficAutotuneView(strings.TrimSpace(c.Query("caddy_id")), time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: view})
}

// UpdateSecurityScenarioAutotune 保存智能流量预估模式（off/advise/auto），无对应离线或在线授权位时返回 403。
func (h *Handlers) UpdateSecurityScenarioAutotune(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressScenarioApply") {
		return
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	h.registerScenarioTxApplyHooks()
	view, err := services.UpdateTrafficAutotuneMode(req.Mode, contextUserID(c))
	if err != nil {
		h.respondScenarioWriteError(c, err, func() {
			recordAudit(c, "更新失败", "场景防护", services.AuditTextDetail("audit.scenarioFallbackOps"))
		})
		return
	}
	recordAudit(c, "更新", "场景防护", services.AuditTextDetail("audit.scenarioFallbackOps"))
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: view})
}

// ApplySecurityScenarioAutotune 应用预估建议（单站/全部）、解锁单站手动锁定或回退上次档位调整。
func (h *Handlers) ApplySecurityScenarioAutotune(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressScenarioApply") {
		return
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	var req struct {
		Action  string `json:"action"`
		CaddyID string `json:"caddy_id"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	h.registerScenarioTxApplyHooks()
	view, err := services.ApplyTrafficAutotuneAction(req.Action, req.CaddyID, contextUserID(c))
	if err != nil {
		var ve *services.ValidationError
		if errors.As(err, &ve) {
			status := http.StatusBadRequest
			if ve.Key == "security.trafficAutotuneLicenseRequired" {
				status = http.StatusForbidden
			}
			c.JSON(status, serviceErrResponse(status, err))
			return
		}
		var unvalidated *services.ScenarioApplyUnvalidatedError
		if services.IsConfigRejected(err) || errors.As(err, &unvalidated) {
			h.respondScenarioWriteError(c, err, func() {
				recordAudit(c, "更新失败", "场景防护", services.AuditTextDetail("audit.scenarioFallbackOps"))
			})
			return
		}
		recordAudit(c, "更新失败", "场景防护", services.AuditTextDetail("audit.scenarioFallbackOps"))
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	recordAudit(c, "更新", "场景防护", services.AuditTextDetail("audit.scenarioFallbackOps"))
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: view})
}

// scenarioDryRunParam 解析 dry_run 查询参数（缺省 false；契约取值 true|false）。
// 非布尔值返回 false,ok=false——fail-closed：畸形值不得静默当 false（预览意图
// 变实做=整批托管策略被改写）。
func scenarioDryRunParam(c *gin.Context) (value, ok bool) {
	raw := c.Query("dry_run")
	if raw == "" {
		return false, true
	}
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return false, false
	}
	return value, true
}

// ApplySecurityScenarios 提交场景意图：dry_run=true 只返回预览（零写入），
// 实做为服务层单事务 + 提交后强制重载（回调注入，见 cmd/server/main.go）。
func (h *Handlers) ApplySecurityScenarios(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressScenarioApply") {
		return
	}
	dryRun, ok := scenarioDryRunParam(c)
	if !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	var req struct {
		Intent models.SecurityScenarioIntent `json:"intent"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	readAdminTLS := func() int {
		var v int
		_ = db.DB.QueryRow(`SELECT COALESCE(admin_tls_enabled,0) FROM global_config WHERE id=1`).Scan(&v)
		return v
	}
	adminTLSBefore := readAdminTLS()
	if !dryRun && req.Intent.Enabled[models.SecurityScenarioAdminProtect] {
		if !h.checkScenarioAdminTLSProbe(c, req.Intent) {
			return
		}
	}
	if !dryRun {
		h.registerScenarioTxApplyHooks()
	}
	result, err := services.ApplySecurityScenarios(req.Intent, dryRun, contextUserID(c))
	if err != nil {
		h.respondScenarioWriteError(c, err, func() {
			// 服务层单事务整体回滚=零写入：失败留痕（动作词直写字面量——
			// audit_vocabulary 守卫禁动态表达式）。
			recordAudit(c, "更新失败", "场景防护", services.FormatAuditDetail(services.AuditRawPart("应用场景防护：失败") /* audit-detail manual */, services.AuditResultPart("tx_rolled_back")))
		})
		return
	}
	if !dryRun {
		detail := result.AuditDetail
		if detail.IsZero() {
			detail = services.AuditTextDetail("audit.scenarioFallbackOps")
		}
		recordAudit(c, "更新", "场景防护", detail)
		// 场景应用触发的真实 Caddy 重载审计由重载方法内部自动记录（不再由调用方重复写）。
		h.publishScenarioEvents(c, result, false)
	}
	adminTLSChanged := !dryRun && readAdminTLS() != adminTLSBefore
	h.respondScenarioResult(c, result)
	if adminTLSChanged {
		// 面板强制 HTTPS 开关随管理后台保护场景开关变更：进程级设置需重启监听后生效。
		restartProcess()
	}
}

// checkScenarioAdminTLSProbe 场景开启面板 HTTPS 前复用 /admin-tls 开启侧校验与证书探针，
// 避免坏证书落库并触发进程重启后进入监听崩溃循环。
func (h *Handlers) checkScenarioAdminTLSProbe(c *gin.Context, intent models.SecurityScenarioIntent) bool {
	cfg, err := services.LoadAdminTLSConfigE()
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "system.adminTlsProbeConfigReadFailed"))
		return false
	}
	wantTLS := cfg.Enabled
	if raw, ok := intent.Params[models.SecurityScenarioAdminProtect]; ok && len(raw) > 0 {
		var p struct {
			PanelTLSEnabled *bool `json:"panel_tls_enabled"`
		}
		if json.Unmarshal(raw, &p) == nil && p.PanelTLSEnabled != nil {
			wantTLS = *p.PanelTLSEnabled
		}
	}
	if !wantTLS {
		return true
	}
	probe := services.AdminTLSConfig{Enabled: true, Mode: cfg.Mode, Cert: cfg.Cert, Key: cfg.Key}
	if err := validateAdminTLSConfigValues(probe); err != nil {
		var valErr *configValidationError
		if errors.As(err, &valErr) {
			respondAdminTLSInputError(c, err)
		} else {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "system.adminTlsProbeCertUnusable"))
		}
		return false
	}
	if _, err := probe.ResolveCertificate(h.cfg.DataDir); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "system.adminTlsProbeCertUnusable"))
		return false
	}
	return true
}

// ResetSecurityScenario 该场景托管策略恢复标准（回当前意图的模板值、清掉
// 「已自定义」；不改开关与绑定）。未知键走 404 未找到口径。
func (h *Handlers) ResetSecurityScenario(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressScenarioReset") {
		return
	}
	h.registerScenarioTxApplyHooks()
	result, err := services.ResetSecurityScenario(c.Param("key"), contextUserID(c))
	if err != nil {
		h.respondScenarioWriteError(c, err, func() {
			recordAudit(c, "恢复失败", "场景防护", services.FormatAuditDetail(services.AuditRawPart("恢复场景标准：失败") /* audit-detail manual */, services.AuditResultPart("tx_rolled_back")))
		})
		return
	}
	recordAudit(c, "恢复", "场景防护", services.AuditRawDetail(fmt.Sprintf("恢复场景标准：%s", scenarioActionSummary(result))) /* audit-detail raw */)
	h.publishScenarioEvents(c, result, true)
	h.respondScenarioResult(c, result)
}

// registerScenarioTxApplyHooks 把当前 Handlers 的 caddyService 能力注入服务层事务：
// 提交前 CLI validate + ApplyConfigFromTx（未启用 CLI 校验的测试环境由事务内 /load 兜底），
// 提交失败或 ErrUnvalidatedApply 时经统一恢复函数回滚并还原已提交运行配置。
// 闭包只捕获进程内共享的 h（不捕获请求级 *gin.Context），供后台巡检与后续请求安全复用。
func (h *Handlers) registerScenarioTxApplyHooks() {
	if h == nil || h.caddyService == nil {
		return
	}
	services.SetSecurityScenarioTxHooks(&services.ScenarioTxApplyHooks{
		ApplyTx: func(tx *sql.Tx) (*services.ScenarioTxApplyNote, error) {
			meta := services.ReloadAuditMeta{Source: "manual", Detail: services.AuditTextDetail("audit.scenarioAutoReload")}
			cliValidated := true
			if err := h.caddyService.ValidateTxRenderViaCLI(tx, false); err != nil {
				if errors.Is(err, services.ErrProjectionSnapshot) {
					return nil, fmt.Errorf("%w: %w", services.ErrUnvalidatedApply, err)
				}
				if !errors.Is(err, services.ErrCLIValidatorUnavailable) {
					return nil, err
				}
				cliValidated = false
				services.Logf("warn", "caddy CLI 校验器不可用，场景应用跳过预检（事务内应用仍门控）: %v", err)
			}
			appliedConfig, err := h.caddyService.ApplyConfigFromTx(tx, false, meta)
			if err != nil {
				h.caddyService.ForgetPendingReloadAudit(tx)
				if services.IsSameConfig(err) {
					return &services.ScenarioTxApplyNote{Reloaded: true, Finalize: func() {
						h.caddyService.RecordPendingReloadAudit(tx)
						h.recordCaddyApplyResult(nil)
					}}, nil
				}
				if !cliValidated && !services.IsConfigRejected(err) {
					return nil, fmt.Errorf("%w: %v", services.ErrUnvalidatedApply, err)
				}
				return nil, err
			}
			return &services.ScenarioTxApplyNote{Reloaded: appliedConfig != nil, Finalize: func() {
				h.caddyService.RecordPendingReloadAudit(tx)
				h.caddyService.PersistLastGoodBytesInLock(appliedConfig)
				h.recordCaddyApplyResult(nil)
			}}, nil
		},
		RecoverCommitted: func(tx *sql.Tx) error {
			rec := h.recoverCommittedViewAfterCommitFailure(tx)
			return rec.err()
		},
		CleanupRejected: func(tx *sql.Tx) {
			h.caddyService.RollbackIPListProjectionsToCommittedInLock()
			h.caddyService.ForgetPendingReloadAudit(tx)
		},
	})
}

// respondScenarioWriteError 统一写场景写路径错误信封：入参/权限校验失败直接写 4xx（不触发 onFailure）；
// 配置被拒回滚（400）、未验证应用回滚（500 两态键）与普通 5xx 在写响应前先调 onFailure 落失败审计。
func (h *Handlers) respondScenarioWriteError(c *gin.Context, err error, onFailure func()) {
	var keyed *services.ValidationError
	if errors.As(err, &keyed) {
		status := http.StatusBadRequest
		switch keyed.Key {
		case scenarioKeyUnknownStableKey:
			status = http.StatusNotFound
		case "security.trafficAutotuneLicenseRequired":
			status = http.StatusForbidden
		}
		c.JSON(status, serviceErrResponse(status, err))
		return
	}
	if onFailure != nil {
		onFailure()
	}
	resource := "场景防护"
	if services.IsConfigRejected(err) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "security.caddyValidationFailedNotSaved", resource, services.RedactCaddyAdminEndpoint(err.Error())))
		return
	}
	var unvalidated *services.ScenarioApplyUnvalidatedError
	if errors.As(err, &unvalidated) {
		if unvalidated.RecoveryFailed {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.caddyUnvalidatedApplyRollbackFailed", err, resource))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.caddyUnvalidatedApplyRolledBack", err, resource))
		return
	}
	c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
}

// respondScenarioResult 成功响应：退化重载（已保存未生效）与其它写路径同口径
// ——横幅/系统审计（recordCaddyApplyResult）+ 200 键化提示，data 仍带完整结果
// （notices 含 reload_failed 与事实 detail）；其余 200 信封。
func (h *Handlers) respondScenarioResult(c *gin.Context, result *services.SecurityScenarioApplyResult) {
	for _, notice := range result.Notices {
		if notice.Code == services.ScenarioNoticeReloadFailed {
			h.recordCaddyApplyResult(errors.New(notice.Detail))
			c.JSON(http.StatusOK, apimsg.Envelope(http.StatusOK, "security.savedButCaddyReloadFailed", services.RedactCaddyAdminEndpoint(notice.Detail)).WithData(result))
			return
		}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: result})
}

// publishScenarioEvents 变更通知（与旧默认策略 apply 的发布口径同族：按动作
// 类型分流事件、零动作不发；退化重载同样照发——已保存是事实）。动作词按
// 入口取稳定短语（应用/恢复），事件模板参数=用户内容不键化。
func (h *Handlers) publishScenarioEvents(c *gin.Context, result *services.SecurityScenarioApplyResult, reset bool) {
	if len(result.Actions) == 0 {
		return
	}
	kinds := scenarioEventKindsOf(result)
	username := c.GetString("username")
	action := "应用了场景防护"
	if reset {
		action = "恢复了场景防护标准"
	}
	if kinds.policy {
		notifyPublish(notify.Event{Type: notify.EvtPolicyChanged, Fields: map[string]string{
			"1": username, "2": action, "3": scenarioActionSummary(result),
		}})
	}
	if kinds.list {
		notifyPublish(notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{
			"1": username, "2": action, "3": strings.Join(scenarioIPListNames(result), "、"),
		}})
	}
	if kinds.autoban {
		notifyPublish(notify.Event{Type: notify.EvtAutobanCfgChanged, Fields: map[string]string{
			"1": username, "2": action,
		}})
	}
}

// scenarioEventKinds 按动作 op 稳定码分流事件类别。
type scenarioEventKinds struct {
	policy  bool // create_policy/update_policy/retemplate_policy/bind/unbind
	list    bool // upsert_ip_list
	autoban bool // set_autoban
}

func scenarioEventKindsOf(result *services.SecurityScenarioApplyResult) scenarioEventKinds {
	var kinds scenarioEventKinds
	for _, action := range result.Actions {
		switch action.Op {
		case services.ScenarioActionCreatePolicy, services.ScenarioActionUpdatePolicy,
			services.ScenarioActionRetemplatePolicy, services.ScenarioActionBind, services.ScenarioActionUnbind:
			kinds.policy = true
		case services.ScenarioActionUpsertIPList:
			kinds.list = true
		case services.ScenarioActionSetAutoban:
			kinds.autoban = true
		}
	}
	return kinds
}

// scenarioIPListNames 托管名单动作的名单名（通知明细）。
func scenarioIPListNames(result *services.SecurityScenarioApplyResult) []string {
	var names []string
	for _, action := range result.Actions {
		if action.Op == services.ScenarioActionUpsertIPList && action.Name != "" {
			names = append(names, action.Name)
		}
	}
	return names
}

// scenarioActionSummary 动作条目的审计/通知摘要：按 op 稳定码计数、按动作族
// 顺序拼「策略新建 2 / 绑定 3」形态；零动作=无变更（幂等重放）。
func scenarioActionSummary(result *services.SecurityScenarioApplyResult) string {
	labels := []struct{ op, label string }{
		{services.ScenarioActionCreatePolicy, "策略新建"},
		{services.ScenarioActionUpdatePolicy, "策略更新"},
		{services.ScenarioActionRetemplatePolicy, "策略重建"},
		{services.ScenarioActionBind, "绑定"},
		{services.ScenarioActionUnbind, "解绑"},
		{services.ScenarioActionUpsertIPList, "托管名单"},
		{services.ScenarioActionSetAutoban, "自动封禁"},
		{services.ScenarioActionSaveIntent, "意图"},
	}
	counts := make(map[string]int, len(labels))
	for _, action := range result.Actions {
		counts[action.Op]++
	}
	parts := make([]string, 0, len(labels))
	for _, item := range labels {
		if counts[item.op] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", item.label, counts[item.op]))
		}
	}
	if len(parts) == 0 {
		return "无变更"
	}
	return strings.Join(parts, " / ")
}
