package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/services/appupgrade"
)

// 主节点面板「升级版本」（2026-12-21 约定）：主节点把官网目录里的签名清单经集群服务
// 控制通道交给从节点；从节点用自己的公钥验签、按本机配置排队升级。浏览器只报通道与版本，
// 镜像信息永远来自主节点取到的签名清单。

// clusterNodeUpgradeActive 从节点上报的升级状态是否表示已有升级在途。
func clusterNodeUpgradeActive(upgrade *models.ClusterNodeAppUpgradeStatus) bool {
	return upgrade != nil && (upgrade.State == appupgrade.StateQueued || upgrade.State == appupgrade.StateRunning)
}

// clusterNodeUpgradeID 解析路径里的节点编号；非法时回 400（与服务控制端点同键）。
func clusterNodeUpgradeID(c *gin.Context) (int, bool) {
	nodeID, err := strconv.Atoi(c.Param("id"))
	if err != nil || nodeID <= 0 {
		c.JSON(http.StatusBadRequest, clusterErrorKeyedResponse(http.StatusBadRequest, "cluster.nodeIdInvalid", err))
		return 0, false
	}
	return nodeID, true
}

// clusterNodeUpgradeFacts 读从节点上报的应用版本与升级状态；失败时已写出响应，
// 第三个返回值是该失败的稳定键（成功时为空）——调用方据此留主节点审计。
func (h *Handlers) clusterNodeUpgradeFacts(c *gin.Context, nodeID int) (string, *models.ClusterNodeAppUpgradeStatus, string, bool) {
	version, upgrade, err := h.clusterService.NodeUpgradeFacts(c.Request.Context(), nodeID)
	switch {
	case err == nil:
		return version, upgrade, "", true
	case errors.Is(err, services.ErrNodeNotFound):
		c.JSON(http.StatusNotFound, clusterErrorKeyedResponse(http.StatusNotFound, "cluster.upgradeNodeNotFound", err))
		return "", nil, "cluster.upgradeNodeNotFound", false
	case errors.Is(err, services.ErrNodeVersionUnknown):
		c.JSON(http.StatusConflict, clusterErrorKeyedResponse(http.StatusConflict, "cluster.nodeVersionUnknown", nil))
		return "", nil, "cluster.nodeVersionUnknown", false
	default:
		c.JSON(http.StatusInternalServerError, clusterErrorKeyedResponse(http.StatusInternalServerError, "cluster.nodeUpgradeFactsReadFailed", err))
		return "", nil, "cluster.nodeUpgradeFactsReadFailed", false
	}
}

// CheckClusterNodeUpgrade 主节点端点：替某个从节点检查升级。只按该节点上报的版本筛选，
// 运行形态取它上报的值；主节点自己的版本不参与。
func (h *Handlers) CheckClusterNodeUpgrade(c *gin.Context) {
	if !h.requireMaster(c) {
		return
	}
	nodeID, ok := clusterNodeUpgradeID(c)
	if !ok {
		return
	}
	version, upgrade, _, ok := h.clusterNodeUpgradeFacts(c, nodeID)
	if !ok {
		return
	}
	service, err := h.upgradeService()
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	shape := ""
	if upgrade != nil {
		shape = upgrade.RuntimeShape
	}
	result, err := service.OptionsFor(c.Request.Context(), version, shape)
	if err != nil {
		writeAppUpgradeError(c, err)
		return
	}
	// 替从节点检查到可升级版本同样发 upgrade.available；节点名取认证行标签
	//（与事件侧 SlaveNodeLabel 同形）。节点恰在本请求中被删除时跳过——
	// 通知是尽力而为面，不能把从节点的可升级版本安到主节点名下。
	if len(result.Options) > 0 {
		if _, label, identErr := h.clusterService.NodeIdentity(c.Request.Context(), nodeID); identErr == nil {
			publishAppUpgradeAvailable(label, result)
		}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{
		"current_version": version, "options": result.Options, "active": clusterNodeUpgradeActive(upgrade),
	}})
}

// UpgradeClusterNode 主节点端点：把所选版本的签名清单经集群服务控制通道交给从节点并排队
// 升级。所有失败路径留主节点审计（与通用服务控制端点同口径）；从节点的拒绝按稳定键中继。
func (h *Handlers) UpgradeClusterNode(c *gin.Context) {
	if !h.requireMaster(c) {
		return
	}
	auditFailure := func(nodeID int, detail services.AuditPart) {
		nodePart := services.AuditTextPart("audit.nodeField", registerAuditField(c.Param("id")))
		if nodeID > 0 {
			nodePart = services.AuditTextPart("audit.nodeNumber", nodeID)
		}
		recordAudit(c, "服务控制", "节点服务", services.FormatAuditDetail(nodePart, detail, services.AuditTextPart("audit.resultFailure")))
	}
	nodeID, ok := clusterNodeUpgradeID(c)
	if !ok {
		auditFailure(nodeID, services.AuditTextPart("audit.nodeIdInvalidSentence"))
		return
	}
	var input struct {
		Channel string `json:"channel"`
		Version string `json:"version"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, clusterServiceControlMaxBytes))
	// 浏览器不能替从节点挑镜像：多出来的任何字段（image_ref 等）直接拒绝。
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.Decode(&struct{}{}) != io.EOF ||
		strings.TrimSpace(input.Channel) == "" || strings.TrimSpace(input.Version) == "" {
		auditFailure(nodeID, services.AuditTextPart("audit.requestFormatInvalid"))
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "common.invalidRequestParams"))
		return
	}
	version, _, factsKey, ok := h.clusterNodeUpgradeFacts(c, nodeID)
	if !ok {
		// 端点自述「所有失败路径留主节点审计」：读取节点事实失败同样留痕。
		auditFailure(nodeID, services.AuditRawPart(factsKey))
		return
	}
	service, err := h.upgradeService()
	if err != nil {
		auditFailure(nodeID, services.AuditTextPart("audit.serviceTicketIssueFailed", services.AuditRawPart(registerAuditField(input.Version))))
		writeAppUpgradeError(c, err)
		return
	}
	manifest, err := service.ManifestFor(c.Request.Context(), version, input.Channel, input.Version)
	if err != nil {
		auditFailure(nodeID, services.AuditTextPart("audit.serviceTicketIssueFailed", services.AuditRawPart(registerAuditField(input.Version))))
		if errors.Is(err, appupgrade.ErrUpgradeOptionNotFound) {
			c.JSON(http.StatusConflict, clusterErrorKeyedResponse(http.StatusConflict, "cluster.nodeUpgradeOptionNotFound", nil))
			return
		}
		writeAppUpgradeError(c, err)
		return
	}
	issued, err := h.clusterService.IssueServiceControlTicket(c.Request.Context(), nodeID, models.ClusterServiceActionUpgrade, time.Now())
	if err != nil {
		if errors.Is(err, services.ErrNotMasterNode) {
			auditFailure(nodeID, services.AuditTextPart("audit.serviceTicketIssueFailed", services.AuditRawPart(registerAuditField(manifest.Version))))
			clusterMasterForbidden(c, err)
			return
		}
		status, key := http.StatusInternalServerError, "cluster.issueServiceControlTicketFailed"
		if errors.Is(err, services.ErrNodeNotFound) {
			status, key = http.StatusNotFound, "cluster.upgradeNodeNotFound"
		} else if errors.Is(err, services.ErrNodeTokenPending) {
			status, key = http.StatusConflict, ""
		}
		auditFailure(nodeID, services.AuditTextPart("audit.serviceTicketIssueFailed", services.AuditRawPart(registerAuditField(manifest.Version))))
		emitClusterError(c, status, err.Error(), key, err)
		return
	}
	operator := currentUsername(c)
	response, err := h.callClusterNodeUpgrade(c.Request.Context(), issued.URL, issued.Ticket, operator, manifest)
	result := "成功"
	if err != nil {
		result = "失败"
	}
	recordAudit(c, "服务控制", "节点服务", services.FormatAuditDetail(
		services.AuditTextPart("audit.nodeNumberWithHost", nodeID, issued.NodeName),
		services.AuditTextPart("audit.operation", clusterServiceActionLabel(models.ClusterServiceActionUpgrade)),
		services.AuditTextPart("audit.appUpgradeTarget", manifest.Version, manifest.Channel),
		services.AuditTextPart("audit.resultRaw", result)))
	if err != nil {
		var relayed *clusterUpgradeRelay
		if errors.As(err, &relayed) {
			c.JSON(http.StatusBadGateway, relayed.response)
			return
		}
		if errors.Is(err, services.ErrClusterPinMismatch) {
			c.JSON(http.StatusBadGateway, clusterErrorKeyedResponse(http.StatusBadGateway, "cluster.pinMismatch", err))
			return
		}
		c.JSON(http.StatusBadGateway, clusterErrorKeyedResponse(http.StatusBadGateway, "cluster.nodeUnreachable", err))
		return
	}
	notify.Publish(notify.Event{Type: notify.EvtClusterServiceControl, Fields: map[string]string{
		"1": operator, "2": fmt.Sprintf("节点 %d（%s）", nodeID, issued.NodeName),
		"3": clusterServiceActionLabel(models.ClusterServiceActionUpgrade) + " " + manifest.Version, "4": "成功"}})
	c.JSON(http.StatusOK, response)
}

// clusterUpgradeRelay 从节点对升级工单的拒绝：应答体按稳定键原样带回（界面按同一个键说明
// 原因），HTTP 状态统一为 502——从节点的 401/403 是它对主节点工单的结论，不是浏览器会话的状态。
type clusterUpgradeRelay struct {
	response models.APIResponse
}

func (e *clusterUpgradeRelay) Error() string {
	return "从节点拒绝应用升级：" + e.response.Message
}

// callClusterNodeUpgrade 把工单与签名清单交给从节点；成功时返回可原样回给浏览器的应答。
func (h *Handlers) callClusterNodeUpgrade(ctx context.Context, baseURL, ticket, operator string, manifest appupgrade.Manifest) (models.APIResponse, error) {
	status, response, err := h.postClusterServiceControl(ctx, baseURL, models.ClusterServiceControlRequest{
		Action: models.ClusterServiceActionUpgrade, Ticket: ticket, Operator: operator,
		Manifest: &models.ClusterUpgradeManifest{
			Channel: manifest.Channel, Version: manifest.Version, Tag: manifest.Tag, ImageRef: manifest.ImageRef,
			ImageDigest: manifest.ImageDigest, PublishedAt: manifest.PublishedAt, SignatureB64: manifest.SignatureB64,
		},
	})
	if err != nil {
		return models.APIResponse{}, err
	}
	if status != http.StatusOK || response.Code != 0 {
		response.Code = http.StatusBadGateway
		return models.APIResponse{}, &clusterUpgradeRelay{response: response}
	}
	return response, nil
}

// postClusterServiceControl 主节点→从节点服务控制通道的 HTTP 调用（通用服务控制与升级共用）：
// TOFU 指纹校验客户端、同主机 https 升级重放一次、响应体限长，返回从节点的状态与信封。
func (h *Handlers) postClusterServiceControl(ctx context.Context, baseURL string, request models.ClusterServiceControlRequest) (int, models.APIResponse, error) {
	payload, err := json.Marshal(request)
	if err != nil {
		return 0, models.APIResponse{}, fmt.Errorf("编码服务控制请求: %w", err)
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/api/v1/cluster/service-control"
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return 0, models.APIResponse{}, fmt.Errorf("构造服务控制请求: %w", err)
	}
	httpRequest.Header.Set("Content-Type", "application/json")
	// 从节点启用管理 HTTPS 后明文端口 301——按集群同步同一契约对同主机 https Location
	// 重放一次，否则票据调用在空 body 上报解析错误、服务控制全线不可用。
	// 客户端按请求构造（工厂是测试注入点），其 Transport 自带连接池且
	// IdleConnTimeout=90s——用完即关闭空闲连接（body 读完后才执行，不影响本次请求）。
	client := clusterServiceControlClientFactory(h.cfg.DataDir)
	defer client.CloseIdleConnections()
	response, err := services.DoWithSameHostTLSUpgradeRedirect(client, httpRequest)
	if err != nil {
		return 0, models.APIResponse{}, fmt.Errorf("调用从节点服务控制: %w", err)
	}
	defer response.Body.Close()
	// 残留 3xx（跨主机/反代重定向）的空 body 落进 JSON 解析只会报「unexpected end of
	// JSON input」——在读 body 前拦截，给出可行动指引。
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return 0, models.APIResponse{}, fmt.Errorf("从节点返回 %d 重定向(%s)——从节点启用 HTTPS 后请将该节点的访问地址改为 https://，或修正反向代理配置后重试", response.StatusCode, response.Header.Get("Location"))
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, clusterServiceControlMaxBytes+1))
	if err != nil {
		return 0, models.APIResponse{}, fmt.Errorf("读取从节点响应: %w", err)
	}
	// limit+1 探测：超限显式报错，不把截断体交给 JSON 解析。
	if int64(len(body)) > clusterServiceControlMaxBytes {
		return 0, models.APIResponse{}, fmt.Errorf("从节点响应超过 %dKB 读取上限", clusterServiceControlMaxBytes>>10)
	}
	var slaveResponse models.APIResponse
	if err := json.Unmarshal(body, &slaveResponse); err != nil {
		return 0, models.APIResponse{}, fmt.Errorf("解析从节点响应（HTTP %d）: %w", response.StatusCode, err)
	}
	return response.StatusCode, slaveResponse, nil
}

// clusterServiceUpgrade 从节点侧的 upgrade 动作：凭一次性工单收到一份签名清单后，一切按
// 本机的口径重做——用自己的公钥验签、本机预检、本机一致性备份，再走与面板上完全相同的
// 升级流水线（计划 → 任务 → 守护容器）。不信任主节点的任何判断。
func (h *Handlers) clusterServiceUpgrade(c *gin.Context, req models.ClusterServiceControlRequest) {
	if req.Manifest == nil {
		recordClusterServiceControlAuditBy(c, req.Action, "失败：升级请求缺少签名清单", req.Operator)
		c.JSON(http.StatusBadRequest, apimsg.Envelope(http.StatusBadRequest, "cluster.upgradeManifestRequired"))
		return
	}
	service, err := h.upgradeService()
	if err != nil {
		recordClusterServiceControlAuditBy(c, req.Action, "失败："+services.AppUpgradeErrorKey(err), req.Operator)
		writeAppUpgradeError(c, err)
		return
	}
	manifest := appupgrade.Manifest{
		Channel: req.Manifest.Channel, Version: req.Manifest.Version, Tag: req.Manifest.Tag,
		ImageRef: req.Manifest.ImageRef, ImageDigest: req.Manifest.ImageDigest,
		PublishedAt: req.Manifest.PublishedAt, SignatureB64: req.Manifest.SignatureB64,
	}
	report, err := service.Preflight(manifest)
	if err != nil {
		recordClusterServiceControlAuditBy(c, req.Action, "失败："+services.AppUpgradeErrorKey(err), req.Operator)
		writeAppUpgradeError(c, err)
		return
	}
	if !report.Ready || report.PreflightToken == "" {
		key := upgradeNotReadyKey(report)
		recordClusterServiceControlAuditBy(c, req.Action, "失败："+key, req.Operator)
		writeAppUpgradeError(c, &appupgrade.Error{Key: key})
		return
	}
	// 升级前的备份恒为全部分区（与云备份计划的备份范围无关）。
	backup, _, err := h.ExportLbbakForCloudBackup(c.Request.Context(), "")
	if err != nil {
		recordClusterServiceControlAuditBy(c, req.Action, "失败："+appupgrade.ErrorBackupInvalid, req.Operator)
		writeAppUpgradeError(c, &appupgrade.Error{Key: appupgrade.ErrorBackupInvalid, Cause: err})
		return
	}
	plan, err := service.CreatePlan(manifest, backup)
	if err != nil {
		recordClusterServiceControlAuditBy(c, req.Action, "失败："+services.AppUpgradeErrorKey(err), req.Operator)
		writeAppUpgradeError(c, err)
		return
	}
	te := services.TaskEngine()
	if te == nil {
		_ = service.MarkFailed(plan.ID, appupgrade.ErrorUpdaterUnavailable)
		recordClusterServiceControlAuditBy(c, req.Action, "失败："+appupgrade.ErrorUpdaterUnavailable, req.Operator)
		respondTaskEngineUnavailable(c)
		return
	}
	actx := appUpgradeTriggerAuditContext(c, manifest)
	if req.Operator != "" {
		actx.Operator = req.Operator
	}
	if err := services.TriggerTaskAsync(te, services.AppUpgradeTaskID, actx); err != nil {
		_ = service.MarkFailed(plan.ID, appupgrade.ErrorUpdaterUnavailable)
		recordClusterServiceControlAuditBy(c, req.Action, "失败："+appupgrade.ErrorUpdaterUnavailable, req.Operator)
		respondTaskTriggerAdmissionError(c, err)
		return
	}
	recordClusterServiceControlAuditBy(c, req.Action, "成功：已排队升级到 "+manifest.Version, req.Operator)
	response := apimsg.Envelope(0, "cluster.upgradeQueued", manifest.Version)
	response.Data = gin.H{"queued": true, "target_version": manifest.Version, "id": plan.ID, "status": plan.Status}
	c.JSON(http.StatusOK, response)
}

// upgradeNotReadyKey 预检不 Ready 时按失败的检查项给出稳定键：清单不可信、形态不满足，
// 其余（磁盘、端口、已有升级在途等）按预检未通过。
func upgradeNotReadyKey(report appupgrade.Preflight) string {
	for _, check := range report.Checks {
		switch {
		case check.Status != "failed":
			continue
		case check.Key == "upgrade.checkSignedManifest":
			return appupgrade.ErrorManifestSignature
		case check.Key == "upgrade.checkRuntimeShape":
			return appupgrade.ErrorUpdaterUnavailable
		}
	}
	return appupgrade.ErrorPreflightInvalid
}
