package handlers

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// clusterReportMaxBytes 限制节点上报请求体大小（协议常量单源见
// models.ClusterReportMaxBytes；从节点发送侧按同一值裁剪）。
const clusterReportMaxBytes = models.ClusterReportMaxBytes

func (h *Handlers) GetClusterStatus(c *gin.Context) {
	if !h.requireClusterService(c) {
		return
	}
	status, err := h.clusterService.Status(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, clusterErrorKeyedResponse(http.StatusInternalServerError, "cluster.statusReadFailed", err))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Message: apimsg.T("common.querySucceeded"), MessageKey: "common.querySucceeded", Data: status})
}

func (h *Handlers) ListClusterNodes(c *gin.Context) {
	if !h.requireMaster(c) {
		return
	}
	nodes, err := h.clusterService.Nodes(c.Request.Context(), time.Now())
	if err != nil {
		c.JSON(http.StatusInternalServerError, clusterErrorKeyedResponse(http.StatusInternalServerError, "cluster.nodesReadFailed", err))
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Message: apimsg.T("common.querySucceeded"), MessageKey: "common.querySucceeded", Data: nodes})
}

func (h *Handlers) ReportClusterNode(c *gin.Context) {
	// 导入窗口 fast-fail——上报写 nodes 瞬态列与分区上报缓存，
	// 导入全量替换 nodes 时窗口写入会被覆盖或阻塞至 busy_timeout。
	if rejectNodeWriteDuringImport(c) {
		return
	}
	var req models.ClusterReport
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, clusterReportMaxBytes)
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, clusterErrorKeyedResponse(http.StatusBadRequest, "cluster.nodeReportMalformed", err))
		return
	}
	nodeID := c.GetInt("cluster_node_id")
	recordDetached := func(result string) {
		services.RecordAuditLog("system", "脱离", "集群节点", services.FormatAuditDetail(services.AuditTextPart("audit.nodeNumber", nodeID), services.AuditResultPart(result)), c.ClientIP())
	}
	// 与快照端点对称加 requireMaster——降级主节点残留 nodes 行时,
	// 旧从节点上报照常写入(无审批),再提升后旧令牌静默重组集群。
	// detached 需先解码再进门，才能给主节点门的拒绝留下同资源失败审计。
	if !h.requireMaster(c) {
		if req.Detached {
			result := "failed"
			if c.Writer.Status() == http.StatusForbidden {
				result = "blocked"
			}
			recordDetached(result)
		}
		return
	}
	if req.Detached {
		if err := h.clusterService.DeleteNode(c.Request.Context(), nodeID); err != nil {
			if errors.Is(err, services.ErrNotMasterNode) {
				recordDetached("blocked")
				clusterMasterForbidden(c, err)
				return
			}
			if errors.Is(err, services.ErrNodeNotFound) {
				// 从端重试脱离通知（DELETE 成功但响应丢失）时节点已不存在：
				// 按幂等成功应答，从端据 200 停止重试；500 会让从端按
				// 「服务端故障」持续重试并写入 last_sync_error。
				c.JSON(http.StatusOK, apimsg.Envelope(0, "cluster.nodeNotInCluster"))
				return
			}
			recordDetached("failed")
			c.JSON(http.StatusInternalServerError, clusterErrorKeyedResponse(http.StatusInternalServerError, "cluster.nodeDetachFailed", err))
			return
		}
		recordDetached("success")
		c.JSON(http.StatusOK, apimsg.Envelope(0, "cluster.nodeDetached"))
		return
	}
	if err := h.clusterService.ReportNode(c.Request.Context(), nodeID, req, time.Now()); err != nil {
		if errors.Is(err, services.ErrNotMasterNode) {
			clusterMasterForbidden(c, err)
			return
		}
		if errors.Is(err, services.ErrNodeNotFound) {
			// 节点已被主节点删除：身份不存在的 404 语义（同族端点一致）。
			// 注意：404 本身不终止从端上报循环——从端上报客户端对任何 ≥400
			// 都只当作一次可重试失败（cluster_report.go），真正让循环停下的是
			// 下一轮 Pull 的 401（令牌已撤销）。404 的收益是排障语义准确
			// （「身份不存在」而非「服务端故障」），不是停止重试。
			c.JSON(http.StatusNotFound, clusterErrorKeyedResponse(http.StatusNotFound, "cluster.nodeAlreadyRemoved", err))
			return
		}
		c.JSON(http.StatusInternalServerError, clusterErrorKeyedResponse(http.StatusInternalServerError, "cluster.nodeReportFailed", err))
		return
	}
	// 自动封禁证据合并（从节点不判定，主节点合并主从两侧证据后判定）：节点
	// 身份与令牌已在 clusterTokenAuth 钉扎，载荷来自已认证的从节点。放在状态
	// 落库成功之后、应答之前。
	//
	// 两种「不得 ACK」严格分开：
	//   - 条目级问题（畸形/超龄/重复批/用户停用）在合并函数内逐条消化并返回
	//     nil——合并是附带动作，绝不让节点状态上报失败（否则从节点会被误判
	//     离线），重复批/停用证据按已处置 ACK，从节点清在途批；
	//   - 合并未能进行（配置读取等瞬时失败）返回错误：此刻证据未入桶，若仍
	//     应答 200，从节点会把整批未合并证据当已接收清掉（假确认丢证据，库
	//     恢复后无从补回）。以 503+稳定键应答，从节点保留本批原批次号重发，
	//     主端按 (节点, 批次号) 幂等去重，恢复后重发恰好计一次。
	if err := services.MergeSlaveAutobanEvidence(nodeID, req.AppliedVersion, req.AutobanEvidence); err != nil {
		c.JSON(http.StatusServiceUnavailable, clusterErrorKeyedResponse(http.StatusServiceUnavailable, "cluster.autobanEvidenceMergeUnavailable", err))
		return
	}
	c.JSON(http.StatusOK, apimsg.Envelope(0, "cluster.nodeStatusUpdated"))
}
