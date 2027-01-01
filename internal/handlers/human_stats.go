package handlers

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"

	"github.com/gin-gonic/gin"
)

// humanAdminClient 人机验证运行态/统计共用的 Caddy admin HTTP 客户端（与
// reqMonClient 同模式）：单源共享，面板 2s 轮询下连接池跨请求复用，避免各
// 端点各自新建 client/各自维护超时形态。2s 超时，不阻塞总览加载。
var humanAdminClient = &http.Client{Timeout: 2 * time.Second}

// GetHumanVerifyStats GET /security/human/stats：人机验证挑战统计（Caddy admin
// /lb/human/stats 拉取；端点缺失=旧二进制，返回全零不报错——与 l4-conn-stats
// 同容错口径）。2s 超时，不阻塞总览加载。
// 计数为进程累计（重启归零）：挑战成功不落安全事件（2026-11-13 约定），
// 通过数/通过率以本端点为权威源；CC「封禁」响应退役后不再有 bans。
// events_dropped/events_deliver_failed/events_shutdown_lost 为人机事件上报的
// 丢失对账计数（lbhuman/events.go 契约：队列满丢弃/投递失败丢弃/关停预算内
// 未投递丢弃），cc_triggers 为 CC 触发原因分布——代理原样透传，丢失量与触发
// 分布必须可对账，不得在面板代理层静默丢弃（键集与插件 humanStatsPayload
// 互锁钉测：connections_list_test.go）。
func (h *Handlers) GetHumanVerifyStats(c *gin.Context) {
	// cc_triggers 原样透传：既有四原因键（rps_spike / 4xx_ratio / 4xx_count /
	// session_anomaly）之外，路径规则按「path:<规则 id>」计数，键集随站点配置
	// 变化，代理层不枚举。queue_* 为等待室计数（排队中 / 累计准入 / 累计拒绝）。
	type stats struct {
		Challenges          int64            `json:"challenges"`
		Passes              int64            `json:"passes"`
		Fails               int64            `json:"fails"`
		CCTriggers          map[string]int64 `json:"cc_triggers"`
		QueueWaiting        int64            `json:"queue_waiting"`
		QueueAdmittedTotal  int64            `json:"queue_admitted_total"`
		QueueRejectedTotal  int64            `json:"queue_rejected_total"`
		EventsDropped       int64            `json:"events_dropped"`
		EventsDeliverFailed int64            `json:"events_deliver_failed"`
		EventsShutdownLost  int64            `json:"events_shutdown_lost"`
	}
	out := stats{CCTriggers: map[string]int64{}}
	// 未装配 cfg 的嵌入/测试形态：与 metricsOverviewOrZero / 指标系列端点
	// 同口径返回零值 200，不得裸解引用配置 panic（gin Recovery 500）。
	if h == nil || h.cfg == nil || h.cfg.CaddyAdminURL == "" {
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: out})
		return
	}
	resp, err := humanAdminClient.Get(h.cfg.CaddyAdminURL + "/lb/human/stats")
	if err != nil {
		// 降级容错（旧二进制/端点缺失/超时返回全零不报错）但必须留痕：
		// 按状态转换去重（首报 warn、恢复 info），响应面固定零值。
		services.LogConfigReadFailure("human-verify-stats", fmt.Errorf("人机验证统计拉取失败（返回全零）: %w", err))
	} else {
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			services.LogConfigReadFailure("human-verify-stats", fmt.Errorf("人机验证统计端点返回 %d（返回全零）", resp.StatusCode))
		} else {
			var tmp stats
			if derr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tmp); derr != nil {
				services.LogConfigReadFailure("human-verify-stats", fmt.Errorf("人机验证统计响应解析失败（返回全零）: %w", derr))
			} else {
				if tmp.CCTriggers == nil {
					tmp.CCTriggers = map[string]int64{}
				}
				out = tmp
				services.LogConfigReadRecovered("human-verify-stats")
			}
		}
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: out})
}
