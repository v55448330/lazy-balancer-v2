package services

// 场景防护规模四档（计划第 7 节）：单节点基准照搬 web/src/utils/ccRecommend.ts
// 的 SINGLE_NODE（该文件 40–45 行），按节点数均摊算法照搬其 share()（46–49 行：
// ceil(基准/节点数) 带下限——样本下限 5、4xx 次数 5、多 UA 2、速率 1；
// 「比例」类不均摊、统计窗口不随规模变化）。场景防护以后只认后端这一份；
// 前端切换由后续批次处理。
//
// 自动估计分档（用户 2026-12-29 裁定「产品侧优化包全做」）：按站点参考吞吐速率
// （小时 P95 或日均 RPS）判定——<20 personal、<60 business、≥60 heavy；不再按节点数
// 除均（Caddy 本地指标是本机视角吞吐，均摊会随集群节点数扩大低估）。API 是业务形态
// 而非流量大小档位，自动估计永不返回 api，只能由站点业务形态手动选择。
//
// 等待室名额基准（ccRecommend 之外的新增常量，计划 8a 例值 max_active=500、
// capacity=5000、ttl=10 定标准档，其余档按流量量级推档）为初值，待实例校准。

import (
	"context"
	"math"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// SecurityScenarioScaleProfile 规模档的 CC 触发基准（按节点数均摊后的生效值）
// 与等待室名额基准。
type SecurityScenarioScaleProfile struct {
	Key string
	// Window CC 统计窗口（秒），不随节点数变化。
	Window int
	// MinRequests 样本下限（cc_min_requests）。
	MinRequests int
	// RPSLimit 请求速率阈值（cc_rps_limit）。
	RPSLimit int
	// Ratio4xx 4xx 比例（%），0=关闭（cc_4xx_ratio）。
	Ratio4xx int
	// Count4xx 4xx 次数，0=关闭（cc_4xx_count）。
	Count4xx int
	// UAThreshold 多 UA 阈值（cc_session_ua_threshold）。
	UAThreshold int
	// SessionAnomaly 会话异常检测（cc_session_anomaly）。
	SessionAnomaly bool
	// MaxActive 等待室名额基准（单节点；模板再乘强度倍率）。
	MaxActive int
	// QueueCapacity 等待室队列上限基准（不随强度缩放）。
	QueueCapacity int
	// QueueTTLMinutes 通行有效期（分钟）。
	QueueTTLMinutes int
}

// scenarioScaleProfiles 四档单节点基准（照搬 ccRecommend.ts SINGLE_NODE；
// 等待室三列为新增初值）。
var scenarioScaleProfiles = map[string]SecurityScenarioScaleProfile{
	models.SecurityScenarioScalePersonal: {Key: models.SecurityScenarioScalePersonal, Window: 10, MinRequests: 20, RPSLimit: 20, Ratio4xx: 90, Count4xx: 30, UAThreshold: 8, SessionAnomaly: true, MaxActive: 100, QueueCapacity: 1000, QueueTTLMinutes: 10},
	models.SecurityScenarioScaleBusiness: {Key: models.SecurityScenarioScaleBusiness, Window: 10, MinRequests: 20, RPSLimit: 40, Ratio4xx: 80, Count4xx: 0, UAThreshold: 8, SessionAnomaly: true, MaxActive: 500, QueueCapacity: 5000, QueueTTLMinutes: 10},
	models.SecurityScenarioScaleHeavy:    {Key: models.SecurityScenarioScaleHeavy, Window: 10, MinRequests: 50, RPSLimit: 120, Ratio4xx: 80, Count4xx: 0, UAThreshold: 10, SessionAnomaly: true, MaxActive: 2000, QueueCapacity: 20000, QueueTTLMinutes: 10},
	models.SecurityScenarioScaleAPI:      {Key: models.SecurityScenarioScaleAPI, Window: 10, MinRequests: 50, RPSLimit: 100, Ratio4xx: 0, Count4xx: 200, UAThreshold: 3, SessionAnomaly: true, MaxActive: 1000, QueueCapacity: 10000, QueueTTLMinutes: 10},
}

// scenarioScaleOrder 档位序（分档阈值沿 rps 基准升序）。
var scenarioScaleOrder = []string{
	models.SecurityScenarioScalePersonal, models.SecurityScenarioScaleBusiness,
	models.SecurityScenarioScaleHeavy, models.SecurityScenarioScaleAPI,
}

// 均摊下限（ccRecommend.ts SHARE_FLOOR：样本下限与 4xx 次数要求「填 5 以上」，
// 多 UA 1 等于第二个 UA 即触发；速率下限 1）。
const (
	scaleShareFloorMinRequests = 5
	scaleShareFloorCount4xx    = 5
	scaleShareFloorUAThreshold = 2
	scaleShareFloorRPS         = 1
)

// scenarioCCScaleBonusFactor CC 异常判据计数/样本/UA 基准的规模加成系数（相对中型 business=1.0）：
// 小型 0.5、中型 1.0、大型 2.0、API 1.5；比例/窗口/多 UA 开关不按规模加成。
func scenarioCCScaleBonusFactor(scaleKey string) float64 {
	switch scaleKey {
	case models.SecurityScenarioScalePersonal:
		return 0.5
	case models.SecurityScenarioScaleHeavy:
		return 2.0
	case models.SecurityScenarioScaleAPI:
		return 1.5
	default:
		return 1.0
	}
}

// scaleShare 与 ccRecommend.ts share() 同语义：value>0 时 max(floor, ceil(value/nodes))。
// scenarioClusterNodeCount 返回当前集群用于阈值均摊的节点数（本节点 + 已审批从节点，至少 1）。
func scenarioClusterNodeCount() int {
	database := db.GetDB()
	if database == nil {
		return 1
	}
	var slaves int
	if err := database.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM nodes WHERE COALESCE(is_approved,0)=1`).Scan(&slaves); err != nil || slaves < 0 {
		return 1
	}
	if slaves+1 < 1 {
		return 1
	}
	return slaves + 1
}

func scaleShare(value, floor, nodes int) int {
	if value <= 0 {
		return 0
	}
	shared := int(math.Ceil(float64(value) / float64(nodes)))
	if shared < floor {
		return floor
	}
	return shared
}

// SecurityScenarioScaleProfiles 返回四档单节点基准（档位序副本）。
func SecurityScenarioScaleProfiles() []SecurityScenarioScaleProfile {
	out := make([]SecurityScenarioScaleProfile, 0, len(scenarioScaleOrder))
	for _, key := range scenarioScaleOrder {
		out = append(out, scenarioScaleProfiles[key])
	}
	return out
}

// SecurityScenarioScaleProfileFor 取某档在给定节点数下的均摊基准；
// 节点数非正按单节点计（与前端同语义）。未知档位返回错误。
func SecurityScenarioScaleProfileFor(scale string, nodeCount int) (SecurityScenarioScaleProfile, error) {
	base, ok := scenarioScaleProfiles[scale]
	if !ok {
		return SecurityScenarioScaleProfile{}, &ValidationError{Key: "security.scenarioScaleUnknown", Args: []any{scale}}
	}
	nodes := nodeCount
	if nodes < 1 {
		nodes = 1
	}
	out := base
	out.MinRequests = scaleShare(base.MinRequests, scaleShareFloorMinRequests, nodes)
	out.RPSLimit = scaleShare(base.RPSLimit, scaleShareFloorRPS, nodes)
	out.Count4xx = scaleShare(base.Count4xx, scaleShareFloorCount4xx, nodes)
	out.UAThreshold = scaleShare(base.UAThreshold, scaleShareFloorUAThreshold, nodes)
	// Ratio4xx 是「比例」类，不均摊；Window/SessionAnomaly/等待室基准不均摊
	// （等待室名额按节点独立，模板按单节点基准取）。
	return out, nil
}

// SecurityScenarioScaleForRPS 按参考吞吐速率（RPS）估计网页规模档：
// <20 小型、20–60 企业、≥60 大型；自动估计永不返回 api（业务形态由手动选择）。
func SecurityScenarioScaleForRPS(rps float64) string {
	switch {
	case rps < 20:
		return models.SecurityScenarioScalePersonal
	case rps < 60:
		return models.SecurityScenarioScaleBusiness
	default:
		return models.SecurityScenarioScaleHeavy
	}
}

// SecurityScenarioWaitingRoomBaseline 等待室基准：名额 = 规模档基准 × 强度倍率
// （向上取整，下限 1）；队列容量与通行有效期不随倍率缩放（容量是队列上限
// 不是灵敏度旋钮）。未知档位返回错误。
func SecurityScenarioWaitingRoomBaseline(scale string, multiplier float64) (SecurityScenarioScaleProfile, error) {
	base, ok := scenarioScaleProfiles[scale]
	if !ok {
		return SecurityScenarioScaleProfile{}, &ValidationError{Key: "security.scenarioScaleUnknown", Args: []any{scale}}
	}
	if multiplier <= 0 || multiplier > scenarioCCOrWaitMultiplierMax {
		return SecurityScenarioScaleProfile{}, &ValidationError{Key: "security.scenarioOverrideInvalid", Args: []any{SecurityScenarioOverrideWaitingRoomMultiplier, multiplier}}
	}
	base.MaxActive = int(math.Ceil(float64(base.MaxActive) * multiplier))
	if base.MaxActive < 1 {
		base.MaxActive = 1
	}
	return base, nil
}
