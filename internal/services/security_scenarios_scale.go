package services

// 场景防护规模四档（计划第 7 节）：单节点基准照搬 web/src/utils/ccRecommend.ts
// 的 SINGLE_NODE（该文件 40–45 行），按节点数均摊算法照搬其 share()（46–49 行：
// ceil(基准/节点数) 带下限——样本下限 5、4xx 次数 5、多 UA 2、速率 1；
// 「比例」类不均摊、统计窗口不随规模变化）。场景防护以后只认后端这一份；
// 前端切换由后续批次处理。
//
// 分档阈值：相邻两档基准 rps（20/40/120）的几何中点——
// personal↔business = √800 ≈ 28.284，business↔heavy = √4800 ≈ 69.282。
// 自动估计只在 personal/business/heavy 三档里选，api 只能由意图的 sites 手动指定。
//
// 等待室名额基准（ccRecommend 之外的新增常量，计划 8a 例值 max_active=500、
// capacity=5000、ttl=10 定标准档，其余档按流量量级推档）为初值，待实例校准。

import (
	"math"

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
	models.SecurityScenarioScalePersonal: {Key: models.SecurityScenarioScalePersonal, Window: 10, MinRequests: 20, RPSLimit: 20, Ratio4xx: 90, Count4xx: 30, UAThreshold: 5, SessionAnomaly: true, MaxActive: 100, QueueCapacity: 1000, QueueTTLMinutes: 10},
	models.SecurityScenarioScaleBusiness: {Key: models.SecurityScenarioScaleBusiness, Window: 10, MinRequests: 20, RPSLimit: 40, Ratio4xx: 80, Count4xx: 0, UAThreshold: 5, SessionAnomaly: true, MaxActive: 500, QueueCapacity: 5000, QueueTTLMinutes: 10},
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

// scaleShare 与 ccRecommend.ts share() 同语义：value>0 时 max(floor, ceil(value/nodes))。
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

// SecurityScenarioScaleFor 按 7 天请求数估计规模档：rps = 近 7 天请求数 ÷ 7 天
// 秒数（604800）÷ 节点数（非正按 1）。档位阈值 = 相邻基准的几何中点，恰在
// 中点归高档；自动估计只在 personal/business/heavy 三档里选。
func SecurityScenarioScaleFor(requests7d float64, nodeCount int) (string, float64) {
	nodes := nodeCount
	if nodes < 1 {
		nodes = 1
	}
	rps := requests7d / (7 * 24 * 3600) / float64(nodes)
	// 边界比较用「每节点请求数 × 周期秒」乘法形态（浮点精确：×2、÷2、÷1 均
	// 无舍入），恰在中点归高档；rps 仅作返回值。
	const thresholdPersonalBusiness = 28.284271247461902 // √(20×40)
	const thresholdBusinessHeavy = 69.282032302755092    // √(40×120)
	const weekSeconds = 7 * 24 * 3600
	perNode := requests7d / float64(nodes)
	switch {
	case perNode < thresholdPersonalBusiness*weekSeconds:
		return models.SecurityScenarioScalePersonal, rps
	case perNode < thresholdBusinessHeavy*weekSeconds:
		return models.SecurityScenarioScaleBusiness, rps
	default:
		return models.SecurityScenarioScaleHeavy, rps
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
