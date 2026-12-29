package services

// 规模分档测试：单节点基准照搬 web/src/utils/ccRecommend.ts、节点均摊与下限、
// rps 估计的档位边界（相邻基准的几何中点）。
import (
	"math"
	"testing"

	"lazy-balancer-v2/internal/models"
)

// TestSecurityScenarioScaleProfilesSingleNode 单节点基准 = ccRecommend.ts SINGLE_NODE 逐字段。
func TestSecurityScenarioScaleProfilesSingleNode(t *testing.T) {
	cases := []struct {
		key      string
		window   int
		minReq   int
		rps      int
		ratio4xx int
		count4xx int
		ua       int
	}{
		{models.SecurityScenarioScalePersonal, 10, 20, 20, 90, 30, 8},
		{models.SecurityScenarioScaleBusiness, 10, 20, 40, 80, 0, 8},
		{models.SecurityScenarioScaleHeavy, 10, 50, 120, 80, 0, 10},
		{models.SecurityScenarioScaleAPI, 10, 50, 100, 0, 200, 3},
	}
	for _, tc := range cases {
		p, err := SecurityScenarioScaleProfileFor(tc.key, 1)
		if err != nil {
			t.Fatalf("档位 %s 读取失败: %v", tc.key, err)
		}
		if p.Window != tc.window || p.MinRequests != tc.minReq || p.RPSLimit != tc.rps ||
			p.Ratio4xx != tc.ratio4xx || p.Count4xx != tc.count4xx || p.UAThreshold != tc.ua || !p.SessionAnomaly {
			t.Fatalf("档位 %s 基准不符: %+v", tc.key, p)
		}
	}
	if _, err := SecurityScenarioScaleProfileFor("nope", 1); err == nil {
		t.Fatalf("未知规模档应报错")
	}
}

// TestSecurityScenarioScaleProfileNodeSharing 节点均摊 = ceil(基准/节点数)，带下限
// （样本下限 5、4xx 次数 5、多 UA 2、速率 1），与前端 share() 同语义。
func TestSecurityScenarioScaleProfileNodeSharing(t *testing.T) {
	p, err := SecurityScenarioScaleProfileFor(models.SecurityScenarioScalePersonal, 3)
	if err != nil {
		t.Fatalf("读取失败: %v", err)
	}
	if p.RPSLimit != 7 || p.MinRequests != 7 || p.Count4xx != 10 || p.UAThreshold != 3 || p.Window != 10 || p.Ratio4xx != 90 {
		t.Fatalf("3 节点均摊不符: %+v", p)
	}
	// 下限保护：节点数极大时样本下限不为 0。
	p, err = SecurityScenarioScaleProfileFor(models.SecurityScenarioScaleHeavy, 1000)
	if err != nil {
		t.Fatalf("读取失败: %v", err)
	}
	if p.MinRequests != 5 || p.UAThreshold != 2 || p.RPSLimit != 1 {
		t.Fatalf("均摊下限不符: %+v", p)
	}
	// 节点数非法按单节点。
	p, err = SecurityScenarioScaleProfileFor(models.SecurityScenarioScaleBusiness, 0)
	if err != nil {
		t.Fatalf("读取失败: %v", err)
	}
	if p.RPSLimit != 40 {
		t.Fatalf("非法节点数应按单节点: %+v", p)
	}
}

// TestSecurityScenarioScaleForBoundaries 分档阈值按参考速率 <20 / 20..60 / ≥60 划档，
// 恰在分界点归高档（2026-12-29 裁定口径：不按节点数除均，下界对齐小型基准 20）。
func TestSecurityScenarioScaleForBoundaries(t *testing.T) {
	cases := []struct {
		rps  float64
		want string
	}{
		{20, models.SecurityScenarioScaleBusiness},
		{19.99, models.SecurityScenarioScalePersonal},
		{60, models.SecurityScenarioScaleHeavy},
		{59.99, models.SecurityScenarioScaleBusiness},
		{0, models.SecurityScenarioScalePersonal},
	}
	for _, tc := range cases {
		if scale := SecurityScenarioScaleForRPS(tc.rps); scale != tc.want {
			t.Fatalf("rps=%v: 档位=%s, want %s", tc.rps, scale, tc.want)
		}
	}
}

// TestSecurityScenarioScaleForNeverReturnsAPI 自动估计只在 personal/business/heavy 三档里选。
func TestSecurityScenarioScaleForNeverReturnsAPI(t *testing.T) {
	if scale := SecurityScenarioScaleForRPS(math.MaxFloat64 / 4); scale != models.SecurityScenarioScaleHeavy {
		t.Fatalf("超大流量应归 heavy, got %s", scale)
	}
}

// TestSecurityScenarioScaleWaitingRoom 等待室名额基准按规模档取常量、乘强度系数；
// 队列容量不随强度缩放（容量是队列上限不是灵敏度旋钮）。
func TestSecurityScenarioScaleWaitingRoom(t *testing.T) {
	cases := []struct {
		scale      string
		mult       float64
		maxActive  int
		capacity   int
		ttlMinutes int
	}{
		{models.SecurityScenarioScalePersonal, 1, 100, 1000, 10},
		{models.SecurityScenarioScaleBusiness, 1, 500, 5000, 10},
		{models.SecurityScenarioScaleHeavy, 1, 2000, 20000, 10},
		{models.SecurityScenarioScaleAPI, 1, 1000, 10000, 10},
		{models.SecurityScenarioScaleBusiness, 0.75, 375, 5000, 10},
		{models.SecurityScenarioScaleBusiness, 2, 1000, 5000, 10},
		{models.SecurityScenarioScalePersonal, 0.5, 50, 1000, 10},
	}
	for _, tc := range cases {
		got, err := SecurityScenarioWaitingRoomBaseline(tc.scale, tc.mult)
		if err != nil {
			t.Fatalf("等待室基准读取失败 (%s): %v", tc.scale, err)
		}
		if got.MaxActive != tc.maxActive || got.QueueCapacity != tc.capacity || got.QueueTTLMinutes != tc.ttlMinutes {
			t.Fatalf("等待室基准 (%s ×%v) 不符: %+v", tc.scale, tc.mult, got)
		}
	}
	if _, err := SecurityScenarioWaitingRoomBaseline("nope", 1); err == nil {
		t.Fatalf("未知规模档应报错")
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
