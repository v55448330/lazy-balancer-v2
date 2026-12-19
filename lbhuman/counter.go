package lbhuman

import (
	"sync"
	"time"
)

// 触发计数器（CC 检测）：(rule, IP) → 滑窗统计。
// 分片 map（16 分片互斥），窗口过期自动重置，空闲条目由 janitor 定期清理。
// 零磁盘 I/O，与 lbreqmon 分片模型同源。

const ccShards = 16

// ccUASetCap 单计数器 UA 指纹集合硬上限（与挑战材料表 challengeMaterialCap
// 同口径）：distinct-UA 洪峰（session_anomaly 开启 + 高 rpsLimit + 长窗口）
// 不得无界增长内存。超帽只递增请求计数、不再存新键——UASetSize 饱和在帽上，
// 会话异常判定（UASetSize > 阈值，阈值上限 100 ≪ 帽）语义不倒退。
const ccUASetCap = 2000

// CCWindowStats 单 (rule, IP) 滑窗统计快照（值拷贝，不携带共享 map——
// UASetSize 在分片锁内取 len(UASet)，锁外读快照无数据竞争）。
type CCWindowStats struct {
	WindowStart int64 // 窗口起点（unix 秒）
	Count       int   // 窗口内请求数
	Status4xx   int   // 窗口内 4xx 数
	UASetSize   int   // 窗口内不同 UA 指纹数（会话异常检测；饱和于 ccUASetCap）
	WindowSec   int   // 本计数器登记的窗口秒数（janitor 按窗口保留）
}

// ccEntry 分片内活计数器（UASet 仅在分片锁内读写；对外只发值快照）。
// UASet 是集合语义（判定只用 len）——值用 struct{} 零字节，不存无消费方的计数。
type ccEntry struct {
	WindowStart int64
	Count       int
	Status4xx   int
	UASet       map[string]struct{}
	WindowSec   int
}

func (e *ccEntry) snapshot() CCWindowStats {
	return CCWindowStats{WindowStart: e.WindowStart, Count: e.Count, Status4xx: e.Status4xx, UASetSize: len(e.UASet), WindowSec: e.WindowSec}
}

type ccShard struct {
	mu sync.Mutex
	m  map[string]*ccEntry // key = rule|ip
}

var (
	ccCounters [ccShards]ccShard
	ccOnce     sync.Once
)

func ccInit() {
	ccOnce.Do(func() {
		for i := range ccCounters {
			ccCounters[i].m = map[string]*ccEntry{}
		}
	})
}

func ccShardFor(key string) *ccShard {
	h := uint32(0)
	for i := 0; i < len(key); i++ {
		h = h*31 + uint32(key[i])
	}
	return &ccCounters[h%ccShards]
}

// ccRecord 记录一次请求并返回窗口统计（窗口过期自动重置）。
// 窗口=windowSec 秒滑窗（起点对齐窗口边界，非严格滑窗——近似滚动窗口，
// 与既有安全事件窗口同语义）。
func ccRecord(key string, windowSec int, is4xx bool, uaFp string) CCWindowStats {
	ccInit()
	shard := ccShardFor(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	now := timeNow().Unix()
	st, ok := shard.m[key]
	if !ok {
		st = &ccEntry{UASet: map[string]struct{}{}, WindowSec: windowSec}
		shard.m[key] = st
	}
	if now-st.WindowStart >= int64(windowSec) {
		// 窗口过期重置
		st.WindowStart = now
		st.Count = 0
		st.Status4xx = 0
		st.UASet = map[string]struct{}{}
	}
	st.WindowSec = windowSec
	st.Count++
	if is4xx {
		st.Status4xx++
	}
	if uaFp != "" {
		if _, known := st.UASet[uaFp]; known || len(st.UASet) < ccUASetCap {
			st.UASet[uaFp] = struct{}{}
		}
		// 超帽的新 UA 不存键：请求/4xx 计数照常，集合饱和在帽上。
	}
	return st.snapshot()
}

// ccJanitor 定期清理空闲条目：无活动超过 max(300s, 窗口长度) 即删。
// 短窗口（≤300s）保持 5 分钟清理语义；长窗口活计数器保留至窗口到期，
// 不被固定 cutoff 误删。
func ccJanitor() {
	ccInit()
	now := timeNow().Unix()
	for i := range ccCounters {
		shard := &ccCounters[i]
		shard.mu.Lock()
		for k, st := range shard.m {
			retain := int64(300)
			if int64(st.WindowSec) > retain {
				retain = int64(st.WindowSec)
			}
			if now-st.WindowStart >= retain {
				delete(shard.m, k)
			}
		}
		shard.mu.Unlock()
	}
}

func init() {
	go func() {
		ticker := time.NewTicker(time.Minute)
		for range ticker.C {
			ccJanitor()
		}
	}()
}

// ccMinRequestsFloor/ccMinRequestsMax/cc4xxCountMax 与 LB 写侧归一同一合法域
// （下限 5 防单次 404 即挑战；上界 500）。
const (
	ccMinRequestsFloor = 5
	ccMinRequestsMax   = 500
	cc4xxCountMax      = 500
)

// ccThresholds 一次判定的策略阈值集（渲染配置下发，handler 持有）。
type ccThresholds struct {
	RPSLimit       int  // 突刺阈值（次/秒 × 窗口秒）
	Ratio4xx       int  // 4xx 比例阈值（%）
	MinRequests    int  // 样本下限（4xx 比例与会话异常共用；≤0 判定侧回落 20）
	Count4xx       int  // 4xx 次数阈值（0=关）
	SessionUACount int  // 会话异常 UA 数阈值
	SessionAnomaly bool // 会话异常开关
}

// CCTriggerResult CC 触发判定结果。Reason 保持既有优先级主原因；
// MatchedReasons 记录同一快照同时满足的全部条件，仅用于触发取证。
type CCTriggerResult struct {
	Triggered      bool
	Reason         string   // "rps_spike" | "4xx_ratio" | "4xx_count" | "session_anomaly"
	MatchedReasons []string // 与判定优先级同序；未触发为 nil
}

// evalCC 判定是否触发 CC（突刺/4xx 比例/4xx 次数/会话异常）。
// 阈值来自渲染配置（自动封禁 CC 检测规则）；窗口长度由 stats.WindowSec 携带
// （计数器登记值），不再单独传参。
func evalCC(stats CCWindowStats, th ccThresholds) CCTriggerResult {
	var reasons []string
	// 真 RPS 语义：窗口总计数 > rps × 窗口秒数才触发（旧实现直接比 Count，
	// 40+10s=平均 4 RPS 即触发——现代页面首屏 30-80 资源正常用户即被挑战）。
	if th.RPSLimit > 0 && stats.WindowSec > 0 && stats.Count > th.RPSLimit*stats.WindowSec {
		reasons = append(reasons, "rps_spike")
	}
	// 样本下限：4xx 比例是统计量，样本太少不可信。≤0 回落缺省 20（防御带外
	// 直写 0 使比例在小样本即触发；LB 写侧已归一，此处兜底同域）。
	minRequests := th.MinRequests
	if minRequests <= 0 {
		minRequests = 20
	}
	if th.Ratio4xx > 0 && stats.Count >= minRequests && stats.Status4xx*100 >= stats.Count*th.Ratio4xx {
		reasons = append(reasons, "4xx_ratio")
	}
	// 4xx 次数：绝对计数触发，独立于比例——不受样本下限约束、不被正常请求
	// 稀释（登录失败等「少量 401 即挑战」场景）。0=关。
	if th.Count4xx > 0 && stats.Status4xx >= th.Count4xx {
		reasons = append(reasons, "4xx_count")
	}
	// 会话异常：UA 数超阈+同一样本下限——独立于 RPS 阈值，
	// 避免被 rps_spike 优先级遮蔽而无法单独观测该触发类型。
	if th.SessionAnomaly && th.SessionUACount > 0 && stats.UASetSize > th.SessionUACount && stats.Count >= minRequests {
		reasons = append(reasons, "session_anomaly")
	}
	if len(reasons) == 0 {
		return CCTriggerResult{}
	}
	// Reason 仍是原先首个命中条件，统计、通知与自动封禁归因不变。
	return CCTriggerResult{Triggered: true, Reason: reasons[0], MatchedReasons: reasons}
}
