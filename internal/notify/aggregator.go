package notify

// 拦截聚合降噪（sec.blocked_aggregate）：滚动窗口（默认 5 分钟，进程内
// 状态）窗末单发最高级别 1 条——低于 info 阈值（默认 10 次）不通知；
// info≤count<warnAt → info、warnAt≤count<criticalAt → warn、
// count≥criticalAt → critical，每窗至多 1 条（与挑战聚合 sec.challenge_summary
// 同形态）。窗内不逐级补发：中途发布把一次持续攻击拆成多条逐级告警，
// 窗末单发既降噪又保留最终严重度。
//
// 聚合正文同时披露挑战数与自动封禁数：挑战（action=challenged）由摄取
// 主路径与 IPC 路径经 RecordChallengeEvent 计数；自动封禁在
// PublishAutobanTriggered 内累计。两者都只记入已开启的窗口（不单独开窗，
// 避免挑战流量把聚合变成逐请求通知）。
//
// 窗口状态进程内，重启即新窗口（无正确性影响——事实已在安全事件库）。

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	blockedWindow     = 5 * time.Minute
	blockedInfoAt     = 10  // 窗口累计 ≥10 → info（最低触发阈值；低于此不通知）
	blockedWarnAt     = 50  // 窗口累计 ≥50 → warn（内置默认；可被 notify_settings 阈值覆盖）
	blockedCriticalAt = 200 // 窗口累计 ≥200 → critical（内置默认；可被 notify_settings 阈值覆盖）

)

// MinBlockedInfoAt 拦截聚合 info 阈值下限=1（低于 1 会让窗末判级永不触发，
// 告警静默消失；配置/校验单源）。
const MinBlockedInfoAt = 1

// MinBlockedWarnAt 两档口径（无 info 键）存量配置的 warn 阈值下限=info 起点：
// 读侧对存量值仍按它抬升（写侧新口径为三档严格递增，不再使用本下限）。
const MinBlockedWarnAt = blockedInfoAt

type blockedWindowState struct {
	start      time.Time
	count      int
	challenges int
	autobans   int
	topRule    map[string]int
	topIP      map[string]int
	topPath    map[string]int
	// 三档阈值在窗口开启时快照（BlockedThresholdsAll 严格递增校验后回传）。
	infoAt, warnAt, criticalAt int
}

var (
	blockedMu        sync.Mutex
	blockedCurrent   *blockedWindowState
	blockedInitWheel sync.Once
	blockedFlushCh   chan struct{}
)

// RecordBlockedEvent 安全事件摄取拦截分支调用：计数（窗内静默），仅在窗口
// 跨期切换时随返回值带出旧窗结算事件（窗末单发）。ruleName 为命中规则名
// （TOP 统计维度）。发布恒走包级 Publish（无发布器注入缝）——需要隔离断言
// 时以包级总线状态为准。
func RecordBlockedEvent(ruleName, clientIP, path string) {
	for _, evt := range recordBlocked(ruleName, clientIP, path) {
		Publish(evt)
	}
}

// recordBlocked 窗内累计计数，返回需要发布的事件（仅窗口跨期时带旧窗结算
// 1 条；纯内存，便于单测直接断言级别与文案而不依赖总线）。调用方负责发布。
func recordBlocked(ruleName string, extra ...string) []Event {
	blockedInitWheel.Do(func() {
		blockedFlushCh = make(chan struct{})
		go blockedFlushLoop()
	})
	blockedMu.Lock()
	defer blockedMu.Unlock()
	now := time.Now()
	var settled []Event
	if blockedCurrent != nil && now.Sub(blockedCurrent.start) >= blockedWindow {
		// 窗口跨期且 flush 尚未跑：先结算旧窗（窗末单发），不让旧窗数据被
		// 新窗覆盖丢失；再开新窗。新窗首条累计低于阈值，本轮不会再结算。
		if evt := buildBlockedWindowEvent(blockedCurrent); evt != nil {
			settled = append(settled, *evt)
		}
		blockedCurrent = nil
	}
	if blockedCurrent == nil {
		// 阈值在窗口开启时取一次快照：窗口内配置变更下一窗口生效，且不必
		// 每个拦截事件都查一次库。
		infoAt, warnAt, criticalAt := BlockedThresholdsAll()
		blockedCurrent = &blockedWindowState{
			start: now, topRule: map[string]int{}, topIP: map[string]int{}, topPath: map[string]int{},
			infoAt: infoAt, warnAt: warnAt, criticalAt: criticalAt,
		}
	}
	w := blockedCurrent
	w.count++
	if ruleName != "" {
		w.topRule[ruleName]++
	}
	if len(extra) > 0 && extra[0] != "" {
		w.topIP[extra[0]]++
	}
	if len(extra) > 1 {
		path := extra[1]
		if i := strings.IndexByte(path, '?'); i >= 0 {
			path = path[:i]
		}
		if path != "" {
			w.topPath[path]++
		}
	}
	return settled
}

// RecordChallengeEvent 摄取到 action=challenged 事件时调用（主路径与 IPC
// 路径）。failed 表示本次挑战验证失败（human_failed / IPC kind=fail）；
// 挑战统计与拦截聚合共用 10/50/200 阈值，正文同时披露发放与失败数。
func RecordChallengeEvent(reason, ip string, failed ...bool) {
	blockedMu.Lock()
	if w := blockedCurrent; w != nil {
		w.challenges++
	}
	blockedMu.Unlock()
	recordChallengeSummary(challengeReasonLabel(reason), ip, len(failed) > 0 && failed[0])
}

// challengeReasonLabel 挑战原因展示标签归一：摄取两条路径分别传机器 ID
// （cc_rps_spike / human_failed / WAF 规则号）与展示名（规则名），直接计数会
// 让 TOP 原因同时出现两种形态。已知机器 token 映射中文标签，数字规则号加
// 「规则 」前缀，其余（已是展示名）原样透传。
func challengeReasonLabel(reason string) string {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		return ""
	}
	if _, err := strconv.Atoi(reason); err == nil {
		return "规则 " + reason
	}
	if token, ok := strings.CutPrefix(reason, "cc_"); ok {
		if label := ccChallengeReasonLabel(token); label != "" {
			return label
		}
		return "CC 挑战"
	}
	switch reason {
	case "human_failed":
		return "人机验证失败"
	case "human_challenge":
		return "人机验证挑战"
	case "cc_rate_reject":
		return "限流拒绝"
	}
	return reason
}

// ccChallengeReasonLabel CC 触发原因 token → 中文标签（与自动封禁备注同一
// 词表；notify 包不得反向依赖 services，故在本包维护展示映射）。
func ccChallengeReasonLabel(token string) string {
	switch token {
	case "session_anomaly":
		return "多 UA"
	case "rps_spike":
		return "突刺"
	case "4xx_ratio":
		return "4xx激增"
	case "4xx_count":
		return "4xx次数"
	}
	return ""
}

// recordAutobanInWindow 自动封禁计数（PublishAutobanTriggered 内调用）：
// 同样只累加到已开启窗口，不单独开窗。
func recordAutobanInWindow() {
	blockedMu.Lock()
	if w := blockedCurrent; w != nil {
		w.autobans++
	}
	blockedMu.Unlock()
}

func blockedFlushLoop() {
	t := time.NewTicker(blockedWindow)
	defer t.Stop()
	for range t.C {
		select {
		case <-blockedFlushCh:
			return
		default:
		}
		flushBlockedWindow()
	}
}

// buildBlockedWindowEvent 窗口结算：窗末按累计数判最高级别单发 1 条
// （count < infoAt 不发布；info/warn/critical 三档见 BlockedThresholdsAll）。
// flush 结算与 recordBlocked 跨期结算共用，保证每窗至多 1 条且不丢数据。
func buildBlockedWindowEvent(w *blockedWindowState) *Event {
	if w == nil || w.count == 0 {
		return nil
	}
	infoAt := w.infoAt
	if infoAt <= 0 {
		infoAt = blockedInfoAt
	}
	if w.count < infoAt {
		return nil // 低于最低阈值：不发布
	}
	evt := blockedEventAtLevel(w, blockedWindowLevel(w))
	return &evt
}

// takeBlockedWindowEvent 取走当前窗口并结算（窗末单发最高级别 1 条，无=
// 不发布）。recordBlocked 跨期已结算的旧窗不经此路径（指针已切换，无二次
// 发布）。
func takeBlockedWindowEvent() *Event {
	blockedMu.Lock()
	w := blockedCurrent
	blockedCurrent = nil
	blockedMu.Unlock()
	return buildBlockedWindowEvent(w)
}

func flushBlockedWindow() {
	if evt := takeBlockedWindowEvent(); evt != nil {
		Publish(*evt)
	}
}

// blockedWindowLevel 窗口累计数对应的级别（阈值快照优先，缺省回落当前配置）。
func blockedWindowLevel(w *blockedWindowState) Level {
	warnAt, criticalAt := w.warnAt, w.criticalAt
	if warnAt <= 0 || criticalAt <= 0 {
		_, warnAt, criticalAt = BlockedThresholdsAll()
	}
	if criticalAt > 0 && w.count >= criticalAt {
		return LevelCritical
	}
	if warnAt > 0 && w.count >= warnAt {
		return LevelWarn
	}
	return LevelInfo
}

// blockedEventAtLevel 按指定级别构造聚合事件（Fields 序=目录模板参数序：
// 1 跨度 2 拦截 3 挑战 4 自动封禁 5 TOP 规则 6 TOP IP 7 TOP 路径）。
func blockedEventAtLevel(w *blockedWindowState, level Level) Event {
	topStr := topCounts(w.topRule, 3, "×")
	topIP := topCounts(w.topIP, 3, "×")
	topPath := topCounts(w.topPath, 3, "×")
	span := blockedSpanLabel(time.Since(w.start))
	return Event{
		Type: EvtBlockedAggregate, Level: level,
		Title: "拦截事件聚合",
		Body: fmt.Sprintf("%s内拦截 %d 次 / 挑战 %d 次 / 自动封禁 %d 次（TOP 规则：%s；TOP IP：%s；TOP 路径：%s）",
			span, w.count, w.challenges, w.autobans, topStr, topIP, topPath),
		Fields: map[string]string{
			"1": span,
			"2": fmt.Sprint(w.count),
			"3": fmt.Sprint(w.challenges),
			"4": fmt.Sprint(w.autobans),
			"5": topStr,
			"6": topIP,
			"7": topPath,
		},
	}
}

// blockedSpanLabel 聚合窗口实际跨度的可读文案（<1 分钟按秒，其余按分钟；
// 非整分钟保留 1 位小数）。
func blockedSpanLabel(span time.Duration) string {
	if span < time.Minute {
		s := int(span.Round(time.Second) / time.Second)
		if s < 1 {
			s = 1
		}
		return fmt.Sprintf("%d 秒", s)
	}
	rounded := span.Round(10 * time.Second)
	if rounded%time.Minute == 0 {
		return fmt.Sprintf("%d 分钟", int(rounded/time.Minute))
	}
	return fmt.Sprintf("%.1f 分钟", rounded.Minutes())
}

type ruleCount struct {
	name  string
	count int
}

func topCounts(m map[string]int, n int, sep string) string {
	out := topRules(m, n)
	if len(out) == 0 {
		return "无"
	}
	parts := make([]string, 0, len(out))
	for _, r := range out {
		parts = append(parts, fmt.Sprintf("%s%s%d", r.name, sep, r.count))
	}
	return strings.Join(parts, "、")
}

func topRules(m map[string]int, n int) []ruleCount {
	out := make([]ruleCount, 0, len(m))
	for k, v := range m {
		out = append(out, ruleCount{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].name < out[j].name
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// ---- 挑战统计窗口（sec.challenge_summary；默认关） ----

type challengeWindowState struct {
	start      time.Time
	count      int
	failed     int
	infoAt     int
	warnAt     int
	criticalAt int
	topReason  map[string]int
	topIP      map[string]int
}

var (
	challengeMu        sync.Mutex
	challengeCurrent   *challengeWindowState
	challengeInitWheel sync.Once
)

func recordChallengeSummary(reason, ip string, failed bool) {
	challengeInitWheel.Do(func() { go challengeFlushLoop() })
	challengeMu.Lock()
	now := time.Now()
	var settled *Event
	if challengeCurrent != nil && now.Sub(challengeCurrent.start) >= blockedWindow {
		// 窗口跨期且 flush 尚未跑：先结算旧窗（达阈值才发）再开新窗，避免旧窗被覆盖丢失。
		settled = buildChallengeWindowEvent(challengeCurrent)
		challengeCurrent = nil
	}
	if challengeCurrent == nil {
		// 与拦截聚合同源读三档阈值（配置的 info 档对挑战摘要同样生效）。
		infoAt, warnAt, criticalAt := BlockedThresholdsAll()
		challengeCurrent = &challengeWindowState{
			start: now, topReason: map[string]int{}, topIP: map[string]int{},
			infoAt: infoAt, warnAt: warnAt, criticalAt: criticalAt,
		}
	}
	w := challengeCurrent
	w.count++
	if failed {
		w.failed++
	}
	if reason != "" {
		w.topReason[reason]++
	}
	if ip != "" {
		w.topIP[ip]++
	}
	challengeMu.Unlock()
	if settled != nil {
		Publish(*settled)
	}
}

func challengeFlushLoop() {
	t := time.NewTicker(blockedWindow)
	defer t.Stop()
	for range t.C {
		flushChallengeWindow()
	}
}

func flushChallengeWindow() {
	if evt := takeChallengeWindowEvent(); evt != nil {
		Publish(*evt)
	}
}

// takeChallengeWindowEvent 取走挑战窗口并构造摘要（无阈值=不发布）。测试
// 可直接断言级别与发放/失败字段，不必依赖总线。
func takeChallengeWindowEvent() *Event {
	challengeMu.Lock()
	w := challengeCurrent
	challengeCurrent = nil
	challengeMu.Unlock()
	return buildChallengeWindowEvent(w)
}

func buildChallengeWindowEvent(w *challengeWindowState) *Event {
	if w == nil {
		return nil
	}
	peak := w.count
	if w.failed > peak {
		peak = w.failed
	}
	if w.infoAt <= 0 || peak < w.infoAt {
		return nil
	}
	level := LevelInfo
	if w.criticalAt > 0 && peak >= w.criticalAt {
		level = LevelCritical
	} else if w.warnAt > 0 && peak >= w.warnAt {
		level = LevelWarn
	}
	span := blockedSpanLabel(time.Since(w.start))
	return &Event{
		Type: EvtChallengeSummary, Level: level,
		Title: "挑战事件聚合",
		Body: fmt.Sprintf("%s内挑战发放 %d 次 / 失败 %d 次（TOP 原因：%s；TOP IP：%s）",
			span, w.count, w.failed, topCounts(w.topReason, 3, "×"), topCounts(w.topIP, 3, "×")),
		Fields: map[string]string{
			"1": span,
			"2": fmt.Sprint(w.count),
			"3": fmt.Sprint(w.failed),
			"4": topCounts(w.topReason, 3, "×"),
			"5": topCounts(w.topIP, 3, "×"),
		},
	}
}
