package notify

// 认证失败通知阈值（登录失败 / MFA 验证失败）：按「用户|IP」10 分钟窗口，
// 累计达到 5 次才发布一次；低于阈值只进审计与日报，避免单次输错密码就告警。
// 暴力破解尝试会按请求产生失败事件——不设阈值会灌满发布队列。
//
// 终态原因（账户已锁定/已禁用）绕过去抖立即发布：这类结果不是重复尝试的
// 噪音，而是账户状态的安全事实，任何一次都不得被窗口吞掉。

import (
	"strings"
	"sync"
	"time"
)

const (
	authFailureDedupWindow   = 10 * time.Minute
	authFailureThreshold     = 5 // 10 分钟内同用户|IP 失败 ≥5 次才通知
	authFailureMaxKeys       = 10000
	authFailurePruneInterval = 30 * time.Second
)

type authFailureState struct {
	first         time.Time
	count         int
	lastPublished time.Time
}

var (
	authFailureMu   sync.Mutex
	authFailureSeen = map[string]*authFailureState{} // 用户|IP → 窗口计数
	// authFailureNow 测试缝（生产恒 time.Now）。
	authFailureNow       = time.Now
	authFailureLastPrune time.Time
)

// PublishLoginFailed 发布登录失败（用户|IP 去抖；终态原因绕过）。
// Fields 键序=目录模板参数序「用户（原因），来源 IP」。
func PublishLoginFailed(username, reason, ip string) {
	if authFailureDebounced(username, ip, reason) {
		// 通知静默但日报认证计数仍按每次失败累加（去抖只作用于通知噪音，
		// 不得让失败统计少记）。
		noteAuthEvent(EvtLoginFailed)
		return
	}
	Publish(Event{Type: EvtLoginFailed,
		Fields: map[string]string{"1": username, "2": reason, "3": ip}})
}

// PublishMFAVerifyFailed 发布 MFA 验证码校验失败（用户|IP 去抖；终态原因绕过）。
// Fields 键序=目录模板参数序「用户（失败详情）」。
func PublishMFAVerifyFailed(username, detail, ip string) {
	if authFailureDebounced(username, ip, detail) {
		// 同登录失败：通知去抖不减少日报 MFA 失败计数。
		noteAuthEvent(EvtMFAVerifyFailed)
		return
	}
	Publish(Event{Type: EvtMFAVerifyFailed,
		Fields: map[string]string{"1": username, "2": detail}})
}

// authFailureDebounced 报告本次失败是否应静默。终态原因恒不静默，且不占用/
// 刷新窗口（锁定/禁用事实重复出现时仍每次可见）；非终态在窗口内累计，达到
// 阈值才放行一条，之后窗口内继续静默。
func authFailureDebounced(username, ip, reason string) bool {
	if authFailureTerminalReason(reason) {
		return false
	}
	now := authFailureNow()
	key := username + "|" + ip
	authFailureMu.Lock()
	defer authFailureMu.Unlock()
	st, ok := authFailureSeen[key]
	if !ok || now.Sub(st.first) >= authFailureDedupWindow {
		st = &authFailureState{first: now}
		authFailureSeen[key] = st
	}
	st.count++
	maybePruneAuthFailureLocked(now)
	trimMapToCapLocked(authFailureSeen, authFailureMaxKeys)
	if st.count < authFailureThreshold {
		return true
	}
	if !st.lastPublished.IsZero() && now.Sub(st.lastPublished) < authFailureDedupWindow {
		return true
	}
	st.lastPublished = now
	return false
}

// authFailureTerminalReason 终态原因判定（锁定/禁用）。用「已锁定/已禁用」
// 完整语义词而非裸「锁定/禁用」——MFA 失败详情「禁用 MFA 前验证失败」不含
// 账户终态语义，不得绕过认证失败去抖。
func authFailureTerminalReason(reason string) bool {
	return strings.Contains(reason, "已锁定") || strings.Contains(reason, "已禁用")
}

// trimMapToCapLocked 超容量上界时批量淘汰部分键至 90% 容量。map range 提前
// break 只遍历被淘汰的键，不做全表扫描，摊销 O(1)。
func trimMapToCapLocked[K comparable, V any](m map[K]V, maxKeys int) {
	if len(m) <= maxKeys {
		return
	}
	target := maxKeys - maxKeys/10
	for k := range m {
		delete(m, k)
		if len(m) <= target {
			return
		}
	}
}

// maybePruneAuthFailureLocked 按固定间隔做低频过期清理；读取路径已做惰性
// 过期判断，避免每次写入都在全局锁内全表扫描造成 O(n²)。
func maybePruneAuthFailureLocked(now time.Time) {
	if now.Before(authFailureLastPrune) {
		authFailureLastPrune = now
	}
	if now.Sub(authFailureLastPrune) < authFailurePruneInterval {
		return
	}
	authFailureLastPrune = now
	pruneAuthFailureLocked(now)
}

// pruneAuthFailureLocked 清理超窗条目（低频批量清理 + 键数上界淘汰）。
func pruneAuthFailureLocked(now time.Time) {
	for key, st := range authFailureSeen {
		if now.Sub(st.first) >= authFailureDedupWindow {
			delete(authFailureSeen, key)
		}
	}
}
