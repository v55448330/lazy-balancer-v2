package notify

// 级联抑制与逐 IP 去抖（进程内状态，重启即清——事实已在安全事件库，通知
// 只是 surfaced 面）。
//   - 级联抑制：autoban_triggered 已发出后，同 IP 的 cc_triggered 在抑制窗
//     （10 分钟）内不再发（CC 达标随后必被封禁，两条事件是同一事实的两面）。
//   - 逐 IP 去抖：cc_triggered 按 IP 去抖（同窗）——异常 IP 每请求都会产生
//     CC 事件，不去抖会灌满发布队列并挤掉 critical 事件。
// 发出方统一经 PublishAutobanTriggered / PublishCCTriggered，禁止绕过直发。

import (
	"fmt"
	"log"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// suppressionWindow 抑制/去抖共用窗口。
const (
	suppressionWindow        = 10 * time.Minute
	autobanArmedMaxKeys      = 50000
	ccLastPublishedMaxKeys   = 10000
	suppressionPruneInterval = 30 * time.Second
)

var (
	suppressMu           sync.Mutex
	suppressionLastPrune time.Time
	autobanArmed         = map[string]time.Time{} // 抑制键（IPv4 裸地址 / IPv6 /64）→ 自动封禁事件发出时刻
	ccLastPublished      = map[string]time.Time{} // IP（原始地址）→ CC 事件上次发出时刻
	// 封禁风暴合并：5 分钟内第 5 个封禁起不再逐 IP 发，改为一条摘要。
	autobanBurstStart time.Time
	autobanBurstCount int
	autobanBurstIPs   []string
	autobanBurstSent  bool
	// 解封风暴上界：同一窗口内逐 IP 解封通知的发布上限（首次超界只留一条
	// WARN，后续静默）。该事件默认不订阅，但 Publish 无条件入队——洪峰轮次
	// 集体到期时逐 IP 发布会打满总线并挤掉同刻的证书/配置失败等关键事件。
	expiredBurstStart  time.Time
	expiredBurstCount  int
	expiredBurstWarned bool
)

// autobanExpiredBurstCap 解封通知窗口发布上限（条）。取值远高于正常轮次的
// 解封数（个位数），又远低于 notify 总线容量 1024，给同刻其它事件留余量。
const autobanExpiredBurstCap = 16

// suppressionKey 归一抑制/去抖键：IPv6 按 /64 前缀归一，IPv4 保持裸地址。
// 自动封禁的 IPv6 条目是 /64 CIDR（名单值 "2001:db8::/64"），CC 事件携带的
// 是裸地址——不归一时武装键（CIDR）与查询键（裸地址）永不相等，同段 CC 触发
// 在已封禁后仍逐 IP 发通知（级联抑制失配，仅通知噪音）。IPv4 映射地址按
// IPv4 归一。
func suppressionKey(ip string) string {
	if prefix, err := netip.ParsePrefix(ip); err == nil {
		addr := prefix.Addr().Unmap()
		if !addr.Is6() {
			return addr.String()
		}
		p, err := addr.Prefix(64)
		if err != nil {
			return ip
		}
		return p.String()
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if !addr.Is6() {
		return addr.String()
	}
	p, err := addr.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

// PublishAutobanTriggered 发布自动封禁触发并武装同一抑制键（IPv6=/64 前缀，
// 与 CC 触发查询键同归一）的 CC 抑制窗。
// Fields 键序=模板参数序（目录 BodyFormat："IP（原因/口径）"）。
func PublishAutobanTriggered(ip, detail string) {
	now := time.Now()
	key := suppressionKey(ip)
	suppressMu.Lock()
	autobanArmed[key] = now
	maybePruneSuppressionLocked(now)
	trimMapToCapLocked(autobanArmed, autobanArmedMaxKeys)
	trimMapToCapLocked(ccLastPublished, ccLastPublishedMaxKeys)
	suppressMu.Unlock()
	// 计入已开启的拦截聚合窗口（挑战/自动封禁是攻击规模的两项补充计数）。
	recordAutobanInWindow()
	if summary, suppress := recordAutobanBurst(ip, now); suppress {
		if summary != nil {
			Publish(*summary)
		}
		return
	}
	Publish(Event{Type: EvtAutobanTriggered, Fields: map[string]string{"1": ip, "2": detail}})
}

// recordAutobanBurst 5 分钟窗口封禁计数：第 5 个起合并为一条摘要并静默后续
// 单 IP 事件；窗口结束后重新计数。
func recordAutobanBurst(ip string, now time.Time) (*Event, bool) {
	suppressMu.Lock()
	defer suppressMu.Unlock()
	if autobanBurstStart.IsZero() || now.Sub(autobanBurstStart) >= blockedWindow {
		autobanBurstStart = now
		autobanBurstCount = 0
		autobanBurstIPs = nil
		autobanBurstSent = false
	}
	autobanBurstCount++
	autobanBurstIPs = append(autobanBurstIPs, ip)
	if len(autobanBurstIPs) > 5 {
		autobanBurstIPs = autobanBurstIPs[len(autobanBurstIPs)-5:]
	}
	if autobanBurstCount < 5 || autobanBurstSent {
		return nil, autobanBurstCount >= 5
	}
	autobanBurstSent = true
	span := blockedSpanLabel(now.Sub(autobanBurstStart))
	return &Event{
		Type: EvtAutobanSummary, Level: LevelWarn, Title: "自动封禁聚合",
		Body: fmt.Sprintf("%s内自动封禁 %d 个 IP（最近：%s）",
			span, autobanBurstCount, strings.Join(autobanBurstIPs, "、")),
		Fields: map[string]string{
			"1": span,
			"2": fmt.Sprint(autobanBurstCount),
			"3": strings.Join(autobanBurstIPs, "、"),
		},
	}, true
}

// PublishCCTriggered 发布 CC 防护触发：同 IP 处于 autoban 抑制窗或自身去抖窗
// 内时静默跳过。
func PublishCCTriggered(ip, reason string) {
	now := time.Now()
	// 级联抑制按归一键查（IPv6 /64：同段任一地址被封即抑制全段 CC 通知）；
	// 逐 IP 去抖仍按原始地址（同段不同地址是各自独立的攻击证据，不得互相
	// 吞掉通知）。
	armKey := suppressionKey(ip)
	suppressMu.Lock()
	if at, ok := autobanArmed[armKey]; ok && now.Sub(at) < suppressionWindow {
		suppressMu.Unlock()
		return
	}
	if at, ok := ccLastPublished[ip]; ok && now.Sub(at) < suppressionWindow {
		suppressMu.Unlock()
		return
	}
	ccLastPublished[ip] = now
	maybePruneSuppressionLocked(now)
	trimMapToCapLocked(ccLastPublished, ccLastPublishedMaxKeys)
	trimMapToCapLocked(autobanArmed, autobanArmedMaxKeys)
	suppressMu.Unlock()
	Publish(Event{Type: EvtCCTriggered, Fields: map[string]string{"1": ip, "2": reason}})
}

// PublishAutobanExpired 发布自动封禁到期解封（逐 IP）。同一窗口（blockedWindow）
// 内逐 IP 发布有上界：超出部分静默（审计行仍逐条保留），首次超界留一条 WARN，
// 防止解封风暴打满总线挤掉其它关键事件。
func PublishAutobanExpired(ip string) {
	now := time.Now()
	suppressMu.Lock()
	if expiredBurstStart.IsZero() || now.Sub(expiredBurstStart) >= blockedWindow {
		expiredBurstStart = now
		expiredBurstCount = 0
		expiredBurstWarned = false
	}
	expiredBurstCount++
	count := expiredBurstCount
	warn := false
	if count > autobanExpiredBurstCap && !expiredBurstWarned {
		expiredBurstWarned = true
		warn = true
	}
	suppressMu.Unlock()
	if count > autobanExpiredBurstCap {
		if warn {
			log.Printf("WARN: 自动解封通知风暴：窗口内超过 %d 条，后续逐 IP 通知静默（审计仍逐条记录）", autobanExpiredBurstCap)
		}
		return
	}
	Publish(Event{Type: EvtAutobanExpired, Fields: map[string]string{"1": ip}})
}

// maybePruneSuppressionLocked 距上次全量清理 ≥30s 才扫一次；查询路径已按窗口
// 惰性判过期，新写入摊销 O(1)。
func maybePruneSuppressionLocked(now time.Time) {
	if now.Before(suppressionLastPrune) {
		suppressionLastPrune = now
	}
	if now.Sub(suppressionLastPrune) < suppressionPruneInterval {
		return
	}
	suppressionLastPrune = now
	pruneSuppressionLocked(now)
}

// pruneSuppressionLocked 低频批量清理超窗条目（配合键数上界淘汰保证有界）。
func pruneSuppressionLocked(now time.Time) {
	for ip, at := range autobanArmed {
		if now.Sub(at) >= suppressionWindow {
			delete(autobanArmed, ip)
		}
	}
	for ip, at := range ccLastPublished {
		if now.Sub(at) >= suppressionWindow {
			delete(ccLastPublished, ip)
		}
	}
}
