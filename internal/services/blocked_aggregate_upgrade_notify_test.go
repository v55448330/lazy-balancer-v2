package services

// 站点同时绑定检测策略与拦截策略时，同一请求先落检测结论（logged），随后被另一引擎
// 实际拦截改判为 blocked：事件行与统计已变为拦截，拦截事件聚合通知也必须计入这一次
// 真实拦截（纯检测放行不计入；同一请求改判只计一次，重放不重复计数）。

import (
	"sync"
	"testing"
)

func TestSecurityEventsIngestion_upgradedToBlockedNotifiesBlockedAggregate(t *testing.T) {
	var mu sync.Mutex
	var blockedURIs []string

	setup := func(t *testing.T) (string, string) {
		t.Helper()
		logPath, offsetPath := seedSecurityEventsDedupeDB(t)
		mu.Lock()
		blockedURIs = nil
		mu.Unlock()
		oldBlocked := notifyRecordBlockedEvent
		notifyRecordBlockedEvent = func(_, _ string, uri string) {
			mu.Lock()
			blockedURIs = append(blockedURIs, uri)
			mu.Unlock()
		}
		t.Cleanup(func() { notifyRecordBlockedEvent = oldBlocked })
		return logPath, offsetPath
	}
	count := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(blockedURIs)
	}

	t.Run("cross-pass logged upgraded to blocked notifies once and survives replay", func(t *testing.T) {
		// Given：首轮只有检测策略命中（放行结论），随后同一请求被拦截策略拦截。
		logPath, _ := setup(t)
		writeSecurityEventsDedupeLog(t, logPath,
			securityEventsDedupeNowFixture("tx-notify-pass-a", "00aa11bb22cc33dd", "/split", "logged", 942100))
		tailer := securityEventsNewTailer(logPath, t.TempDir()+"/security_events.offset")
		runSecurityEventsDedupeTick(t, tailer)
		if got := count(); got != 0 {
			t.Fatalf("纯检测放行阶段拦截聚合计数=%d, want 0（未被拦截不得计入拦截聚合）", got)
		}

		// When：下一批同一请求被实际拦截（库内行原地改判为 blocked）。
		appendDedupeLogDoc(t, logPath, tailer,
			securityEventsDedupeNowFixture("tx-notify-pass-b", "00aa11bb22cc33dd", "/split", "blocked", 949110))

		// Then：拦截聚合必须收到这一次真实拦截（库内已是 blocked，通知计数不得为 0）。
		rows := readSecurityEventsRows(t)
		if len(rows) != 1 || rows[0].action != "blocked" {
			t.Fatalf("改判后事件行=%+v, want 单行 blocked", rows)
		}
		if got := count(); got != 1 {
			t.Fatalf("logged→blocked 跨批改判后拦截聚合计数=%d, want 1（库内已算拦截但拦截聚合通知漏计）", got)
		}

		// When：整份重放（已 blocked 的行 rank 不再提升）。
		if _, _, err := securityEventsIngestDeltaFrom(logPath, 0, true); err != nil {
			t.Fatalf("replay: %v", err)
		}
		// Then：同一请求不得重复计入拦截聚合。
		if got := count(); got != 1 {
			t.Fatalf("重放后拦截聚合计数=%d, want 1（同一请求不得重复计数）", got)
		}
	})

	t.Run("same-pass logged upgraded to blocked notifies once", func(t *testing.T) {
		// Given：检测与拦截两引擎事务落在同一批。
		logPath, offsetPath := setup(t)
		writeSecurityEventsDedupeLog(t, logPath,
			securityEventsDedupeNowFixture("tx-notify-same-a", "00aa11bb22cc33ee", "/same", "logged", 942100),
			securityEventsDedupeNowFixture("tx-notify-same-b", "00aa11bb22cc33ee", "/same", "blocked", 949110))

		// When
		runSecurityEventsDedupeTick(t, securityEventsNewTailer(logPath, offsetPath))

		// Then
		if got := count(); got != 1 {
			t.Fatalf("同批 logged→blocked 改判拦截聚合计数=%d, want 1", got)
		}
	})
}
