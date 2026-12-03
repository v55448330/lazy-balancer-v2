package services

// 改判分支的写侧副作用只属于「首次改判」：跨 pass 补喂自动封禁、光流补入、
// 分钟重固与 messagesDropped 累加共用同一扇门（upgraded）。去重记忆丢失后的
// 整份重放会重入改判分支并被 rank 门跳过（行结论已同级）——此时不得再补喂：
// scope 不含 logged 时，忽略行以 autobanFedUnknown 重新登记，补喂会让同一请求
// 对自动封禁计两次（阈值提前达成，属安全控制而非展示量）。

import (
	"os"
	"testing"
)

func TestSecurityEventsTick_crossPassUpgradeReplayDoesNotRefeedAutoban(t *testing.T) {
	logPath, offsetPath := seedSecurityEventsDedupeDB(t)
	installDedupeAutobanFixture(t)
	setAutobanConfigRaw(t, true, 1, 60, "1h", "blocked", false)

	// Given：跨 pass 改判（scope=blocked 下首轮 logged 不计，改判补喂一次）。
	writeSecurityEventsDedupeLog(t, logPath,
		securityEventsDedupeNowFixture("tx-refeed-a", "0099aabbccddeeff", "/refeed", "logged", 942100))
	tailer := securityEventsNewTailer(logPath, offsetPath)
	runSecurityEventsDedupeTick(t, tailer)
	appendDedupeLogDoc(t, logPath, tailer, securityEventsDedupeNowFixture("tx-refeed-b", "0099aabbccddeeff", "/refeed", "blocked", 949110))
	if got := autobanCountForTest("45.33.32.9"); got != 1 {
		t.Fatalf("首轮跨 pass 改判 count=%d, want 1（重放前置条件）", got)
	}

	// When：offset 丢失 + 去重记忆清空（模拟重启后整份重放）——忽略行以
	// autobanFedUnknown 重新登记，第二事务重入改判分支并被 rank 门跳过。
	isolateSecurityEventsSharedDedupe(t)
	if err := os.Remove(offsetPath); err != nil {
		t.Fatal(err)
	}
	runSecurityEventsDedupeTick(t, securityEventsNewTailer(logPath, offsetPath))

	// Then：自动封禁仍只计一次；事件行仍 1 条且结论 blocked。
	if got := autobanCountForTest("45.33.32.9"); got != 1 {
		t.Fatalf("重放后 count=%d, want 1（rank 门跳过时不得补喂）", got)
	}
	if n := countSecurityEventsRows(t); n != 1 {
		t.Fatalf("rows after replay=%d, want 1", n)
	}
	if _, action, _ := readSecurityEventsUpgradeRow(t); action != "blocked" {
		t.Fatalf("action after replay=%q, want blocked（重放不得降级）", action)
	}
}
