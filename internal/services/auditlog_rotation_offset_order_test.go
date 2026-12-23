package services

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// 轮转序（offset 归零 ↔ truncate）与活文件完整性的不变量组：
//   1. offset 归零写失败 → 不得截断活文件（无标记截断会让 offset 悬挂在旧值，
//      活文件同 inode 再增长超过旧 offset 后，续读跳过前缀区间=前缀事件永久丢失）；
//   2. offset 归零成功但 truncate 失败 → 下轮尾读从 0 重放旧日志，
//      transaction_id 唯一索引保证事件与提交后副作用不重复。

// rotateOffsetOrderTestEnv 装配真实库 + 临时审计日志/offset 路径。
func rotateOffsetOrderTestEnv(t *testing.T) (logPath, offsetPath string) {
	t.Helper()
	dataDir := t.TempDir()
	if err := initSecurityEventsTestDB(t, dataDir); err != nil {
		t.Fatal(err)
	}
	if err := db.InitializeMetricsDB(dataDir); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled) VALUES ('lb_rule1','test rule','http','go029.com',443,1)`); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	logPath = filepath.Join(dir, "audit.log")
	offsetPath = filepath.Join(dir, "offsetdir", "security_events.offset")
	if err := os.MkdirAll(filepath.Dir(offsetPath), 0o700); err != nil {
		t.Fatal(err)
	}
	oldLogPath, oldOffsetPath, oldSizeBytes := auditLogPath, securityEventsOffsetPath, auditLogSizeBytes
	auditLogPath, securityEventsOffsetPath = logPath, offsetPath
	auditLogSizeBytes = func(context.Context) int64 { return 1 }
	t.Cleanup(func() {
		auditLogPath, securityEventsOffsetPath, auditLogSizeBytes = oldLogPath, oldOffsetPath, oldSizeBytes
	})
	return logPath, offsetPath
}

// rotateOffsetOrderTestIngestFirst 把 fixtureA 写入活文件并摄取到 EOF，
// 返回事件行数校验入口与持久化 offset。
func rotateOffsetOrderTestIngestFirst(t *testing.T, logPath, offsetPath string) (func() int, int64) {
	t.Helper()
	if err := os.WriteFile(logPath, []byte(securityEventsFixtureBlocked+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tailer := securityEventsNewTailer(logPath, offsetPath)
	if err := tailer.securityEventsTick(); err != nil {
		t.Fatalf("first tick: %v", err)
	}
	var offset int64
	raw, err := os.ReadFile(offsetPath)
	if err != nil {
		t.Fatal(err)
	}
	if offset, err = strconv.ParseInt(string(raw), 10, 64); err != nil || offset <= 0 {
		t.Fatalf("offset=%q (%v), want >0（事件已摄取）", string(raw), err)
	}
	count := func() int {
		t.Helper()
		var n int
		if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	return count, offset
}

// Given 真实库、事件 A 已摄取（offset=N 持久化）、活文件超阈且尾部已追平；
// offset 目录只读（真实写故障），审计日志目录可写。
// When 轮转。
// Then offset 归零写失败必须先于 truncate 发现：轮转报错、活文件完整未截断、
// 持久化 offset 保持 N、不残留 pending 标记（未截断无补采责任）。
// 恢复权限后追加 B/C 照常入库（无前缀跳读），随后轮转成功且 offset 归零。
func TestRotateAuditLog_offsetResetFailureAbortsTruncateAndKeepsLiveLog(t *testing.T) {
	logPath, offsetPath := rotateOffsetOrderTestEnv(t)
	count, offsetN := rotateOffsetOrderTestIngestFirst(t, logPath, offsetPath)

	offsetDir := filepath.Dir(offsetPath)
	if err := os.Chmod(offsetDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(offsetDir, 0o700) })

	// When：尾部已追平（offset==size）→ 闸门放行，进入归零/截断序。
	_, rotErr := rotateAuditLogIfNeeded(context.Background())

	// Then：新序在截断前发现 offset 写失败并中止。
	if rotErr == nil {
		t.Fatal("offset 归零写失败必须让轮转报错")
	}
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	wantSize := int64(len(securityEventsFixtureBlocked) + 1)
	if info.Size() != wantSize {
		t.Fatalf("活文件 size=%d, want %d（offset 归零失败不得截断活文件：截断后同 inode 再增长超过旧 offset，前缀事件被永久跳过）", info.Size(), wantSize)
	}
	raw, err := os.ReadFile(offsetPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, perr := strconv.ParseInt(string(raw), 10, 64); perr != nil || got != offsetN {
		t.Fatalf("offset=%q, want 保持 %d（失败轮不得破坏旧 offset 语义）", string(raw), offsetN)
	}
	if _, serr := os.Stat(logPath + ".delta-pending"); !os.IsNotExist(serr) {
		t.Fatalf("pending 标记 stat err=%v, want 不存在（未截断无补采责任）", serr)
	}
	if count() != 1 {
		t.Fatalf("rows=%d, want 1（失败轮不得产生/丢失事件）", count())
	}

	// 恢复权限：追加 B/C 照常续读入库，轮转恢复成功。
	if err := os.Chmod(offsetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(securityEventsFixtureUnknownHost + "\n" + securityEventsFixtureClean + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	tailer := securityEventsNewTailer(logPath, offsetPath)
	if err := tailer.securityEventsTick(); err != nil {
		t.Fatalf("resume tick: %v", err)
	}
	if count() != 3 {
		t.Fatalf("rows after append=%d, want 3（A+B+C：恢复后事件照常入库，无前缀跳读）", count())
	}
	if _, rerr := rotateAuditLogIfNeeded(context.Background()); rerr != nil {
		t.Fatalf("恢复后轮转失败: %v", rerr)
	}
	raw, err = os.ReadFile(offsetPath)
	if err != nil {
		t.Fatal(err)
	}
	if got, perr := strconv.ParseInt(string(raw), 10, 64); perr != nil || got != 0 {
		t.Fatalf("offset=%q, want 0（恢复后轮转成功归零）", string(raw))
	}
	if count() != 3 {
		t.Fatalf("rows after rotation=%d, want 3（归档窗口补采去重，不重复成行）", count())
	}
}

// Given offset 已持久化为 0 但活文件未截断（「归零成功、truncate 失败」的
// 中间态：截断失败须移除 pending 标记）。
// When 尾读继续（文件有新增字节，非空闲 tick）。
// Then 从 0 重放旧日志：A 事件经 transaction_id 唯一索引去重不重复成行，
// 新增事件照常入库。
func TestSecurityEvents_replayFromZeroAfterOffsetResetTruncateFailed_dedups(t *testing.T) {
	logPath, offsetPath := rotateOffsetOrderTestEnv(t)
	count, _ := rotateOffsetOrderTestIngestFirst(t, logPath, offsetPath)

	// 模拟「归零已落盘、truncate 未发生」的中间态，并追加新字节（避免空闲提前返回）。
	if err := securityEventsWriteOffset(offsetPath, 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(securityEventsFixtureClean + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	tailer := securityEventsNewTailer(logPath, offsetPath)
	if err := tailer.securityEventsTick(); err != nil {
		t.Fatalf("replay tick: %v", err)
	}

	if got := count(); got != 2 {
		t.Fatalf("rows=%d, want 2（A 重放去重 + C 入库；重复成行会得到 3）", got)
	}
	var dup int
	if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE transaction_id='tx-blocked-1'`).Scan(&dup); err != nil {
		t.Fatal(err)
	}
	if dup != 1 {
		t.Fatalf("tx-blocked-1 rows=%d, want 1（重放不得重复成行）", dup)
	}
}
