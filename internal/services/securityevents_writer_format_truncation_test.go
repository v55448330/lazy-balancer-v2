package services

// 侧车 format_errors 与 io_errors 分开累计/分开披露（磁盘故障 vs 代码/契约
// 缺陷的排障方向不同），但格式化失败同样让该审计行未落盘，必须进同一失败窗口
// 与丢失事实。审计行 messages_dropped（写侧单行上限截断）同理：事件在库，但
// 被省略的命中明细永久缺失。

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestWriterStatsHealth_formatErrorsAreParsedSeparately(t *testing.T) {
	isolationForWriterHealth(t)
	payload := `{"dropped":1,"io_errors":0,"format_errors":3,"written_at":"` +
		time.Now().UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(securityEventsAuditWriterStatsPath(), []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}

	securityEventsObserveAuditWriterStats()
	status := SecurityEventsIngestionHealthSnapshot()
	if status.WriterFormatErrors != 3 {
		t.Fatalf("format_errors 未消费: writer_format_errors=%d, want 3", status.WriterFormatErrors)
	}
	if status.WriterIOErrors != 0 {
		t.Fatalf("格式化失败不得混入 io_errors: %d", status.WriterIOErrors)
	}
	if !status.DataLoss {
		t.Fatal("格式化失败=审计行未落盘，必须计入 data_loss")
	}

	// 同一文件重复观测只累计增量（基线口径），不重复计数。
	securityEventsObserveAuditWriterStats()
	if got := SecurityEventsIngestionHealthSnapshot().WriterFormatErrors; got != 3 {
		t.Fatalf("重复观测同一文件重复计数: %d", got)
	}
}

func TestWriterStatsHealth_resetClearsFormatCounters(t *testing.T) {
	isolationForWriterHealth(t)
	oldDropped := securityEventsMessagesDropped.Load()
	securityEventsMessagesDropped.Store(0)
	t.Cleanup(func() { securityEventsMessagesDropped.Store(oldDropped) })
	payload := `{"dropped":0,"io_errors":0,"format_errors":3,"written_at":"` +
		time.Now().UTC().Format(time.RFC3339) + `"}`
	if err := os.WriteFile(securityEventsAuditWriterStatsPath(), []byte(payload), 0o644); err != nil {
		t.Fatal(err)
	}
	securityEventsObserveAuditWriterStats()
	if got := SecurityEventsIngestionHealthSnapshot().WriterFormatErrors; got != 3 {
		t.Fatalf("测试前置注入失败: writer_format_errors=%d, want 3", got)
	}

	SecurityEventsSetIngestionHealthForTest(SecurityEventsIngestionStatus{})
	status := SecurityEventsIngestionHealthSnapshot()
	if status.WriterFormatErrors != 0 || status.DataLoss {
		t.Fatalf("重置后格式化错误状态必须归零: writer_format_errors=%d data_loss=%v", status.WriterFormatErrors, status.DataLoss)
	}

	// 同一侧车必须按新基线重新计数，避免上一用例的 baseline 吞掉增量。
	securityEventsObserveAuditWriterStats()
	if got := SecurityEventsIngestionHealthSnapshot().WriterFormatErrors; got != 3 {
		t.Fatalf("重置后重读同一侧车应重新计数: writer_format_errors=%d, want 3", got)
	}
}

func TestSecurityEventsParseTransaction_recordsMessagesDropped(t *testing.T) {
	raw := json.RawMessage(`{"transaction":{"unix_timestamp":1760000000,"id":"tx-drop","client_ip":"198.51.100.7"},` +
		`"messages":[{"message":"m","data":{"id":942100,"raw":"x"}}],"messages_dropped":4}`)
	rec, err := securityEventsParseTransaction(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rec.messagesDropped != 4 {
		t.Fatalf("messages_dropped 未解析: %d", rec.messagesDropped)
	}
}

func TestIngestionHealth_messagesDroppedSurfacesAsDataLoss(t *testing.T) {
	isolationForWriterHealth(t)
	oldDropped := securityEventsMessagesDropped.Load()
	securityEventsMessagesDropped.Store(0)
	t.Cleanup(func() { securityEventsMessagesDropped.Store(oldDropped) })

	securityEventsMessagesDropped.Add(7)
	status := SecurityEventsIngestionHealthSnapshot()
	if status.MessagesDropped != 7 {
		t.Fatalf("messages_dropped 未上抛: %d", status.MessagesDropped)
	}
	if !status.DataLoss {
		t.Fatal("命中明细永久缺失必须计入 data_loss（事件在库但明细不全）")
	}
}

// 命中明细子表完整保存各规则命中后，主表 rule_msg 保持纯首条规则文本：
// messages_dropped 仅走摄取健康计数，不再往 rule_msg 拼展示后缀。
func TestSecurityEventsParseTransaction_ruleMsgPureWhenMessagesDropped(t *testing.T) {
	parse := func(msg string, dropped int) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"transaction":      map[string]any{"unix_timestamp": 1760000000, "id": "tx-drop-note"},
			"messages":         []any{map[string]any{"message": msg, "data": map[string]any{"id": 942100, "raw": "x"}}},
			"messages_dropped": dropped,
		})
		if err != nil {
			t.Fatal(err)
		}
		rec, err := securityEventsParseTransaction(raw)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if dropped > 0 && rec.messagesDropped != dropped {
			t.Fatalf("messagesDropped = %d, want %d（健康计数仍需保留）", rec.messagesDropped, dropped)
		}
		return rec.RuleMsg
	}

	if got := parse("SQL Injection Attack", 0); got != "SQL Injection Attack" {
		t.Fatalf("未截断行被改写: %q", got)
	}
	if got := parse("SQL Injection Attack", 9); got != "SQL Injection Attack" {
		t.Fatalf("dropped=9 时 rule_msg 必须保持纯首条文本, got %q", got)
	}

	long := strings.Repeat("m", securityEventsRuleMsgCap*2)
	got := parse(long, 128)
	if len(got) > securityEventsRuleMsgCap+len(securityEventsTruncatedMarker) {
		t.Fatalf("rule_msg 长度 %d > 上限 %d", len(got), securityEventsRuleMsgCap+len(securityEventsTruncatedMarker))
	}
	if strings.Contains(got, "未采集") {
		t.Fatalf("超长形态不得再拼未采集后缀: %q", got[max(0, len(got)-60):])
	}
	if !strings.Contains(got, securityEventsTruncatedMarker) {
		t.Fatal("超长形态必须同时保留文本裁剪标记")
	}
}

// 截断行解析出的异常分必须等于真实总分：写侧「掐中间、保两头」把评估汇总
// 消息（949xxx）留在尾段，分数因此不被截断影响；只保开头的形态会把它丢掉，
// 命中规则多的请求分数归零（事件列表与威胁大屏严重度分档同时低估）。
func TestSecurityEventsParseTransaction_truncatedRowKeepsAnomalyScore(t *testing.T) {
	raw := json.RawMessage(`{"transaction":{"unix_timestamp":1760000000,"id":"tx-trunc-score","is_interrupted":true},` +
		`"messages":[{"message":"SQL Injection Attack","data":{"id":942100,"raw":"@detectSQLi"}},` +
		`{"message":"Inbound Anomaly Score Exceeded (Total Score: 42)","data":{"id":949110,"raw":""}}],` +
		`"messages_dropped":145}`)
	rec, err := securityEventsParseTransaction(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rec.AnomalyScore != 42 {
		t.Fatalf("截断行异常分 = %d, want 42（评估汇总消息必须被采集，分数不得因截断归零）", rec.AnomalyScore)
	}
	if rec.RuleMsg != "SQL Injection Attack" {
		t.Fatalf("rule_msg 必须保持纯首条规则文本, got %q", rec.RuleMsg)
	}
}
