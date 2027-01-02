package services

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestSecurityEventHits_parseScoreTotalAndFoldedMessages(t *testing.T) {
	raw := json.RawMessage(`{"transaction":{"unix_timestamp":1760000000,"id":"tx-parse-hits"},` +
		`"score_total":19,"messages_dropped":4,` +
		`"messages":[` +
		`{"message":"SQLi","data":{"id":942100,"data":"s1","raw":"@detect"},"hit_count":2},` +
		`{"message":"SQLi again","data":{"id":942100,"data":"s2"},"hit_count":3},` +
		`{"message":"XSS","data":{"id":941100,"data":"x1"},"hit_count":0}]}`)
	rec, err := securityEventsParseTransaction(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if rec.RuleTriggered != "942100" || rec.RuleMsg != "SQLi" {
		t.Fatalf("主表首条规则字段异常: rule=%q msg=%q（不得拼 dropped 后缀）", rec.RuleTriggered, rec.RuleMsg)
	}
	if rec.messagesDropped != 4 {
		t.Fatalf("messagesDropped = %d, want 4（健康计数保留）", rec.messagesDropped)
	}
	if rec.AnomalyScore != 19 {
		t.Fatalf("AnomalyScore = %d, want 19（score_total 优先于消息扫描）", rec.AnomalyScore)
	}
	if len(rec.Hits) != 2 {
		t.Fatalf("Hits len = %d, want 2（同 rule_id 归并）", len(rec.Hits))
	}
	byRule := map[string]models.SecurityEventHit{}
	for _, h := range rec.Hits {
		byRule[h.RuleID] = h
	}
	if byRule["942100"].HitCount != 5 || byRule["942100"].SampleData != "s1" {
		t.Fatalf("942100 折叠结果 = %+v, want HitCount=5 SampleData=s1", byRule["942100"])
	}
	if byRule["941100"].HitCount != 1 || byRule["941100"].RuleMsg != "XSS" {
		t.Fatalf("941100 折叠结果 = %+v, want HitCount<=0 按 1 计", byRule["941100"])
	}

	legacy := json.RawMessage(`{"transaction":{"unix_timestamp":1760000000,"id":"tx-parse-legacy"},` +
		`"messages":[` +
		`{"message":"SQLi legacy","data":{"id":942100,"data":"legacy-data","raw":"setvar:tx.inbound_anomaly_score_pl1=+5"}},` +
		`{"message":"Total Score: 42","data":{"id":949110,"raw":""}}]}`)
	lrec, err := securityEventsParseTransaction(legacy)
	if err != nil {
		t.Fatalf("legacy parse: %v", err)
	}
	if lrec.AnomalyScore != 42 {
		t.Fatalf("legacy AnomalyScore = %d, want 42（无 score_total 走原扫描）", lrec.AnomalyScore)
	}
	if len(lrec.Hits) != 2 || lrec.Hits[0].HitCount != 1 {
		t.Fatalf("legacy Hits = %+v, want 每条 hit_count 缺省按 1", lrec.Hits)
	}
}

func hitsTestLine(t *testing.T, txID, timingID string, interrupted bool, messages []map[string]any, extra map[string]any) string {
	t.Helper()
	headers := map[string][]string{"host": {"example.com"}}
	if timingID != "" {
		headers["x-lb-security-timing-id"] = []string{timingID}
	}
	doc := map[string]any{
		"transaction": map[string]any{
			"unix_timestamp": 1760000000, "id": txID, "client_ip": "203.0.113.55",
			"server_id": "example.com", "is_interrupted": interrupted,
			"request": map[string]any{"method": "GET", "uri": "/login", "headers": headers},
		},
		"messages": messages,
	}
	for k, v := range extra {
		doc[k] = v
	}
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func hitsCountsForEvent(t *testing.T, eventID int64) map[string]int {
	t.Helper()
	rows, err := db.MetricsDB.Query(`SELECT rule_id, hit_count FROM security_event_hits WHERE event_id=?`, eventID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			t.Fatal(err)
		}
		out[id] = n
	}
	return out
}

func orphanHitsCount(t *testing.T) int {
	t.Helper()
	var n int
	if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_event_hits h LEFT JOIN security_events e ON h.event_id=e.id WHERE e.id IS NULL`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestSecurityEventHits_ipcIngestMergeAndReplayIdempotent(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	ctx := context.Background()
	msg := func(id int, m, sample string, hc int) map[string]any {
		d := map[string]any{"id": id, "data": sample, "raw": "@rx"}
		return map[string]any{"message": m, "data": d, "hit_count": hc}
	}

	line1 := hitsTestLine(t, "tx-hits-a", "req-hits-key-a", false,
		[]map[string]any{msg(942100, "rule 942100", "s1", 2), msg(942200, "rule 942200", "s2", 1)},
		map[string]any{"score_total": 7})
	n, err := IngestSecurityEventBatch(ctx, []byte(line1+"\n"))
	if err != nil || n != 1 {
		t.Fatalf("batch1 n=%d err=%v, want 1/nil", n, err)
	}
	var eventID int64
	if err := db.MetricsDB.QueryRow(`SELECT id FROM security_events WHERE transaction_id='tx-hits-a'`).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if got := hitsCountsForEvent(t, eventID); got["942100"] != 2 || got["942200"] != 1 || len(got) != 2 {
		t.Fatalf("首次插入子表 = %v, want 942100:2 942200:1", got)
	}

	// 同请求后续拦截事务：dedupe 命中并改判主表，子表必须并入新规则明细且重放不翻倍。
	line2 := hitsTestLine(t, "tx-hits-b", "req-hits-key-a", true,
		[]map[string]any{msg(942300, "rule 942300", "s3", 1), msg(942100, "rule 942100 again", "s1b", 4)},
		map[string]any{"score_total": 12})
	n, err = IngestSecurityEventBatch(ctx, []byte(line2+"\n"))
	if err != nil || n != 0 {
		t.Fatalf("batch2 n=%d err=%v, want 0/nil（请求归并）", n, err)
	}
	var mainCount int
	var action, ruleMsg string
	if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE client_ip='203.0.113.55'`).Scan(&mainCount); err != nil {
		t.Fatal(err)
	}
	if err := db.MetricsDB.QueryRow(`SELECT action, rule_msg FROM security_events WHERE id=?`, eventID).Scan(&action, &ruleMsg); err != nil {
		t.Fatal(err)
	}
	if mainCount != 1 || action != "blocked" {
		t.Fatalf("主表合并状态 count=%d action=%q, want 1/blocked", mainCount, action)
	}
	if ruleMsg != "rule 942300" {
		t.Fatalf("改判后 rule_msg=%q, want 纯首条规则文本 rule 942300", ruleMsg)
	}
	if got := hitsCountsForEvent(t, eventID); got["942100"] != 4 || got["942200"] != 1 || got["942300"] != 1 || len(got) != 3 {
		t.Fatalf("归并后子表 = %v, want 942100:4 942200:1 942300:1", got)
	}
	for range 2 {
		if _, err := IngestSecurityEventBatch(ctx, []byte(line2+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	if got := hitsCountsForEvent(t, eventID); got["942100"] != 4 || len(got) != 3 {
		t.Fatalf("重放后子表被累加翻倍: %v", got)
	}

	// 非 dedupe 命中但 transaction_id 已存在（跨批重放去重表已淘汰）：
	// INSERT OR IGNORE affected=0 同样要把新规则明细并入已有行。
	line3 := hitsTestLine(t, "tx-hits-a", "req-hits-key-different", true,
		[]map[string]any{msg(942400, "rule 942400", "s4", 2)}, nil)
	n, err = IngestSecurityEventBatch(ctx, []byte(line3+"\n"))
	if err != nil || n != 0 {
		t.Fatalf("batch3 n=%d err=%v, want 0/nil（同 transaction_id 忽略）", n, err)
	}
	if got := hitsCountsForEvent(t, eventID); got["942400"] != 2 || len(got) != 4 {
		t.Fatalf("affected=0 分支未并入子表: %v", got)
	}
	if orphanHitsCount(t) != 0 {
		t.Fatal("出现孤儿命中明细")
	}
}

func TestSecurityEventHits_filePassAlsoWritesHits(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.log")
	l1 := hitsTestLine(t, "tx-file-hits-1", "req-file-hits-k", false,
		[]map[string]any{{"message": "first rule", "data": map[string]any{"id": 943100, "data": "fs1"}, "hit_count": 1}}, nil)
	l2 := hitsTestLine(t, "tx-file-hits-2", "req-file-hits-k", true,
		[]map[string]any{{"message": "second rule", "data": map[string]any{"id": 943200, "data": "fs2"}, "hit_count": 1}}, nil)
	if err := os.WriteFile(path, []byte(l1+"\n"+l2+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rules, bindings, policyByID, err := securityEventsLoadMappings()
	if err != nil {
		t.Fatal(err)
	}
	tailer := securityEventsNewTailer("", "")
	tailer.archivePass = true
	if _, err := tailer.securityEventsProcessPass(ctx, f, 0, rules, bindings, policyByID); err != nil {
		t.Fatalf("file pass: %v", err)
	}
	var eventID int64
	if err := db.MetricsDB.QueryRow(`SELECT id FROM security_events WHERE transaction_id='tx-file-hits-1'`).Scan(&eventID); err != nil {
		t.Fatal(err)
	}
	if got := hitsCountsForEvent(t, eventID); got["943100"] != 1 || got["943200"] != 1 || len(got) != 2 {
		t.Fatalf("文件 pass 归并子表 = %v, want 943100:1 943200:1", got)
	}
}

func TestSecurityEventHits_retentionAgeDeletesChildRows(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	seedRollupReadyState(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET security_events_retention_days=30, security_events_row_cap=100000 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	res, err := db.MetricsDB.Exec(`INSERT INTO security_events (event_time, client_ip, event_type, transaction_id) VALUES
		(datetime('now', '-40 days'), '198.51.100.1', 'hits-age-old', 'hits-age-old-1'),
		(datetime('now', '-40 days'), '198.51.100.2', 'hits-age-old', 'hits-age-old-2'),
		(datetime('now', '-1 day'), '198.51.100.3', 'hits-age-new', 'hits-age-new-1')`)
	if err != nil {
		t.Fatal(err)
	}
	_ = res
	rows, err := db.MetricsDB.Query(`SELECT id FROM security_events WHERE event_type LIKE 'hits-age-%'`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		rows.Scan(&id)
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		if _, err := db.MetricsDB.Exec(`INSERT INTO security_event_hits (event_id, rule_id, rule_msg) VALUES (?, '942100', 'x')`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := securityEventsRetentionCleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := countSecurityEventsByType(t, "hits-age-old"); got != 0 {
		t.Fatalf("过期主表未删净: %d", got)
	}
	if got := countSecurityEventsByType(t, "hits-age-new"); got != 1 {
		t.Fatalf("近期主表被误删: %d", got)
	}
	if n := orphanHitsCount(t); n != 0 {
		t.Fatalf("年龄裁剪后孤儿命中行 = %d, want 0", n)
	}
}

func TestSecurityEventHits_retentionRowCapDeletesChildRows(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	seedRollupReadyState(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET security_events_retention_days=3650, security_events_row_cap=10 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		r, err := db.MetricsDB.Exec(`INSERT INTO security_events (event_time, client_ip, event_type, transaction_id) VALUES (datetime('now', printf('-%d minutes', ?)), '198.51.100.9', 'hits-cap-row', ?)`, i+1, string(rune('a'+i%26))+string(rune('a'+i/26)))
		if err != nil {
			t.Fatal(err)
		}
		id, _ := r.LastInsertId()
		if _, err := db.MetricsDB.Exec(`INSERT INTO security_event_hits (event_id, rule_id, rule_msg) VALUES (?, '942100', 'x')`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := securityEventsRetentionCleanup(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := countSecurityEventsByType(t, "hits-cap-row"); got != 10 {
		t.Fatalf("行帽裁剪后主表行数 = %d, want 10", got)
	}
	if n := orphanHitsCount(t); n != 0 {
		t.Fatalf("行帽裁剪后孤儿命中行 = %d, want 0", n)
	}
}
