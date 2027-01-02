package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestListSecurityEvents_attachesHitsWithoutChangingRowsOrTotal(t *testing.T) {
	h := newBackupTestHandlers(t)
	if db.MetricsDB == nil {
		if err := db.InitializeMetricsDB(t.TempDir()); err != nil {
			t.Fatalf("init metrics db: %v", err)
		}
	}
	r1, err := db.MetricsDB.Exec(`INSERT INTO security_events
		(event_time, rule_caddy_id, rule_triggered, rule_msg, action, transaction_id, event_type)
		VALUES ('2026-12-20 10:00:00', 'lb_waf', '942100', 'SQLi', 'blocked', 'api-hits-tx-1', 'waf')`)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := db.MetricsDB.Exec(`INSERT INTO security_events
		(event_time, rule_caddy_id, rule_triggered, rule_msg, action, transaction_id, event_type)
		VALUES ('2026-12-20 11:00:00', 'lb_waf', '941100', 'XSS', 'blocked', 'api-hits-tx-2', 'waf')`)
	if err != nil {
		t.Fatal(err)
	}
	id1, _ := r1.LastInsertId()
	id2, _ := r2.LastInsertId()
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_event_hits (event_id, rule_id, rule_msg, sample_data, hit_count, first_seen_order) VALUES
		(?, '942200', 'second', 's-b', 3, 1), (?, '942100', 'first', 's-a', 2, 0)`, id1, id1); err != nil {
		t.Fatal(err)
	}

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/security/events", h.ListSecurityEvents)

	get := func(query string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/security/events"+query, nil))
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	code, body := get("?page_size=10&page=1")
	if code != http.StatusOK {
		t.Fatalf("status=%d body=%v", code, body)
	}
	data := body["data"].(map[string]any)
	if int(data["total"].(float64)) != 2 {
		t.Fatalf("total = %v, want 2（不得因 JOIN 放大行数）", data["total"])
	}
	items := data["events"].([]any)
	if len(items) != 2 {
		t.Fatalf("events len = %d, want 2", len(items))
	}
	for _, raw := range items {
		item := raw.(map[string]any)
		id := int64(item["id"].(float64))
		switch id {
		case id1:
			hitsRaw, ok := item["hits"].([]any)
			if !ok || len(hitsRaw) != 2 {
				t.Fatalf("事件 %d hits = %v, want 2 条", id1, item["hits"])
			}
			var hits []models.SecurityEventHit
			b, _ := json.Marshal(hitsRaw)
			if err := json.Unmarshal(b, &hits); err != nil {
				t.Fatal(err)
			}
			if hits[0].RuleID != "942100" || hits[0].HitCount != 2 || hits[0].RuleMsg != "first" || hits[0].SampleData != "s-a" {
				t.Fatalf("首条命中明细 = %+v, want first_seen_order=0 的 942100", hits[0])
			}
			if hits[1].RuleID != "942200" || hits[1].HitCount != 3 {
				t.Fatalf("次条命中明细 = %+v, want 942200", hits[1])
			}
			if item["rule_triggered"] != "942100" || item["rule_msg"] != "SQLi" {
				t.Fatal("主表触发规则与消息被改动")
			}
		case id2:
			if _, exists := item["hits"]; exists {
				t.Fatalf("无明细事件不应输出 hits 键: %v", item["hits"])
			}
		default:
			t.Fatalf("未知事件 id=%d", id)
		}
	}

	code, body = get("?page_size=1&page=1")
	if code != http.StatusOK {
		t.Fatalf("paged status=%d", code)
	}
	pdata := body["data"].(map[string]any)
	if int(pdata["total"].(float64)) != 2 || len(pdata["events"].([]any)) != 1 {
		t.Fatalf("分页 total/events 变化: %v", pdata)
	}
}
