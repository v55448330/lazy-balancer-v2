package services

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// TestP3W306L4TrustStoredActionControl 对照：非中断 id:12 的 TCP 信任事件经摄取后
// 真实落库为 event_type='tcp'、action='trust'，按 action='logged' 过滤会漏计。
func TestP3W306L4TrustStoredActionControl(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	resetSecurityEventsMappingsCacheForTest()
	t.Cleanup(resetSecurityEventsMappingsCacheForTest)

	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,listen_port,enabled) VALUES ('lb_tcp_trust_p306','tcp-trust-p306','tcp',19310,1)`); err != nil {
		t.Fatalf("seed tcp rule: %v", err)
	}

	now := time.Now().UTC()
	raw := []byte(
		fmt.Sprintf(`{"transaction":{"unix_timestamp":%d,"id":"l4-trust-p306-1","client_ip":"203.0.113.61","server_id":"","request":{"method":"","uri":"","headers":{"X-LB-Rule-ID":["lb_tcp_trust_p306"],"X-LB-Protocol":["tcp"]}},"is_interrupted":false},"messages":[{"data":{"id":12},"message":"IP 信任名单检测"}]}`+"\n", now.UnixNano()) +
			fmt.Sprintf(`{"transaction":{"unix_timestamp":%d,"id":"l4-trust-p306-2","client_ip":"203.0.113.62","server_id":"","request":{"method":"","uri":"","headers":{"X-LB-Rule-ID":["lb_tcp_trust_p306"],"X-LB-Protocol":["tcp"]}},"is_interrupted":false},"messages":[{"data":{"id":12},"message":"IP 信任名单检测"}]}`+"\n", now.Add(time.Second).UnixNano()),
	)
	if _, err := IngestSecurityEventBatch(context.Background(), raw); err != nil {
		t.Fatalf("ingest trust events: %v", err)
	}

	rows, err := db.MetricsDB.Query(`SELECT action, event_type FROM security_events WHERE transaction_id LIKE 'l4-trust-p306-%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		var action, eventType string
		if err := rows.Scan(&action, &eventType); err != nil {
			t.Fatal(err)
		}
		if action != "trust" || eventType != "tcp" {
			t.Fatalf("落库形态=(%s,%s), 期望 (trust,tcp)", action, eventType)
		}
		count++
	}
	if count != 2 {
		t.Fatalf("落库行数=%d, 期望 2", count)
	}

	var loggedCount int
	if err := db.MetricsDB.QueryRow(`SELECT COUNT(*) FROM security_events WHERE action='logged' AND rule_triggered='12' AND event_type='tcp'`).Scan(&loggedCount); err != nil {
		t.Fatal(err)
	}
	if loggedCount != 0 {
		t.Fatalf("按 action='logged' 竟查到 %d 条 TCP 信任事件，对照前提不成立", loggedCount)
	}
	if SecurityEventCountsAsAttack("trust", "12") {
		t.Fatal("trust 动作不应计入攻击口径")
	}
}

// TestP3W306L4TrustCommentMatchesIngest 钉住 5 处注释契约：
// trust_detect 行 is_interrupted=false 经摄取侧按 id:12 升格为 action=trust，
// 注释不得再写成 action=logged。
func TestP3W306L4TrustCommentMatchesIngest(t *testing.T) {
	targets := []string{
		filepath.Join("..", "..", "caddyl4sec", "handler.go"),
		filepath.Join("..", "..", "caddyl4sec", "handler_test.go"),
		"l4_security_render.go",
	}

	type site struct {
		file string
		line int
		text string
	}
	var sites []site
	for _, path := range targets {
		content, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for i, line := range strings.Split(string(content), "\n") {
			if strings.Contains(line, "is_interrupted=false") && strings.Contains(line, "action=") {
				sites = append(sites, site{file: path, line: i + 1, text: strings.TrimSpace(line)})
			}
		}
	}
	if len(sites) != 5 {
		t.Fatalf("定位到 %d 处信任事件 action 注释锚点, 期望 5 处: %+v", len(sites), sites)
	}

	for _, s := range sites {
		norm := strings.ReplaceAll(s.text, " ", "")
		norm = strings.ReplaceAll(norm, "'", "")
		if strings.Contains(norm, "action=logged") {
			t.Errorf("%s:%d 注释仍把非中断信任事件写成 action=logged（真实落库为 trust）：%s", s.file, s.line, s.text)
		}
		if !strings.Contains(norm, "action=trust") {
			t.Errorf("%s:%d 注释未写明摄取侧按 id:12 升格为 action=trust：%s", s.file, s.line, s.text)
		}
	}
}
