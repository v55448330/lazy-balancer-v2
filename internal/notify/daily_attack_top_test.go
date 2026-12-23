package notify

// 日报「攻击 TOP 规则」与集群「各节点摘要」采集契约。
//
// 攻击 TOP 规则（CollectDailyData.TopRule）：维度必须优先攻击规则标识
// rule_triggered（真正的 WAF/CRS/自定义规则 ID），无归属才回退负载规则名；
// 且只有攻击命中（blocked / logged，logged 中排除保留检测与爬虫豁免族）
// 参与排序——负载规则名与放行/信任/挑战行不得夺走第一名。
//
// 各节点摘要（collectNodesSummary）：同名从节点按身份键分别落库，读侧必须
// 逐行列出并给可区分标签；按裸名去重会隐藏第二台节点。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// seedAttackTopEvent 写一条事件（窗口取本地昨日内的 UTC 墙钟时刻）。
func seedAttackTopEvent(t *testing.T, action, ruleTriggered, ruleName string) {
	t.Helper()
	mustExec(t, db.MetricsDB,
		`INSERT INTO security_events (event_time, action, client_ip, rule_triggered, rule_name, rule_msg)
		 VALUES ('2026-11-19 02:00:00', ?, '203.0.113.9', ?, ?, 'sql injection attempt')`,
		action, ruleTriggered, ruleName)
}

// TestCollectDailyData_attackTopRuleUsesTriggeredRuleAndAttackScope 钉住攻击
// TOP 规则的维度与过滤契约（四格式日报与节点摘要共用同一采集值）。
func TestCollectDailyData_attackTopRuleUsesTriggeredRuleAndAttackScope(t *testing.T) {
	withLocalLocation(t, testLocShanghai(t))
	newDailyTestDBs(t)

	t.Run("负载规则名不得覆盖攻击规则标识", func(t *testing.T) {
		resetAttackTopTables(t)
		// 命名负载规则「电商站点」+ WAF 命中 942100：TOP 必须是攻击规则标识。
		seedAttackTopEvent(t, "blocked", "942100", "电商站点")
		d := mustCollectDaily(t)
		if d.TopRule != "942100" {
			t.Fatalf("攻击 TOP 规则=%q, want 942100（rule_triggered 优先于负载规则名）", d.TopRule)
		}
	})

	// 放行计入攻击（全仓唯一判据 SecurityEventCountsAsAttack 的 SQL 镜像：
	// action != logged 即计入攻击，allowed 与 blocked 同权）。
	t.Run("放行命中计入攻击排名", func(t *testing.T) {
		resetAttackTopTables(t)
		for range 3 {
			seedAttackTopEvent(t, "allowed", "", "正常流量站点")
		}
		seedAttackTopEvent(t, "blocked", "942100", "电商站点")
		d := mustCollectDaily(t)
		if d.TopRule != "正常流量站点" {
			t.Fatalf("攻击 TOP 规则=%q, want 正常流量站点（放行 3 次 > 拦截 1 次，allowed 必须计入）", d.TopRule)
		}
	})

	t.Run("放行带攻击规则标识按标识聚合", func(t *testing.T) {
		resetAttackTopTables(t)
		seedAttackTopEvent(t, "allowed", "942100", "电商站点")
		d := mustCollectDaily(t)
		if d.TopRule != "942100" {
			t.Fatalf("攻击 TOP 规则=%q, want 942100（放行同样按攻击规则标识聚合）", d.TopRule)
		}
	})

	t.Run("信任与人机挑战不得参与排序", func(t *testing.T) {
		resetAttackTopTables(t)
		for _, act := range []string{"trust", "challenged"} {
			seedAttackTopEvent(t, act, "942100", "电商站点")
		}
		seedAttackTopEvent(t, "blocked", "942100", "电商站点")
		d := mustCollectDaily(t)
		if d.TopRule != "942100" {
			t.Fatalf("攻击 TOP 规则=%q, want 942100（trust/challenged 不是攻击证据）", d.TopRule)
		}
	})

	t.Run("无攻击归属的 logged 回退负载规则名", func(t *testing.T) {
		resetAttackTopTables(t)
		seedAttackTopEvent(t, "logged", "", "检测模式站点")
		d := mustCollectDaily(t)
		if d.TopRule != "检测模式站点" {
			t.Fatalf("攻击 TOP 规则=%q, want 检测模式站点（无 rule_triggered 才回退 rule_name）", d.TopRule)
		}
	})

	t.Run("保留检测与爬虫豁免的 logged 不计入", func(t *testing.T) {
		resetAttackTopTables(t)
		// 保留检测引擎固定 id:12；爬虫豁免族 810016（豁免段最低位）。
		seedAttackTopEvent(t, "logged", "12", "")
		seedAttackTopEvent(t, "logged", "810016", "爬虫站点")
		seedAttackTopEvent(t, "blocked", "942100", "电商站点")
		d := mustCollectDaily(t)
		if d.TopRule != "942100" {
			t.Fatalf("攻击 TOP 规则=%q, want 942100（保留检测/爬虫豁免 logged 不是攻击）", d.TopRule)
		}
	})

	t.Run("爬虫伪装段 logged 仍计入攻击", func(t *testing.T) {
		resetAttackTopTables(t)
		// 伪装段 850000 起：不属于豁免族，保留攻击口径。
		seedAttackTopEvent(t, "logged", "850001", "伪装爬虫站点")
		d := mustCollectDaily(t)
		if d.TopRule != "850001" {
			t.Fatalf("攻击 TOP 规则=%q, want 850001（伪装段不豁免）", d.TopRule)
		}
	})

	t.Run("无任何攻击事件时报无", func(t *testing.T) {
		resetAttackTopTables(t)
		// 信任记录不是攻击证据（2026-11-12 用户裁定）：只剩 trust 行时报「无」。
		seedAttackTopEvent(t, "trust", "942100", "电商站点")
		d := mustCollectDaily(t)
		if d.TopRule != "无" {
			t.Fatalf("攻击 TOP 规则=%q, want 无", d.TopRule)
		}
	})
}

// resetAttackTopTables 清空两表内残留行（同一夹具跨子用例复用）。
func resetAttackTopTables(t *testing.T) {
	t.Helper()
	if _, err := db.MetricsDB.Exec(`DELETE FROM security_events`); err != nil {
		t.Fatal(err)
	}
}

func mustCollectDaily(t *testing.T) DailyData {
	t.Helper()
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.Local)
	d, err := CollectDailyData(context.Background(), now)
	if err != nil {
		t.Fatalf("CollectDailyData: %v", err)
	}
	return d
}

// TestCollectNodesSummary_duplicateNamesEachListed 两台同名从节点必须各占一行，
// 且带可区分标签；唯一名称节点保持裸名展示。
func TestCollectNodesSummary_duplicateNamesEachListed(t *testing.T) {
	database := newNotifySchemaDB(t)
	st1, _ := json.Marshal(ClusterNodeStats{Date: "2026-11-21", Requests: 111})
	st2, _ := json.Marshal(ClusterNodeStats{Date: "2026-11-21", Requests: 222})
	st3, _ := json.Marshal(ClusterNodeStats{Date: "2026-11-21", Requests: 7})
	if _, err := database.Exec(`INSERT INTO nodes (name, mode, ip_address, port, is_approved, status) VALUES
		('dup','slave','10.1.0.1',8000,1,'online'),
		('dup','slave','10.1.0.2',8000,1,'online'),
		('unique','slave','10.3.0.1',8000,1,'online')`); err != nil {
		t.Fatal(err)
	}
	labelA := SlaveNodeLabel("dup", "10.1.0.1", 8000)
	labelB := SlaveNodeLabel("dup", "10.1.0.2", 8000)
	if _, err := database.Exec(`INSERT INTO cluster_node_daily_stats (date,node,stats_json) VALUES
		('2026-11-21',?,?),('2026-11-21',?,?),('2026-11-21',?,?)`,
		labelA, string(st1), labelB, string(st2), SlaveNodeLabel("unique", "10.3.0.1", 8000), string(st3)); err != nil {
		t.Fatal(err)
	}

	got := collectNodesSummary(t.Context(), "2026-11-21")

	if !strings.Contains(got, SlaveNodeLabel("dup", "10.1.0.1", 8000)+"：请求 111") {
		t.Fatalf("同名节点 A（10.1.0.1）缺行或缺可区分标签: %q", got)
	}
	if !strings.Contains(got, SlaveNodeLabel("dup", "10.1.0.2", 8000)+"：请求 222") {
		t.Fatalf("同名节点 B（10.1.0.2）被裸名去重隐藏: %q", got)
	}
	if !strings.Contains(got, "unique：请求 7") {
		t.Fatalf("唯一名称节点应保持裸名展示: %q", got)
	}
}
