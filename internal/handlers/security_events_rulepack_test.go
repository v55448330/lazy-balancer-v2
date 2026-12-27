package handlers

import (
	"encoding/json"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

// 规则包规则触发的安全事件，要带出「哪个规则库的哪条规则」——只给库名、标题与严重程度，
// 不给规则正文。数据来自节点已安装的规则包目录（零正文的透明元数据）。
func TestListSecurityEvents_attributesRulePackRule(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityEventsRouter(t)
	entitlement.SetProvider(&recordingEntitlement{catalog: []entitlement.RulePackInfo{{
		PackID: "pack-cve-virtual-patches", NameEN: "Lazy Virtual Patch Library", NameZH: "Lazy 虚拟补丁库", Version: "2026.12.27.1",
		Rules: []entitlement.RuleMeta{{
			RuleID: "98011", GroupCode: "VP-JAVA", NameEN: "Apache Log4j2 JNDI Lookup Injection Guard", NameZH: "Apache Log4j2 JNDI 注入虚拟补丁",
			Severity: "critical", Phase: "request", DefaultAction: "block",
		}},
	}}})
	t.Cleanup(func() { entitlement.SetProvider(entitledEntitlementForTests{}) })

	// Given：一条由规则包规则 98011 触发的事件，一条由 CRS 规则 942100 触发的事件
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (event_time,client_ip,event_type,rule_triggered,rule_msg,action) VALUES
		('2026-12-27 10:00:02','203.0.113.10','waf','98011','LazySoft Pro VP: Log4j2 JNDI Injection (CVE-2021-44228)','blocked'),
		('2026-12-27 10:00:01','203.0.113.11','waf','942100','SQL Injection Detection via libinjection','blocked')`); err != nil {
		t.Fatalf("seed events: %v", err)
	}

	// When
	recorder := getRequest(t, router, "/security/events")
	if recorder.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data struct {
			Events []struct {
				RuleTriggered string `json:"rule_triggered"`
				PackNameZH    string `json:"pack_name_zh"`
				PackNameEN    string `json:"pack_name_en"`
				RuleTitleZH   string `json:"rule_title_zh"`
				RuleTitleEN   string `json:"rule_title_en"`
				RuleSeverity  string `json:"rule_severity"`
				RuleMsg       string `json:"rule_msg"`
			} `json:"events"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var packEvent, crsEvent *struct {
		RuleTriggered string `json:"rule_triggered"`
		PackNameZH    string `json:"pack_name_zh"`
		PackNameEN    string `json:"pack_name_en"`
		RuleTitleZH   string `json:"rule_title_zh"`
		RuleTitleEN   string `json:"rule_title_en"`
		RuleSeverity  string `json:"rule_severity"`
		RuleMsg       string `json:"rule_msg"`
	}
	for i := range response.Data.Events {
		e := &response.Data.Events[i]
		switch e.RuleTriggered {
		case "98011":
			packEvent = e
		case "942100":
			crsEvent = e
		}
	}

	// Then：规则包事件带出库名、标题、严重程度——名称与标题中英并列原样返回（语言由前端选）
	if packEvent == nil {
		t.Fatal("the rule-pack event (98011) must be listed")
	}
	if packEvent.PackNameZH != "Lazy 虚拟补丁库" || packEvent.PackNameEN != "Lazy Virtual Patch Library" {
		t.Fatalf("pack names = %q / %q, want both locales returned as-is", packEvent.PackNameZH, packEvent.PackNameEN)
	}
	if packEvent.RuleTitleZH != "Apache Log4j2 JNDI 注入虚拟补丁" || packEvent.RuleTitleEN != "Apache Log4j2 JNDI Lookup Injection Guard" {
		t.Fatalf("rule titles = %q / %q, want both locales returned as-is", packEvent.RuleTitleZH, packEvent.RuleTitleEN)
	}
	if packEvent.RuleSeverity != "critical" {
		t.Fatalf("rule-pack event rule_severity = %q, want critical", packEvent.RuleSeverity)
	}

	// Then：CRS 事件不属于任何规则包，归因字段为空（不伪造归因）
	if crsEvent == nil {
		t.Fatal("the CRS event (942100) must be listed")
	}
	if crsEvent.PackNameZH != "" || crsEvent.PackNameEN != "" || crsEvent.RuleTitleZH != "" || crsEvent.RuleTitleEN != "" || crsEvent.RuleSeverity != "" {
		t.Fatalf("CRS event must not be attributed to a rule pack: %+v", crsEvent)
	}
}

// 没有安装任何规则包（社区版）时，事件行不带规则包归因，接口照常工作。
func TestListSecurityEvents_rulePackAttributionAbsentWithoutCatalog(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityEventsRouter(t)
	entitlement.SetProvider(entitledEntitlementForTests{})
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (event_time,client_ip,event_type,rule_triggered,rule_msg,action) VALUES
		('2026-12-27 10:00:03','203.0.113.12','waf','98011','LazySoft Pro VP: something','blocked')`); err != nil {
		t.Fatalf("seed event: %v", err)
	}
	recorder := getRequest(t, router, "/security/events")
	if recorder.Code != http.StatusOK {
		t.Fatalf("code=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		Data struct {
			Events []struct {
				PackNameZH   string `json:"pack_name_zh"`
				RuleTitleZH  string `json:"rule_title_zh"`
				RuleSeverity string `json:"rule_severity"`
			} `json:"events"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(response.Data.Events) != 1 {
		t.Fatalf("events = %d, want 1", len(response.Data.Events))
	}
	if response.Data.Events[0].PackNameZH != "" || response.Data.Events[0].RuleTitleZH != "" || response.Data.Events[0].RuleSeverity != "" {
		t.Fatalf("without an installed catalog nothing may be attributed: %+v", response.Data.Events[0])
	}
}
