package services

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestSecurityEventsParseTransaction_clipsTextFields 钉住单行体积契约：URI 与
// rule_msg 与头/体同门裁剪，超限按 UTF-8 边界截断并追加可观测标记；解析后的
// 记录整体不超过披露的单行上限（插入与改判 UPDATE 共享该记录）。
// TestSecurityEventsRowMaxBytes_includesCCEvidenceCap 行帽披露口径必须计入
// 人机通道 CC 触发证据上限（单一常量）：缺项时「四门全满 + 16KiB 证据」的
// 满额行实际落库字节会超出披露值 16KiB（157741 vs 141357）。
func TestSecurityEventsRowMaxBytes_includesCCEvidenceCap(t *testing.T) {
	if SecurityEventsCCEvidenceCapBytes != 16384 {
		t.Fatalf("CC 证据摄取上限=%d, want 16384（人机写侧与披露侧单一常量）", SecurityEventsCCEvidenceCapBytes)
	}
	// 硬数钉：四门（64KB+64KB+8KB+2KB）+ 3 个截断标记 + 16KiB CC 证据。
	want := int64(157741)
	if got := securityEventsRowMaxBytes(); got != want {
		t.Fatalf("securityEventsRowMaxBytes=%d, want %d（必须计入 %d 字节 CC 证据上限）", got, want, SecurityEventsCCEvidenceCapBytes)
	}
}

func TestSecurityEventsParseTransaction_clipsTextFields(t *testing.T) {
	longURI := "/" + strings.Repeat("a", securityEventsURICap*2)
	longMsg := strings.Repeat("m", securityEventsRuleMsgCap*3)
	longHeader := strings.Repeat("h", securityEventsHeadersCap+1024)
	longBody := strings.Repeat("b", securityEventsBodyCap+1024)
	raw := fmt.Sprintf(`{"transaction":{"unix_timestamp":1754910200000000000,"id":"tx-row-caps","client_ip":"203.0.113.7","request":{"method":"GET","uri":%q,"headers":{"X-Long":[%q]},"body":%q}},"messages":[{"message":%q,"data":{"id":"949110","raw":""}}]}`,
		longURI, longHeader, longBody, longMsg)
	rec, err := securityEventsParseTransaction(json.RawMessage(raw))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	if want := longURI[:securityEventsURICap] + securityEventsTruncatedMarker; rec.URI != want {
		t.Fatalf("URI len=%d, want capped form len=%d with marker", len(rec.URI), len(want))
	}
	if want := longMsg[:securityEventsRuleMsgCap] + securityEventsTruncatedMarker; rec.RuleMsg != want {
		t.Fatalf("RuleMsg len=%d, want capped form len=%d with marker", len(rec.RuleMsg), len(want))
	}
	if !strings.HasSuffix(rec.URI, securityEventsTruncatedMarker) || !strings.HasSuffix(rec.RuleMsg, securityEventsTruncatedMarker) {
		t.Fatalf("截断标记必须落在落库值上（可观测）: uri=%q... msg=%q...", rec.URI[len(rec.URI)-20:], rec.RuleMsg[len(rec.RuleMsg)-20:])
	}
	if len(rec.RequestHeaders) > securityEventsHeadersCap {
		t.Fatalf("headers 超出采集上限: %d", len(rec.RequestHeaders))
	}
	if len(rec.RequestBody) > securityEventsBodyCap+len(securityEventsTruncatedMarker) {
		t.Fatalf("body 超出采集上限: %d", len(rec.RequestBody))
	}
	if got, max := rec.rowBytes(), int(securityEventsRowMaxBytes()); got > max {
		t.Fatalf("rowBytes=%d 超出披露的单行上限 %d", got, max)
	}
}

// TestSecurityEventsClipTextField_runeBoundary 钉住多字节字符边界：截断回退到
// 符文起点，不产生非法 UTF-8。
func TestSecurityEventsClipTextField_runeBoundary(t *testing.T) {
	cases := []struct {
		name string
		cap  int
	}{
		{"uri", securityEventsURICap},
		{"rule msg", securityEventsRuleMsgCap},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 3 字节字符使 cap 落在字符中间（cap%3 != 0 时必然）。
			got := securityEventsClipTextField(strings.Repeat("界", tc.cap), tc.cap)
			if !utf8.ValidString(got) {
				t.Fatalf("截断产物必须是合法 UTF-8")
			}
			if !strings.HasSuffix(got, securityEventsTruncatedMarker) {
				t.Fatalf("超限必须带截断标记: %.20q", got)
			}
			trimmed := strings.TrimSuffix(got, securityEventsTruncatedMarker)
			if len(trimmed) == 0 || len(trimmed) > tc.cap {
				t.Fatalf("截断主体 len=%d, want (0, %d]", len(trimmed), tc.cap)
			}
			if strings.Trim(trimmed, "界") != "" {
				t.Fatalf("截断主体不得含半截字符: %q", trimmed)
			}
		})
	}
	// 上限内的值原样返回（不引入标记，避免常态化误标）。
	for _, v := range []string{"", "/login", strings.Repeat("a", securityEventsURICap)} {
		if got := securityEventsClipTextField(v, securityEventsURICap); got != v {
			t.Fatalf("上限内值被改动: len %d -> %d", len(v), len(got))
		}
	}
}

// TestSecurityEventRecord_rowBytes_countsAllTextFields 钉住批次/单轮字节口径：
// 头、体、URI、rule_msg 全部计入（旧实现只统计头+体，长 URI/msg 洪峰不触发
// 提前提交门）。
func TestSecurityEventRecord_rowBytes_countsAllTextFields(t *testing.T) {
	rec := &securityEventRecord{
		RequestHeaders: `{"host":["a.example.com"]}`,
		RequestBody:    "body",
		URI:            "/very/long/path?q=" + strings.Repeat("x", 4096),
		RuleMsg:        strings.Repeat("msg", 600),
	}
	want := len(rec.RequestHeaders) + len(rec.RequestBody) + len(rec.URI) + len(rec.RuleMsg)
	if got := rec.rowBytes(); got != want {
		t.Fatalf("rowBytes=%d, want %d（头+体+URI+rule_msg 单一口径）", got, want)
	}
	if rec.rowBytes() <= len(rec.RequestHeaders)+len(rec.RequestBody) {
		t.Fatalf("URI/rule_msg 未计入字节口径")
	}
	// 逐字段枚举 record 全部字段：计入 rowBytes 的字段必须在 fieldBudgets 登记
	// 非零字节上限，未计入 rowBytes 的字段必须在 nonBudgetFields 显式归类。
	// 新增字段（无论是否已加进 rowBytes）漏登记一律报错，杜绝反射循环恒绿。
	fieldBudgets := map[string]int{
		"RequestHeaders": securityEventsHeadersCap,
		"RequestBody":    securityEventsBodyCap + len(securityEventsTruncatedMarker),
		"URI":            securityEventsURICap + len(securityEventsTruncatedMarker),
		"RuleMsg":        securityEventsRuleMsgCap + len(securityEventsTruncatedMarker),
	}
	nonBudgetFields := map[string]bool{
		"Hits":                    true,
		"TransactionID":           true,
		"EventTime":               true,
		"Host":                    true,
		"AttributionRuleID":       true,
		"ClientIP":                true,
		"Method":                  true,
		"EventType":               true,
		"RuleTriggered":           true,
		"Action":                  true,
		"AnomalyScore":            true,
		"DurationUs":              true,
		"PrecheckUs":              true,
		"customRuleScoreFallback": true,
		"messagesDropped":         true,
		"requestKey":              true,
	}
	saturated := &securityEventRecord{}
	typ := reflect.TypeOf(*saturated)
	value := reflect.ValueOf(saturated).Elem()
	seenBudget := make(map[string]bool, len(fieldBudgets))
	seenNonBudget := make(map[string]bool, len(nonBudgetFields))
	totalBudget := 0
	for i := 0; i < typ.NumField(); i++ {
		sf := typ.Field(i)
		name := sf.Name
		if capBytes, ok := fieldBudgets[name]; ok {
			seenBudget[name] = true
			if capBytes <= 0 {
				t.Errorf("预算字段 %s 的字节上限必须为正数，got %d", name, capBytes)
				continue
			}
			totalBudget += capBytes
			if field := value.Field(i); field.Kind() == reflect.String && field.CanSet() {
				before := saturated.rowBytes()
				field.SetString(strings.Repeat("x", capBytes))
				if delta := saturated.rowBytes() - before; delta != capBytes {
					t.Errorf("预算字段 %s 填入 %d 字节但 rowBytes 增量=%d（未按声明预算计入）", name, capBytes, delta)
				}
				field.SetString("")
			}
			continue
		}
		if nonBudgetFields[name] {
			seenNonBudget[name] = true
			// 若某非预算白名单字段被悄悄加进 rowBytes，同样视为未预留预算。
			if field := value.Field(i); field.Kind() == reflect.String && field.CanSet() {
				probe := &securityEventRecord{}
				reflect.ValueOf(probe).Elem().Field(i).SetString(strings.Repeat("x", 4096))
				if got := probe.rowBytes(); got != 0 {
					t.Errorf("字段 %s 登记为非 rowBytes 字段但实际计入 rowBytes=%d，须移入预算表并预留上限", name, got)
				}
			}
			continue
		}
		t.Errorf("securityEventRecord 新增字段 %s 未预留字节预算：计入 rowBytes 须登记 cap 并扩容 securityEventsRowMaxBytes，否则登记非预算白名单", name)
	}
	for name := range fieldBudgets {
		if !seenBudget[name] {
			t.Errorf("预算表字段 %s 已不存在于 securityEventRecord，请同步清理预算表", name)
		}
	}
	for name := range nonBudgetFields {
		if !seenNonBudget[name] {
			t.Errorf("非预算白名单字段 %s 已不存在于 securityEventRecord，请同步清理白名单", name)
		}
	}
	if max := int(securityEventsRowMaxBytes()); totalBudget+SecurityEventsCCEvidenceCapBytes > max {
		t.Errorf("四字段预算合计 %d + CC 证据 %d 超出披露单行上限 %d", totalBudget, SecurityEventsCCEvidenceCapBytes, max)
	}
	if got := saturated.rowBytes(); got != 0 {
		t.Fatalf("重置后饱和记录 rowBytes=%d, want 0", got)
	}
}
