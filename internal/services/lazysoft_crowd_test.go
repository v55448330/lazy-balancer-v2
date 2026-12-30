package services

// 众包情报上报：默认关闭、必须用户自愿；只上报 consenting 之后发生的「已拦截」
// 公网来源 IP，字段只有来源 IP、类别、规则号、命中数与观测时间。云端失败时水位
// 不前进，积压分批上报不丢。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

type crowdCapture struct {
	mu     sync.Mutex
	bodies []map[string]json.RawMessage
	auth   []string
	status int
}

func (c *crowdCapture) handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var body map[string]json.RawMessage
	_ = json.Unmarshal(raw, &body)
	c.mu.Lock()
	c.bodies = append(c.bodies, body)
	c.auth = append(c.auth, r.Header.Get("Authorization"))
	status := c.status
	c.mu.Unlock()
	if r.URL.Path != "/api/v1/crowd/report" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":{"code":"internal","message":"boom"}}`))
		return
	}
	w.WriteHeader(http.StatusAccepted)
	_, _ = w.Write([]byte(`{"accepted":1,"skipped":0,"promoted":0}`))
}

func (c *crowdCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.bodies)
}

func (c *crowdCapture) items(t *testing.T, index int) []LazySoftCrowdReportItem {
	t.Helper()
	c.mu.Lock()
	defer c.mu.Unlock()
	var items []LazySoftCrowdReportItem
	if err := json.Unmarshal(c.bodies[index]["items"], &items); err != nil {
		t.Fatalf("items: %v", err)
	}
	return items
}

func insertSecurityEventForCrowd(t *testing.T, clientIP, eventType, action, ruleID, uri string) {
	t.Helper()
	if _, err := db.MetricsDB.Exec(`INSERT INTO security_events (client_ip, event_type, action, rule_triggered, uri, method) VALUES (?,?,?,?,?,?)`,
		clientIP, eventType, action, ruleID, uri, "GET"); err != nil {
		t.Fatalf("insert security event: %v", err)
	}
}

func TestCrowdTelemetry_offByDefaultEvenWhenLicensed(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})

	state := CrowdTelemetryStatus()
	if state.OptIn || !state.Licensed || !state.Eligible {
		t.Fatalf("默认应关闭但具备资格: %+v", state)
	}
	if enabled, known := crowdTelemetryScheduleState(); !known || enabled {
		t.Fatalf("未自愿时调度门应为关，实际 enabled=%v known=%v", enabled, known)
	}
}

// 自愿那一刻才起算：同意之前的历史拦截不上报（不追溯）。
func TestSetCrowdTelemetryOptIn_armsWatermarkAtConsentMoment(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "949110", "/before")

	if err := SetCrowdTelemetryOptIn(true); err != nil {
		t.Fatalf("opt in: %v", err)
	}
	state := CrowdTelemetryStatus()
	if !state.OptIn {
		t.Fatalf("自愿后应开启: %+v", state)
	}
	var maxID int64
	if err := db.MetricsDB.QueryRow(`SELECT COALESCE(MAX(id),0) FROM security_events`).Scan(&maxID); err != nil {
		t.Fatal(err)
	}
	if state.Watermark != maxID {
		t.Fatalf("水位应落在自愿时刻的最后一条事件 id=%d，实际 %d", maxID, state.Watermark)
	}

	// 关闭后调度门关，且不影响已记录的进度。
	if err := SetCrowdTelemetryOptIn(false); err != nil {
		t.Fatal(err)
	}
	if state := CrowdTelemetryStatus(); state.OptIn {
		t.Fatalf("关闭后仍为开启: %+v", state)
	}
	if enabled, _ := crowdTelemetryScheduleState(); enabled {
		t.Fatal("关闭后调度门应关")
	}
}

func TestRunCrowdTelemetryReport_reportsOnlyPostConsentBlockedPublicIPsWithMinimalFields(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftOnlineNode(t, provider)
	capture := &crowdCapture{}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	// 同意之前的历史事件：不追溯。
	insertSecurityEventForCrowd(t, "203.0.113.1", "waf", "blocked", "949110", "/old")
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}

	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "949110", "/admin?secret=1")
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "949110", "/wp-login.php")
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "logged", "949110", "/only-logged")
	insertSecurityEventForCrowd(t, "10.0.0.5", "waf", "blocked", "949110", "/private-lan")
	insertSecurityEventForCrowd(t, "127.0.0.1", "waf", "blocked", "949110", "/loopback")
	insertSecurityEventForCrowd(t, "198.51.100.9", "tcp", "blocked", "", "/l4")
	insertSecurityEventForCrowd(t, "2001:db8:1234:5678:9abc:def0:1122:3344", "cc", "blocked", "cc_rate_reject", "/v6")
	insertSecurityEventForCrowd(t, "", "waf", "blocked", "949110", "/no-ip")
	insertSecurityEventForCrowd(t, "not-an-ip", "waf", "blocked", "949110", "/garbage")

	if err := runCrowdTelemetryReport(context.Background()); err != nil {
		t.Fatalf("report: %v", err)
	}
	if capture.count() != 1 {
		t.Fatalf("应恰好上报一次，实际 %d", capture.count())
	}
	capture.mu.Lock()
	body := capture.bodies[0]
	auth := capture.auth[0]
	capture.mu.Unlock()
	if auth != "Bearer tok-1" {
		t.Fatalf("上报应带节点凭据，实际 %q", auth)
	}
	// 请求体只有三个键（reporter_hash、consent、items）；consent 只有授权文本版本、
	// 同意时间与界面语言；items 每项只有脱敏字段——域名、URI、请求体永不出现在上报里。
	if len(body) != 3 || body["consent"] == nil {
		t.Fatalf("请求体键集不符: %v", body)
	}
	var consent map[string]json.RawMessage
	if err := json.Unmarshal(body["consent"], &consent); err != nil || len(consent) != 3 {
		t.Fatalf("consent 应恰含 text_version、consented_at、locale: %v %v", consent, err)
	}
	var reporter string
	_ = json.Unmarshal(body["reporter_hash"], &reporter)
	if reporter == "" || reporter == "fp:lazysoft-test" || len(reporter) != 64 {
		t.Fatalf("reporter_hash 应为节点身份的 SHA-256 散列，实际 %q", reporter)
	}
	raw, _ := json.Marshal(body)
	for _, forbidden := range []string{"/admin", "secret", "wp-login", "fp:lazysoft-test", "only-logged", "private-lan", "loopback", "/old", "not-an-ip"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("上报体不得含 %q: %s", forbidden, raw)
		}
	}
	items := capture.items(t, 0)
	byKey := map[string]LazySoftCrowdReportItem{}
	for _, item := range items {
		byKey[item.SourceIP+"|"+item.Category+"|"+item.RuleID] = item
	}
	if len(items) != 3 {
		t.Fatalf("应上报 3 组（WAF×2 命中、四层、CC×IPv6），实际 %d: %+v", len(items), items)
	}
	waf := byKey["203.0.113.7|waf_crs|949110"]
	if waf.HitCount != 2 || waf.ObservedAt == "" {
		t.Fatalf("WAF·CRS 策略类型组不符: %+v", waf)
	}
	if tcp := byKey["198.51.100.9|other|"]; tcp.HitCount != 1 {
		t.Fatalf("无规则号四层组不符: %+v", tcp)
	}
	// IPv6 按 /64 网络地址上报（主机位不离开节点），策略类型归 CC 防护。
	if v6 := byKey["2001:db8:1234:5678::|cc_protect|cc_rate_reject"]; v6.HitCount != 1 {
		t.Fatalf("IPv6 组应归一到 /64: %+v", items)
	}
	state := CrowdTelemetryStatus()
	if state.LastReportAt == "" || state.LastAccepted == 0 {
		t.Fatalf("上报后应记录进度: %+v", state)
	}

	// 没有新增：不联网、不报错。
	if err := runCrowdTelemetryReport(context.Background()); err != nil {
		t.Fatalf("无新增时不应报错: %v", err)
	}
	if capture.count() != 1 {
		t.Fatalf("无新增不得再请求云端，实际 %d 次", capture.count())
	}
}

// 云端失败：水位不前进，下一轮把同一批补报上去。
func TestRunCrowdTelemetryReport_cloudFailureKeepsWatermarkForRetry(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	capture := &crowdCapture{status: http.StatusInternalServerError}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "949110", "/x")
	before := CrowdTelemetryStatus().Watermark

	if err := runCrowdTelemetryReport(context.Background()); err == nil {
		t.Fatal("云端 500 应报错（引擎按失败退避重投）")
	}
	if CrowdTelemetryStatus().Watermark != before {
		t.Fatalf("失败后水位不得前进: %d → %d", before, CrowdTelemetryStatus().Watermark)
	}

	capture.mu.Lock()
	capture.status = 0
	capture.mu.Unlock()
	if err := runCrowdTelemetryReport(context.Background()); err != nil {
		t.Fatalf("恢复后应补报: %v", err)
	}
	if got := capture.items(t, 1); len(got) != 1 || got[0].SourceIP != "203.0.113.7" {
		t.Fatalf("补报内容不符: %+v", got)
	}
}

// 积压超过单批上限：分批上报，合并后一条不少、一条不重。
func TestRunCrowdTelemetryReport_largeBacklogIsReportedInBatches(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	capture := &crowdCapture{}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}
	total := crowdReportBatchLimit + 7
	for i := 0; i < total; i++ {
		insertSecurityEventForCrowd(t, fmt.Sprintf("198.51.%d.%d", i/200, i%200), "waf", "blocked", "949110", "/flood")
	}
	seen := map[string]int{}
	runs := 0
	for {
		if err := runCrowdTelemetryReport(context.Background()); err != nil {
			t.Fatalf("run %d: %v", runs, err)
		}
		runs++
		for _, item := range capture.items(t, capture.count()-1) {
			seen[item.SourceIP] += item.HitCount
		}
		if capture.count() >= 2 {
			break
		}
		if runs > 5 {
			t.Fatal("两批内应报完")
		}
	}
	sum := 0
	for _, hits := range seen {
		sum += hits
	}
	if sum != total {
		t.Fatalf("分批上报后命中总数应为 %d，实际 %d", total, sum)
	}
	// 两批之间来源 IP 不得重复（水位按已处理的最后一条前进）。
	first := map[string]bool{}
	for _, item := range capture.items(t, 0) {
		first[item.SourceIP] = true
	}
	overlap := 0
	for _, item := range capture.items(t, 1) {
		if first[item.SourceIP] {
			overlap++
		}
	}
	if overlap != 0 {
		t.Fatalf("批次间来源 IP 重复 %d 个（水位未正确前进）", overlap)
	}
}

// 水位读取失败必须中止开启（fail-closed）：不能确定「同意时刻的最后一条事件」时
// 落库开启，会让下一轮按 id>0 把同意之前的历史拦截全部外发。开关与同意记录都
// 不写，错误原样返回给调用方；水位恢复后走既有成功路径正常开启。
func TestCrowdTelemetryOptIn_metricsReadFailureKeepsOptInOffAndWritesNothing(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "949110", "/before-consent")

	// 注入真实读失败：关掉指标库句柄，水位查询必然失败。
	if err := db.MetricsDB.Close(); err != nil {
		t.Fatalf("inject metrics read failure: %v", err)
	}

	if err := SetCrowdTelemetryOptIn(true); err == nil {
		t.Fatal("水位读取失败时 SetCrowdTelemetryOptIn(true) 必须失败（fail-closed）")
	}
	if err := ConsentCrowdTelemetry("zh-CN"); err == nil {
		t.Fatal("水位读取失败时 ConsentCrowdTelemetry 必须失败（fail-closed）")
	}
	state := CrowdTelemetryStatus()
	if state.OptIn {
		t.Fatalf("开启失败后开关必须仍为关: %+v", state)
	}
	if state.Watermark != 0 || state.Consent.Version != "" || state.Consent.ConsentedAt != "" {
		t.Fatalf("开启失败不得写水位或同意记录: %+v", state)
	}
}

// 隐私文本升版后，旧版本的同意不能再消费新文本时代的观测：周期任务带着
// opt_in=1 与过期 consent_version 运行时必须暂停外发、保持水位不动，等管理员
// 重新确认（与全局云服务的 stale-consent 门同形）。
func TestRunCrowdTelemetryReport_staleConsentVersionPausesOutboundAndKeepsWatermark(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
	capture := &crowdCapture{}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "949110", "/after-upgrade")
	before := CrowdTelemetryStatus().Watermark

	// 模拟文本升版后未重新确认：同意记录停在旧版本。
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET consent_version='v0' WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	if err := runCrowdTelemetryReport(context.Background()); err != nil {
		t.Fatalf("过期同意应按跳过处理而非报错: %v", err)
	}
	if capture.count() != 0 {
		t.Fatalf("旧版本同意不得外发，实际请求云端 %d 次", capture.count())
	}
	if after := CrowdTelemetryStatus().Watermark; after != before {
		t.Fatalf("暂停外发时水位不得推进: %d → %d", before, after)
	}

	// 重新确认到当前版本后恢复上报，同一批观测不丢。
	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}
	if err := runCrowdTelemetryReport(context.Background()); err != nil {
		t.Fatalf("重新确认后应恢复上报: %v", err)
	}
	if capture.count() != 1 {
		t.Fatalf("重新确认后应恰好上报一次，实际 %d", capture.count())
	}
	if items := capture.items(t, 0); len(items) != 1 || items[0].SourceIP != "203.0.113.7" {
		t.Fatalf("恢复后上报内容不符: %+v", items)
	}
}

// 开关开着但同意记录落后于当前文本版本（或没有同意记录）时，状态投影必须如实
// 标记待重新确认，界面据此引导；确认到当前版本后标记清除。
func TestCrowdTelemetryStatus_marksConsentStaleUntilReconfirmed(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})

	if err := ConsentCrowdTelemetry("zh-CN"); err != nil {
		t.Fatal(err)
	}
	if state := CrowdTelemetryStatus(); state.ConsentStale {
		t.Fatalf("同意记录为当前版本时不得标记过期: %+v", state)
	}

	// 开关开着 + 同意版本落后 → stale。
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET consent_version='v0' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if state := CrowdTelemetryStatus(); !state.ConsentStale {
		t.Fatalf("同意版本落后当前文本时必须标记待重新确认: %+v", state)
	}

	// 开关关着时不是 stale（没有外发在进行，无需引导）。
	if err := SetCrowdTelemetryOptIn(false); err != nil {
		t.Fatal(err)
	}
	if state := CrowdTelemetryStatus(); state.ConsentStale {
		t.Fatalf("开关关闭时不得标记待重新确认: %+v", state)
	}
}

func TestRunCrowdTelemetryReport_skipsWhenNotOptedInNotLicensedOrSlave(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	capture := &crowdCapture{}
	server := httptest.NewServer(http.HandlerFunc(capture.handler))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
	insertSecurityEventForCrowd(t, "203.0.113.7", "waf", "blocked", "949110", "/x")

	t.Run("未自愿", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		if err := runCrowdTelemetryReport(context.Background()); !errors.Is(err, taskengine.ErrTaskSkipped) {
			t.Fatalf("未自愿应跳过，实际 %v", err)
		}
	})
	t.Run("社区版（无凭据）即使开关为开", func(t *testing.T) {
		entitlement.SetProvider(nil)
		t.Cleanup(func() { entitlement.SetProvider(nil) })
		if err := setCrowdOptInRaw(true); err != nil {
			t.Fatal(err)
		}
		if err := runCrowdTelemetryReport(context.Background()); !errors.Is(err, taskengine.ErrTaskSkipped) {
			t.Fatalf("无授权应跳过，实际 %v", err)
		}
	})
	t.Run("从节点", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		if err := setCrowdOptInRaw(true); err != nil {
			t.Fatal(err)
		}
		if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = db.DB.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`)
		})
		if err := runCrowdTelemetryReport(context.Background()); !errors.Is(err, taskengine.ErrTaskSkipped) {
			t.Fatalf("从节点应跳过，实际 %v", err)
		}
	})
	if capture.count() != 0 {
		t.Fatalf("跳过的情形不得请求云端，实际 %d 次", capture.count())
	}
}
