package services

// CC 场景阈值覆盖值域、多 UA 开关、MinRequests 基准与自动预估口径测试。

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func ccTuningIntent(params string) models.SecurityScenarioIntent {
	intent := models.DefaultSecurityScenarioIntent()
	intent.Params = map[string]json.RawMessage{
		models.SecurityScenarioCC: json.RawMessage(params),
	}
	return intent
}

func anomalyTuningIntent(params string) models.SecurityScenarioIntent {
	intent := ccTuningIntent("")
	intent.Params = map[string]json.RawMessage{
		models.SecurityScenarioCC: json.RawMessage(params),
	}
	intent.Enabled[models.SecurityScenarioCC] = true
	return intent
}

func assertScenarioParamInvalid(t *testing.T, err error, wantField string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected validation error for %s, got nil", wantField)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError for %s, got %T (%v)", wantField, err, err)
	}
	if ve.Key != "security.scenarioParamInvalid" {
		t.Fatalf("expected key security.scenarioParamInvalid, got %s", ve.Key)
	}
}

func TestScenarioScaleForRPSBoundaries(t *testing.T) {
	cases := []struct {
		rps  float64
		want string
	}{
		{0, models.SecurityScenarioScalePersonal},
		{19.99, models.SecurityScenarioScalePersonal},
		{20, models.SecurityScenarioScaleBusiness},
		{59.99, models.SecurityScenarioScaleBusiness},
		{60, models.SecurityScenarioScaleHeavy},
		{1000, models.SecurityScenarioScaleHeavy},
	}
	for _, tc := range cases {
		got := SecurityScenarioScaleForRPS(tc.rps)
		if got != tc.want {
			t.Errorf("SecurityScenarioScaleForRPS(%v) = %q, want %q", tc.rps, got, tc.want)
		}
		if got == models.SecurityScenarioScaleAPI {
			t.Errorf("SecurityScenarioScaleForRPS(%v) must never auto-select api", tc.rps)
		}
	}
}

func TestScenarioHourlyP95RPSComputation(t *testing.T) {
	loc := time.FixedZone("TestCST", 8*3600)
	base := time.Date(2026, 12, 20, 10, 0, 0, 0, loc)

	// 桶1：5 RPS（每30s增150）；桶2：15 RPS（每30s增450），两桶各满 3600s。
	var samples []scenarioMetricSample
	var total uint64
	for i := range 241 {
		samples = append(samples, scenarioMetricSample{Timestamp: base.Add(time.Duration(i*30) * time.Second), RequestsTotal: total})
		if i == 120 {
			total = 18000
		}
		if i < 120 {
			total += 150
		} else if i < 240 {
			total += 450
		}
	}
	v, ok := scenarioHourlyP95RPS(samples, loc)
	if !ok || v < 10 || v > 15.5 {
		t.Fatalf("expected P95 in (10, 15.5] from two full hour buckets, got %v (ok=%v)", v, ok)
	}

	// 计数器归零：cur < prev 时按本轮从零重新累计取 cur。
	var resetSamples []scenarioMetricSample
	var c uint64
	start := base.Add(3 * time.Hour)
	for i := range 21 {
		resetSamples = append(resetSamples, scenarioMetricSample{Timestamp: start.Add(time.Duration(i*30) * time.Second), RequestsTotal: c})
		if i == 10 {
			c = 10 // 模拟 Caddy /load 归零后 30s 内新增 10 次
		} else {
			c += 100 // 其余 30s 各 100 次 ≈ 3.33 RPS
		}
	}
	rv, rok := scenarioHourlyP95RPS(resetSamples, loc)
	if !rok || rv < 3.0 || rv > 3.8 {
		t.Fatalf("expected counter-reset-safe rate ~3.33 RPS, got %v (ok=%v)", rv, rok)
	}

	// 长停机断档（dt > 3600s）不跨段差分、不把巨大跳变摊进单小时。
	gapSamples := append([]scenarioMetricSample(nil), resetSamples...)
	lastTs := resetSamples[len(resetSamples)-1].Timestamp
	lastTotal := resetSamples[len(resetSamples)-1].RequestsTotal
	// 3 小时后突增 100 万请求（dt = 3h > 3600s 必须被跳过）
	gapSamples = append(gapSamples, scenarioMetricSample{Timestamp: lastTs.Add(3 * time.Hour), RequestsTotal: lastTotal + 1000000})
	// 再加 5 分钟正常样本（桶未满 600s，且刚跳变后的那一对 dt=3h 已跳过）
	gapStart := lastTs.Add(3*time.Hour + 30*time.Second)
	g := lastTotal + 1000000
	for i := range 10 {
		gapSamples = append(gapSamples, scenarioMetricSample{Timestamp: gapStart.Add(time.Duration(i*30) * time.Second), RequestsTotal: g})
		g += 100
	}
	gv, gok := scenarioHourlyP95RPS(gapSamples, loc)
	if !gok || gv < 3.0 || gv > 4.0 {
		t.Fatalf("long gap must be excluded from delta; expected ~3.33 RPS, got %v (ok=%v)", gv, gok)
	}

	// 覆盖不足 600 秒的桶不计入。
	var shortSamples []scenarioMetricSample
	for i := range 11 {
		shortSamples = append(shortSamples, scenarioMetricSample{Timestamp: base.Add(time.Duration(i*30) * time.Second), RequestsTotal: uint64(i * 300)})
	}
	if sv, sok := scenarioHourlyP95RPS(shortSamples, loc); sok {
		t.Fatalf("expected ok=false for bucket shorter than 600s, got %v", sv)
	}
}

func TestScenarioCCTemplateMinRequestsAndUAProfile(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	strength, err := SecurityScenarioStrengthFor(intent, models.SecurityScenarioCC)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, intent, strength)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("expected 4 CC scale rows, got %d", len(rows))
	}
	// 规模加成：计数/样本/UA 按规模系数 0.5/1.0/2.0/1.5 加成强度档基准（20/8）后均摊。
	nodes := scenarioClusterNodeCount()
	wantMin := []int{
		scaleShare(10, scaleShareFloorMinRequests, nodes), scaleShare(20, scaleShareFloorMinRequests, nodes),
		scaleShare(40, scaleShareFloorMinRequests, nodes), scaleShare(30, scaleShareFloorMinRequests, nodes),
	}
	wantUA := []int{
		scaleShare(4, scaleShareFloorUAThreshold, nodes), scaleShare(8, scaleShareFloorUAThreshold, nodes),
		scaleShare(16, scaleShareFloorUAThreshold, nodes), scaleShare(12, scaleShareFloorUAThreshold, nodes),
	}
	wantBaseRPS := []int{20, 40, 120, 100}
	for i, p := range rows {
		if p.CCMinRequests != wantMin[i] {
			t.Errorf("row %d (%s) CCMinRequests = %d, want %d (baseline must apply, not engine default 20)", i, p.Name, p.CCMinRequests, wantMin[i])
		}
		if p.CCSessionUAThreshold != wantUA[i] {
			t.Errorf("row %d (%s) CCSessionUAThreshold = %d, want %d", i, p.Name, p.CCSessionUAThreshold, wantUA[i])
		}
	}

	items, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, intent)
	if err != nil {
		t.Fatal(err)
	}
	for i, item := range items {
		if item.MinRequests != wantMin[i] || item.UAThreshold != wantUA[i] {
			t.Errorf("preview[%d] MinRequests=%d UAThreshold=%d, want %d/%d", i, item.MinRequests, item.UAThreshold, wantMin[i], wantUA[i])
		}
		if item.BaseRPSLimit != wantBaseRPS[i] {
			t.Errorf("preview[%d] BaseRPSLimit=%d, want unscaled baseline %d", i, item.BaseRPSLimit, wantBaseRPS[i])
		}
		if item.QueueWaitSec != rows[i].CCQueueWaitSec {
			t.Errorf("preview[%d] QueueWaitSec=%d, want template %d", i, item.QueueWaitSec, rows[i].CCQueueWaitSec)
		}
	}
}

func TestScenarioCCOverrideRangesMatchEngine(t *testing.T) {
	cases := []struct {
		params string
		field  string
		ok     bool
	}{
		{`{"cc_queue_wait_sec":0}`, "cc_queue_wait_sec", true},
		{`{"cc_queue_wait_sec":300}`, "cc_queue_wait_sec", true},
		{`{"cc_queue_wait_sec":-1}`, "cc_queue_wait_sec", false},
		{`{"cc_queue_wait_sec":301}`, "cc_queue_wait_sec", false},
		{`{"cc_window_sec":0}`, "cc_window_sec", false},
		{`{"cc_window_sec":301}`, "cc_window_sec", false},
	}
	for _, tc := range cases {
		_, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, ccTuningIntent(tc.params))
		if tc.ok && err != nil {
			t.Errorf("cc params %s: expected ok, got %v", tc.params, err)
		}
		if !tc.ok {
			assertScenarioParamInvalid(t, err, tc.field)
		}
	}
	anomalyCases := []struct {
		params string
		field  string
		ok     bool
	}{
		{`{"cc_min_requests":0}`, "cc_min_requests", false},
		{`{"cc_min_requests":4}`, "cc_min_requests", false},
		{`{"cc_min_requests":5}`, "cc_min_requests", true},
		{`{"cc_min_requests":500}`, "cc_min_requests", true},
		{`{"cc_min_requests":501}`, "cc_min_requests", false},
		{`{"cc_min_requests":null}`, "cc_min_requests", true},
		{`{"cc_4xx_ratio":0}`, "cc_4xx_ratio", true},
		{`{"cc_4xx_ratio":101}`, "cc_4xx_ratio", false},
		{`{"cc_4xx_count":0}`, "cc_4xx_count", true}, // 0 = 关闭次数判定
		{`{"cc_4xx_count":5}`, "cc_4xx_count", true},
		{`{"cc_4xx_count":500}`, "cc_4xx_count", true},
		{`{"cc_4xx_count":3}`, "cc_4xx_count", false},
		{`{"cc_4xx_count":501}`, "cc_4xx_count", false},
		{`{"cc_ua_threshold":1}`, "cc_ua_threshold", true},
		{`{"cc_ua_threshold":1000}`, "cc_ua_threshold", true},
		{`{"cc_ua_threshold":0}`, "cc_ua_threshold", false},
		{`{"cc_ua_threshold":1001}`, "cc_ua_threshold", false},
	}
	for _, tc := range anomalyCases {
		_, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, anomalyTuningIntent(tc.params))
		if tc.ok && err != nil {
			t.Errorf("params %s: expected ok, got %v", tc.params, err)
		}
		if !tc.ok {
			assertScenarioParamInvalid(t, err, tc.field)
		}
	}
}

func TestScenarioSessionAnomalyToggleAndValidation(t *testing.T) {
	onIntent := anomalyTuningIntent(`{}`)
	prevOn, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, onIntent)
	if err != nil {
		t.Fatal(err)
	}
	for i, item := range prevOn {
		if !item.SessionAnomaly {
			t.Fatalf("default session anomaly must stay true on anomaly card, row %d got false", i)
		}
	}

	off := anomalyTuningIntent(`{"cc_session_anomaly": false}`)
	prevOff, err := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, off)
	if err != nil {
		t.Fatalf("explicit false must be accepted: %v", err)
	}
	for i, item := range prevOff {
		if item.SessionAnomaly {
			t.Errorf("explicit cc_session_anomaly=false on anomaly card must turn off preview row %d", i)
		}
	}

	for _, bad := range []string{`{"cc_session_anomaly":"off"}`, `{"cc_session_anomaly":1}`} {
		_, perr := ScenarioScaleEffectivePreview(models.SecurityScenarioCC, anomalyTuningIntent(bad))
		assertScenarioParamInvalid(t, perr, "cc_session_anomaly")
		_, nerr := normalizeScenarioIntent(anomalyTuningIntent(bad))
		assertScenarioParamInvalid(t, nerr, "cc_session_anomaly")
	}
}

func TestNormalizeScenarioIntentValidatesCCOverridesRegardlessOfSwitch(t *testing.T) {
	// CC 场景处于关闭状态也不能让越界参数写入意图存储。
	// 关掉其它默认开启的未授权场景（如 virtualPatch 社区版门），隔离纯参数校验。
	offIntent := anomalyTuningIntent(`{"cc_min_requests":999}`)
	for k := range offIntent.Enabled {
		offIntent.Enabled[k] = false
	}
	_, err := normalizeScenarioIntent(offIntent)
	assertScenarioParamInvalid(t, err, "cc_min_requests")

	_, err = normalizeScenarioIntent(anomalyTuningIntent(`{"cc_ua_threshold":5000}`))
	assertScenarioParamInvalid(t, err, "cc_ua_threshold")

	okParams := `{"cc_min_requests":8,"cc_4xx_count":0,"cc_session_anomaly":false}`
	got, err := normalizeScenarioIntent(anomalyTuningIntent(okParams))
	if err != nil {
		t.Fatalf("valid overrides must pass normalizeScenarioIntent: %v", err)
	}
	var m map[string]any
	if uerr := json.Unmarshal(got.Params[models.SecurityScenarioCC], &m); uerr != nil {
		t.Fatal(uerr)
	}
	if m["cc_min_requests"] != float64(8) || m["cc_4xx_count"] != float64(0) || m["cc_session_anomaly"] != false {
		t.Fatalf("normalized params lost CC overrides: %v", m)
	}
}

func TestSecurityScenarioTrafficEstimatesSourceAndFallback(t *testing.T) {
	origMetrics := db.MetricsDB
	t.Cleanup(func() { db.MetricsDB = origMetrics })

	// 1. 指标库未装配：统计不可用必须显式 false，不伪装 0 流量。
	db.MetricsDB = nil
	m, ok := securityScenarioTrafficEstimates(time.Now())
	if ok || len(m) != 0 {
		t.Fatalf("nil MetricsDB must return (empty, false), got len=%d ok=%v", len(m), ok)
	}

	loc := CurrentLocation()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, loc)
	day1 := now.AddDate(0, 0, -1).Format("2006-01-02")

	newMetricsDB := func(t *testing.T, withHistory bool) *sql.DB {
		t.Helper()
		m, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "metrics.db"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.Exec(`CREATE TABLE metrics_daily_agg (
			rule_id TEXT NOT NULL, local_date TEXT NOT NULL,
			requests_delta INTEGER DEFAULT 0, blocked_delta INTEGER DEFAULT 0, logged_delta INTEGER DEFAULT 0,
			PRIMARY KEY(rule_id, local_date))`); err != nil {
			t.Fatal(err)
		}
		if withHistory {
			if _, err := m.Exec(`CREATE TABLE metrics_history (
				id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT, timestamp DATETIME NOT NULL,
				requests_total INTEGER DEFAULT 0, requests_2xx INTEGER DEFAULT 0, requests_3xx INTEGER DEFAULT 0,
				requests_4xx INTEGER DEFAULT 0, requests_5xx INTEGER DEFAULT 0, requests_blocked INTEGER DEFAULT 0,
				requests_logged INTEGER DEFAULT 0, bytes_in BIGINT DEFAULT 0, bytes_out BIGINT DEFAULT 0,
				latency_p50 INTEGER DEFAULT 0, latency_p95 INTEGER DEFAULT 0, latency_p99 INTEGER DEFAULT 0)`); err != nil {
				t.Fatal(err)
			}
		}
		return m
	}

	// 2. 仅 daily_agg 可用（history 表尚不存在）：整体统计可用、按真实覆盖天数折算日均。
	dbDailyOnly := newMetricsDB(t, false)
	if _, err := dbDailyOnly.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta) VALUES
		('r1', ?, 72000), ('r1', ?, 72000)`, day1, now.Format("2006-01-02")); err != nil {
		t.Fatal(err)
	}
	db.MetricsDB = dbDailyOnly
	est1, ok1 := securityScenarioTrafficEstimates(now)
	if !ok1 || !est1["r1"].Available {
		t.Fatalf("daily_agg present must yield available=true, got ok=%v est=%+v", ok1, est1["r1"])
	}
	if est1["r1"].Requests7D != 144000 {
		t.Errorf("Requests7D = %d, want 144000", est1["r1"].Requests7D)
	}
	if est1["r1"].Method != "daily_avg" {
		t.Errorf("expected daily_avg fallback when history absent, got %q", est1["r1"].Method)
	}
	// 窗口起点 = 昨天零点，至今天 12:00 共 36h = 129600s → 1.111 RPS（而非除 7 天得到的 0.238）。
	if r := est1["r1"].RPS; r < 1.05 || r > 1.2 {
		t.Errorf("expected daily rate over actual covered seconds ~1.11 RPS, got %v", r)
	}
	if est1["r1"].Scale != models.SecurityScenarioScalePersonal {
		t.Errorf("~1.11 RPS should map to personal, got %q", est1["r1"].Scale)
	}
	_ = dbDailyOnly.Close()
	db.MetricsDB = origMetrics

	// 3. 同时有 history：按规则独立取小时 P95，未覆盖规则回退日均；P95 不除节点数。
	dbBoth := newMetricsDB(t, true)
	if _, err := dbBoth.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta) VALUES
		('r1', ?, 72000), ('r2', ?, 90000)`, day1, day1); err != nil {
		t.Fatal(err)
	}
	// 给 r1 造 2 个完整小时桶、25 RPS（每 30s 增 750）。
	hStartUTC := now.Add(-3 * time.Hour).UTC()
	var c uint64
	for i := range 241 {
		ts := hStartUTC.Add(time.Duration(i*30) * time.Second).Format("2006-01-02 15:04:05")
		if _, err := dbBoth.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total) VALUES ('r1', ?, ?)`, ts, int64(c)); err != nil {
			t.Fatal(err)
		}
		c += 750
	}
	db.MetricsDB = dbBoth
	est2, ok2 := securityScenarioTrafficEstimates(now)
	if !ok2 {
		t.Fatal("expected ok=true with both tables populated")
	}
	r1 := est2["r1"]
	if r1.Method != "p95_hourly" || r1.RPS < 23 || r1.RPS > 26 {
		t.Errorf("expected r1 p95_hourly ~25 RPS, got method=%q rps=%v", r1.Method, r1.RPS)
	}
	if r1.Scale != models.SecurityScenarioScaleBusiness {
		t.Errorf("25 RPS P95 must classify as business (20..60), got %q", r1.Scale)
	}
	r2 := est2["r2"]
	if r2.Method != "daily_avg" {
		t.Errorf("rule without history buckets must fall back to daily_avg, got %q", r2.Method)
	}
	_ = dbBoth.Close()
	db.MetricsDB = origMetrics

}
