package services

import (
	"database/sql"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

type autotuneLicenseStub struct {
	entitlement.Provider
	features map[string]bool
}

func (p *autotuneLicenseStub) FeatureEnabled(f string) bool { return p.features[f] }
func (p *autotuneLicenseStub) AgentToken() string           { return "" }
func (p *autotuneLicenseStub) Status() entitlement.Status {
	return entitlement.Status{Edition: "pro", Active: true}
}

func stubAutotuneLicense(t *testing.T, granted bool) {
	t.Helper()
	orig := entitlement.CurrentStatus()
	_ = orig
	feats := map[string]bool{}
	if granted {
		feats["traffic_autotune"] = true
	}
	entitlement.SetProvider(&autotuneLicenseStub{features: feats})
	t.Cleanup(func() { entitlement.SetProvider(nil) })
}

func autotuneTestMetricsDB(t *testing.T) *sql.DB {
	t.Helper()
	orig := db.MetricsDB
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
	if _, err := m.Exec(`CREATE TABLE metrics_history (
		id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT, timestamp DATETIME NOT NULL,
		requests_total INTEGER DEFAULT 0, requests_2xx INTEGER DEFAULT 0, requests_3xx INTEGER DEFAULT 0,
		requests_4xx INTEGER DEFAULT 0, requests_5xx INTEGER DEFAULT 0, requests_blocked INTEGER DEFAULT 0,
		requests_logged INTEGER DEFAULT 0, bytes_in BIGINT DEFAULT 0, bytes_out BIGINT DEFAULT 0,
		latency_p50 INTEGER DEFAULT 0, latency_p95 INTEGER DEFAULT 0, latency_p99 INTEGER DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	db.MetricsDB = m
	t.Cleanup(func() {
		db.MetricsDB = orig
		_ = m.Close()
	})
	return m
}

func TestCleanTrafficEstimateExcludesBlockedSpikesAndComputesP85(t *testing.T) {
	m := autotuneTestMetricsDB(t)
	loc := CurrentLocation()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, loc)

	// 每分钟正常 600 请求（10 RPS）；第 5、12、20 个小时桶每分钟额外 60000 请求且全部被拦截。
	var totalReq, totalBlk int64
	baseTS := now.Add(-30 * time.Hour)
	totalMinutes := 30 * 60
	for minute := range totalMinutes {
		curTS := baseTS.Add(time.Duration(minute) * time.Minute)
		if minute > 0 {
			totalReq += 600
			hourIdx := minute / 60
			minInHour := minute % 60
			if (hourIdx == 5 || hourIdx == 12 || hourIdx == 20) && minInHour < 40 {
				totalReq += 60000
				totalBlk += 60000
			}
		}
		tsStr := curTS.UTC().Format("2006-01-02 15:04:05")
		if _, err := m.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total, requests_blocked) VALUES (?, ?, ?, ?)`,
			"lb_clean", tsStr, totalReq, totalBlk); err != nil {
			t.Fatal(err)
		}
	}

	est := computeSiteCleanTrafficEstimate("lb_clean", now)
	if !est.Available || !est.SampleEnough {
		t.Fatalf("expected available & sample_enough after 30 hourly buckets, got %+v", est)
	}
	if est.CoveredHours < 24 || est.Method != TrafficAutotuneMethodP85 {
		t.Fatalf("expected p85_hourly method with >=24h coverage, got method=%s hours=%.2f", est.Method, est.CoveredHours)
	}
	// 净业务速率约 10 RPS：P85×1.5 ≈ 15 RPS <20 → personal；若未剔除攻击洪峰会被抬到上千 RPS。
	if est.P85RPS > 12 || est.P85RPS < 8 {
		t.Fatalf("P85 clean RPS should be ~10 (blocked attack spikes excluded), got %.2f", est.P85RPS)
	}
	if est.SuggestedRPS < 12 || est.SuggestedRPS > 18 {
		t.Fatalf("SuggestedRPS (P85*1.5) should be ~15, got %.2f", est.SuggestedRPS)
	}
	if est.SuggestedScale != "personal" {
		t.Fatalf("suggested scale for ~15 RPS trigger should be personal, got %s", est.SuggestedScale)
	}
	if len(est.Points) == 0 || len(est.Points) > 168 {
		t.Fatalf("hourly clean series points count invalid: %d", len(est.Points))
	}
}

func TestCleanTrafficEstimateColdStartAndDailyFallback(t *testing.T) {
	m := autotuneTestMetricsDB(t)
	loc := CurrentLocation()
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, loc)

	// 冷启动：仅 5 个小时桶（每桶 2400s）。
	base := now.Add(-5 * time.Hour)
	for i := 0; i <= 200; i++ {
		ts := base.Add(time.Duration(i) * time.Minute)
		if ts.After(now) {
			break
		}
		if _, err := m.Exec(`INSERT INTO metrics_history (rule_id, timestamp, requests_total, requests_blocked) VALUES (?, ?, ?, 0)`,
			"lb_cold", ts.UTC().Format("2006-01-02 15:04:05"), i*1200); err != nil {
			t.Fatal(err)
		}
	}
	cold := computeSiteCleanTrafficEstimate("lb_cold", now)
	if cold.SampleEnough || cold.CoveredHours >= 24 {
		t.Fatalf("5h of samples must report sample_enough=false, got %+v", cold)
	}

	// 日均回退：metrics_history 为空，metrics_daily_agg 有净数据（每天总 864000、被拦 172800 → 净 691200/86400 ≈ 8 RPS）。
	for d := 1; d <= 3; d++ {
		day := now.AddDate(0, 0, -d).Format("2006-01-02")
		if _, err := m.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta, blocked_delta) VALUES (?, ?, 864000, 172800)`, "lb_daily", day); err != nil {
			t.Fatal(err)
		}
	}
	fb := computeSiteCleanTrafficEstimate("lb_daily", now)
	if fb.Method != TrafficAutotuneMethodDaily || !fb.Available {
		t.Fatalf("expected daily_avg fallback method when hourly buckets insufficient, got %+v", fb)
	}
	if fb.DailyAvgRPS < 6 || fb.DailyAvgRPS > 10 {
		t.Fatalf("daily avg net RPS should be around 8, got %.2f", fb.DailyAvgRPS)
	}

	// 指标库缺失：Available=false。
	db.MetricsDB = nil
	nilEst := computeSiteCleanTrafficEstimate("lb_daily", now)
	if nilEst.Available {
		t.Fatal("nil MetricsDB must yield Available=false, never fake zero traffic")
	}
}

func TestScaleTransitionHysteresisConfirmNightColdStartLock(t *testing.T) {
	personal, business, heavy := "personal", "business", "heavy"
	cases := []struct {
		name       string
		in         scaleDecisionInput
		wantSwitch bool
		wantTarget string
		wantUp     int
		wantDown   int
	}{
		{
			name: "manual lock never switches",
			in:   scaleDecisionInput{CurrentScale: personal, SuggestedScale: heavy, SuggestedRPS: 100, SampleEnough: true, LocalHour: 12, Locked: true},
		},
		{
			name: "api business shape not auto switched",
			in:   scaleDecisionInput{CurrentScale: "api", SuggestedScale: heavy, SuggestedRPS: 100, SampleEnough: true, LocalHour: 12},
		},
		{
			name: "upgrade inside +20 percent hysteresis band holds",
			// business 下边界 20，+20% 滞回线为 24；22 在带内不升。
			in: scaleDecisionInput{CurrentScale: personal, SuggestedScale: business, SuggestedRPS: 22, SampleEnough: true, LocalHour: 12},
		},
		{
			name:   "upgrade first cycle counts then second cycle switches",
			in:     scaleDecisionInput{CurrentScale: personal, SuggestedScale: business, SuggestedRPS: 25, SampleEnough: true, LocalHour: 12, UpStreak: 0},
			wantUp: 1,
		},
		{
			name:       "upgrade second consecutive cycle executes",
			in:         scaleDecisionInput{CurrentScale: personal, SuggestedScale: business, SuggestedRPS: 25, SampleEnough: true, LocalHour: 12, UpStreak: 1},
			wantSwitch: true, wantTarget: business,
		},
		{
			name: "downgrade inside -20 percent hysteresis band holds",
			// personal/business 边界 20，-20% 滞回线 16；18 在带内不降。
			in: scaleDecisionInput{CurrentScale: business, SuggestedScale: personal, SuggestedRPS: 18, SampleEnough: true, LocalHour: 12},
		},
		{
			name:     "downgrade fifth consecutive cycle still counting",
			in:       scaleDecisionInput{CurrentScale: business, SuggestedScale: personal, SuggestedRPS: 12, SampleEnough: true, LocalHour: 12, DownStreak: 4},
			wantDown: 5,
		},
		{
			name:       "downgrade sixth consecutive cycle executes",
			in:         scaleDecisionInput{CurrentScale: business, SuggestedScale: personal, SuggestedRPS: 12, SampleEnough: true, LocalHour: 12, DownStreak: 5},
			wantSwitch: true, wantTarget: personal,
		},
		{
			name:     "night 00:00-06:00 blocks downgrade and resets down streak",
			in:       scaleDecisionInput{CurrentScale: business, SuggestedScale: personal, SuggestedRPS: 5, SampleEnough: true, LocalHour: 3, DownStreak: 5},
			wantDown: 0,
		},
		{
			name:     "cold start blocks downgrade even at sixth cycle",
			in:       scaleDecisionInput{CurrentScale: business, SuggestedScale: personal, SuggestedRPS: 5, SampleEnough: false, LocalHour: 14, DownStreak: 5},
			wantDown: 0,
		},
		{
			name:       "cold start still allows upgrade relaxation",
			in:         scaleDecisionInput{CurrentScale: personal, SuggestedScale: business, SuggestedRPS: 30, SampleEnough: false, LocalHour: 14, UpStreak: 1},
			wantSwitch: true, wantTarget: business,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluateScaleTransition(tc.in)
			if got.Switch != tc.wantSwitch {
				t.Fatalf("Switch=%v want %v (decision=%+v)", got.Switch, tc.wantSwitch, got)
			}
			if tc.wantSwitch && got.TargetScale != tc.wantTarget {
				t.Fatalf("TargetScale=%s want %s", got.TargetScale, tc.wantTarget)
			}
			if got.NextUpStreak != tc.wantUp || got.NextDownStreak != tc.wantDown {
				t.Fatalf("streaks=(%d,%d) want (%d,%d)", got.NextUpStreak, got.NextDownStreak, tc.wantUp, tc.wantDown)
			}
		})
	}
}

func TestTrafficAutotuneStateStoreHistoryAndRevert(t *testing.T) {
	dir := t.TempDir()
	origDir := scenarioAutotuneStateDir
	scenarioAutotuneStateDir = func() string { return dir }
	t.Cleanup(func() { scenarioAutotuneStateDir = origDir })

	st := loadTrafficAutotuneState()
	if len(st.History) != 0 || st.Sites == nil {
		t.Fatalf("fresh state must have initialized maps and empty history, got %+v", st)
	}
	for i := range 4 {
		pushTrafficAutotuneHistory(&st, trafficAutotuneHistoryEntry{
			Time:         time.Date(2026, 12, 29, 10, i, 0, 0, time.UTC).Format(time.RFC3339),
			Source:       "auto",
			ChangedSites: 1,
			BeforeScales: map[string]string{"lb_a": "personal", "step": string(rune('a' + i))},
		})
	}
	if len(st.History) != 3 {
		t.Fatalf("history must keep only the most recent 3 entries, got %d", len(st.History))
	}
	if st.History[2].BeforeScales["step"] != "d" {
		t.Fatalf("latest history entry should be 'd', got %v", st.History[2].BeforeScales)
	}
	if err := saveTrafficAutotuneState(st); err != nil {
		t.Fatal(err)
	}
	reloaded := loadTrafficAutotuneState()
	if len(reloaded.History) != 3 || reloaded.History[2].BeforeScales["step"] != "d" {
		t.Fatalf("persisted state mismatch after reload: %+v", reloaded)
	}
	popped := popTrafficAutotuneRevert(&reloaded)
	if popped.BeforeScales["step"] != "d" || len(reloaded.History) != 2 {
		t.Fatalf("revert must pop the latest entry and return its snapshot, got %+v remaining=%d", popped, len(reloaded.History))
	}
	empty := popTrafficAutotuneRevert(&trafficAutotuneState{})
	if empty.Time != "" {
		t.Fatal("revert on empty history must return zero entry")
	}
}

func TestTrafficAutotuneLicenseGateAndModePersistence(t *testing.T) {
	_ = scenarioTestEnv(t)
	seedScenarioSite(t, 1, "lb_at_site", "http", "at.example.test")
	// 预置显式关闭 virtualPatch（隔离规则包在线门对本测试的干扰）。
	seedIntent := models.DefaultSecurityScenarioIntent()
	seedIntent.Enabled[models.SecurityScenarioVirtualPatch] = false
	seedIntent.Enabled[models.SecurityScenarioCC] = true
	if err := SaveSecurityScenarioIntent(seedIntent, 7); err != nil {
		t.Fatal(err)
	}
	origDir := scenarioAutotuneStateDir
	scenarioAutotuneStateDir = func() string { return t.TempDir() }
	t.Cleanup(func() { scenarioAutotuneStateDir = origDir })

	// 1. 无 traffic_autotune 授权（含纯社区版）：开启预估返回稳定未授权键。
	stubAutotuneLicense(t, false)
	if _, err := UpdateTrafficAutotuneMode("auto", 7); err == nil {
		t.Fatal("enabling auto mode without traffic_autotune entitlement must fail")
	} else {
		var ve *ValidationError
		if !errors.As(err, &ve) || ve.Key != "security.trafficAutotuneLicenseRequired" {
			t.Fatalf("expected security.trafficAutotuneLicenseRequired ValidationError, got %v", err)
		}
	}
	// 越界 mode 参数拒绝（scenarioParamInvalid）。
	if _, err := UpdateTrafficAutotuneMode("bogus", 7); err == nil {
		t.Fatal("invalid mode value must be rejected")
	}

	// 2. 具备离线 traffic_autotune 授权：可切 advise 模式并落库保存。
	stubAutotuneLicense(t, true)
	if _, err := UpdateTrafficAutotuneMode("advise", 7); err != nil {
		t.Fatalf("advise mode with traffic_autotune license must succeed, got %v", err)
	}
	view, err := GetTrafficAutotuneView("", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(view)
	var decoded map[string]any
	_ = json.Unmarshal(b, &decoded)
	if decoded["mode"] != "advise" || decoded["licensed"] != true {
		t.Fatalf("view mode/licensed mismatch: %v", decoded)
	}
	sites, ok := decoded["sites"].([]any)
	if !ok || len(sites) != 1 {
		t.Fatalf("expected 1 in-scope site in autotune view, got %v", decoded["sites"])
	}
}
