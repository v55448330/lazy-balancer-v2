package services

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
)

func p3w3OffIntent() models.SecurityScenarioIntent {
	in := models.DefaultSecurityScenarioIntent()
	in.Enabled = map[string]bool{}
	for _, k := range SecurityScenarioCatalogKeys() {
		in.Enabled[k] = false
	}
	return in
}

func p3w3HasConflict(items []SecurityScenarioNotice, code, key string) bool {
	for _, n := range items {
		if n.Code == code && n.Scenario == key {
			return true
		}
	}
	return false
}

func p3w3AutobanRefIDs(t *testing.T, raw string) []int64 {
	t.Helper()
	var ids []int64
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		t.Fatalf("解析 ip_acl_list_refs=%q 失败: %v", raw, err)
	}
	return ids
}

// 自动封禁策略行引用的应是引擎实际写入的 system=1 预置名单，而不是同名用户列表。
func TestAutobanApplyReferencesSystemPresetListWithSameNameUserList(t *testing.T) {
	t.Run("同名用户列表id更小时策略仍引用系统预置名单且不破坏用户列表", func(t *testing.T) {
		scenarioTestEnv(t)
		seedScenarioSite(t, 1, "p3w3_ab", "http", "ab-p3w3.test")

		if _, err := db.DB.Exec(`DELETE FROM security_ip_lists WHERE name=?`, AutobanPresetListName); err != nil {
			t.Fatal(err)
		}
		res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system) VALUES (?, 'user list', '自定义', '[{"value":"198.51.100.7"}]', 0)`, AutobanPresetListName)
		if err != nil {
			t.Fatal(err)
		}
		userListID, _ := res.LastInsertId()
		if _, err := db.EnsureSystemIPList(db.DB, AutobanPresetListName, "自动封禁预置名单", "自动封禁"); err != nil {
			t.Fatal(err)
		}
		var sysListID int64
		if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND system=1`, AutobanPresetListName).Scan(&sysListID); err != nil {
			t.Fatal(err)
		}
		if userListID >= sysListID {
			t.Fatalf("前置条件：同名用户列表 id(%d) 应小于预置系统列表 id(%d)", userListID, sysListID)
		}

		in := p3w3OffIntent()
		in.Enabled[models.SecurityScenarioAutoban] = true
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatalf("apply autoban: %v", err)
		}
		abIDs := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioAutoban)
		if len(abIDs) == 0 {
			t.Fatal("应生成自动封禁托管策略行")
		}
		engineListID, err := ensureAutobanPresetListID()
		if err != nil {
			t.Fatalf("ensureAutobanPresetListID: %v", err)
		}
		if engineListID != sysListID {
			t.Fatalf("引擎写入名单 id=%d 与预置系统名单 id=%d 不一致", engineListID, sysListID)
		}
		for _, pid := range abIDs {
			refs := p3w3AutobanRefIDs(t, scenarioPolicyRowByID(t, pid).IPACLListRefs)
			if len(refs) != 1 || refs[0] != sysListID {
				t.Errorf("自动封禁策略 #%d 的 ip_acl_list_refs=%v，应只引用 system=1 预置名单 %d（而非同名用户列表 %d）", pid, refs, sysListID, userListID)
			}
		}

		var gotSystem int
		var gotEntries string
		if err := db.DB.QueryRow(`SELECT system, COALESCE(entries,'') FROM security_ip_lists WHERE id=?`, userListID).Scan(&gotSystem, &gotEntries); err != nil {
			t.Fatalf("同名用户列表不应被删除: %v", err)
		}
		if gotSystem != 0 || !strings.Contains(gotEntries, "198.51.100.7") {
			t.Errorf("同名用户列表内容/system 不应被改动: system=%d entries=%s", gotSystem, gotEntries)
		}
	})

	t.Run("对照：无同名用户列表时引用系统预置名单且不动其它用户列表", func(t *testing.T) {
		scenarioTestEnv(t)
		seedScenarioSite(t, 1, "p3w3_ab_ok", "http", "ab-ok.test")

		otherRes, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system) VALUES ('普通自建黑名单', '', '自定义', '[{"value":"192.0.2.9"}]', 0)`)
		if err != nil {
			t.Fatal(err)
		}
		otherUserID, _ := otherRes.LastInsertId()
		var sysListID int64
		if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND system=1`, AutobanPresetListName).Scan(&sysListID); err != nil {
			t.Fatal(err)
		}

		in := p3w3OffIntent()
		in.Enabled[models.SecurityScenarioAutoban] = true
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatalf("apply autoban: %v", err)
		}
		abIDs := scenarioPolicyIDsByScenarioKey(t, models.SecurityScenarioAutoban)
		if len(abIDs) == 0 {
			t.Fatal("应生成自动封禁托管策略行")
		}
		refs := p3w3AutobanRefIDs(t, scenarioPolicyRowByID(t, abIDs[0]).IPACLListRefs)
		if len(refs) != 1 || refs[0] != sysListID {
			t.Fatalf("对照：正常自动封禁策略应引用系统名单 %d，实际 %v", sysListID, refs)
		}
		var n int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE id=? AND system=0`, otherUserID).Scan(&n); err != nil || n != 1 {
			t.Fatalf("对照：普通用户列表应保持存在且 system=0: n=%d err=%v", n, err)
		}
	})
}

// 视图 observe_mode_not_enforced 冲突应与 Apply notices 一样按单场景生效档判定。
func TestScenarioViewObserveConflictsUseEffectiveObservationMode(t *testing.T) {
	t.Run("全局观察加cc覆盖拦截时视图不误报观察未生效", func(t *testing.T) {
		scenarioTestEnv(t)
		in := p3w3OffIntent()
		in.Mode = scenarioModeDetection
		in.Enabled[models.SecurityScenarioCC] = true
		in.ModeOverrides[models.SecurityScenarioCC] = models.SecurityScenarioModeBlocking
		res, err := ApplySecurityScenarios(in, false, 1)
		if err != nil {
			t.Fatal(err)
		}
		v, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatal(err)
		}
		applyHas := p3w3HasConflict(res.Notices, ScenarioNoticeObserveNotEnforced, models.SecurityScenarioCC)
		viewHas := p3w3HasConflict(v.Conflicts, ScenarioNoticeObserveNotEnforced, models.SecurityScenarioCC)
		if applyHas || viewHas {
			t.Errorf("cc 生效档为拦截（scenarioObservationModeFor=false），不应报 observe_mode_not_enforced：apply=%v view=%v", applyHas, viewHas)
		}
	})

	t.Run("全局拦截加threatIntel覆盖观察时视图与Apply提示一致且均提示", func(t *testing.T) {
		scenarioTestEnv(t)
		in := p3w3OffIntent()
		in.Mode = models.SecurityScenarioModeBlocking
		in.Enabled[models.SecurityScenarioThreatIntel] = true
		in.ModeOverrides[models.SecurityScenarioThreatIntel] = scenarioModeDetection
		res, err := ApplySecurityScenarios(in, false, 1)
		if err != nil {
			t.Fatal(err)
		}
		v, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatal(err)
		}
		applyHas := p3w3HasConflict(res.Notices, ScenarioNoticeObserveNotEnforced, models.SecurityScenarioThreatIntel)
		viewHas := p3w3HasConflict(v.Conflicts, ScenarioNoticeObserveNotEnforced, models.SecurityScenarioThreatIntel)
		if !applyHas || !viewHas || applyHas != viewHas {
			t.Errorf("threatIntel 生效档为观察（scenarioObservationModeFor=true），Apply 与视图应一致提示 observe_mode_not_enforced：apply=%v view=%v", applyHas, viewHas)
		}
	})

	t.Run("对照：全局观察且无覆盖时cc在Apply与视图均提示", func(t *testing.T) {
		scenarioTestEnv(t)
		in := p3w3OffIntent()
		in.Mode = scenarioModeDetection
		in.Enabled[models.SecurityScenarioCC] = true
		res, err := ApplySecurityScenarios(in, false, 1)
		if err != nil {
			t.Fatal(err)
		}
		v, err := GetSecurityScenarioView()
		if err != nil {
			t.Fatal(err)
		}
		if !p3w3HasConflict(res.Notices, ScenarioNoticeObserveNotEnforced, models.SecurityScenarioCC) ||
			!p3w3HasConflict(v.Conflicts, ScenarioNoticeObserveNotEnforced, models.SecurityScenarioCC) {
			t.Fatal("对照失败：全局观察模式下 cc 应在 Apply notices 与视图 conflicts 均提示")
		}
	})
}

// hotlink / csrf 模板已按 ModeOverrides 产出 log 动作，目录应同步开放 has_mode。
func TestHotlinkAndCSRFCatalogHasModeMatchesRuleModeSupport(t *testing.T) {
	t.Run("防盗链与CSRF目录has_mode为true且覆盖观察产出log规则", func(t *testing.T) {
		for _, key := range []string{models.SecurityScenarioHotlink, models.SecurityScenarioCSRF} {
			entry, ok := SecurityScenarioCatalogByKey(key)
			if !ok {
				t.Fatalf("目录缺少场景 %s", key)
			}
			in := models.DefaultSecurityScenarioIntent()
			in.Mode = models.SecurityScenarioModeBlocking
			in.Enabled[key] = true
			in.ModeOverrides[key] = scenarioModeDetection
			norm, err := normalizeScenarioIntent(in)
			if err != nil {
				t.Fatalf("%s: 后端保存门拒绝 ModeOverrides=detection，与模板观察能力契约不一致: %v", key, err)
			}
			pols, err := SecurityScenarioPolicyTemplates(key, norm)
			if err != nil || len(pols) == 0 {
				t.Fatalf("%s: 模板生成失败 pols=%d err=%v", key, len(pols), err)
			}
			rules := scenarioCustomRulesOf(&pols[0])
			if len(rules) == 0 {
				t.Fatalf("%s: 模板未产出自定义规则", key)
			}
			for _, r := range rules {
				if r.Action != "log" {
					t.Fatalf("%s: 观察覆盖下规则动作应为 log，实际 %s", key, r.Action)
				}
			}
			if !entry.HasMode {
				t.Errorf("%s: 模板支持并消费 ModeOverrides=detection（规则动作=log），但目录 HasMode=false，界面无法显示或改回该覆盖", key)
			}
		}
	})

	t.Run("对照：无覆盖时默认拦截且目录已知模式场景标志正常", func(t *testing.T) {
		sensEntry, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioSensitiveFiles)
		if !ok || !sensEntry.HasMode {
			t.Fatal("对照：sensitiveFiles 目录应开放 HasMode")
		}
		for _, key := range []string{models.SecurityScenarioHotlink, models.SecurityScenarioCSRF} {
			in := models.DefaultSecurityScenarioIntent()
			in.Mode = models.SecurityScenarioModeBlocking
			in.Enabled[key] = true
			norm, err := normalizeScenarioIntent(in)
			if err != nil {
				t.Fatal(err)
			}
			pols, err := SecurityScenarioPolicyTemplates(key, norm)
			if err != nil || len(pols) == 0 {
				t.Fatalf("%s: 默认模板生成失败: %v", key, err)
			}
			rules := scenarioCustomRulesOf(&pols[0])
			if len(rules) == 0 || rules[0].Action == "log" {
				t.Fatalf("对照：%s 默认拦截模式下规则不应全为 log: %+v", key, rules)
			}
		}
	})
}

func p3w3OpenMetricsDB(t *testing.T) *sql.DB {
	t.Helper()
	m, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err := m.Exec(`CREATE TABLE metrics_daily_agg (rule_id TEXT NOT NULL, local_date TEXT NOT NULL, requests_delta INTEGER DEFAULT 0, blocked_delta INTEGER DEFAULT 0, logged_delta INTEGER DEFAULT 0, PRIMARY KEY(rule_id, local_date))`); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Exec(`CREATE TABLE metrics_history (id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT, timestamp DATETIME NOT NULL, requests_total INTEGER DEFAULT 0, requests_2xx INTEGER DEFAULT 0, requests_3xx INTEGER DEFAULT 0, requests_4xx INTEGER DEFAULT 0, requests_5xx INTEGER DEFAULT 0, requests_blocked INTEGER DEFAULT 0, requests_logged INTEGER DEFAULT 0, bytes_in BIGINT DEFAULT 0, bytes_out BIGINT DEFAULT 0, latency_p50 INTEGER DEFAULT 0, latency_p95 INTEGER DEFAULT 0, latency_p99 INTEGER DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	return m
}

// scale_mode=off/manual 时自动预估巡检不应产生虚假切档、通知与历史。
func TestAutotunePatrolSkipsSwitchWhenScaleModeOffOrManual(t *testing.T) {
	t.Run("保存门拒绝或清理off与manual下的traffic_autotune_mode=auto", func(t *testing.T) {
		for _, scaleMode := range []string{"off", "manual"} {
			in := models.DefaultSecurityScenarioIntent()
			in.Enabled[models.SecurityScenarioCC] = true
			in.Params[models.SecurityScenarioCC] = json.RawMessage(fmt.Sprintf(`{"scale_mode":%q,"traffic_autotune_mode":"auto"}`, scaleMode))
			norm, err := normalizeScenarioIntent(in)
			if err == nil && scenarioTrafficAutotuneMode(norm) == TrafficAutotuneModeAuto {
				t.Errorf("scale_mode=%s 时保存门仍保留 traffic_autotune_mode=auto，应拒绝写入或自动清理为 off", scaleMode)
			}
		}
	})

	for _, scaleMode := range []string{"off", "manual"} {
		t.Run("巡检在scale_mode="+scaleMode+"时即使持久化auto也不切档不告警", func(t *testing.T) {
			scenarioTestEnv(t)
			stubAutotuneLicense(t, true)
			siteID := "p3w3_pt_" + scaleMode
			seedScenarioSite(t, 1, siteID, "http", siteID+".test")

			in := p3w3OffIntent()
			in.Enabled[models.SecurityScenarioCC] = true
			in.Params[models.SecurityScenarioCC] = json.RawMessage(fmt.Sprintf(`{"scale_mode":%q,"traffic_autotune_mode":"auto"}`, scaleMode))
			if err := SaveSecurityScenarioIntent(in, 1); err != nil {
				t.Fatalf("预置持久化意图: %v", err)
			}
			saved, err := LoadSecurityScenarioIntent()
			if err != nil {
				t.Fatal(err)
			}
			if scenarioCCScaleMode(saved) != scaleMode || scenarioTrafficAutotuneMode(saved) != TrafficAutotuneModeAuto {
				t.Fatalf("前置持久化组合未保留: scale_mode=%s traffic_autotune_mode=%s", scenarioCCScaleMode(saved), scenarioTrafficAutotuneMode(saved))
			}

			mDB := p3w3OpenMetricsDB(t)
			now := time.Now()
			fromDate := now.In(CurrentLocation()).AddDate(0, 0, -2).Format("2006-01-02")
			if _, err := mDB.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta, blocked_delta) VALUES (?, ?, 20000000, 0)`, siteID, fromDate); err != nil {
				t.Fatal(err)
			}
			origMetrics := db.MetricsDB
			db.MetricsDB = mDB
			t.Cleanup(func() { db.MetricsDB = origMetrics })

			oldDirFn := scenarioAutotuneStateDir
			stDir := t.TempDir()
			scenarioAutotuneStateDir = func() string { return stDir }
			t.Cleanup(func() { scenarioAutotuneStateDir = oldDirFn })

			st := loadTrafficAutotuneState()
			rt := st.Sites[siteID]
			rt.UpStreak = autotuneUpgradePeriods - 1
			rt.AppliedScale = models.SecurityScenarioScaleBusiness
			st.Sites[siteID] = rt
			if err := saveTrafficAutotuneState(st); err != nil {
				t.Fatal(err)
			}

			notifCount := 0
			oldPub := autotuneNotifyPublish
			autotuneNotifyPublish = func(e notify.Event) { notifCount++ }
			t.Cleanup(func() { autotuneNotifyPublish = oldPub })

			n1, err := evaluateTrafficAutotunePatrol(now)
			if err != nil {
				t.Fatalf("patrol1: %v", err)
			}
			n2, err := evaluateTrafficAutotunePatrol(now.Add(10 * time.Minute))
			if err != nil {
				t.Fatalf("patrol2: %v", err)
			}
			n3, err := evaluateTrafficAutotunePatrol(now.Add(20 * time.Minute))
			if err != nil {
				t.Fatalf("patrol3: %v", err)
			}
			stAfter := loadTrafficAutotuneState()
			applied := stAfter.Sites[siteID].AppliedScale
			if n1+n2+n3 != 0 || notifCount != 0 || len(stAfter.History) != 0 || applied == models.SecurityScenarioScaleHeavy {
				t.Errorf("scale_mode=%s 未实际下发自动调档，巡检却报告切档=(%d,%d,%d)、通知=%d、新增历史=%d、AppliedScale=%q", scaleMode, n1, n2, n3, notifCount, len(stAfter.History), applied)
			}
		})
	}

	t.Run("对照：scale_mode=smart且auto时巡检正常切档并通知", func(t *testing.T) {
		scenarioTestEnv(t)
		stubAutotuneLicense(t, true)
		siteID := "p3w3_pt_smart"
		seedScenarioSite(t, 1, siteID, "http", siteID+".test")

		in := p3w3OffIntent()
		in.Enabled[models.SecurityScenarioCC] = true
		in.Params[models.SecurityScenarioCC] = json.RawMessage(`{"scale_mode":"smart","traffic_autotune_mode":"auto"}`)
		if _, err := ApplySecurityScenarios(in, false, 1); err != nil {
			t.Fatalf("apply smart+auto: %v", err)
		}

		mDB := p3w3OpenMetricsDB(t)
		now := time.Now()
		fromDate := now.In(CurrentLocation()).AddDate(0, 0, -2).Format("2006-01-02")
		if _, err := mDB.Exec(`INSERT INTO metrics_daily_agg (rule_id, local_date, requests_delta, blocked_delta) VALUES (?, ?, 20000000, 0)`, siteID, fromDate); err != nil {
			t.Fatal(err)
		}
		origMetrics := db.MetricsDB
		db.MetricsDB = mDB
		t.Cleanup(func() { db.MetricsDB = origMetrics })

		oldDirFn := scenarioAutotuneStateDir
		stDir := t.TempDir()
		scenarioAutotuneStateDir = func() string { return stDir }
		t.Cleanup(func() { scenarioAutotuneStateDir = oldDirFn })

		st := loadTrafficAutotuneState()
		rt := st.Sites[siteID]
		rt.UpStreak = autotuneUpgradePeriods - 1
		rt.AppliedScale = models.SecurityScenarioScaleBusiness
		st.Sites[siteID] = rt
		if err := saveTrafficAutotuneState(st); err != nil {
			t.Fatal(err)
		}

		notifCount := 0
		oldPub := autotuneNotifyPublish
		autotuneNotifyPublish = func(e notify.Event) { notifCount++ }
		t.Cleanup(func() { autotuneNotifyPublish = oldPub })

		n1, err := evaluateTrafficAutotunePatrol(now)
		if err != nil {
			t.Fatalf("patrol1: %v", err)
		}
		n2, _ := evaluateTrafficAutotunePatrol(now.Add(10 * time.Minute))
		n3, _ := evaluateTrafficAutotunePatrol(now.Add(20 * time.Minute))
		if n1+n2+n3 == 0 || notifCount == 0 {
			t.Fatalf("对照：scale_mode=smart + auto 下高流量应触发切档与通知，实际 switched=%d notif=%d", n1+n2+n3, notifCount)
		}
	})
}
