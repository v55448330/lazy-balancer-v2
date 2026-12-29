package services

import (
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

// 辅助：把视图结构体序列化为 map 读取新 JSON 字段（保证 RED 阶段走业务断言而非编译失败）。
func toJSONMap(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestScenarioLevelAdjacentDistinctAndKeysEffective(t *testing.T) {
	intent := models.DefaultSecurityScenarioIntent()
	defaults := scenarioLevelDefaultsByLevel(intent)
	levels := []string{
		models.SecurityScenarioStrengthRelaxed,
		models.SecurityScenarioStrengthLenient,
		models.SecurityScenarioStrengthStandard,
		models.SecurityScenarioStrengthStrict,
		models.SecurityScenarioStrengthTightest,
	}
	checked := 0
	for _, entry := range securityScenarioCatalog {
		if !entry.HasStrength || len(entry.LevelParamKeys) == 0 {
			continue
		}
		byLv, ok := defaults[entry.Key]
		if !ok || len(byLv) != 5 {
			t.Fatalf("场景 %s 缺五档推荐参数", entry.Key)
		}
		for _, lv := range levels {
			m := byLv[lv]
			for _, lk := range entry.LevelParamKeys {
				if _, has := m[lk]; !has {
					t.Fatalf("场景 %s 档位 %s 推荐参数缺 level_param_keys 键 %s", entry.Key, lv, lk)
				}
			}
		}
		for i := 0; i < len(levels)-1; i++ {
			a, _ := json.Marshal(byLv[levels[i]])
			b, _ := json.Marshal(byLv[levels[i+1]])
			if string(a) == string(b) {
				t.Fatalf("场景 %s 相邻档位 %s 与 %s 推荐参数完全相同（切档无差异）: %s", entry.Key, levels[i], levels[i+1], string(a))
			}
		}
		checked++
	}
	if checked < 8 {
		t.Fatalf("有档位场景数量异常: %d", checked)
	}
}

func TestScenarioLevelParamsConsumedByTemplates(t *testing.T) {
	// webAttack: attack_types 显式数组覆盖档位组排除
	base := models.DefaultSecurityScenarioIntent()
	pDef, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, base)
	if err != nil {
		t.Fatal(err)
	}
	sqliCode := scenarioRequestGroupCategory("942")
	custom := models.DefaultSecurityScenarioIntent()
	custom.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"attack_types":["` + sqliCode + `"]}`)
	pCustom, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioWebAttack, custom)
	if err != nil {
		t.Fatal(err)
	}
	bDefEx, _ := json.Marshal(pDef[0].CRSExcludedRules)
	bCustomEx, _ := json.Marshal(pCustom[0].CRSExcludedRules)
	if string(bDefEx) == string(bCustomEx) {
		t.Fatalf("显式 attack_types 未改变规则排除")
	}
	// 只启用一组时其余组应被排除（排除条目数显著多于全开）
	if len(bCustomEx) <= len(bDefEx) {
		t.Fatalf("仅启用单组时排除应多于全开的强度档默认: custom=%d base=%d", len(bCustomEx), len(bDefEx))
	}

	// cc: cc_window_sec / cc_4xx_ratio / cc_ua_threshold 显式覆盖被模板消费
	ccIntent := models.DefaultSecurityScenarioIntent()
	ccIntent.Enabled[models.SecurityScenarioCC] = true
	ccIntent.Enabled[models.SecurityScenarioErrorRateLimit] = true
	ccIntent.Params[models.SecurityScenarioCC] = json.RawMessage(`{"cc_window_sec":15}`)
	ccIntent.Params[models.SecurityScenarioErrorRateLimit] = json.RawMessage(`{"cc_4xx_ratio":55,"cc_ua_threshold":9}`)
	ccPols, err := scenarioCCFamilyMerged(ccIntent, mustScenarioStrength(t, ccIntent), scenarioEffectiveEnabled(ccIntent))
	if err != nil {
		t.Fatal(err)
	}
	foundCC := false
	for _, p := range ccPols {
		if p.CCDetectEnabled {
			foundCC = true
			if p.CCRPSWindow != 15 || p.CC4xxRatio != 55 || p.CCSessionUAThreshold != 9 {
				t.Fatalf("拆分后显式阈值未被消费: win=%d ratio=%d ua=%d", p.CCRPSWindow, p.CC4xxRatio, p.CCSessionUAThreshold)
			}
		}
	}
	if !foundCC {
		t.Fatal("未找到 CC 策略行")
	}

	// waitingRoom: level_defaults 给真实数字非 0，显式 max_active/capacity 生效
	wDefs := scenarioLevelDefaultsByLevel(models.DefaultSecurityScenarioIntent())[models.SecurityScenarioWaitingRoom]
	if m, ok := wDefs[models.SecurityScenarioStrengthStandard]["max_active"].(int); !ok || m <= 0 {
		t.Fatalf("waitingRoom 标准档 max_active 应为正整数推荐值，got %v", wDefs[models.SecurityScenarioStrengthStandard]["max_active"])
	}
	wIntent := models.DefaultSecurityScenarioIntent()
	wIntent.Params[models.SecurityScenarioWaitingRoom] = json.RawMessage(`{"max_active":777,"capacity":8888}`)
	strengthW, _ := SecurityScenarioStrengthFor(wIntent, models.SecurityScenarioWaitingRoom)
	wPols, err := scenarioCCFamilyTemplates(models.SecurityScenarioCC, wIntent, strengthW)
	if err != nil {
		t.Fatal(err)
	}
	wPols2, err := scenarioInjectWaitingRoom(wPols, strengthW, wIntent)
	if err != nil {
		t.Fatal(err)
	}
	foundQ2 := false
	for _, p := range wPols2 {
		q := string(p.QueueConfig)
		if strings.Contains(q, `"max_active":777`) && strings.Contains(q, `"capacity":8888`) {
			foundQ2 = true
		}
	}
	if !foundQ2 {
		t.Fatalf("waitingRoom 显式 max_active/capacity 未写入 QueueConfig: %+v", wPols2)
	}

	// autoban: 新四键参数被配置消费，非法升级策略拒收
	aIntent := models.DefaultSecurityScenarioIntent()
	aIntent.Enabled[models.SecurityScenarioAutoban] = true
	aIntent.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"autoban_threshold":222,"autoban_duration_minutes":30,"autoban_window_minutes":20,"autoban_escalation":"standard"}`)
	cfg, err := SecurityScenarioAutobanConfigForIntent(aIntent)
	if err != nil {
		t.Fatalf("合法自动封禁参数被拒: %v", err)
	}
	if cfg.Threshold != 222 || cfg.Duration != "30m" || cfg.WindowMinutes != 20 || cfg.Escalation != "standard" {
		t.Fatalf("自动封禁参数未消费: %+v", cfg)
	}
	badA := models.DefaultSecurityScenarioIntent()
	badA.Enabled[models.SecurityScenarioAutoban] = true
	badA.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"autoban_escalation":"bogus"}`)
	if _, err := SecurityScenarioAutobanConfigForIntent(badA); err == nil {
		t.Fatal("非法 autoban_escalation 必须拒收")
	}
	badDur := models.DefaultSecurityScenarioIntent()
	badDur.Enabled[models.SecurityScenarioAutoban] = true
	badDur.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"autoban_duration_minutes":45}`)
	if _, err := SecurityScenarioAutobanConfigForIntent(badDur); err == nil {
		t.Fatal("非白名单时长分钟 45 必须拒收")
	}
	permIntent := models.DefaultSecurityScenarioIntent()
	permIntent.Enabled[models.SecurityScenarioAutoban] = true
	permIntent.Params[models.SecurityScenarioAutoban] = json.RawMessage(`{"autoban_duration_minutes":0}`)
	permCfg, errP := SecurityScenarioAutobanConfigForIntent(permIntent)
	if errP != nil || permCfg.Duration != "permanent" {
		t.Fatalf("0 分钟应映射为永久封禁 permanent: cfg=%+v err=%v", permCfg, errP)
	}
}

func TestScenarioAutobanDisableActuallyTurnsOff(t *testing.T) {
	scenarioTestEnv(t)
	// 先开启自动封禁（设基础合法配置）
	baseCfg, err := GetAutobanConfig()
	if err != nil {
		t.Fatal(err)
	}
	baseCfg.Enabled = true
	baseCfg.Threshold = 100
	if err := SetAutobanConfig(baseCfg); err != nil {
		t.Fatal(err)
	}
	vOn, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	foundEnabledOn := false
	for _, s := range vOn.Scenarios {
		if s.Key == models.SecurityScenarioAutoban && s.Enabled {
			foundEnabledOn = true
		}
	}
	if !foundEnabledOn {
		t.Fatal("前置条件：开启后自动封禁事实状态应为已启用")
	}

	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioAutoban] = false
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("关闭自动封禁应用失败: %v", err)
	}
	cfgAfter, err := GetAutobanConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfgAfter.Enabled {
		t.Fatal("关闭场景应用后 global_config.autoban_enabled 仍为 true（未真正禁用）")
	}
	vOff, _ := GetSecurityScenarioView()
	for _, s := range vOff.Scenarios {
		if s.Key == models.SecurityScenarioAutoban && s.Enabled {
			t.Fatal("关闭应用后视图 scenarios[].enabled 仍为 true")
		}
	}
}

func TestScenarioBlockResponseModeUniform(t *testing.T) {
	for _, key := range []string{
		models.SecurityScenarioWebAttack,
		models.SecurityScenarioDataLeak,
		models.SecurityScenarioGeo,
		models.SecurityScenarioThreatIntel,
	} {
		intent := models.DefaultSecurityScenarioIntent()
		intent.Params[key] = json.RawMessage(`{"block_response_mode":"json"}`)
		pols, err := SecurityScenarioPolicyTemplates(key, intent)
		if err != nil {
			t.Fatalf("%s 合法 block_response_mode 被拒: %v", key, err)
		}
		if len(pols) == 0 || pols[0].BlockResponseMode != "json" {
			t.Fatalf("%s 模板未消费 block_response_mode=json: %+v", key, pols)
		}
		bad := models.DefaultSecurityScenarioIntent()
		bad.Params[key] = json.RawMessage(`{"block_response_mode":"xml"}`)
		if _, err := SecurityScenarioPolicyTemplates(key, bad); err == nil {
			t.Fatalf("%s 非法 block_response_mode 必须报错", key)
		}
	}
}

func TestScenarioThreatIntelDenyOnlyAndSharedBlacklist(t *testing.T) {
	scenarioTestEnv(t)
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioThreatIntel] = true
	intent.Params[models.SecurityScenarioThreatIntel] = json.RawMessage(`{"acl_mode":"allow"}`)
	pols, err := SecurityScenarioPolicyTemplates(models.SecurityScenarioThreatIntel, intent)
	if err != nil {
		t.Fatalf("带旧 acl_mode 参数不应报错（忽略并强制 deny）: %v", err)
	}
	for _, p := range pols {
		if p.IPACLMode != "deny" {
			t.Fatalf("威胁情报强制仅拦截名单内（deny），got %s", p.IPACLMode)
		}
	}

	// 先基线应用一次确保固定名单种子行已落库
	if _, err := ApplySecurityScenarios(models.DefaultSecurityScenarioIntent(), false, 1); err != nil {
		t.Fatalf("基线应用失败: %v", err)
	}
	// 视图下发共享黑名单名单 ID（手动黑名单名单 = IP 快捷弹框加黑同一列表）
	v, err := GetSecurityScenarioView()
	if err != nil {
		t.Fatal(err)
	}
	var tiState map[string]any
	for _, s := range v.Scenarios {
		if s.Key == models.SecurityScenarioThreatIntel {
			tiState = toJSONMap(t, s)
		}
	}
	blID := int64(0)
	if tiState != nil {
		blID = int64(numFromAny(tiState["blacklist_list_id"]))
	}
	if blID <= 0 {
		t.Fatalf("威胁情报视图未下发共享黑名单 blacklist_list_id")
	}
	var manualName string
	if err := db.DB.QueryRow(`SELECT name FROM security_ip_lists WHERE id=?`, blID).Scan(&manualName); err != nil || manualName != db.DefaultManualBlacklistListSeedName {
		t.Fatalf("黑名单 ID 应对应手动黑名单名单（与 IP 快捷弹框同源），got id=%d name=%s err=%v", blID, manualName, err)
	}

	// 原额外地址列表存量条目合并迁入手动黑名单（不丢用户数据）
	_, err = db.DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system, scenario_key) VALUES (?, 'x', '黑名单', '[{"value":"203.0.113.77"}]', 1, ?) ON CONFLICT DO NOTHING`, db.DefaultThreatExtraListSeedName, models.SecurityScenarioThreatIntel)
	_ = err
	_, err = db.DB.Exec(`UPDATE security_ip_lists SET entries='[{"value":"203.0.113.77"}]' WHERE name=?`, db.DefaultThreatExtraListSeedName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("应用威胁情报失败: %v", err)
	}
	var entries string
	if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE id=?`, blID).Scan(&entries); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(entries, "203.0.113.77") {
		t.Fatalf("额外地址存量条目未迁入共享黑名单: %s", entries)
	}
}

func numFromAny(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int64:
		return float64(n)
	case int:
		return float64(n)
	default:
		return 0
	}
}

func TestScenarioPreviewDirectFlagAndTCPOverride(t *testing.T) {
	scenarioTestEnv(t)
	seedScenarioSite(t, 1, "site-tcp-1", "tcp", "tcp1.example.com")
	seedScenarioSite(t, 2, "site-http-1", "http", "http1.example.com")
	// 先基线应用一次
	base := models.DefaultSecurityScenarioIntent()
	if _, err := ApplySecurityScenarios(base, false, 1); err != nil {
		t.Fatalf("基线应用失败: %v", err)
	}
	// 造一条托管 siteRule 行并制造字段漂移（模拟历史托管行待对齐）
	_, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, enabled, scenario_key, managed_hash, custom_rules) VALUES ('站点防护规则 http1.example.com','custom_only','stage3',1,'siteRule','old-hash','[]')`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT OR IGNORE INTO security_policy_bindings (rule_caddy_id, policy_id, rank) SELECT 'site-http-1', id, 0 FROM security_policies WHERE scenario_key='siteRule'`); err != nil {
		t.Fatal(err)
	}
	// 本次只改 webAttack 参数
	edit := models.DefaultSecurityScenarioIntent()
	edit.Params[models.SecurityScenarioWebAttack] = json.RawMessage(`{"anomaly_threshold":10}`)
	res, err := ApplySecurityScenarios(edit, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	sawDirectWeb, sawSyncSiteRule := false, false
	for _, a := range res.Actions {
		m := toJSONMap(t, a)
		directVal, hasKey := m["direct"]
		if !hasKey {
			t.Fatalf("动作缺少 direct 字段: %+v", m)
		}
		d := directVal == true
		if a.Scenario == models.SecurityScenarioWebAttack && a.Op == ScenarioActionUpdatePolicy && !d {
			// webAttack 模板与基线若阈值已同则不一定产生 update；只要 direct 标识一致即可
		}
		if !d && (a.Op == ScenarioActionUnbind || a.Op == ScenarioActionUpdatePolicy || a.Op == ScenarioActionCreatePolicy || a.Op == ScenarioActionBind) {
			sawSyncSiteRule = true
		}
		if a.Scenario == models.SecurityScenarioWebAttack && d {
			sawDirectWeb = true
		}
	}
	if !sawSyncSiteRule || !sawDirectWeb {
		t.Fatalf("direct 分层错误: directWeb=%v syncSiteRule=%v allActions=%+v allNotices=%+v", sawDirectWeb, sawSyncSiteRule, res.Actions, res.Notices)
	}

	// TCP 站点被站点级强制关闭的场景不再报该站 unsupported_site
	edit2 := models.DefaultSecurityScenarioIntent()
	edit2.Sites["site-tcp-1"] = json.RawMessage(`{"enabled":{"webAttack":false}}`)
	res2, err := ApplySecurityScenarios(edit2, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range res2.Notices {
		if n.Code == ScenarioNoticeUnsupportedSite && n.Scenario == models.SecurityScenarioWebAttack && strings.Contains(n.Detail, "tcp1.example.com") {
			t.Fatalf("站点已强制关闭的场景仍报 TCP 不支持提示: %+v", n)
		}
	}
}
