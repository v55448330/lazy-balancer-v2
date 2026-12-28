package services

import (
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestDataLeakHideTokensDrivenByLevelAndApplies(t *testing.T) {
	ce, ok := SecurityScenarioCatalogByKey(models.SecurityScenarioDataLeak)
	if !ok {
		t.Fatal("dataLeak catalog entry missing")
	}
	foundKey := false
	for _, k := range ce.LevelParamKeys {
		if k == "hide_server_tokens" {
			foundKey = true
		}
	}
	if !foundKey {
		t.Fatalf("dataLeak level_param_keys = %v, want 含 hide_server_tokens", ce.LevelParamKeys)
	}

	base := models.DefaultSecurityScenarioIntent()
	defaults := scenarioLevelDefaultsByLevel(base)
	wantByLevel := map[string]bool{
		models.SecurityScenarioStrengthRelaxed:  false,
		models.SecurityScenarioStrengthLenient:  false,
		models.SecurityScenarioStrengthStandard: true,
		models.SecurityScenarioStrengthStrict:   true,
		models.SecurityScenarioStrengthTightest: true,
	}
	for lv, want := range wantByLevel {
		m := defaults[models.SecurityScenarioDataLeak][lv]
		got, isBool := m["hide_server_tokens"].(bool)
		if !isBool || got != want {
			t.Fatalf("dataLeak %s hide_server_tokens = %#v, want bool %v", lv, m["hide_server_tokens"], want)
		}
	}

	// 非法非布尔值必须报错（畸形校验）
	badIntent := models.DefaultSecurityScenarioIntent()
	badIntent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":"yes"}`)
	if _, err := scenarioLevelParamsEffective(badIntent, models.SecurityScenarioDataLeak); err == nil {
		t.Fatal("非布尔 hide_server_tokens 必须返回校验错误")
	}

	// 端到端：切档位驱动全局 server_tokens_hidden 落库，手改覆盖产生自定义，恢复推荐值退出自定义
	scenarioTestEnv(t)
	if _, err := db.DB.Exec(`UPDATE global_config SET server_tokens_hidden=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	intent := models.DefaultSecurityScenarioIntent()
	intent.Enabled[models.SecurityScenarioDataLeak] = true
	intent.LevelOverrides[models.SecurityScenarioDataLeak] = models.SecurityScenarioStrengthStandard
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply standard: %v", err)
	}
	readHidden := func() int {
		var v int
		if err := db.DB.QueryRow(`SELECT COALESCE(server_tokens_hidden,0) FROM global_config WHERE id=1`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if got := readHidden(); got != 1 {
		t.Fatalf("standard 档应用后 server_tokens_hidden = %d, want 1", got)
	}

	intent.LevelOverrides[models.SecurityScenarioDataLeak] = models.SecurityScenarioStrengthRelaxed
	intent.Params = map[string]json.RawMessage{}
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply relaxed: %v", err)
	}
	if got := readHidden(); got != 0 {
		t.Fatalf("relaxed 档应用后 server_tokens_hidden = %d, want 0", got)
	}
	if scenarioParamsCustomized(intent, models.SecurityScenarioDataLeak) {
		t.Fatal("按 relaxed 档推荐执行不应判自定义")
	}

	// 用户在 relaxed 档手动打开开关 → 偏离推荐产生自定义且应用后落库为 1
	intent.Params[models.SecurityScenarioDataLeak] = json.RawMessage(`{"hide_server_tokens":true}`)
	if !scenarioParamsCustomized(intent, models.SecurityScenarioDataLeak) {
		t.Fatal("relaxed 档手动把隐藏标识从推荐 false 改为 true 应判自定义")
	}
	if _, err := ApplySecurityScenarios(intent, false, 1); err != nil {
		t.Fatalf("apply manual override: %v", err)
	}
	if got := readHidden(); got != 1 {
		t.Fatalf("手改覆盖后 server_tokens_hidden = %d, want 1", got)
	}
}
