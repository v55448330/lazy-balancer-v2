package services

// 场景防护意图（批次 B）读写门：默认值、保存/读取往返、损坏 JSON 回落默认、
// 单行 upsert 语义（计划第 2 节）。

import (
	"encoding/json"
	"reflect"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

func TestLoadSecurityScenarioIntent_defaultsOnEmptyRow(t *testing.T) {
	setupIsolatedDB(t)
	intent, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent on seeded-but-empty state: %v", err)
	}
	if !reflect.DeepEqual(intent, models.DefaultSecurityScenarioIntent()) {
		t.Fatalf("zero-state intent = %+v, want default intent", intent)
	}
}

func TestSaveLoadSecurityScenarioIntent_roundTrip(t *testing.T) {
	setupIsolatedDB(t)
	intent := models.SecurityScenarioIntent{
		Strength:          "strict",
		StrengthOverrides: map[string]float64{"cc": 0.75},
		Mode:              "detection",
		ModeOverrides:     map[string]string{},
		LevelOverrides:    map[string]string{},
		Scope:             &models.SecurityScenarioScope{All: false, Excluded: []string{"site-1", "site-2"}},
		Enabled:           map[string]bool{"webAttack": true, "geo": false},
		CustomizeAllowed:  map[string]bool{"geo": true},
		Params:            map[string]json.RawMessage{"loginProtect": json.RawMessage(`{"paths":["/login"]}`)},
		Sites:             map[string]json.RawMessage{"site-1": json.RawMessage(`{"scale":"large"}`)},
	}
	if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
		t.Fatalf("save intent: %v", err)
	}
	got, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	want := intent
	want.IntentVersion = 3
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip drifted:\n got=%+v\nwant=%+v", got, want)
	}
}

// 零值意图保存后读出必须补默认（标准强度、拦截模式、全站范围）。
func TestSaveSecurityScenarioIntent_zeroValueNormalizesOnLoad(t *testing.T) {
	setupIsolatedDB(t)
	if err := SaveSecurityScenarioIntent(models.SecurityScenarioIntent{}, 1); err != nil {
		t.Fatalf("save zero intent: %v", err)
	}
	got, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("load zero intent: %v", err)
	}
	if got.Strength != models.SecurityScenarioStrengthStandard {
		t.Fatalf("zero intent strength=%q, want standard", got.Strength)
	}
	if got.Mode != models.SecurityScenarioModeBlocking {
		t.Fatalf("zero intent mode=%q, want blocking", got.Mode)
	}
	if got.Scope == nil || !got.Scope.All {
		t.Fatalf("zero intent scope missing/All=false, want default all-site scope: %+v", got.Scope)
	}
	if got.Enabled == nil || got.Params == nil || got.Sites == nil {
		t.Fatalf("zero intent nil collections survived load: %+v", got)
	}
}

// 损坏 JSON：回落默认意图并记 WARN，不得 panic、不得上抛错误。
func TestLoadSecurityScenarioIntent_corruptStateFallsBackToDefault(t *testing.T) {
	setupIsolatedDB(t)
	if err := SaveSecurityScenarioIntent(models.SecurityScenarioIntent{Strength: "strict"}, 3); err != nil {
		t.Fatalf("save intent: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE security_scenario_state SET state='{broken' WHERE id=1`); err != nil {
		t.Fatalf("corrupt state: %v", err)
	}
	got, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatalf("corrupt state must not surface as error: %v", err)
	}
	if !reflect.DeepEqual(got, models.DefaultSecurityScenarioIntent()) {
		t.Fatalf("corrupt state intent = %+v, want default", got)
	}
}

// 单行 upsert：重复保存不增行，审计列随最后一次保存重写。
func TestSaveSecurityScenarioIntent_upsertsSingleRow(t *testing.T) {
	setupIsolatedDB(t)
	first := models.SecurityScenarioIntent{Strength: "loose"}
	if err := SaveSecurityScenarioIntent(first, 7); err != nil {
		t.Fatalf("save first: %v", err)
	}
	second := models.SecurityScenarioIntent{Strength: "strict", Mode: "detection"}
	if err := SaveSecurityScenarioIntent(second, 9); err != nil {
		t.Fatalf("save second: %v", err)
	}
	var count, updatedBy int
	var state string
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_scenario_state`).Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if count != 1 {
		t.Fatalf("rows=%d, want 1（upsert 不得增行）", count)
	}
	if err := db.DB.QueryRow(`SELECT updated_by, state FROM security_scenario_state WHERE id=1`).Scan(&updatedBy, &state); err != nil {
		t.Fatalf("read row: %v", err)
	}
	if updatedBy != 9 {
		t.Fatalf("updated_by=%d, want 9（随最后一次保存重写）", updatedBy)
	}
	var stored models.SecurityScenarioIntent
	if err := json.Unmarshal([]byte(state), &stored); err != nil {
		t.Fatalf("stored state not JSON: %v", err)
	}
	if stored.Strength != second.Strength || stored.Mode != second.Mode {
		t.Fatalf("stored state drifted: %+v, want %+v", stored, second)
	}
}
