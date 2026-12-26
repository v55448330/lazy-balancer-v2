package services

// 场景防护（批次 B）集群快照/apply 门：策略托管身份两列与名单 scenario_key
// 的快照携带、从端落库与指纹归一（旧主端缺键=列默认 ''），场景意图单行表
// 的快照往返与「缺席=保留本地」。apply 走 replaceSnapshotDB 裸事务包装
//（事务层/往返口径）。

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestCanonicalSnapshotPolicyContent_normalizesScenarioIdentity(t *testing.T) {
	base := map[string]interface{}{"id": float64(31), "name": "identity", "mode": "blocking"}
	withEmpty := map[string]interface{}{"id": float64(31), "name": "identity", "mode": "blocking",
		"scenario_key": "", "managed_hash": ""}
	withNil := map[string]interface{}{"id": float64(31), "name": "identity", "mode": "blocking",
		"scenario_key": nil, "managed_hash": nil}
	want, err := canonicalSnapshotPolicyContent(withEmpty)
	if err != nil {
		t.Fatal(err)
	}
	for name, row := range map[string]map[string]interface{}{"missing-keys": base, "nil-values": withNil} {
		got, err := canonicalSnapshotPolicyContent(row)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != want {
			t.Fatalf("%s 归一后指纹与显式 '' 不同（主从哈希会漂移）:\n got=%s\nwant=%s", name, got, want)
		}
	}
	// 非默认值必须原样进入指纹（主端场景应用写入了身份，从端指纹要能看出差异）。
	configured := map[string]interface{}{"id": float64(31), "name": "identity", "mode": "blocking",
		"scenario_key": "cc", "managed_hash": "abc123"}
	if got, _ := canonicalSnapshotPolicyContent(configured); got == want {
		t.Fatalf("带托管身份的策略指纹不得与默认值相同")
	}
}

func TestClusterSnapshot_scenarioIdentityColumnsRoundTrip(t *testing.T) {
	// Given：策略与名单带托管身份；快照载荷携带，apply 落库保留。
	cluster, database := newClusterTestService(t)
	if _, err := database.Exec(`INSERT INTO security_policies (id, name, scenario_key, managed_hash)
		VALUES (5, 'managed policy', 'cc', 'abc123')`); err != nil {
		t.Fatal(err)
	}
	if _, err := database.Exec(`INSERT INTO security_ip_lists (id, name, entries, scenario_key)
		VALUES (6, 'admin allow list', '[]', 'adminProtect')`); err != nil {
		t.Fatal(err)
	}

	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var policies []map[string]interface{}
	if err := json.Unmarshal(snapshot.SecurityPolicies, &policies); err != nil {
		t.Fatal(err)
	}
	if len(policies) != 1 {
		t.Fatalf("policies=%d, want 1", len(policies))
	}
	for key, want := range map[string]string{"scenario_key": "cc", "managed_hash": "abc123"} {
		if got := snapshotScalarString(policies[0][key]); got != want {
			t.Fatalf("snapshot policy %s=%q, want %q", key, got, want)
		}
	}
	var ipLists []map[string]interface{}
	if err := json.Unmarshal(snapshot.SecurityIPLists, &ipLists); err != nil {
		t.Fatal(err)
	}
	// 种子库自带系统名单，快照含全表：按 id 定位本用例行。
	var snapshotList map[string]interface{}
	for _, row := range ipLists {
		if snapshotScalarString(row["id"]) == "6" {
			snapshotList = row
			break
		}
	}
	if snapshotList == nil || snapshotScalarString(snapshotList["scenario_key"]) != "adminProtect" {
		t.Fatalf("snapshot ip list #6 scenario_key=%v, want adminProtect", snapshotList)
	}

	// When：同一快照 apply 回库（全量替换事务）。
	if err := replaceSnapshotDB(context.Background(), database, snapshot); err != nil {
		t.Fatalf("apply snapshot: %v", err)
	}
	var scenarioKey, managedHash string
	if err := database.QueryRow(`SELECT scenario_key, managed_hash FROM security_policies WHERE id=5`).Scan(&scenarioKey, &managedHash); err != nil {
		t.Fatal(err)
	}
	if scenarioKey != "cc" || managedHash != "abc123" {
		t.Fatalf("applied identity drifted: scenario_key=%q managed_hash=%q", scenarioKey, managedHash)
	}
	if err := database.QueryRow(`SELECT scenario_key FROM security_ip_lists WHERE id=6`).Scan(&scenarioKey); err != nil {
		t.Fatal(err)
	}
	if scenarioKey != "adminProtect" {
		t.Fatalf("applied ip list scenario_key=%q, want adminProtect", scenarioKey)
	}

	// Then（滚动升级）：旧主端快照缺身份键 → 归一列默认 '' 落库，且与
	// 「显式默认值」行同指纹（混版本窗口节哈希不漂移）。
	legacyPolicies := stripSnapshotKeys(policies, "scenario_key", "managed_hash")
	legacyIPLists := stripSnapshotKeys(ipLists, "scenario_key")
	legacy := snapshot
	legacy.SecurityPolicies = mustMarshalJSON(t, legacyPolicies)
	legacy.SecurityIPLists = mustMarshalJSON(t, legacyIPLists)
	if err := replaceSnapshotDB(context.Background(), database, legacy); err != nil {
		t.Fatalf("apply legacy snapshot: %v", err)
	}
	if err := database.QueryRow(`SELECT scenario_key, managed_hash FROM security_policies WHERE id=5`).Scan(&scenarioKey, &managedHash); err != nil {
		t.Fatal(err)
	}
	if scenarioKey != "" || managedHash != "" {
		t.Fatalf("legacy apply identity = %q/%q, want ''/''", scenarioKey, managedHash)
	}
	// 归一不变量：缺键行与「显式列默认值」行必须同指纹。
	explicitEmpty := stripSnapshotKeys(policies, "scenario_key", "managed_hash")
	explicitEmpty[0]["scenario_key"] = ""
	explicitEmpty[0]["managed_hash"] = ""
	normalized, err := canonicalSnapshotPolicyContent(explicitEmpty[0])
	if err != nil {
		t.Fatal(err)
	}
	legacyRow, err := canonicalSnapshotPolicyContent(legacyPolicies[0])
	if err != nil {
		t.Fatal(err)
	}
	if normalized != legacyRow {
		t.Fatalf("归一指纹不一致（缺键与显式默认值不同哈希）:\n got=%s\nwant=%s", legacyRow, normalized)
	}
}

// TestClusterSnapshot_scenarioStateRoundTrip：意图行随快照携带并整表替换；
// 载荷缺席（旧主端）=保留本地；携带空数组=显式清空（读侧回默认意图）。
func TestClusterSnapshot_scenarioStateRoundTrip(t *testing.T) {
	cluster, database := newClusterTestService(t)
	intent := models.SecurityScenarioIntent{
		Strength: "strict",
		Mode:     "detection",
		Scope:    &models.SecurityScenarioScope{All: false, Excluded: []string{"site-1"}},
	}
	if err := SaveSecurityScenarioIntent(intent, 7); err != nil {
		t.Fatalf("save intent: %v", err)
	}

	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var stateRows []map[string]interface{}
	if err := json.Unmarshal(snapshot.SecurityScenarioState, &stateRows); err != nil {
		t.Fatal(err)
	}
	if len(stateRows) != 1 {
		t.Fatalf("scenario state rows=%d, want 1", len(stateRows))
	}
	var stored models.SecurityScenarioIntent
	if err := json.Unmarshal([]byte(snapshotScalarString(stateRows[0]["state"])), &stored); err != nil {
		t.Fatalf("snapshot state not intent JSON: %v", err)
	}
	if stored.Strength != intent.Strength || stored.Mode != intent.Mode || !reflectScopesEqual(stored.Scope, intent.Scope) {
		t.Fatalf("snapshot intent drifted: %+v, want %+v", stored, intent)
	}

	// 携带即整表替换：清掉本地行再 apply，行复原。
	if _, err := database.Exec(`DELETE FROM security_scenario_state`); err != nil {
		t.Fatal(err)
	}
	if err := replaceSnapshotDB(context.Background(), database, snapshot); err != nil {
		t.Fatalf("apply snapshot: %v", err)
	}
	got, err := LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	if got.Strength != intent.Strength || got.Mode != intent.Mode {
		t.Fatalf("applied intent drifted: %+v, want %+v", got, intent)
	}

	// 缺席=保留本地：旧主端快照不带载荷，本地行原样。
	legacy := snapshot
	legacy.SecurityScenarioState = nil
	if _, err := database.Exec(`UPDATE security_scenario_state SET state='{"strength":"loose"}' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if err := replaceSnapshotDB(context.Background(), database, legacy); err != nil {
		t.Fatalf("apply legacy snapshot: %v", err)
	}
	var state string
	if err := database.QueryRow(`SELECT state FROM security_scenario_state WHERE id=1`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(state, "loose") {
		t.Fatalf("缺席载荷清掉了本地行: state=%q", state)
	}

	// 携带空数组=显式清空：读侧回默认意图。
	empty := snapshot
	empty.SecurityScenarioState = json.RawMessage("[]")
	if err := replaceSnapshotDB(context.Background(), database, empty); err != nil {
		t.Fatalf("apply empty snapshot: %v", err)
	}
	var rowCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM security_scenario_state`).Scan(&rowCount); err != nil {
		t.Fatal(err)
	}
	if rowCount != 0 {
		t.Fatalf("rows=%d, want 0（空数组=显式清空）", rowCount)
	}
	got, err = LoadSecurityScenarioIntent()
	if err != nil {
		t.Fatal(err)
	}
	if got.Strength != models.SecurityScenarioStrengthStandard {
		t.Fatalf("cleared intent strength=%q, want default standard", got.Strength)
	}
}

func stripSnapshotKeys(rows []map[string]interface{}, keys ...string) []map[string]interface{} {
	stripped := make([]map[string]interface{}, 0, len(rows))
	for _, row := range rows {
		copied := make(map[string]interface{}, len(row))
		for key, value := range row {
			copied[key] = value
		}
		for _, key := range keys {
			delete(copied, key)
		}
		stripped = append(stripped, copied)
	}
	return stripped
}

func mustMarshalJSON(t *testing.T, value interface{}) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal snapshot payload: %v", err)
	}
	return raw
}

func reflectScopesEqual(a, b *models.SecurityScenarioScope) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.All != b.All || len(a.Excluded) != len(b.Excluded) {
		return false
	}
	for i := range a.Excluded {
		if a.Excluded[i] != b.Excluded[i] {
			return false
		}
	}
	return true
}
