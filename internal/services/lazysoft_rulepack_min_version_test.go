package services

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLazySoftRulePackMinLBVersion_FieldsAndChecks(t *testing.T) {
	var item LazySoftRulePack
	if err := json.Unmarshal([]byte(`{"id":"pack-a","min_lb_version":"v2.5.0"}`), &item); err != nil {
		t.Fatal(err)
	}
	if item.MinLBVersion != "v2.5.0" {
		t.Fatalf("LazySoftRulePack.MinLBVersion = %q, want v2.5.0", item.MinLBVersion)
	}

	if err := CheckRulePackMinLBVersion("", "v2.4.0"); err != nil {
		t.Fatalf("empty min must pass: %v", err)
	}
	if err := CheckRulePackMinLBVersion("v2.5.0", "v2.5.0"); err != nil {
		t.Fatalf("equal min must pass: %v", err)
	}
	if err := CheckRulePackMinLBVersion("v2.5.0", "v2.4.0"); err == nil || !strings.Contains(err.Error(), "min_lb_version_required") {
		t.Fatalf("below-min must fail with stable min_lb_version_required reason, got %v", err)
	}

	packs := []LazySoftRulePack{
		{ID: "open", MinLBVersion: ""},
		{ID: "min25", MinLBVersion: "v2.5.0"},
	}
	kept, skipped := FilterLBVersionCompatibleRulePacks(packs, "v2.4.0")
	if len(kept) != 1 || kept[0].ID != "open" || len(skipped) != 1 || skipped[0].ID != "min25" {
		t.Fatalf("FilterLBVersionCompatibleRulePacks(v2.4.0) = kept=%+v skipped=%+v", kept, skipped)
	}
	kept, skipped = FilterLBVersionCompatibleRulePacks(packs, "v2.6.0")
	if len(kept) != 2 || len(skipped) != 0 {
		t.Fatalf("FilterLBVersionCompatibleRulePacks(v2.6.0) = kept=%+v skipped=%+v", kept, skipped)
	}

	archive := []byte(`{"format_version":1,"rule_packs":[{"manifest":{"pack_id":"open","min_lb_version":""}},{"manifest":{"pack_id":"min25","min_lb_version":"v2.5.0"}}]}`)
	if err := ValidateOfflineRulePacksMinLBVersion(archive, "v2.4.0"); err == nil || !strings.Contains(err.Error(), "min25") || !strings.Contains(err.Error(), "min_lb_version_required") {
		t.Fatalf("offline import pre-check must reject pack min25 on v2.4.0 with stable reason, got %v", err)
	}
	if err := ValidateOfflineRulePacksMinLBVersion(archive, "v2.5.3"); err != nil {
		t.Fatalf("offline import pre-check must accept compatible v2.5.3: %v", err)
	}
	if err := ValidateOfflineRulePacksMinLBVersion([]byte(`{broken`), "v2.5.3"); err == nil {
		t.Fatal("malformed offline archive JSON must return error")
	}
}
