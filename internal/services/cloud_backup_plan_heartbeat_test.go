package services

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
)

type previewBackupOpsHost struct {
	*r6OpsHost
	got json.RawMessage
}

func (h *previewBackupOpsHost) PreviewCloudBackup(payload json.RawMessage) (any, error) {
	h.got = payload
	return map[string]any{"valid": true, "summary": map[string]int{"lb_rules": 3}}, nil
}

func TestExecuteCloudCommand_previewCloudBackupRoutesToPreviewHost(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	host := &previewBackupOpsHost{r6OpsHost: &r6OpsHost{fakeCloudCommandHost: &fakeCloudCommandHost{}}}
	useExtendedCloudHost(t, host)

	if !slices.Contains(CloudCommandCapabilities(), "preview_cloud_backup") {
		t.Fatalf("CloudCommandCapabilities missing preview_cloud_backup: %v", CloudCommandCapabilities())
	}
	res, _, err := ExecuteCloudCommand(context.Background(), "preview_cloud_backup", json.RawMessage(`{"backup_id":"bk_1"}`))
	if err != nil {
		t.Fatalf("ExecuteCloudCommand preview_cloud_backup: %v", err)
	}
	if string(host.got) != `{"backup_id":"bk_1"}` {
		t.Fatalf("preview host payload = %s", string(host.got))
	}
	m, ok := res.(map[string]any)
	if !ok || m["valid"] != true {
		t.Fatalf("preview result passthrough mismatch: %#v", res)
	}
}

func TestCloudHeartbeatCarriesLocalCloudBackupPlan(t *testing.T) {
	setupIsolatedDB(t)
	if _, err := dbExecForR6(`UPDATE global_config SET cloud_backup_enabled=1, cloud_backup_frequency='weekly', cloud_backup_time='02:30', cloud_backup_day=3, cloud_backup_keep=14, cloud_backup_sections='["security","rules"]' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(CloudHeartbeatMetrics())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	plan, ok := m["cloud_backup_plan"].(map[string]any)
	if !ok {
		t.Fatalf("heartbeat metrics missing cloud_backup_plan object: %s", string(raw))
	}
	if plan["enabled"] != true || plan["frequency"] != "weekly" || plan["time"] != "02:30" || plan["keep"] != float64(14) {
		t.Fatalf("cloud_backup_plan fields mismatch: %#v", plan)
	}
}
