package services

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestR6ExecuteCloudCommand_CloudOpsDispatchAndRoleGate(t *testing.T) {
	setupIsolatedDB(t)
	ctx := context.Background()
	host := &r6OpsHost{
		fakeCloudCommandHost: &fakeCloudCommandHost{},
		result:               map[string]any{"routed": true},
	}
	SetCloudCommandHost(host)
	t.Cleanup(func() { SetCloudCommandHost(nil) })

	routes := []string{
		"sync_ip_list", "precheck_security_policy", "apply_security_policy",
		"proxy_rule_action", "cert_action", "run_cloud_backup",
	}
	setR6NodeRole(t, true)
	for i, cmd := range routes {
		payload := json.RawMessage(`{"idx":` + strings.TrimSpace(string(rune('0'+i))) + `}`)
		res, after, err := ExecuteCloudCommand(ctx, cmd, payload)
		if err != nil || after != nil {
			t.Fatalf("%s on master: after=%v err=%v", cmd, after != nil, err)
		}
		if !reflect.DeepEqual(res, host.result) {
			t.Fatalf("%s result = %v, want host result", cmd, res)
		}
		if len(host.calls) != i+1 || host.calls[i] != cmd || string(host.payloads[i]) != string(payload) {
			t.Fatalf("%s not routed with exact payload: calls=%v payloads=%q", cmd, host.calls, host.payloads)
		}
	}

	// 从节点：5 个配置写/仅主节点新指令与旧 sync_ip_lists/sync_policy 一律拒绝，预检只读放行。
	setR6NodeRole(t, false)
	beforeCalls := len(host.calls)
	for _, cmd := range []string{"sync_ip_list", "apply_security_policy", "proxy_rule_action", "cert_action", "run_cloud_backup"} {
		_, _, err := ExecuteCloudCommand(ctx, cmd, json.RawMessage(`{}`))
		if err == nil || !strings.HasPrefix(err.Error(), "config_write_master_only") {
			t.Fatalf("%s on slave must fail with config_write_master_only prefix, got %v", cmd, err)
		}
	}
	legacyPayloadsBefore := len(host.ipListsPayloads) + len(host.policyPayloads)
	for _, cmd := range []string{"sync_ip_lists", "sync_policy"} {
		_, _, err := ExecuteCloudCommand(ctx, cmd, json.RawMessage(`{}`))
		if err == nil || !strings.HasPrefix(err.Error(), "config_write_master_only") {
			t.Fatalf("legacy %s on slave must fail with config_write_master_only prefix, got %v", cmd, err)
		}
	}
	if len(host.calls) != beforeCalls || len(host.ipListsPayloads)+len(host.policyPayloads) != legacyPayloadsBefore {
		t.Fatalf("rejected slave writes must not reach host methods: calls=%v ip=%v pol=%v", host.calls, host.ipListsPayloads, host.policyPayloads)
	}

	if _, _, err := ExecuteCloudCommand(ctx, "precheck_security_policy", json.RawMessage(`{"policy_type":"stage3"}`)); err != nil {
		t.Fatalf("precheck_security_policy is read-only and allowed on slave: %v", err)
	}
	if host.calls[len(host.calls)-1] != "precheck_security_policy" {
		t.Fatalf("precheck call not recorded: %v", host.calls)
	}

	// 只读本机诊断类在从节点照常执行；规则/配置重载在从节点拒绝（见专门角色门控测试）。
	if _, _, err := ExecuteCloudCommand(ctx, "collect_diagnostics", nil); err != nil {
		t.Fatalf("collect_diagnostics on slave should work: %v", err)
	}

	// 宿主未实现 CloudOpsHost 时明确报错不 panic。
	setR6NodeRole(t, true)
	SetCloudCommandHost(&fakeCloudCommandHost{})
	for _, cmd := range routes {
		if _, _, err := ExecuteCloudCommand(ctx, cmd, json.RawMessage(`{}`)); err == nil {
			t.Fatalf("%s without CloudOpsHost must return error", cmd)
		}
	}
}

func TestR6CloudCommandCapabilities_RoleMatrix(t *testing.T) {
	setupIsolatedDB(t)
	masterWant := []string{
		"reload_config", "update_rule_packs", "update_ip_feed", "collect_diagnostics",
		"restart_service", "service_control", "app_upgrade", "forget_cluster_pins",
		"sync_settings", "sync_ip_lists", "sync_policy",
		"sync_ip_list", "apply_security_policy", "proxy_rule_action", "cert_action",
		"run_cloud_backup", "run_local_backup", "precheck_security_policy", "preview_cloud_backup",
	}
	slaveWant := []string{
		"collect_diagnostics", "restart_service", "service_control", "app_upgrade",
	}
	setR6NodeRole(t, true)
	if got := CloudCommandCapabilities(); !reflect.DeepEqual(got, masterWant) {
		t.Fatalf("master capabilities = %v, want %v", got, masterWant)
	}
	got := CloudCommandCapabilities()
	got[0] = "mutated"
	if CloudCommandCapabilities()[0] != "reload_config" {
		t.Fatal("CloudCommandCapabilities must return a fresh slice each call")
	}

	setR6NodeRole(t, false)
	if got := CloudCommandCapabilities(); !reflect.DeepEqual(got, slaveWant) {
		t.Fatalf("slave capabilities = %v, want %v", got, slaveWant)
	}
	res, _, err := ExecuteCloudCommand(context.Background(), "collect_diagnostics", nil)
	if err != nil {
		t.Fatal(err)
	}
	if caps, ok := res.(map[string]any)["command_caps"].([]string); !ok || !reflect.DeepEqual(caps, slaveWant) {
		t.Fatalf("slave diagnostics command_caps = %v, want %v", caps, slaveWant)
	}
}
