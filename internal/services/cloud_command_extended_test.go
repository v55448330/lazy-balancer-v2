package services

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// extendedCloudHost 嵌入既有 fakeCloudCommandHost 并追加四个可选子接口的记录实现。
type extendedCloudHost struct {
	*fakeCloudCommandHost
	mu sync.Mutex

	caddyCalls []string
	caddyState string
	caddyErr   error

	upgradeArgs []string // 每项 channel + "\x00" + version
	upgradeOut  string
	upgradeErr  error
	upgradeRan  int

	syncCalls   int
	gotRules    *bool
	gotSecurity *bool
	gotNow      bool
	syncRules   bool
	syncSec     bool
	syncStarted bool
	syncErr     error

	pinScopes  []string
	pinCleared int
	pinErr     error
}

func (h *extendedCloudHost) CloudControlCaddy(action string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.caddyCalls = append(h.caddyCalls, action)
	if h.caddyErr != nil {
		return "", h.caddyErr
	}
	return h.caddyState, nil
}

func (h *extendedCloudHost) CloudPrepareAppUpgrade(_ context.Context, channel, version string) (string, func(), error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.upgradeArgs = append(h.upgradeArgs, channel+"\x00"+version)
	if h.upgradeErr != nil {
		return "", nil, h.upgradeErr
	}
	return h.upgradeOut, func() {
		h.mu.Lock()
		h.upgradeRan++
		h.mu.Unlock()
	}, nil
}

func (h *extendedCloudHost) CloudApplySyncSettings(_ context.Context, rules, sec *bool, now bool) (bool, bool, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.syncCalls++
	h.gotRules, h.gotSecurity, h.gotNow = rules, sec, now
	if h.syncErr != nil {
		return false, false, false, h.syncErr
	}
	return h.syncRules, h.syncSec, h.syncStarted, nil
}

func (h *extendedCloudHost) CloudForgetClusterPins(_ context.Context, scope string) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pinScopes = append(h.pinScopes, scope)
	if h.pinErr != nil {
		return 0, h.pinErr
	}
	return h.pinCleared, nil
}

func useExtendedCloudHost(t *testing.T, host CloudCommandHost) {
	t.Helper()
	SetCloudCommandHost(host)
	t.Cleanup(func() { SetCloudCommandHost(nil) })
}

func TestCloudCommandCapabilities_masterList(t *testing.T) {
	setupIsolatedDB(t)
	want := []string{
		"reload_config", "update_rule_packs", "update_ip_feed", "collect_diagnostics",
		"restart_service", "service_control", "app_upgrade", "forget_cluster_pins",
		"sync_settings", "sync_ip_lists", "sync_policy",
		"sync_ip_list", "apply_security_policy", "proxy_rule_action", "cert_action",
		"run_cloud_backup", "run_local_backup", "precheck_security_policy", "preview_cloud_backup",
	}
	got := CloudCommandCapabilities()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("CloudCommandCapabilities() = %v, want %v", got, want)
	}
	got[0] = "mutated"
	if CloudCommandCapabilities()[0] != "reload_config" {
		t.Fatal("CloudCommandCapabilities() 每次必须返回独立切片")
	}

	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	useFakeCloudHost(t, &fakeCloudCommandHost{})
	res, _, err := ExecuteCloudCommand(context.Background(), "collect_diagnostics", nil)
	if err != nil {
		t.Fatal(err)
	}
	caps, ok := res.(map[string]any)["command_caps"].([]string)
	if !ok || !reflect.DeepEqual(caps, want) {
		t.Fatalf("collect_diagnostics command_caps = %v, want %v", res.(map[string]any)["command_caps"], want)
	}
}

func TestExecuteCloudCommand_serviceControl(t *testing.T) {
	setupIsolatedDB(t)
	host := &extendedCloudHost{fakeCloudCommandHost: &fakeCloudCommandHost{}, caddyState: "Caddy started"}
	useExtendedCloudHost(t, host)
	ctx := context.Background()

	for _, action := range []string{"start_caddy", "stop_caddy", "restart_caddy"} {
		res, after, err := ExecuteCloudCommand(ctx, "service_control", json.RawMessage(`{"action":"`+action+`"}`))
		if err != nil || after != nil {
			t.Fatalf("service_control %s: after=%v err=%v", action, after != nil, err)
		}
		m := res.(map[string]any)
		if m["action"] != action || m["ok"] != true || m["state"] != "Caddy started" {
			t.Fatalf("service_control %s result = %v", action, m)
		}
	}
	if len(host.caddyCalls) != 3 {
		t.Fatalf("合法 action 应调用底层 3 次，实际 %d", len(host.caddyCalls))
	}

	host.caddyState = ""
	res, _, err := ExecuteCloudCommand(ctx, "service_control", json.RawMessage(`{"action":"start_caddy"}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, hasState := res.(map[string]any)["state"]; hasState {
		t.Fatalf("无实际状态时不得带 state: %v", res)
	}
	before := len(host.caddyCalls)

	for _, bad := range []string{
		`{"action":"restart_app"}`, `{"action":"start"}`, `{}`, `{"action":""}`,
		`["start_caddy"]`, `"start_caddy"`, `{"action":"start_caddy"`, `{"action":123}`,
	} {
		if _, _, err := ExecuteCloudCommand(ctx, "service_control", json.RawMessage(bad)); err == nil {
			t.Errorf("非法载荷 %s 必须报错", bad)
		}
	}
	if len(host.caddyCalls) != before {
		t.Fatalf("非法载荷不得调用底层 Caddy 方法: %v", host.caddyCalls)
	}

	host.caddyErr = errors.New("caddy admin unreachable")
	if _, _, err := ExecuteCloudCommand(ctx, "service_control", json.RawMessage(`{"action":"stop_caddy"}`)); err == nil || !strings.Contains(err.Error(), "caddy admin unreachable") {
		t.Fatalf("底层错误必须如实回传，got %v", err)
	}

	// 宿主未实现可选子接口时必须明确报错，不能 panic。
	useExtendedCloudHost(t, &fakeCloudCommandHost{})
	if _, _, err := ExecuteCloudCommand(ctx, "service_control", json.RawMessage(`{"action":"stop_caddy"}`)); err == nil {
		t.Fatal("宿主不支持可选接口时必须报错")
	}
	SetCloudCommandHost(nil)
	if _, _, err := ExecuteCloudCommand(ctx, "service_control", json.RawMessage(`{"action":"stop_caddy"}`)); err == nil {
		t.Fatal("无宿主时必须报错")
	}
}

func TestExecuteCloudCommand_appUpgrade(t *testing.T) {
	setupIsolatedDB(t)
	host := &extendedCloudHost{fakeCloudCommandHost: &fakeCloudCommandHost{}, upgradeOut: "v2.5.2"}
	useExtendedCloudHost(t, host)
	ctx := context.Background()

	res, after, err := ExecuteCloudCommand(ctx, "app_upgrade", json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	m := res.(map[string]any)
	if m["started"] != true || m["channel"] != "stable" || m["version"] != "v2.5.2" {
		t.Fatalf("默认通道 app_upgrade 返回 = %v", m)
	}
	if after == nil {
		t.Fatal("升级触发必须走 afterReply 先回执再执行")
	}
	if host.upgradeRan != 0 {
		t.Fatal("回执送达前不得触发升级动作")
	}
	after()
	if host.upgradeRan != 1 {
		t.Fatalf("afterReply 执行后应触发 1 次升级，实际 %d", host.upgradeRan)
	}
	if len(host.upgradeArgs) != 1 || host.upgradeArgs[0] != "stable\x00" {
		t.Fatalf("缺省 channel 应为 stable、version 空串，实际 %q", host.upgradeArgs)
	}

	if _, _, err := ExecuteCloudCommand(ctx, "app_upgrade", json.RawMessage(`{"channel":"beta","version":"v2.6.0-beta"}`)); err != nil {
		t.Fatal(err)
	}
	if got := host.upgradeArgs[1]; got != "beta\x00v2.6.0-beta" {
		t.Fatalf("显式 channel/version 未透传: %q", got)
	}

	before := len(host.upgradeArgs)
	for _, bad := range []string{
		`{"channel":"nightly"}`, `{"version":"../../etc/passwd"}`, `{"version":"https://evil.example/x"}`,
		`{"version":"2.6.0"}`, `{"version":"v2.6"}`, `{"version":"v2.6.0-rc.1"}`, `{"version":"v2.6.0;id"}`,
		`[1]`, `{"version":123}`,
	} {
		_, _, err := ExecuteCloudCommand(ctx, "app_upgrade", json.RawMessage(bad))
		if err == nil {
			t.Errorf("非法 app_upgrade 载荷 %s 必须报错", bad)
		}
	}
	if len(host.upgradeArgs) != before {
		t.Fatal("非法 app_upgrade 载荷不得调用底层升级准备")
	}

	host.upgradeErr = errors.New("upgrade.manifestSignature")
	if _, afterErr, err := ExecuteCloudCommand(ctx, "app_upgrade", json.RawMessage(`{"channel":"stable","version":"v2.6.0"}`)); err == nil || afterErr != nil {
		t.Fatalf("准备阶段失败必须返回错误且不返回 afterReply: err=%v after=%v", err, afterErr != nil)
	}

	useExtendedCloudHost(t, &fakeCloudCommandHost{})
	if _, _, err := ExecuteCloudCommand(ctx, "app_upgrade", json.RawMessage(`{}`)); err == nil {
		t.Fatal("宿主不支持升级可选接口时必须报错")
	}
}

func TestExecuteCloudCommand_syncSettings(t *testing.T) {
	setupIsolatedDB(t)
	host := &extendedCloudHost{fakeCloudCommandHost: &fakeCloudCommandHost{}, syncRules: false, syncSec: true, syncStarted: true}
	useExtendedCloudHost(t, host)
	ctx := context.Background()

	res, after, err := ExecuteCloudCommand(ctx, "sync_settings", json.RawMessage(`{"sync_rules":false,"sync_now":true}`))
	if err != nil || after != nil {
		t.Fatalf("sync_settings: after=%v err=%v", after != nil, err)
	}
	m := res.(map[string]any)
	if m["sync_rules"] != false || m["sync_security"] != true || m["sync_started"] != true {
		t.Fatalf("sync_settings 返回 = %v", m)
	}
	if host.gotRules == nil || *host.gotRules != false || host.gotSecurity != nil || !host.gotNow {
		t.Fatalf("sync_settings 参数未正确透传: rules=%v sec=%v now=%v", host.gotRules, host.gotSecurity, host.gotNow)
	}

	before := host.syncCalls
	for _, bad := range []string{`{}`, `[]`, `"sync_now"`, `{"sync_rules":"yes"}`} {
		if _, _, err := ExecuteCloudCommand(ctx, "sync_settings", json.RawMessage(bad)); err == nil {
			t.Errorf("非法 sync_settings 载荷 %s 必须报错", bad)
		}
	}
	if host.syncCalls != before {
		t.Fatal("非法 sync_settings 载荷不得调用底层同步方法")
	}

	host.syncErr = errors.New("sync_settings: role unsupported")
	if _, _, err := ExecuteCloudCommand(ctx, "sync_settings", json.RawMessage(`{"sync_security":true}`)); err == nil || !strings.Contains(err.Error(), "role unsupported") {
		t.Fatalf("角色拒绝错误必须如实回传: %v", err)
	}

	useExtendedCloudHost(t, &fakeCloudCommandHost{})
	if _, _, err := ExecuteCloudCommand(ctx, "sync_settings", json.RawMessage(`{"sync_now":true}`)); err == nil {
		t.Fatal("宿主不支持同步开关可选接口时必须报错")
	}
}

func TestExecuteCloudCommand_forgetClusterPins(t *testing.T) {
	setupIsolatedDB(t)
	host := &extendedCloudHost{fakeCloudCommandHost: &fakeCloudCommandHost{}, pinCleared: 3}
	useExtendedCloudHost(t, host)
	ctx := context.Background()

	for _, scope := range []string{"self", "all_nodes"} {
		res, after, err := ExecuteCloudCommand(ctx, "forget_cluster_pins", json.RawMessage(`{"scope":"`+scope+`"}`))
		if err != nil || after != nil {
			t.Fatalf("forget_cluster_pins %s: after=%v err=%v", scope, after != nil, err)
		}
		m := res.(map[string]any)
		if m["scope"] != scope || m["cleared"] != 3 {
			t.Fatalf("forget_cluster_pins %s 返回 = %v", scope, m)
		}
	}
	if len(host.pinScopes) != 2 || host.pinScopes[0] != "self" || host.pinScopes[1] != "all_nodes" {
		t.Fatalf("self/all_nodes 应分别调用对应分支，实际 %v", host.pinScopes)
	}

	before := len(host.pinScopes)
	for _, bad := range []string{`{"scope":"all"}`, `{"scope":"MASTER"}`, `{}`, `{"scope":""}`, `[1]`} {
		if _, _, err := ExecuteCloudCommand(ctx, "forget_cluster_pins", json.RawMessage(bad)); err == nil {
			t.Errorf("非法 scope 载荷 %s 必须报错", bad)
		}
	}
	if len(host.pinScopes) != before {
		t.Fatalf("非法 scope 不得调用清除函数: %v", host.pinScopes)
	}

	host.pinErr = errors.New("pin store locked")
	if _, _, err := ExecuteCloudCommand(ctx, "forget_cluster_pins", json.RawMessage(`{"scope":"self"}`)); err == nil || !strings.Contains(err.Error(), "pin store locked") {
		t.Fatalf("清除失败错误必须回传: %v", err)
	}

	useExtendedCloudHost(t, &fakeCloudCommandHost{})
	if _, _, err := ExecuteCloudCommand(ctx, "forget_cluster_pins", json.RawMessage(`{"scope":"self"}`)); err == nil {
		t.Fatal("宿主不支持指纹清除可选接口时必须报错")
	}
}
