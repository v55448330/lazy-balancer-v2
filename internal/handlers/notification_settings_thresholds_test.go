package handlers

// 通知设置三档拦截阈值（attack_info_at 新增）REST 契约：GET 返回三档生效值
// （与 attack_warn_at/attack_critical_at 同层 int）；PUT 接受可选 attack_info_at，
// 以生效值合并后校验 1 <= info < warn < critical，违规 400
// notify.attackThresholdsInvalid（拒绝而非静默抬升）。

import (
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/notify"
)

func TestNotificationSettings_attackInfoAtThreeTiers(t *testing.T) {
	h := newBackupTestHandlers(t)
	r := newNotificationTestRouter(h, 1, "admin")

	// GET 缺省返回三档生效默认（10/50/200）
	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/settings", "")
	if status != http.StatusOK {
		t.Fatalf("GET status=%d", status)
	}
	data := out["data"].(map[string]any)
	if data["attack_info_at"].(float64) != 10 || data["attack_warn_at"].(float64) != 50 || data["attack_critical_at"].(float64) != 200 {
		t.Fatalf("缺省三档=%v, want 10/50/200", data)
	}

	// PUT 单独设 info：与生效值合并校验后落库（warn/critical 沿用现值）
	status, out = doNotifyRequest(t, r, http.MethodPut, "/notification/settings", `{"attack_info_at":5}`)
	if status != http.StatusOK {
		t.Fatalf("PUT info=5 status=%d body=%v", status, out)
	}
	_, out = doNotifyRequest(t, r, http.MethodGet, "/notification/settings", "")
	data = out["data"].(map[string]any)
	if data["attack_info_at"].(float64) != 5 || data["attack_warn_at"].(float64) != 50 || data["attack_critical_at"].(float64) != 200 {
		t.Fatalf("info=5 落库后三档=%v, want 5/50/200", data)
	}

	// 非法组合 fail-loud（400，不落库）：
	// info ≥ warn（info=50 与现值 warn=50 相等）
	status, out = doNotifyRequest(t, r, http.MethodPut, "/notification/settings", `{"attack_info_at":50}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.attackThresholdsInvalid" {
		t.Fatalf("info=50 status=%d body=%v, want 400 notify.attackThresholdsInvalid", status, out)
	}
	// info 低于下限 1
	status, out = doNotifyRequest(t, r, http.MethodPut, "/notification/settings", `{"attack_info_at":0}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.attackThresholdsInvalid" {
		t.Fatalf("info=0 status=%d body=%v, want 400 notify.attackThresholdsInvalid", status, out)
	}
	// warn 不高于现值 info（info=5，warn=3）
	status, out = doNotifyRequest(t, r, http.MethodPut, "/notification/settings", `{"attack_warn_at":3}`)
	if status != http.StatusBadRequest || out["message_key"] != "notify.attackThresholdsInvalid" {
		t.Fatalf("warn=3(<info=5) status=%d body=%v, want 400 notify.attackThresholdsInvalid", status, out)
	}
	_, out = doNotifyRequest(t, r, http.MethodGet, "/notification/settings", "")
	data = out["data"].(map[string]any)
	if data["attack_info_at"].(float64) != 5 {
		t.Fatalf("非法请求不得改库：info=%v, want 5", data["attack_info_at"])
	}

	// 合法三档一次保存
	status, out = doNotifyRequest(t, r, http.MethodPut, "/notification/settings", `{"attack_info_at":5,"attack_warn_at":10,"attack_critical_at":20}`)
	if status != http.StatusOK {
		t.Fatalf("PUT 三档 status=%d body=%v", status, out)
	}
	_, out = doNotifyRequest(t, r, http.MethodGet, "/notification/settings", "")
	data = out["data"].(map[string]any)
	if data["attack_info_at"].(float64) != 5 || data["attack_warn_at"].(float64) != 10 || data["attack_critical_at"].(float64) != 20 {
		t.Fatalf("三档保存后=%v, want 5/10/20", data)
	}
}

// 存量两档阈值（warn 等于 info 起点，旧写侧合法）不得拦住其它设置的保存：
// 仅当请求携带阈值键时才校验阈值。
func TestNotificationSettings_legacyTwoTierThresholdsDoNotBlockOtherSaves(t *testing.T) {
	h := newBackupTestHandlers(t)
	if err := notify.SetSettings(map[string]string{
		notify.KeyAttackWarnAt: "10", notify.KeyAttackCriticalAt: "20",
	}); err != nil {
		t.Fatal(err)
	}
	r := newNotificationTestRouter(h, 1, "admin")

	status, out := doNotifyRequest(t, r, http.MethodGet, "/notification/settings", "")
	if status != http.StatusOK {
		t.Fatalf("GET status=%d", status)
	}
	data := out["data"].(map[string]any)
	if data["attack_info_at"].(float64) != 10 || data["attack_warn_at"].(float64) != 10 || data["attack_critical_at"].(float64) != 20 {
		t.Fatalf("存量两档阈值回读=%v, want 10/10/20", data)
	}

	// 不带阈值键的保存：不得被存量阈值的口径拦下
	status, out = doNotifyRequest(t, r, http.MethodPut, "/notification/settings", `{"mcp_enabled":true}`)
	if status != http.StatusOK {
		t.Fatalf("纯开关保存 status=%d body=%v, want 200（存量阈值不得拦住其它设置）", status, out)
	}

	// 只补 info 档：与存量 warn/critical 合并后合法即落库
	status, out = doNotifyRequest(t, r, http.MethodPut, "/notification/settings", `{"attack_info_at":5}`)
	if status != http.StatusOK {
		t.Fatalf("PUT info=5 status=%d body=%v, want 200", status, out)
	}
	_, out = doNotifyRequest(t, r, http.MethodGet, "/notification/settings", "")
	data = out["data"].(map[string]any)
	if data["attack_info_at"].(float64) != 5 || data["attack_warn_at"].(float64) != 10 || data["attack_critical_at"].(float64) != 20 {
		t.Fatalf("补 info 后三档=%v, want 5/10/20", data)
	}
}

// 阈值保存落盘=校验通过的生效三元组整组：库内脏值被读侧整体回落时，只写
// 请求里出现的键会让残留旧值把本次保存吞掉（回 200 却回读不到保存值）。
func TestNotificationSettings_thresholdSavePersistsWholeEffectiveTriple(t *testing.T) {
	h := newBackupTestHandlers(t)
	if err := notify.SetSettings(map[string]string{
		notify.KeyAttackInfoAt: "abc", notify.KeyAttackWarnAt: "10", notify.KeyAttackCriticalAt: "50",
	}); err != nil {
		t.Fatal(err)
	}
	r := newNotificationTestRouter(h, 1, "admin")

	// 读侧对脏组合整体回落默认
	_, out := doNotifyRequest(t, r, http.MethodGet, "/notification/settings", "")
	data := out["data"].(map[string]any)
	if data["attack_info_at"].(float64) != 10 || data["attack_warn_at"].(float64) != 50 || data["attack_critical_at"].(float64) != 200 {
		t.Fatalf("脏阈值回读=%v, want 回落默认 10/50/200", data)
	}

	// 只提交 critical：合并后的生效三元组整组落盘，回读与保存值一致
	status, out := doNotifyRequest(t, r, http.MethodPut, "/notification/settings", `{"attack_critical_at":300}`)
	if status != http.StatusOK {
		t.Fatalf("PUT critical=300 status=%d body=%v, want 200", status, out)
	}
	_, out = doNotifyRequest(t, r, http.MethodGet, "/notification/settings", "")
	data = out["data"].(map[string]any)
	if data["attack_info_at"].(float64) != 10 || data["attack_warn_at"].(float64) != 50 || data["attack_critical_at"].(float64) != 300 {
		t.Fatalf("保存后三档=%v, want 10/50/300（保存值不得被残留旧值吞掉）", data)
	}
}
