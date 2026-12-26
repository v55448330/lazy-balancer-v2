package services

// 场景防护批次 A：阶段 2 策略的 cc_path_rules / queue_config 随 CC 检测配置
// 一起发射进 lb_human handler 配置（形状由引擎模块校验，面板侧原样透传）。

import (
	"bytes"
	"encoding/json"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestBuildHumanHandler_emitsSceneCCFields(t *testing.T) {
	setupIsolatedDB(t)
	resetHumanSecretCacheForTest(t)

	pathRules := `[{"id":"login","path_prefixes":["/api/login"],"methods":["GET"],"window_sec":60,"max_requests":100,"status_codes":[401],"action":"challenge"}]`
	queueConfig := `{"max_active":50,"capacity":200,"ttl_minutes":10}`
	policy := &models.SecurityPolicy{
		HumanVerifyMode: "force", CCDetectEnabled: true,
		CCPathRules: json.RawMessage(pathRules),
		QueueConfig: json.RawMessage(queueConfig),
	}
	cfg := buildHumanHandler("lb_scene", []*models.SecurityPolicy{policy}, "<html>")
	if cfg == nil {
		t.Fatal("force 策略必须发射 lb_human 配置")
	}
	for name, want := range map[string]string{"cc_path_rules": pathRules, "queue_config": queueConfig} {
		raw, err := json.Marshal(cfg[name])
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		var gotBuf, wantBuf bytes.Buffer
		if json.Compact(&gotBuf, raw) != nil || json.Compact(&wantBuf, []byte(want)) != nil {
			t.Fatalf("compact %s failed", name)
		}
		if gotBuf.String() != wantBuf.String() {
			t.Fatalf("%s 原样发射漂移: got=%s want=%s", name, gotBuf.String(), wantBuf.String())
		}
	}
}

// 路径规则与等待室是各自独立的场景：策略关闭 CC 检测时也必须发射——引擎对二者的
// 判定不依赖 cc_enabled，面板若只在「启用 CC 检测的策略」里取它们，只开了登录防爆破
// 或等待室、没开 CC 流量防护的站点会静默失效（隔离实例实测：下发为空、第 4 次请求不拒绝）。
func TestBuildHumanHandler_sceneFieldsSurviveWithoutCCDetect(t *testing.T) {
	setupIsolatedDB(t)
	resetHumanSecretCacheForTest(t)

	pathRules := `[{"id":"login","path_prefixes":["/login"],"methods":["POST"],"window_sec":60,"max_requests":3,"status_codes":[],"action":"reject"}]`
	queueConfig := `{"max_active":2,"capacity":10,"ttl_minutes":1}`
	policies := []*models.SecurityPolicy{{
		HumanVerifyMode: "auto", CCDetectEnabled: false,
		CCPathRules: json.RawMessage(pathRules), QueueConfig: json.RawMessage(queueConfig),
	}}
	cfg := buildHumanHandler("lb_scene", policies, "<html>")
	if cfg == nil {
		t.Fatal("auto 策略必须发射 lb_human 配置")
	}
	for name, want := range map[string]string{"cc_path_rules": pathRules, "queue_config": queueConfig} {
		raw, err := json.Marshal(cfg[name])
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		if string(raw) != want {
			t.Fatalf("%s：关闭 CC 检测时场景配置被丢弃或漂移: got=%s want=%s", name, raw, want)
		}
	}
	if enabled, ok := cfg["cc_enabled"].(bool); !ok || enabled {
		t.Fatalf("关闭 CC 检测的策略不得被发射为启用 CC 检测: cc_enabled=%v", cfg["cc_enabled"])
	}
}

// 多条策略：路径规则与等待室各取绑定序上第一条带非空配置的策略，与阈值来源
// （首条启用 CC 检测的策略）互不绑定；空数组 / 空对象不算「带配置」。
func TestBuildHumanHandler_sceneFieldsPickFirstNonEmptyCarrier(t *testing.T) {
	setupIsolatedDB(t)
	resetHumanSecretCacheForTest(t)

	pathRules := `[{"id":"login","path_prefixes":["/login"],"methods":["POST"],"window_sec":600,"max_requests":10,"status_codes":[401],"action":"reject"}]`
	queueConfig := `{"max_active":5,"capacity":50,"ttl_minutes":5}`
	policies := []*models.SecurityPolicy{
		{HumanVerifyMode: "auto", CCDetectEnabled: true, CCPathRules: json.RawMessage("[]"), QueueConfig: json.RawMessage("{}")},
		{HumanVerifyMode: "auto", CCDetectEnabled: false, CCPathRules: json.RawMessage(pathRules)},
		{HumanVerifyMode: "auto", CCDetectEnabled: false, QueueConfig: json.RawMessage(queueConfig)},
	}
	cfg := buildHumanHandler("lb_scene", policies, "<html>")
	if cfg == nil {
		t.Fatal("必须发射 lb_human 配置")
	}
	for name, want := range map[string]string{"cc_path_rules": pathRules, "queue_config": queueConfig} {
		raw, err := json.Marshal(cfg[name])
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		if string(raw) != want {
			t.Fatalf("%s 未取到第一条带非空配置的策略: got=%s want=%s", name, raw, want)
		}
	}
	if enabled, ok := cfg["cc_enabled"].(bool); !ok || !enabled {
		t.Fatalf("阈值来源策略启用了 CC 检测，cc_enabled 必须为 true: %v", cfg["cc_enabled"])
	}
}

func TestBuildHumanHandler_sceneDefaultsWhenPolicyEmpty(t *testing.T) {
	setupIsolatedDB(t)
	resetHumanSecretCacheForTest(t)

	policy := &models.SecurityPolicy{HumanVerifyMode: "auto", CCDetectEnabled: true}
	cfg := buildHumanHandler("lb_scene", []*models.SecurityPolicy{policy}, "<html>")
	if cfg == nil {
		t.Fatal("auto 策略必须发射 lb_human 配置")
	}
	if raw, _ := json.Marshal(cfg["cc_path_rules"]); string(raw) != "[]" {
		t.Fatalf("cc_path_rules 缺省=%s, want []", raw)
	}
	if raw, _ := json.Marshal(cfg["queue_config"]); string(raw) != "{}" {
		t.Fatalf("queue_config 缺省=%s, want {}", raw)
	}
}
