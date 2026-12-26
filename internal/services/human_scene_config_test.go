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
