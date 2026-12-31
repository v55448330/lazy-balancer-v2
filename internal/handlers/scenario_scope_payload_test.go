package handlers

import (
	"encoding/json"
	"testing"
)

// CC 路径规则/等待室 hosts 字段与 CRS 排除 scope=host 的写侧校验契约：
// 合法 hosts 保留在策略行 JSON 内（不静默洗掉），畸形主机名拒绝；scope=host 互斥字段闭合。

func TestCCPayloadNormalization_PreservesHosts(t *testing.T) {
	rawPath := `[{"id":"pathratelimit-1","path_prefixes":["/api/"],"methods":["GET"],"window_sec":60,"max_requests":30,"status_codes":[],"action":"reject","hosts":["a.example.com","b.example.com"]}]`
	if err := validateAndNormalizeCCPathRules(&rawPath); err != nil {
		t.Fatalf("valid cc_path_rules with hosts must pass validation, got: %v", err)
	}
	var parsed []map[string]any
	if err := json.Unmarshal([]byte(rawPath), &parsed); err != nil {
		t.Fatal(err)
	}
	hosts, _ := parsed[0]["hosts"].([]any)
	if len(hosts) != 2 || hosts[0] != "a.example.com" {
		t.Fatalf("cc_path_rules hosts must be preserved after normalization, got %v (raw=%s)", parsed[0]["hosts"], rawPath)
	}

	// 非法主机形态（空白、引号、反斜杠、宏序列）一律拒绝
	for _, bad := range []string{"has space.com", `bad"host.com`, `bad\host`, "%{REQUEST_HEADERS:Host}", ""} {
		b, _ := json.Marshal([]string{bad})
		r := `[{"id":"pathratelimit-1","path_prefixes":["/api/"],"window_sec":60,"max_requests":30,"action":"reject","hosts":` + string(b) + `}]`
		if err := validateAndNormalizeCCPathRules(&r); err == nil {
			t.Fatalf("malformed host %q in cc_path_rules must be rejected", bad)
		}
	}

	rawQueue := `{"max_active":100,"capacity":500,"ttl_minutes":5,"hosts":["q1.example.com","q2.example.com"]}`
	if err := validateAndNormalizeQueueConfig(&rawQueue); err != nil {
		t.Fatalf("valid queue_config with hosts must pass validation, got: %v", err)
	}
	var qmap map[string]any
	if err := json.Unmarshal([]byte(rawQueue), &qmap); err != nil {
		t.Fatal(err)
	}
	qhosts, _ := qmap["hosts"].([]any)
	if len(qhosts) != 2 || qhosts[1] != "q2.example.com" {
		t.Fatalf("queue_config hosts must be preserved after normalization, got %v (raw=%s)", qmap["hosts"], rawQueue)
	}
	badQ := `{"max_active":100,"capacity":500,"ttl_minutes":5,"hosts":["bad host"]}`
	if err := validateAndNormalizeQueueConfig(&badQ); err == nil {
		t.Fatalf("queue_config with malformed host must be rejected")
	}
}

func TestCRSExclusionsValidation_AcceptsHostScope(t *testing.T) {
	// 合法 scope=host：hosts 为逗号分隔或数组形态均接受
	for _, raw := range []string{
		`[{"target":"920273","scope":"host","hosts":"a.example.com, b.example.com"}]`,
		`[{"target":"920273","scope":"host","hosts":["a.example.com","*.partner.example.com"]}]`,
	} {
		v := raw
		if err := validateCRSExcludedRulesPayload(&v, false); err != nil {
			t.Fatalf("valid scope=host exclusion must pass, got: %v (raw=%s)", err, raw)
		}
	}

	// 拒绝：缺 hosts、携带 ips/listRefs/path 等互补字段、host 含引号注入字符
	for _, bad := range []string{
		`[{"target":"920273","scope":"host"}]`,
		`[{"target":"920273","scope":"host","hosts":""}]`,
		`[{"target":"920273","scope":"host","hosts":"a.example.com","ips":"1.2.3.4"}]`,
		`[{"target":"920273","scope":"host","hosts":"a.example.com","path":"/x"}]`,
		`[{"target":"920273","scope":"host","hosts":"bad\"host"}]`,
		`[{"target":"920273","scope":"all","hosts":"a.example.com"}]`,
		`[{"target":"920273","scope":"ip","ips":"1.2.3.4","hosts":"a.example.com"}]`,
	} {
		v := bad
		if err := validateCRSExcludedRulesPayload(&v, false); err == nil {
			t.Fatalf("invalid CRS exclusion entry must be rejected: %s", bad)
		}
	}
}
