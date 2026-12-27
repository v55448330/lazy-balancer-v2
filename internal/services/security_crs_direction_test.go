package services

// 场景防护批次 A：「仅响应方向全集」渲染语义。规则组选择为空时 crs_direction
// 决定加载方向：both 维持现状（响应检查开=全部、关=请求全集）；request 恒只
// 加载请求方向；response 恒只加载响应方向规则组 + 基础组（901/959），不加载
// 请求方向业务组。选择非空时 crs_direction 不参与。
// 引擎编译门禁（与 security_enginegate_test.go 同形态）：夹具树真实 Include
// 送 coraza 编译，字符串形状断言只做方向判定补充。

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/models"
)

// seedCRSDirectionFixtureTree 搭一棵含请求/响应两侧业务组与基础设施组的 CRS
// 夹具树，并把 crsDirectivesDir 指过去；返回树根（供 Include 重写）。
func seedCRSDirectionFixtureTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	rules := filepath.Join(root, "rules")
	if err := os.MkdirAll(rules, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"crs-setup.conf":                                 "# fixture\n",
		"rules/REQUEST-901-INITIALIZATION.conf":          "SecAction \"id:901001,phase:1,pass,nolog\"\n",
		"rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf": "SecRule ARGS \"@rx (?i)union.*select\" \"id:942100,phase:2,deny,status:403,log\"\n",
		"rules/REQUEST-949-BLOCKING-EVALUATION.conf":     "SecAction \"id:949110,phase:2,pass,log\"\n",
		"rules/RESPONSE-950-DATA-LEAKAGES.conf":          "SecRule RESPONSE_STATUS \"@rx ^5\" \"id:950100,phase:4,deny,status:403,log\"\n",
		"rules/RESPONSE-959-BLOCKING-EVALUATION.conf":    "SecAction \"id:959100,phase:4,pass,log\"\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := crsDirectivesDir
	crsDirectivesDir = root
	oldIdx := CRSRuleIndexDir
	CRSRuleIndexDir = rules
	t.Cleanup(func() {
		crsDirectivesDir = old
		CRSRuleIndexDir = oldIdx
	})
	return root
}

// compileCRSDirectionDirectives 把渲染产物的 Include 重写到夹具树后送 coraza
// 编译（SecAuditLog 两行过滤，与 TestEngineGate_crsFixtureTreeCompiles 同口径）。
func compileCRSDirectionDirectives(t *testing.T, root, directives string) {
	t.Helper()
	rewritten := strings.ReplaceAll(directives, "/app/waf/crs", root)
	var kept []string
	for _, line := range strings.Split(rewritten, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "SecAuditLog ") || strings.HasPrefix(trimmed, "SecAuditLogType ") {
			continue
		}
		kept = append(kept, line)
	}
	if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(strings.Join(kept, "\n"))); err != nil {
		t.Fatalf("coraza 引擎拒绝方向渲染产物:\n%v\n--- directives ---\n%s", err, strings.Join(kept, "\n"))
	}
}

func TestCRSDirection_emptySelectionRendering(t *testing.T) {
	root := seedCRSDirectionFixtureTree(t)
	base := func(direction string, wafResponse bool) *models.SecurityPolicy {
		return &models.SecurityPolicy{
			AnomalyThreshold: 5, Mode: "blocking",
			CRSDirection: direction, WAFCheckResponse: wafResponse,
			CRSRuleGroups: []byte(`[]`),
		}
	}
	t.Run("both_keeps_current_glob_semantics", func(t *testing.T) {
		off := mustDirectives(BuildCorazaDirectives(base("both", false), nil, "", false, 0, "lb_dir"))
		if !strings.Contains(off, "Include /app/waf/crs/rules/REQUEST-*.conf") || strings.Contains(off, "RESPONSE-") {
			t.Fatalf("both+响应检查关应为请求全集，got:\n%s", off)
		}
		on := mustDirectives(BuildCorazaDirectives(base("both", true), nil, "", false, 0, "lb_dir"))
		if !strings.Contains(on, "Include /app/waf/crs/rules/*.conf") {
			t.Fatalf("both+响应检查开应为全部规则文件，got:\n%s", on)
		}
	})
	t.Run("request_loads_request_side_only", func(t *testing.T) {
		d := mustDirectives(BuildCorazaDirectives(base("request", true), nil, "", false, 0, "lb_dir"))
		if !strings.Contains(d, "Include /app/waf/crs/rules/REQUEST-*.conf") {
			t.Fatalf("request 方向必须加载请求全集，got:\n%s", d)
		}
		if strings.Contains(d, "RESPONSE-") || strings.Contains(d, "Include /app/waf/crs/rules/*.conf") {
			t.Fatalf("request 方向不得加载响应方向（响应检查开也不加载），got:\n%s", d)
		}
		compileCRSDirectionDirectives(t, root, d)
	})
	t.Run("response_loads_response_side_plus_infra", func(t *testing.T) {
		d := mustDirectives(BuildCorazaDirectives(base("response", false), nil, "", false, 0, "lb_dir"))
		if !strings.Contains(d, "Include /app/waf/crs/rules/RESPONSE-*.conf") {
			t.Fatalf("response 方向必须加载响应全集，got:\n%s", d)
		}
		if !strings.Contains(d, "REQUEST-901-INITIALIZATION.conf") {
			t.Fatalf("response 方向必须强制包含 901 基础组，got:\n%s", d)
		}
		// 959 由 RESPONSE-*.conf glob 携带（渲染产物只含 glob 行，文件在引擎
		// 编译期装载——compileCRSDirectionDirectives 即证明），不做字符串断言。
		// 请求方向业务组与 949 评估组一律不加载。
		for _, banned := range []string{"REQUEST-*.conf", "REQUEST-942", "REQUEST-949"} {
			if strings.Contains(d, banned) {
				t.Fatalf("response 方向不得包含请求方向规则组 %q，got:\n%s", banned, d)
			}
		}
		compileCRSDirectionDirectives(t, root, d)
	})
}

func TestCRSDirection_nonEmptySelectionIgnoresDirection(t *testing.T) {
	root := seedCRSDirectionFixtureTree(t)
	p := &models.SecurityPolicy{
		AnomalyThreshold: 5, Mode: "blocking",
		CRSDirection: "response", WAFCheckResponse: false,
		CRSRuleGroups: []byte(`["42"]`),
	}
	d := mustDirectives(BuildCorazaDirectives(p, nil, "", false, 0, "lb_dir"))
	// 选组发射形态是组号 glob（REQUEST-942-*.conf，见 emitCRSRuleGroupSelection）。
	if !strings.Contains(d, "Include /app/waf/crs/rules/REQUEST-942-*.conf") {
		t.Fatalf("选择非空时 crs_direction 不参与：必须照常包含所选请求组，got:\n%s", d)
	}
	if !strings.Contains(d, "REQUEST-949-BLOCKING-EVALUATION.conf") {
		t.Fatalf("选择非空时 949 强制包含语义不变，got:\n%s", d)
	}
	compileCRSDirectionDirectives(t, root, d)
}

// 仅响应方向 + 阻断状态码抬升：949 评估组不在该方向的 Include 集合内，
// 面向 949110 的 SecRuleUpdateActionById 会指向未加载的规则、被引擎拒绝。
// 抬码指令的存在性门必须与方向的 Include 语义同源（磁盘文件存在不算）。
func TestCRSDirection_responseOnlyWithBlockStatusMustNotBumpRequestEvaluator(t *testing.T) {
	root := seedCRSDirectionFixtureTree(t)
	p := &models.SecurityPolicy{
		AnomalyThreshold: 5, Mode: "blocking",
		CRSDirection: "response", WAFCheckResponse: false,
		CRSRuleGroups: []byte(`[]`),
	}
	// 合成阻断码 481（与 security_block_status_test 同口径）：只在 >0 时抬码。
	d := mustDirectives(BuildCorazaDirectives(p, nil, "", false, 481, "lb_dir"))
	if strings.Contains(d, "SecRuleUpdateActionById 949110") {
		t.Fatalf("仅响应方向不得发射面向请求评估规则 949110 的抬码指令，got:\n%s", d)
	}
	// 响应侧评估规则 959100 必须被抬到阻断状态码（否则响应方向命中只记不拦）。
	if !strings.Contains(d, "SecRuleUpdateActionById 959100 \"deny,status:481\"") {
		t.Fatalf("仅响应方向必须抬升响应评估规则 959100 的阻断状态码，got:\n%s", d)
	}
	compileCRSDirectionDirectives(t, root, d)
}

// 仅请求方向的对称面：不加载 959，不得发射面向 959100 的抬码指令
// （同一编译错误），且 949110 照常抬码。
func TestCRSDirection_requestOnlyWithBlockStatusBumpsRequestEvaluatorOnly(t *testing.T) {
	root := seedCRSDirectionFixtureTree(t)
	p := &models.SecurityPolicy{
		AnomalyThreshold: 5, Mode: "blocking",
		CRSDirection: models.CRSDirectionRequest, WAFCheckResponse: true,
		CRSRuleGroups: []byte(`[]`),
	}
	d := mustDirectives(BuildCorazaDirectives(p, nil, "", false, 481, "lb_dir"))
	if !strings.Contains(d, "SecRuleUpdateActionById 949110 \"deny,status:481\"") {
		t.Fatalf("仅请求方向必须抬升请求评估规则 949110，got:\n%s", d)
	}
	if strings.Contains(d, "SecRuleUpdateActionById 959100") {
		t.Fatalf("仅请求方向不加载 959，不得发射面向 959100 的抬码指令，got:\n%s", d)
	}
	compileCRSDirectionDirectives(t, root, d)
}
