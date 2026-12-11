package services

// 自定义规则的「请求方法」与「来源 IP」条件：验证终点=引擎行为（coraza NewWAF 编译 +
// 真实事务匹配），字符串形状断言只做补充。方法=固定选项多选（属于/不属于）；来源 IP =
// 引用 IP 名单 ∪ 直接填写（属于/不属于）。

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

type sampleRequest struct {
	Method   string
	URI      string
	ClientIP string
	Headers  map[string]string
	Body     string
}

// emitSingleRule 把单条规则发射成 SecRule 文本（空串=规则被发射侧跳过）。
func emitSingleRule(cr models.CustomRule) string { return emitCustomRuleText(cr) }

// runRuleAgainstRequest 把单条规则发射后交给真实引擎，对样例请求求值：返回
// （是否被中断, 是否有规则命中记录）。block 命中=中断；pass/log 命中=命中记录。
func runRuleAgainstRequest(t *testing.T, cr models.CustomRule, req sampleRequest) (interrupted, matched bool) {
	t.Helper()
	emitted := emitSingleRule(cr)
	if emitted == "" {
		t.Fatalf("规则未被发射: %+v", cr.Conditions)
	}
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives("SecRuleEngine On\n" + emitted))
	if err != nil {
		t.Fatalf("coraza 引擎拒绝发射指令: %v\n%s", err, emitted)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection(req.ClientIP, 40000, "127.0.0.1", 80)
	tx.ProcessURI(req.URI, req.Method, "HTTP/1.1")
	for k, v := range req.Headers {
		tx.AddRequestHeader(k, v)
	}
	it := tx.ProcessRequestHeaders()
	if it == nil && req.Body != "" {
		if _, _, err := tx.WriteRequestBody([]byte(req.Body)); err != nil {
			t.Fatal(err)
		}
		it, err = tx.ProcessRequestBody()
		if err != nil {
			t.Fatal(err)
		}
	}
	return it != nil, len(tx.MatchedRules()) > 0
}

// withIPListDataDir 名单投影目录沿用 TestMain 的白名单目录（算子构建期校验路径前缀，
// 换目录会让引擎拒绝加载）；投影 scope 带规则 id 与条件下标，用例间互不覆盖。
func withIPListDataDir(t *testing.T) { t.Helper() }

func withCustomRuleIPListLoader(t *testing.T, entries map[int64][]string, loadErr error) {
	t.Helper()
	old := loadCustomRuleIPListEntries
	loadCustomRuleIPListEntries = func(_ caddyConfigStore, ids []int64) (map[int64][]string, error) {
		return entries, loadErr
	}
	t.Cleanup(func() { loadCustomRuleIPListEntries = old })
}

func customRuleFor(id int, logic string, conds ...models.CustomRuleCondition) models.CustomRule {
	return models.CustomRule{ID: id, Name: "测试规则", Enabled: true, Action: "block", Score: 5, ConditionLogic: logic, Conditions: conds}
}

// ---------- 校验形状 ----------

func TestValidateConditions_methodAndClientIpShapes(t *testing.T) {
	ok := func(name string, conds ...models.CustomRuleCondition) {
		t.Helper()
		if err := validateConditions(conds, 0); err != nil {
			t.Errorf("%s 应合法: %v", name, err)
		}
	}
	bad := func(name string, conds ...models.CustomRuleCondition) {
		t.Helper()
		if err := validateConditions(conds, 0); err == nil {
			t.Errorf("%s 应被拒绝", name)
		}
	}
	ok("方法 属于", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET,POST"})
	ok("方法 不属于", models.CustomRuleCondition{Target: "method", Operator: "not_in", Pattern: "DELETE"})
	ok("来源 IP 直接填写", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "203.0.113.5,198.51.100.0/24"})
	ok("来源 IP 仅引用名单", models.CustomRuleCondition{Target: "client_ip", Operator: "not_in", IPListIDs: []int64{7, 9}})
	ok("来源 IP 名单与直接填写并存", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "2001:db8::1", IPListIDs: []int64{3}})

	bad("方法用了文本运算符", models.CustomRuleCondition{Target: "method", Operator: "contains", Pattern: "GET"})
	bad("方法值不在固定选项内", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "TRACE"})
	bad("方法值为空", models.CustomRuleCondition{Target: "method", Operator: "in"})
	bad("方法条件携带名单引用", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET", IPListIDs: []int64{1}})
	bad("方法条件携带 header_name", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET", HeaderName: "X-A"})
	bad("来源 IP 用了文本运算符", models.CustomRuleCondition{Target: "client_ip", Operator: "regex", Pattern: "1.2.3.4"})
	bad("来源 IP 直接填写含非法项", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "not-an-ip"})
	bad("来源 IP 既无名单也无直接填写", models.CustomRuleCondition{Target: "client_ip", Operator: "in"})
	bad("来源 IP 名单 id 非正数", models.CustomRuleCondition{Target: "client_ip", Operator: "in", IPListIDs: []int64{0}})
	bad("文本目标用了属于运算符", models.CustomRuleCondition{Target: "uri", Operator: "in", Pattern: "/a"})
	bad("文本目标携带名单引用", models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/a", IPListIDs: []int64{1}})
}

// ---------- 引擎行为：请求方法 ----------

func TestCustomRuleMethodCondition_engineBehavior(t *testing.T) {
	type tc struct {
		method string
		want   bool
	}
	rule := customRuleFor(201, "and", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "GET,POST"})
	for _, c := range []tc{{"GET", true}, {"POST", true}, {"PUT", false}, {"DELETE", false}, {"HEAD", false}} {
		got, matched := runRuleAgainstRequest(t, rule, sampleRequest{Method: c.method, URI: "/x", ClientIP: "10.0.0.1"})
		if got != c.want || matched != c.want {
			t.Fatalf("方法属于 GET,POST：%s 拦截=%v 命中=%v want %v", c.method, got, matched, c.want)
		}
	}
	rule = customRuleFor(201, "and", models.CustomRuleCondition{Target: "method", Operator: "not_in", Pattern: "GET,HEAD"})
	for _, c := range []tc{{"GET", false}, {"HEAD", false}, {"POST", true}} {
		got, _ := runRuleAgainstRequest(t, rule, sampleRequest{Method: c.method, URI: "/x", ClientIP: "10.0.0.1"})
		if got != c.want {
			t.Fatalf("方法不属于 GET,HEAD：%s 拦截=%v want %v", c.method, got, c.want)
		}
	}
}

// ---------- 引擎行为：来源 IP ----------

func TestCustomRuleClientIpCondition_engineBehavior(t *testing.T) {
	withIPListDataDir(t)
	type tc struct {
		ip, label string
		want      bool
	}
	// 直接填写：单 IP、网段、IPv6
	rule := customRuleFor(202, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "203.0.113.5,198.51.100.0/24,2001:db8::1"})
	for _, c := range []tc{
		{"203.0.113.5", "单 IP 命中", true},
		{"198.51.100.200", "网段内命中", true},
		{"2001:db8::1", "IPv6 命中", true},
		{"203.0.113.6", "相邻 IP 不命中", false},
		{"10.0.0.1", "无关 IP 不命中", false},
	} {
		got, matched := runRuleAgainstRequest(t, rule, sampleRequest{Method: "GET", URI: "/", ClientIP: c.ip})
		if got != c.want || matched != c.want {
			t.Fatalf("来源 IP 直接填写（%s）：%s 拦截=%v 命中=%v want %v", c.label, c.ip, got, matched, c.want)
		}
	}
	// 不属于=反向
	rule = customRuleFor(202, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "not_in", Pattern: "10.0.0.0/8"})
	for _, c := range []tc{{"10.1.2.3", "名单内不拦", false}, {"203.0.113.1", "名单外拦截", true}} {
		got, _ := runRuleAgainstRequest(t, rule, sampleRequest{Method: "GET", URI: "/", ClientIP: c.ip})
		if got != c.want {
			t.Fatalf("来源 IP 不属于 10/8（%s）：%s 拦截=%v want %v", c.label, c.ip, got, c.want)
		}
	}
	// 引用名单 ∪ 直接填写
	withCustomRuleIPListLoader(t, map[int64][]string{7: {"192.0.2.0/24"}}, nil)
	rule = customRuleFor(202, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "203.0.113.5", IPListIDs: []int64{7}})
	for _, c := range []tc{
		{"192.0.2.9", "名单命中", true},
		{"203.0.113.5", "直接填写命中", true},
		{"10.0.0.1", "都不命中", false},
	} {
		got, _ := runRuleAgainstRequest(t, rule, sampleRequest{Method: "GET", URI: "/", ClientIP: c.ip})
		if got != c.want {
			t.Fatalf("来源 IP 名单∪直接填写（%s）：%s 拦截=%v want %v", c.label, c.ip, got, c.want)
		}
	}
	// 仅引用名单（无直接填写）
	rule = customRuleFor(202, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "in", IPListIDs: []int64{7}})
	for _, c := range []tc{{"192.0.2.9", "名单命中", true}, {"10.0.0.1", "名单外", false}} {
		got, _ := runRuleAgainstRequest(t, rule, sampleRequest{Method: "GET", URI: "/", ClientIP: c.ip})
		if got != c.want {
			t.Fatalf("来源 IP 仅名单（%s）：%s 拦截=%v want %v", c.label, c.ip, got, c.want)
		}
	}
}

// 引用的名单已不存在/装载失败：整条规则跳过发射并留痕，不按「只剩直接填写」发射
// （「属于名单→拦截」的规则少了一半名单仍是误放行）。
func TestCustomRuleClientIpCondition_danglingListRefSkipsRule(t *testing.T) {
	withIPListDataDir(t)
	cond := models.CustomRuleCondition{Target: "client_ip", Operator: "in", Pattern: "203.0.113.5", IPListIDs: []int64{7}}
	for name, c := range map[string]struct {
		entries map[int64][]string
		err     error
	}{"名单已删除": {}, "名单装载失败": {err: fmt.Errorf("db down")}} {
		withCustomRuleIPListLoader(t, c.entries, c.err)
		if got := emitSingleRule(customRuleFor(202, "and", cond)); got != "" {
			t.Fatalf("%s：引用缺失的规则仍被发射:\n%s", name, got)
		}
	}
	// 引用在位：恢复发射
	withCustomRuleIPListLoader(t, map[int64][]string{7: {"192.0.2.1"}}, nil)
	if got := emitSingleRule(customRuleFor(202, "and", cond)); !strings.Contains(got, "@ipListFast") {
		t.Fatalf("名单引用在位时应发射: %q", got)
	}
}

// ---------- 与既有条件组合：AND 链 / OR 分支 ----------

func TestCustomRuleMethodAndClientIp_combineWithTextConditions(t *testing.T) {
	withIPListDataDir(t)
	withCustomRuleIPListLoader(t, map[int64][]string{7: {"192.0.2.0/24"}}, nil)
	type tc struct {
		label           string
		method, uri, ip string
		want            bool
	}
	// AND：方法属于 POST 且 路径含 /admin 且 来源 IP 属于名单
	and := customRuleFor(203, "and",
		models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "POST"},
		models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/admin"},
		models.CustomRuleCondition{Target: "client_ip", Operator: "in", IPListIDs: []int64{7}},
	)
	for _, c := range []tc{
		{"全满足", "POST", "/admin/x", "192.0.2.5", true},
		{"方法不符", "GET", "/admin/x", "192.0.2.5", false},
		{"路径不符", "POST", "/public", "192.0.2.5", false},
		{"来源不符", "POST", "/admin/x", "10.0.0.1", false},
	} {
		got, _ := runRuleAgainstRequest(t, and, sampleRequest{Method: c.method, URI: c.uri, ClientIP: c.ip})
		if got != c.want {
			t.Fatalf("AND 链（%s）：拦截=%v want %v", c.label, got, c.want)
		}
	}
	// OR：方法属于 PUT 或 来源 IP 不属于名单
	or := customRuleFor(203, "or",
		models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "PUT"},
		models.CustomRuleCondition{Target: "client_ip", Operator: "not_in", IPListIDs: []int64{7}},
	)
	for _, c := range []tc{
		{"方法命中", "PUT", "/x", "192.0.2.5", true},
		{"来源命中", "GET", "/x", "10.0.0.1", true},
		{"都不命中", "GET", "/x", "192.0.2.5", false},
	} {
		got, matched := runRuleAgainstRequest(t, or, sampleRequest{Method: c.method, URI: c.uri, ClientIP: c.ip})
		if got != c.want || matched != c.want {
			t.Fatalf("OR 分支（%s）：拦截=%v 命中=%v want %v", c.label, got, matched, c.want)
		}
	}
	// 旧形状（无新字段）不受影响：文本条件仍按原样发射与匹配
	legacy := customRuleFor(203, "and", models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: "/legacy"})
	if got := emitSingleRule(legacy); !strings.Contains(got, `REQUEST_URI "@contains /legacy"`) {
		t.Fatalf("旧形状文本条件发射形态变了: %q", got)
	}
	got, _ := runRuleAgainstRequest(t, legacy, sampleRequest{Method: "GET", URI: "/legacy/x", ClientIP: "10.0.0.1"})
	if !got {
		t.Fatal("旧形状规则不再命中")
	}
	_ = fmt.Sprint()
}

// ---------- 评审补测：方法整值匹配 / 请求体条件 / 旧形状 OR / 事务视图解析名单 ----------

// @within 是子串包含：方法片段（T/POS/ET）不得被当成 GET/POST 命中或漏拦。
func TestCustomRuleMethodCondition_matchesWholeMethodOnly(t *testing.T) {
	in := customRuleFor(204, "and", models.CustomRuleCondition{Target: "method", Operator: "in", Pattern: "DELETE"})
	for _, m := range []string{"E", "DEL", "LET", "T", "ELE", "XDELETE", "DELETEX"} {
		if got, _ := runRuleAgainstRequest(t, in, sampleRequest{Method: m, URI: "/", ClientIP: "10.0.0.1"}); got {
			t.Fatalf("方法 %s 是 DELETE 的片段，不应命中「属于 DELETE」", m)
		}
	}
	if got, _ := runRuleAgainstRequest(t, in, sampleRequest{Method: "DELETE", URI: "/", ClientIP: "10.0.0.1"}); !got {
		t.Fatal("方法 DELETE 应命中「属于 DELETE」")
	}
	notIn := customRuleFor(204, "and", models.CustomRuleCondition{Target: "method", Operator: "not_in", Pattern: "GET,POST"})
	for _, m := range []string{"T", "POS", "ET", "O", "P", "PUT"} {
		if got, _ := runRuleAgainstRequest(t, notIn, sampleRequest{Method: m, URI: "/", ClientIP: "10.0.0.1"}); !got {
			t.Fatalf("方法 %s 不在 GET,POST 内，应命中「不属于 GET,POST」", m)
		}
	}
}

// 旧版单目标内嵌形状 + 条件关系 or：必须正常发射（此前算子表按 0 条建，越界 panic）。
func TestEmitCustomRules_legacyShapeWithOrLogicEmits(t *testing.T) {
	rule := models.CustomRule{ID: 205, Name: "旧形状 OR", Enabled: true, Action: "block", Score: 5, ConditionLogic: "or", Target: "uri", Operator: "contains", Pattern: "/legacy-or"}
	if got := emitSingleRule(rule); !strings.Contains(got, `"@contains /legacy-or"`) {
		t.Fatalf("旧形状 + or 未发射: %q", got)
	}
	if got, _ := runRuleAgainstRequest(t, rule, sampleRequest{Method: "GET", URI: "/legacy-or/x", ClientIP: "10.0.0.1"}); !got {
		t.Fatal("旧形状 + or 规则不再命中")
	}
	// 旧形状不得借分支绕过「集合类目标只接受 in / not_in」
	bad := models.CustomRule{ID: 0, Name: "旧形状绕过", Enabled: true, Action: "block", ConditionLogic: "and", Target: "client_ip", Operator: "contains", Pattern: "1.2.3.4"}
	if got := emitSingleRule(bad); got != "" {
		t.Fatalf("旧形状 client_ip + contains 不应发射: %q", got)
	}
	if err := ValidateCustomRulesJSON(`[{"name":"x","target":"client_ip","operator":"contains","pattern":"1.2.3.4","action":"block","score":5,"enabled":true}]`); err == nil {
		t.Fatal("策略内嵌旧形状 client_ip + contains 应被写侧校验拒绝")
	}
}

// 只引用空名单：规则照样发射——属于=永不命中；不属于=全部命中（跳过发射=静默失效）。
func TestCustomRuleClientIpCondition_emptyListStillEmits(t *testing.T) {
	withCustomRuleIPListLoader(t, map[int64][]string{7: {}}, nil)
	in := customRuleFor(206, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "in", IPListIDs: []int64{7}})
	if !strings.Contains(emitSingleRule(in), "@ipListFast") {
		t.Fatal("只引用空名单的「属于」规则被跳过发射")
	}
	if got, _ := runRuleAgainstRequest(t, in, sampleRequest{Method: "GET", URI: "/", ClientIP: "10.0.0.1"}); got {
		t.Fatal("空名单「属于」不应命中")
	}
	notIn := customRuleFor(206, "and", models.CustomRuleCondition{Target: "client_ip", Operator: "not_in", IPListIDs: []int64{7}})
	if got := emitSingleRule(notIn); !strings.Contains(got, "!@ipListFast") {
		t.Fatalf("只引用空名单的「不属于」规则被跳过发射: %q", got)
	}
	if got, _ := runRuleAgainstRequest(t, notIn, sampleRequest{Method: "GET", URI: "/", ClientIP: "10.0.0.1"}); !got {
		t.Fatal("空名单「不属于」应命中全部")
	}
}

// 渲染路径解析引用名单必须读事务视图：名单在事务里改了条目，同一事务内渲染出的规则
// 投影必须是新条目（读已提交视图会把旧条目发射出去——改名单后引用它的规则不生效）。
func TestResolveCustomRuleIPRefs_readsTxView(t *testing.T) {
	txView := map[int64][]string{7: {"198.51.100.7"}}
	committed := map[int64][]string{7: {"203.0.113.5"}}
	oldLoader := loadCustomRuleIPListEntries
	loadCustomRuleIPListEntries = func(store caddyConfigStore, ids []int64) (map[int64][]string, error) {
		if store != nil {
			return txView, nil
		}
		return committed, nil
	}
	t.Cleanup(func() { loadCustomRuleIPListEntries = oldLoader })

	got := policyCustomRulesCached(&models.SecurityPolicy{CustomRules: json.RawMessage(`[{"id":207,"name":"r","enabled":true,"action":"block","score":5,"condition_logic":"and","conditions":[{"target":"client_ip","operator":"in","ip_list_ids":[7]}]}]`)}, fakeStore{})
	if !got[0].Conditions[0].IPRefsResolved || strings.Join(got[0].Conditions[0].ResolvedIPEntries, ",") != "198.51.100.7" {
		t.Fatalf("渲染路径应按事务视图解析名单，得 %+v", got[0].Conditions[0].ResolvedIPEntries)
	}
	// store=nil（事件面）→ 不做解析（发射侧兜底）
	p2 := &models.SecurityPolicy{CustomRules: json.RawMessage(`[{"id":207,"name":"r","enabled":true,"action":"block","score":5,"condition_logic":"and","conditions":[{"target":"client_ip","operator":"in","ip_list_ids":[7]}]}]`)}
	if got2 := policyCustomRulesCached(p2, nil); len(got2) != 1 || got2[0].Conditions[0].IPRefsResolved {
		t.Fatalf("事件面不应预先解析名单: %+v", got2)
	}
}

type fakeStore struct{}

func (fakeStore) Query(string, ...any) (*sql.Rows, error) { return nil, errors.New("not used") }
func (fakeStore) QueryRow(string, ...any) *sql.Row        { return nil }

// emitCustomRuleText 把单条规则（不带策略上下文）发射成 SecRule 文本（空串=规则被发射侧跳过）。
func emitCustomRuleText(cr models.CustomRule) string {
	var sb strings.Builder
	emitCustomRules(&sb, []models.CustomRule{cr}, 0, 0)
	return strings.TrimSpace(sb.String())
}

// ---------- 投影命名：没写 id 的规则跨策略不得撞名 ----------

var clientIPProjectionPathRe = regexp.MustCompile(`@ipListFast ([^"]+)`)

// clientIPProjectionPath 取渲染产物里来源 IP 投影的文件路径。
func clientIPProjectionPath(t *testing.T, directives string) string {
	t.Helper()
	m := clientIPProjectionPathRe.FindStringSubmatch(directives)
	if len(m) != 2 {
		t.Fatalf("渲染产物里没有来源 IP 投影:\n%s", directives)
	}
	return m[1]
}

// 内嵌在策略里的规则对象（接口直接提交规则对象数组、导入、集群同步都会带来）发射 id 与
// 投影 scope 不能只看对象自带的 id：没写 id 时发射 id 是每次发射从头编号的合成号，两条
// 策略各带一条时同为 1000001；带了 id 时两条策略也可以带同 id 不同内容的对象（或与库内
// 同 id 的规则内容不同）。来源 IP 投影必须把内嵌对象按策略分开——落到同一个文件时，后
// 渲染的策略会覆盖先渲染的名单（该拦的不拦、不该拦的拦）。按 ID 数组引用库内规则的多个
// 策略仍共用一份投影。
func TestCustomRuleProjection_idLessRuleDoesNotCollideAcrossPolicies(t *testing.T) {
	setupIsolatedDB(t)
	withIPListDataDir(t)
	embedded := func(pattern string) json.RawMessage {
		raw, _ := json.Marshal([]map[string]any{{
			"name": "名单内拦截", "enabled": true, "action": "block", "score": 5, "condition_logic": "and",
			"conditions": []map[string]any{{"target": "client_ip", "operator": "in", "pattern": pattern}},
		}})
		return raw
	}
	a := &models.SecurityPolicy{ID: 61, Name: "策略 A", Mode: "custom_only", AnomalyThreshold: 5, CustomRules: embedded("203.0.113.0/24")}
	b := &models.SecurityPolicy{ID: 62, Name: "策略 B", Mode: "custom_only", AnomalyThreshold: 5, CustomRules: embedded("198.51.100.0/24")}
	dA := mustDirectives(BuildCorazaDirectives(a, nil, "", true, 0, "lb_x"))
	dB := mustDirectives(BuildCorazaDirectives(b, nil, "", true, 0, "lb_x"))
	pathA, pathB := clientIPProjectionPath(t, dA), clientIPProjectionPath(t, dB)
	if pathA == pathB {
		t.Fatalf("两条策略的来源 IP 投影落到了同一个文件，后渲染的会覆盖先渲染的名单: %q", pathA)
	}
	for path, want := range map[string]string{pathA: "203.0.113.0/24", pathB: "198.51.100.0/24"} {
		got, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(got), want) {
			t.Fatalf("投影 %s 的内容应含 %s: %q err=%v", path, want, got, err)
		}
	}
	// 真实引擎：策略 A 的引擎只拦 A 名单里的来源
	if interrupted, _ := runEngineDirectives(t, dA, sampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.9"}, ""); !interrupted {
		t.Fatalf("策略 A 名单内的来源应被策略 A 拦截（投影 %s）", pathA)
	}
	if interrupted, _ := runEngineDirectives(t, dA, sampleRequest{Method: "GET", URI: "/", ClientIP: "198.51.100.9"}, ""); interrupted {
		t.Fatalf("策略 B 名单内的来源不应被策略 A 拦截（投影 %s）", pathA)
	}

	// 内嵌对象即使带 id 也按策略分开
	embeddedWithID := func(pattern string) json.RawMessage {
		raw, _ := json.Marshal([]map[string]any{{
			"id": 77, "name": "内嵌带 id", "enabled": true, "action": "block", "score": 5, "condition_logic": "and",
			"conditions": []map[string]any{{"target": "client_ip", "operator": "in", "pattern": pattern}},
		}})
		return raw
	}
	e := &models.SecurityPolicy{ID: 65, Name: "策略 E", Mode: "custom_only", AnomalyThreshold: 5, CustomRules: embeddedWithID("203.0.113.0/24")}
	f := &models.SecurityPolicy{ID: 66, Name: "策略 F", Mode: "custom_only", AnomalyThreshold: 5, CustomRules: embeddedWithID("198.51.100.0/24")}
	dE := mustDirectives(BuildCorazaDirectives(e, nil, "", true, 0, "lb_x"))
	dF := mustDirectives(BuildCorazaDirectives(f, nil, "", true, 0, "lb_x"))
	pathE, pathF := clientIPProjectionPath(t, dE), clientIPProjectionPath(t, dF)
	if pathE == pathF {
		t.Fatalf("两条策略各带一条同 id 的内嵌规则，来源 IP 投影落到了同一个文件: %q", pathE)
	}
	if interrupted, _ := runEngineDirectives(t, dE, sampleRequest{Method: "GET", URI: "/", ClientIP: "203.0.113.9"}, ""); !interrupted {
		t.Fatalf("策略 E 名单内的来源应被策略 E 拦截（投影 %s）", pathE)
	}
	if interrupted, _ := runEngineDirectives(t, dE, sampleRequest{Method: "GET", URI: "/", ClientIP: "198.51.100.9"}, ""); interrupted {
		t.Fatalf("策略 F 名单内的来源不应被策略 E 拦截（投影 %s）", pathE)
	}

	// 按 ID 数组引用库内同一条规则的多个策略：仍共用一份投影
	if _, err := db.DB.Exec(`INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (77,'库内规则','block','and',?)`,
		`[{"target":"client_ip","operator":"in","pattern":"192.0.2.0/24"}]`); err != nil {
		t.Fatal(err)
	}
	c := &models.SecurityPolicy{ID: 63, Name: "策略 C", Mode: "custom_only", AnomalyThreshold: 5, CustomRules: json.RawMessage(`[77]`)}
	d := &models.SecurityPolicy{ID: 64, Name: "策略 D", Mode: "custom_only", AnomalyThreshold: 5, CustomRules: json.RawMessage(`[77]`)}
	pathC := clientIPProjectionPath(t, mustDirectives(BuildCorazaDirectives(c, nil, "", true, 0, "lb_x")))
	pathD := clientIPProjectionPath(t, mustDirectives(BuildCorazaDirectives(d, nil, "", true, 0, "lb_x")))
	if pathC != pathD {
		t.Fatalf("引用库内同一条规则的两个策略应共用一份投影: %q / %q", pathC, pathD)
	}
}
