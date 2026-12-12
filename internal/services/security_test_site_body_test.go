package services

// 策略测试（模拟）的请求体取值与真实引擎逐形态对照：引擎里「请求体」条件读得到的集合
// （REQUEST_BODY | ARGS_POST | ARGS_POST_NAMES | XML:/* | XML://@*，见 customRuleTargets）
// 对面板 siteTestReadBody 的取值集合，外加「请求体含 evil」这条规则的命中结论。
// 头部按数组顺序喂给引擎；头值按 HTTP 解析的口径只去首尾的空格与制表符；没被中断时
// 引擎读请求体并进入请求体阶段（空请求体也进）。
import (
	"encoding/json"
	"fmt"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"lazy-balancer-v2/internal/models"
)

// 选中的请求体处理器（空=没读请求体）、命中的规则 id、是否中断、请求体处理器是否报错。
func siteTestEngineBodyValues(t *testing.T, p *models.SecurityPolicy, headers []CustomRuleSampleHeader, body string) (map[string]bool, string, []int, bool, bool) {
	t.Helper()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(withoutAuditDirectives(policyEngineDirectives(t, p, false))))
	if err != nil {
		t.Fatalf("coraza 引擎拒绝渲染指令: %v", err)
	}
	tx := waf.NewTransaction()
	defer tx.Close()
	tx.ProcessConnection("203.0.113.9", 8080, "127.0.0.1", 80)
	tx.ProcessURI("/y", "POST", "HTTP/1.1")
	tx.AddRequestHeader("Host", "site.test")
	for _, h := range headers {
		tx.AddRequestHeader(h.Name, strings.Trim(h.Value, " \t"))
	}
	if body != "" {
		tx.AddRequestHeader("Content-Length", strconv.Itoa(len(body)))
	}
	interrupted := tx.ProcessRequestHeaders() != nil
	if !interrupted {
		if body != "" {
			if _, _, err := tx.WriteRequestBody([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
		it, err := tx.ProcessRequestBody()
		if err != nil {
			t.Fatal(err)
		}
		interrupted = it != nil
	}
	txVars, ok := tx.(interface {
		Variables() plugintypes.TransactionVariables
	})
	if !ok {
		t.Fatal("事务没有 Variables()")
	}
	v := txVars.Variables()
	set := map[string]bool{}
	for _, m := range v.RequestBody().FindAll() {
		set[m.Value()] = true
	}
	for _, m := range v.ArgsPost().FindAll() {
		set[m.Value()] = true
	}
	for _, m := range v.ArgsPostNames().FindAll() {
		set[m.Value()] = true
	}
	for _, m := range v.RequestXML().FindAll() {
		set[m.Value()] = true
	}
	var ids []int
	for _, m := range tx.MatchedRules() {
		ids = append(ids, m.Rule().ID())
	}
	return set, v.RequestBodyProcessor().Get(), ids, interrupted, v.RequestBodyProcessorError().Get() == "1"
}

// siteTestValueSet 取值列表 → 集合。
func siteTestValueSet(values []string) map[string]bool {
	set := make(map[string]bool, len(values))
	for _, v := range values {
		set[v] = true
	}
	return set
}

// siteTestSetDifference a 里有、b 里没有的取值（排序，便于读失败信息）。
func siteTestSetDifference(a, b map[string]bool) []string {
	var out []string
	for v := range a {
		if !b[v] {
			out = append(out, strconv.Quote(v))
		}
	}
	sort.Strings(out)
	return out
}

func TestSiteTestBody_valuesMatchEngineCollections(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (3,'请求体含 evil','block','and',?)`,
		`[{"target":"body","operator":"contains","pattern":"evil"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (4,'请求体规则','blocking','stage3',1,'[3]')`)
	p := policyByID(t, 4)
	ctx := siteTestCtx(t)

	ct := func(values ...string) []CustomRuleSampleHeader {
		headers := make([]CustomRuleSampleHeader, 0, len(values))
		for _, v := range values {
			headers = append(headers, CustomRuleSampleHeader{Name: "Content-Type", Value: v})
		}
		return headers
	}
	mp := func(parts ...string) string { return strings.Join(parts, "\r\n") + "\r\n" }
	cd := func(disposition, content string) string {
		return mp("--xyz", "Content-Disposition: form-data; "+disposition, "", content, "--xyz--")
	}
	jsonCT := ct("application/json")
	// nested：depth 层数组包着 leaves 个叶子，最后一个叶子是 evil；distinct：叶子值两两不同
	nested := func(depth, leaves int) string {
		return strings.Repeat("[", depth) + strings.Repeat(`"x",`, leaves-1) + `"evil"` + strings.Repeat("]", depth)
	}
	distinct := func(depth, leaves int) string {
		var b strings.Builder
		b.WriteString(strings.Repeat("[", depth))
		for i := range leaves {
			fmt.Fprintf(&b, `"v%d",`, i)
		}
		b.WriteString(`"evil"` + strings.Repeat("]", depth))
		return b.String()
	}

	cases := []struct {
		name    string
		headers []CustomRuleSampleHeader
		body    string
	}{
		// 表单编码
		{"表单-基本", ct("application/x-www-form-urlencoded"), "x=evil&y=1+2%20&a=b%zz&=e&empty=&noeq&&x=again&k=a=b&k2=%E4%B8%AD"},
		{"表单-大写类型带空白", ct(" APPLICATION/X-WWW-FORM-URLENCODED ; charset=utf-8"), "x=evil"},
		{"表单-值前导 NBSP（引擎加请求头时整串去空白）", ct("\u00a0application/x-www-form-urlencoded"), "x=evil"},
		{"表单-分号", ct("application/x-www-form-urlencoded"), "a=1;b=evil;c"},
		{"表单-值带尾换行", ct("application/x-www-form-urlencoded\n"), "x=evil"},
		{"表单 1000 对", ct("application/x-www-form-urlencoded"), strings.Repeat("a=1&", 999) + "x=evil"},
		{"表单 1001 对", ct("application/x-www-form-urlencoded"), strings.Repeat("a=1&", 1000) + "x=evil"},
		{"表单-只有分隔符", ct("application/x-www-form-urlencoded"), "&"},
		{"表单-只有分隔符 &&&", ct("application/x-www-form-urlencoded"), "&&&"},
		// JSON
		{"JSON-基本", jsonCT, `{"a":"evil","User":"x","":1,"n":1.5,"t":true,"f":false,"z":null,"s":"x\ny","e":{},"arr":[1,"two",null,{"k":"v"}],"nested":{"deep":{"leaf":"evil2"}}}`},
		{"JSON-复合类型", ct("application/vnd.api+json; charset=utf-8"), `{"data":{"a":"evil"}}`},
		{"JSON-大写类型", ct("APPLICATION/JSON"), `{"a":"evil"}`},
		{"JSON-前导空格", ct(" application/json"), `{"a":"evil"}`},
		{"JSON-尾空格", ct("application/json "), `{"a":"evil"}`},
		{"JSON-非法", jsonCT, "x=evil"},
		{"JSON-合法前缀截断", jsonCT, `{"a":"evil","b":`},
		{"JSON-顶层标量", jsonCT, `"evil"`},
		{"JSON-顶层数组", jsonCT, `["evil",{"a":"b"},[]]`},
		{"JSON-尾随垃圾", jsonCT, `{"a":"evil"} garbage`},
		{"JSON-重复键", jsonCT, `{"a":"x","a":"evil"}`},
		{"JSON-非 ASCII 类型", ct("application/日本+json"), `{"a":"evil"}`},
		{"JSON-多数组长度项", jsonCT, `{"l":[[1,2],[3],[4,5,6]],"m":[],"n":[[[]]],"e":"evil"}`},
		{"JSON 1005 个空对象子数组", jsonCT, "[" + strings.Repeat("[{}],", 1004) + "[{}]]"},
		{"JSON 深度 1023", jsonCT, nested(1023, 2)},
		{"JSON 深度 1024", jsonCT, nested(1024, 2)},
		{"JSON 深度 1025", jsonCT, nested(1025, 2)},
		{"JSON 深度 1100", jsonCT, nested(1100, 1)},
		{"JSON 对象深度 1030", jsonCT, strings.Repeat(`{"a":`, 1030) + `"evil"` + strings.Repeat(`}`, 1030)},
		{"JSON 叶子 1000", jsonCT, nested(4, 1000)},
		{"JSON 叶子 1001", jsonCT, nested(4, 1001)},
		{"JSON 叶子 1500", jsonCT, nested(4, 1500)},
		{"JSON 叶子 1500（值互异）", jsonCT, distinct(4, 1500)},
		{"JSON 体积 40x900", jsonCT, nested(40, 900)},
		{"JSON 体积 40x900（值互异）", jsonCT, distinct(40, 900)},
		{"JSON 超深后截断", jsonCT, `{"a":"evil","b":` + nested(2000, 1)},
		{"JSON 超预算后前缀 evil", jsonCT, `{"e":"evil","x":"` + strings.Repeat("y", 5000) + `"}`},
		// XML
		{"XML-基本", ct("application/xml"), `<a x="1">evil<b>t</b> &amp; x <!-- c --><?pi v?> <c/></a>`},
		{"XML-text", ct("text/xml; charset=utf-8"), "<a>evil</a>"},
		{"XML-复合", ct("application/vnd.custom+xml"), "<r attr=\"evil\"><c>t</c></r>"},
		{"XML-纯文本", ct("text/xml"), "x=evil"},
		{"XML-未闭合", ct("application/xml"), "<a><b>evil"},
		{"XML-语法错误", ct("application/xml"), "<a>evil</b></a>"},
		{"XML-声明编码", ct("application/xml"), "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a>evil</a>"},
		{"XML-属性值多行", ct("application/xml"), "<a x=\"p\nq\">evil</a>"},
		{"XML-CDATA", ct("application/xml"), "<a><![CDATA[evil]]></a>"},
		{"XML 截断在标签内", ct("application/xml"), "<a x=\"1\">evil<b"},
		{"XML 截断在属性内", ct("application/xml"), "<a x=\"1\">evil<b x=\""},
		{"XML 未闭合属性", ct("application/xml"), "<a x=\"1>evil</a>"},
		{"XML 截断在注释内", ct("application/xml"), "<a>evil<!-- c"},
		{"XML 非法实体", ct("application/xml"), "<a>evil&bogus;</a>"},
		{"XML 前导文本", ct("application/xml"), "junk<a>evil</a>"},
		{"XML 空属性值", ct("application/xml"), "<a x=\"\" y=\"evil\"><b> </b></a>"},
		// multipart
		{"MULTIPART-基本", ct("multipart/form-data; boundary=xyz"), mp("--xyz", `Content-Disposition: form-data; name="a"`, "", "evil", "--xyz", `Content-Disposition: form-data; name="f"; filename="x.txt"`, "Content-Type: text/plain", "", "filecontent", "--xyz--")},
		{"MULTIPART-空文件名", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename=""`, "fe")},
		{"MULTIPART-缺边界", ct("multipart/form-data; boundary=xyz"), "x=evil"},
		{"MULTIPART-坏部分", ct("multipart/form-data; boundary=xyz"), mp("--xyz", `Content-Disposition: form-data; name="a"`, "", "evil", "--xyz", "garbage line", "--xyz--")},
		{"MULTIPART-缺 Content-Disposition", ct("multipart/form-data; boundary=xyz"), mp("--xyz", "X-Other: 1", "", "evil", "--xyz--")},
		{"MULTIPART-类型大写", ct("MULTIPART/FORM-DATA; boundary=xyz"), cd(`name="a"`, "evil")},
		{"MULTIPART-无 name 参数", ct("multipart/form-data; boundary=xyz"), cd(`form-data`, "evil")},
		{"MULTIPART-尾随截断", ct("multipart/form-data; boundary=xyz"), strings.TrimSuffix(mp("--xyz", `Content-Disposition: form-data; name="a"`, "", "evil", "--xyz", `Content-Disposition: form-data; name="b"`, "", "tru"), "\r\n")},
		{"MULTIPART-LF 行尾", ct("multipart/form-data; boundary=xyz"), strings.Join([]string{"--xyz", `Content-Disposition: form-data; name="a"`, "", "evil", "--xyz--"}, "\n") + "\n"},
		{"MULTIPART-前言尾注", ct("multipart/form-data; boundary=xyz"), "preamble\r\n--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nevil\r\n--xyz--\r\nepilogue"},
		{"MULTIPART-边界带引号", ct("multipart/form-data; boundary=\"xyz\""), cd(`name="a"`, "evil")},
		{"MULTIPART-字段值含边界前缀", ct("multipart/form-data; boundary=xyz"), mp("--xyz", `Content-Disposition: form-data; name="a"`, "", "e--xyvil", "--xyz--")},
		{"MULTIPART-字段名参与匹配", ct("multipart/form-data; boundary=xyz"), cd(`name="evil"`, "v")},
		{"MULTIPART-filename*=utf-8", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*=utf-8''x.txt`, "fe")},
		{"MULTIPART-filename*=iso-8859-1", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*=iso-8859-1''y.txt`, "fe")},
		{"MULTIPART-filename*=gb2312", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*=gb2312''x.bin`, "fe")},
		{"MULTIPART-filename*=bogus", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*=bogus`, "fe")},
		{"MULTIPART-filename*=utf-8'' 空", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*=utf-8''`, "fe")},
		{"MULTIPART-filename 空串 + filename*", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename=""; filename*=utf-8''y.txt`, "fe")},
		{"MULTIPART-filename + filename*", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename="a.txt"; filename*=iso-8859-1''b.txt`, "fe")},
		{"MULTIPART-filename* 带引号", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*="utf-8''x.txt"`, "fe")},
		{"MULTIPART-畸形 Content-Disposition 含 filename*", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*=utf-8''x.txt; bad`, "fe")},
		{"MULTIPART-filename*0* 续段", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*0*=utf-8''x; filename*1*=y.txt`, "fe")},
		{"MULTIPART-filename*0 续段", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*0=x`, "fe")},
		{"MULTIPART-filename 百分号坏转义", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*=utf-8''x%zz.txt`, "fe")},
		{"MULTIPART-FILENAME* 大写", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; FILENAME*=iso-8859-1''x.txt`, "evil")},
		{"MULTIPART-filename* 在引号里", ct("multipart/form-data; boundary=xyz"), cd(`name="a; filename*=iso-8859-1''x.txt"`, "evil")},
		{"MULTIPART-filename* 带引号且尾随空格", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename*="iso-8859-1''" ; x=1`, "evil")},
		{"MULTIPART-filename* 解码为空串时回退 filename", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename="a.txt"; filename*=utf-8''`, "evil")},
		{"MULTIPART-续段值为空时仍按原始 filename 算文件", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename="a.txt"; filename*0=""`, "evil")},
		{"MULTIPART-续段扩展参数为空时仍按原始 filename 算文件", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename="a.txt"; filename*0*=utf-8''`, "evil")},
		{"MULTIPART-续段参数没有值（Content-Disposition 解析失败）", ct("multipart/form-data; boundary=xyz"), cd(`name="f"; filename="a.txt"; filename*0=`, "evil")},
		{"MULTIPART-类型参数畸形", ct(`multipart/form-data; boundary="x`), cd(`name="a"`, "evil")},
		{"MULTIPART-类型缺 boundary 参数", ct("multipart/form-data"), cd(`name="a"`, "evil")},
		// 没有处理器的类型
		{"纯文本", ct("text/plain"), "x=evil"},
		{"无类型", nil, "x=evil"},
		{"空请求体", ct("application/x-www-form-urlencoded"), ""},
		// 头部顺序与形态（引擎只认第一个 Content-Type 选表单 / multipart；JSON / XML 规则对每个值求值）
		{"顺序-先纯文本后表单", ct("text/plain", "application/x-www-form-urlencoded"), "x=evil"},
		{"顺序-先表单后JSON", ct("application/x-www-form-urlencoded", "application/json"), `{"a":"evil"}`},
		{"顺序-先表单后XML", ct("application/x-www-form-urlencoded", "text/xml"), "<a>evil</a>"},
		{"顺序-先JSON后XML", ct("application/json", "application/xml"), "<a>evil</a>"},
		{"顺序-先XML后JSON", ct("application/xml", "application/json"), "<a>evil</a>"},
		{"顺序-先空值后表单", ct("", "application/x-www-form-urlencoded"), "x=evil"},
		{"顺序-先空值后JSON", ct("", "application/json"), `{"a":"evil"}`},
		{"顺序-先表单后空值", ct("application/x-www-form-urlencoded", ""), "x=evil"},
		{"顺序-先纯文本后multipart", ct("text/plain", "multipart/form-data; boundary=xyz"), "x=evil"},
		{"头值制表符结尾", ct("application/json\t"), `{"a":"evil"}`},
		{"头值前导制表符", ct("\tapplication/json"), `{"a":"evil"}`},
		{"头值 NBSP 结尾", ct("application/json\u00a0"), `{"a":"evil"}`},
		{"头值全角空格结尾", ct("application/json\u3000"), `{"a":"evil"}`},
		{"头值 CR 结尾", ct("application/json\r"), `{"a":"evil"}`},
		{"头值内部换行", ct("text/plain\napplication/json"), `{"a":"evil"}`},
		{"头名带尾空格", []CustomRuleSampleHeader{{Name: "Content-Type ", Value: "application/x-www-form-urlencoded"}}, "x=evil"},
		{"头值内部换行（XML）", ct("text/plain\napplication/xml"), "<a>evil</a>"},
	}
	for _, c := range cases {
		engineSet, processor, ids, interrupted, engineFailed := siteTestEngineBodyValues(t, p, c.headers, c.body)
		req := CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: c.body, Headers: c.headers}
		panel := siteTestReadBody(req)
		res := mustSimulate(t, ctx, []*models.SecurityPolicy{p}, req)
		engineHit := interrupted && matchedRule(ids, 10003)
		panelHit := res.Outcome == "blocked"
		panelSet := siteTestValueSet(panel.values)
		onlyEngine := siteTestSetDifference(engineSet, panelSet)
		onlyPanel := siteTestSetDifference(panelSet, engineSet)
		if len(onlyEngine) > 0 || len(onlyPanel) > 0 || engineHit != panelHit || panel.parseFailed != engineFailed {
			t.Errorf("%s：面板与引擎不一致（引擎选中的处理器=%q）\n  只有引擎读到=%v\n  只有面板读到=%v\n  命中：引擎=%v 面板=%v（面板跳过原因=%q）\n  解析失败：引擎=%v 面板=%v",
				c.name, processor, onlyEngine, onlyPanel, engineHit, panelHit, res.RequestBodySkipped, engineFailed, panel.parseFailed)
		}
	}
}

// 能匹配空串的正则（.*、^$、\s*、a*）作为「请求体」条件时，引擎照样对 REQUEST_BODY 求值——
// 这个集合恒有一个值，没有处理器写入时是空串。所以没被检查的请求体也会让这类规则命中
// （空请求体也一样），面板的结论必须与引擎一致。
func TestSiteTestBody_emptyMatchRegexFollowsEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	patterns := []string{".*", "^$", `\s*`, "a*"}
	for i, pattern := range patterns {
		conditions, _ := json.Marshal([]map[string]string{{"target": "body", "operator": "regex", "pattern": pattern}})
		siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (?,?,'block','and',?)`, 100+i, "正则 "+pattern, string(conditions))
		siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (?,?,'blocking','stage3',1,?)`, 100+i, "策略 "+pattern, `[`+strconv.Itoa(100+i)+`]`)
	}
	ct := func(value string) []CustomRuleSampleHeader {
		return []CustomRuleSampleHeader{{Name: "Content-Type", Value: value}}
	}
	fileOnly := strings.Join([]string{"--xyz", `Content-Disposition: form-data; name="f"; filename="x.txt"`, "Content-Type: text/plain", "", "filecontent", "--xyz--"}, "\r\n") + "\r\n"
	shapes := []struct {
		name    string
		headers []CustomRuleSampleHeader
		body    string
	}{
		{"纯文本有请求体", ct("text/plain"), "abc"},
		{"无类型有请求体", nil, "abc"},
		{"JSON 有取值", ct("application/json"), `{"a":"x"}`},
		{"JSON 非法", ct("application/json"), "abc"},
		{"XML 有取值", ct("application/xml"), "<a>x</a>"},
		{"multipart 只有文件", ct("multipart/form-data; boundary=xyz"), fileOnly},
		{"表单空请求体", ct("application/x-www-form-urlencoded"), ""},
		{"纯文本空请求体", ct("text/plain"), ""},
	}
	for i, pattern := range patterns {
		p := policyByID(t, 100+i)
		for _, s := range shapes {
			_, _, ids, interrupted, _ := siteTestEngineBodyValues(t, p, s.headers, s.body)
			engineHit := interrupted && matchedRule(ids, 100+i+10000)
			req := CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: s.body, Headers: s.headers}
			res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{p}, req)
			panelHit := res.Outcome == "blocked"
			if engineHit != panelHit {
				t.Errorf("正则 %s × %s：面板拦截=%v，引擎命中=%v（面板跳过原因=%q）", pattern, s.name, panelHit, engineHit, res.RequestBodySkipped)
			}
		}
	}
	// .* 对任何请求体都命中（包括空请求体）
	if res := mustSimulate(t, siteTestCtx(t), []*models.SecurityPolicy{policyByID(t, 100)}, CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9"}); res.Outcome != "blocked" {
		t.Errorf(".* 对空请求体也应命中（引擎如此）: %+v", res)
	}
}

// 结果里关于请求体的两条说明各自成立：「没被检查」只在它解释得了条件为什么没命中时出现——
// 表单请求体的原文恒在集合里（哪怕只有分隔符），不算没被检查；来源命中本策略的绕过名单时
// 引擎到不了第 2 阶段，读请求体的条件根本不求值，不报这个原因。「解析失败」是另一件事，
// 引擎会为它计分（请求体解析失败守卫），面板不模拟那条守卫，只如实报出。
func TestSimulateRuleSecurity_requestBodyNotesFollowEngine(t *testing.T) {
	setupIsolatedDB(t)
	seedSiteTestSite(t)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (3,'请求体含 evil','block','and',?)`,
		`[{"target":"body","operator":"contains","pattern":"evil"}]`)
	siteTestSeed(t, `INSERT INTO security_custom_rules (id,name,action,condition_logic,conditions) VALUES (12,'请求体等于分隔符','block','and',?)`,
		`[{"target":"body","operator":"equals","pattern":"&"}]`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (4,'请求体规则','blocking','stage3',1,'[3]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (5,'分隔符规则','blocking','stage3',1,'[12]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules,ip_acl_enabled,ip_acl_mode,ip_acl_list) VALUES (6,'绕过名单','blocking','mixed',1,'[3]',1,'绕过','["203.0.113.9"]')`)
	siteTestSeed(t, `INSERT INTO security_policies (id,name,mode,policy_type,enabled,custom_rules) VALUES (7,'全关','off','stage3',1,'[3]')`)
	ctx := siteTestCtx(t)
	form := func(body string) CustomRuleSampleRequest {
		return CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: body, Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "application/x-www-form-urlencoded"}}}
	}
	json := func(body string) CustomRuleSampleRequest {
		return CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: body, Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "application/json"}}}
	}

	// 表单请求体只有分隔符：原文参与匹配并命中，不算「没被检查」
	if interrupted, ids := runPolicyEngine(t, policyByID(t, 5), true, sampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "&"}, "application/x-www-form-urlencoded"); !interrupted || !matchedRule(ids, 10012) {
		t.Fatalf("引擎对照：只有分隔符的表单请求体，原文等于 & 应命中: interrupted=%v ids=%v", interrupted, ids)
	}
	res := mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 5)}, form("&"))
	if res.Outcome != "blocked" || res.RequestBodySkipped != "" || res.RequestBodyParseFailed {
		t.Fatalf("只有分隔符的表单请求体：应按原文命中，且不报没被检查、不报解析失败: %+v", res)
	}

	// 来源命中本策略的绕过名单：引擎到不了第 2 阶段，读请求体的条件不求值——不报原因
	req := CustomRuleSampleRequest{Method: "POST", URI: "/y", ClientIP: "203.0.113.9", Body: "x=evil", Headers: []CustomRuleSampleHeader{{Name: "Content-Type", Value: "text/plain"}}}
	if res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 6)}, req); res.RequestBodySkipped != "" || res.RequestBodyParseFailed {
		t.Fatalf("绕过名单命中时读请求体的条件不求值，不应报请求体说明: %+v", res)
	}
	// 同理，解析失败守卫也在第 2 阶段：绕过名单命中时不执行，不报解析失败
	if res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 6)}, json("x=evil")); res.RequestBodyParseFailed {
		t.Fatalf("绕过名单命中时不执行解析失败守卫，不应报解析失败: %+v", res)
	}

	// 声明 JSON 而内容不合法：引擎的请求体处理器报错（解析失败守卫为此计分，面板不模拟），
	// 面板如实报出解析失败
	if _, _, _, _, engineFailed := siteTestEngineBodyValues(t, policyByID(t, 4), json(`{"a":"evil","b":`).Headers, `{"a":"evil","b":`); !engineFailed {
		t.Fatal("引擎对照：被截断的 JSON 应让请求体处理器报错")
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 4)}, json(`{"a":"evil","b":`))
	if res.Outcome != "blocked" || res.RequestBodySkipped != "" || !res.RequestBodyParseFailed {
		t.Fatalf("被截断的 JSON：已解析出的取值照常命中，并报解析失败: %+v", res)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 4)}, json("x=evil"))
	if res.Outcome != "passed" || res.RequestBodySkipped != SiteTestRequestBodySkipNoValues || !res.RequestBodyParseFailed {
		t.Fatalf("非法 JSON：没解析出取值，报没被检查与解析失败: %+v", res)
	}
	res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 4)}, json(`{"a":"evil"}`))
	if res.Outcome != "blocked" || res.RequestBodySkipped != "" || res.RequestBodyParseFailed {
		t.Fatalf("合法 JSON：正常命中，不带任何请求体说明: %+v", res)
	}
	// 全关模式不发射解析失败守卫：不报解析失败
	if res = mustSimulate(t, ctx, []*models.SecurityPolicy{policyByID(t, 7)}, json("x=evil")); res.RequestBodyParseFailed {
		t.Fatalf("全关策略不发射解析失败守卫，不应报解析失败: %+v", res)
	}
}

// 引擎先数 JSON 的嵌套层数、再做合法性检查：合法性检查对超深输入会一路递归到栈溢出
// （进程级崩溃，拦不住）。面板同序——层数超限时根本不做合法性检查。把最大栈调小来
// 证明这道门在：没有它，取值个数到上限后跟着的 20 万层嵌套就会把进程压垮。
func TestSiteTestBody_deepJSONSkipsValidityCheck(t *testing.T) {
	old := debug.SetMaxStack(4 << 20)
	defer debug.SetMaxStack(old)
	// 前 1000 个叶子取满个数上限（展开在这里停下，不报错），深嵌套在它后面
	items, _, failed := siteTestJSONItems("[" + strings.Repeat(`"x",`, 1000) + strings.Repeat("[", 200000))
	if !failed || len(items) != 2000 {
		t.Fatalf("超深嵌套的 JSON 应判解析失败，已收集的取值保留: items=%d failed=%v", len(items), failed)
	}
}
