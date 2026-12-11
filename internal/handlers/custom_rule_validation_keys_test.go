package handlers

// 自定义规则校验错误与拦截页 JSON 内容门的键化回执：后端只返回「键 + 参数」，展示文案归
// 前端词条；服务层错误原文直出响应的写点只减不增（存量是键化裁定之前的遗留）。

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

type keyedResponse struct {
	Code          int      `json:"code"`
	MessageKey    string   `json:"message_key"`
	MessageParams []string `json:"message_params"`
	Message       string   `json:"message"`
}

// 「请求方法 / 来源 IP」条件的后端校验错误按稳定键回：键 + 位置参数，界面走不到这里
// （前端先用前端词条拦住），直调接口与 MCP 的调用方据键按自己的语言渲染。
func TestCustomRule_setConditionValidationErrorsAreKeyed(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	g := newCustomRuleFullRouter(t)
	cases := []struct {
		name       string
		conditions []map[string]any
		key        string
		params     []string
	}{
		{"来源 IP 用了文本算子", []map[string]any{{"target": "client_ip", "operator": "contains", "pattern": "192.0.2.1"}},
			"security.customRuleCondOperatorInvalidSet", []string{"1", "contains"}},
		{"请求方法一个都没选", []map[string]any{{"target": "method", "operator": "in", "pattern": " , "}},
			"security.customRuleCondMethodRequired", []string{"1"}},
		{"请求方法不在可选范围", []map[string]any{{"target": "method", "operator": "in", "pattern": "get,TELEPORT"}},
			"security.customRuleCondMethodNotAllowed", []string{"1", "TELEPORT"}},
		{"名单 id 非正数", []map[string]any{{"target": "client_ip", "operator": "in", "pattern": "", "ip_list_ids": []int{0}}},
			"security.customRuleCondIpListIdInvalid", []string{"1"}},
		{"直接填写的地址非法", []map[string]any{{"target": "client_ip", "operator": "in", "pattern": "192.0.2.1,not-an-ip"}},
			"security.customRuleCondIpInvalid", []string{"1", "not-an-ip"}},
		{"既没选名单也没填地址", []map[string]any{{"target": "client_ip", "operator": "in", "pattern": " "}},
			"security.customRuleCondIpRequired", []string{"1"}},
		{"非来源 IP 条件带了名单引用", []map[string]any{{"target": "uri", "operator": "contains", "pattern": "/x", "ip_list_ids": []int{1}}},
			"security.customRuleCondIpListIdsNotClientIp", []string{"1"}},
	}
	for _, c := range cases {
		raw, _ := json.Marshal(map[string]any{"name": "键化校验", "action": "block", "score": 5, "conditions": c.conditions})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/security/custom-rules", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		g.ServeHTTP(rec, req)
		var out keyedResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusBadRequest || out.MessageKey != c.key || strings.Join(out.MessageParams, "\x00") != strings.Join(c.params, "\x00") {
			t.Errorf("%s：status=%d key=%q params=%v，应为 400 / %s / %v（%s）", c.name, rec.Code, out.MessageKey, out.MessageParams, c.key, c.params, rec.Body.String())
		}
		if out.Message == "" {
			t.Errorf("%s：键化响应仍要带中文母本兜底: %s", c.name, rec.Body.String())
		}
	}
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("被拒的规则不得落库: %d", count)
	}
}

// 拦截页的 JSON 内容必须是合法 JSON：它会以 application/json 下发给被拦的 API 客户端，
// 非法 JSON 让客户端解析失败。界面有前端校验，接口直调、MCP（经同一接口）、导入都靠后端
// 这道门。拒绝时回稳定键；留空与合法 JSON 照常。
func TestBlockPage_jsonContentMustBeValidJSON(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newBlockPageContentTypeRouter(t)
	send := func(method, path, body string) keyedResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		var out keyedResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		out.Code = rec.Code
		return out
	}

	bad := send(http.MethodPost, "/security/block-pages", `{"name":"坏 JSON","content":"<html></html>","json_content":"{\"error\":"}`)
	if bad.Code != http.StatusBadRequest || bad.MessageKey != "security.blockPageJsonInvalid" {
		t.Fatalf("未闭合的 JSON 应被拒绝并回稳定键: %+v", bad)
	}
	for _, body := range []string{
		`{"name":"合法 JSON","content":"<html></html>","json_content":"{\"error\":\"forbidden\"}"}`,
		`{"name":"留空","content":"<html></html>","json_content":""}`,
	} {
		if out := send(http.MethodPost, "/security/block-pages", body); out.Code != http.StatusOK && out.Code != http.StatusCreated {
			t.Fatalf("合法 JSON 与留空应照常保存: %+v", out)
		}
	}
	// 更新：把已有页面改成非法 JSON → 拒绝，落库不变
	var pageID int
	if err := db.DB.QueryRow(`SELECT id FROM security_block_pages WHERE name='合法 JSON'`).Scan(&pageID); err != nil {
		t.Fatal(err)
	}
	path := "/security/block-pages/" + strconv.Itoa(pageID)
	if out := send(http.MethodPut, path, `{"json_content":"{\"error\":"}`); out.Code != http.StatusBadRequest || out.MessageKey != "security.blockPageJsonInvalid" {
		t.Fatalf("更新成非法 JSON 应被拒绝并回稳定键: %+v", out)
	}
	var stored string
	if err := db.DB.QueryRow(`SELECT COALESCE(json_content,'') FROM security_block_pages WHERE id=?`, pageID).Scan(&stored); err != nil || stored != `{"error":"forbidden"}` {
		t.Fatalf("被拒的更新不得落库: %q err=%v", stored, err)
	}
}

// 导入是拦截页的第二条落库通道：JSON 内容的合法性门与保存侧同口径，拒绝并点名该条。
func TestValidateV2BackupRejectsInvalidBlockPageJSON(t *testing.T) {
	newBackupTestHandlers(t)
	row := func(jsonContent string) map[string]any {
		return map[string]any{"id": 1, "name": "导入的拦截页", "content": "<html></html>", "json_content": jsonContent}
	}
	err := validateV2BackupSecurityPolicies(map[string][]map[string]any{"security_block_pages": {row(`{"error":`)}}, false)
	if err == nil || !strings.Contains(err.Error(), "拦截页面 #1") || !strings.Contains(err.Error(), "JSON") {
		t.Fatalf("非法 JSON 内容应被导入校验拒绝并点名该条: %v", err)
	}
	if err := validateV2BackupSecurityPolicies(map[string][]map[string]any{"security_block_pages": {row(`{"error":"forbidden"}`)}}, false); err != nil {
		t.Fatalf("合法 JSON 内容应照常通过导入校验: %v", err)
	}
}

// serviceErrMsgBaseline 是 handlers 里「服务层错误原文直接进响应」写点的存量
// （apimsg.ErrMsg(...)）：键化裁定之前的遗留，只减不增——新增校验错误应返回
// services.ValidationError（键 + 参数），经 serviceErrResponse 下发。修掉存量后把数字
// 调低；调高即新增违规。
const serviceErrMsgBaseline = 140

// 服务层错误进响应必须带键：直出错误原文的写点数量恒等于基线。
func TestServiceErrMsgSites_ratchet(t *testing.T) {
	if got := countServiceErrMsgSites(t, "."); got != serviceErrMsgBaseline {
		t.Fatalf("服务层错误原文直出响应的写点=%d，基线=%d（变多=新增违规；修掉存量后请把基线调低）", got, serviceErrMsgBaseline)
	}
}

// 判别自检：只数 apimsg.ErrMsg 的调用（别名前缀、裸函数名、测试文件、注释里的同形文本
// 都不算），嵌在复合实参里的调用照样算。
func TestServiceErrMsgSites_detector(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"a.go": `package handlers

import "lazy-balancer-v2/internal/apimsg"

func f(err error) {
	_ = models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)}
	_ = apimsg.Envelope(400, "k", apimsg.ErrMsg(err))
	_ = x.apimsg.ErrMsg(err)
	_ = ErrMsg(err)
	// apimsg.ErrMsg(err)
}
`,
		"b_test.go": `package handlers

import "lazy-balancer-v2/internal/apimsg"

func g(err error) { _ = apimsg.ErrMsg(err) }
`,
		"c.txt":     `apimsg.ErrMsg(err)`,
		"models.go": "package handlers\n",
	}
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := countServiceErrMsgSites(t, dir); got != 2 {
		t.Fatalf("判别器数出 %d，应为 2（a.go 两处；别名前缀 / 裸名 / 注释 / 测试文件 / 非 Go 文件都不算）", got)
	}
}

// countServiceErrMsgSites 数目录里非测试 Go 文件中 apimsg.ErrMsg(...) 的调用处数。
func countServiceErrMsgSites(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatalf("解析 %s: %v", name, err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == "apimsg" && sel.Sel.Name == "ErrMsg" {
				count++
			}
			return true
		})
	}
	return count
}
