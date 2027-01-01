package handlers

// 备份导入策略与边界批次契约测试（仅新增测试文件，不改动生产实现）。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func p3impRouter(h *Handlers) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		c.Set("user_id", 1)
		c.Set("username", "admin")
		c.Set("role", "admin")
		c.Next()
	})
	r.POST("/config/import", h.ImportConfigBackup)
	r.POST("/config/import/validate", h.ValidateConfigImport)
	r.POST("/security/block-pages", h.CreateSecurityBlockPage)
	return r
}

func p3impDoJSON(r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	r.ServeHTTP(rec, req)
	return rec
}

func p3impDataMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var envelope struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil || envelope.Data == nil {
		t.Fatalf("响应缺少 data 对象: err=%v body=%s", err, rec.Body.String())
	}
	return envelope.Data
}

// p3impRenderNodesEnglish 调前端真实 renderMessageNode / apiMessageText 按 en 词条渲染节点。
func p3impRenderNodesEnglish(t *testing.T, nodes []any) []string {
	t.Helper()
	rel := filepath.Join("web", "src", "utils", "apiMessage.ts")
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	var utilPath string
	for {
		candidate := filepath.Join(dir, rel)
		if st, statErr := os.Stat(candidate); statErr == nil && !st.IsDir() {
			utilPath = candidate
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("找不到前端消息渲染模块 %s", rel)
		}
		dir = parent
	}

	script := `
import fs from 'node:fs';
const { apiMessageText, renderMessageNode } = await import(process.env.MSG_UTIL_URL);
const nodes = JSON.parse(fs.readFileSync(0, 'utf8'));
const out = nodes.map((n) => {
  if (n && typeof n === 'object' && typeof n.message_key === 'string') {
    const byKey = apiMessageText(n, 'en');
    if (byKey !== null) return byKey;
  }
  if (typeof n === 'string' || (n && typeof n === 'object')) {
    const byNode = renderMessageNode(n, 'en');
    if (byNode !== null) return byNode;
  }
  return '';
});
process.stdout.write(JSON.stringify(out));
`
	payload, err := json.Marshal(nodes)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.TODO(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "--input-type=module", "-e", script)
	cmd.Stdin = bytes.NewReader(payload)
	cmd.Env = append(os.Environ(), "MSG_UTIL_URL=file://"+filepath.ToSlash(utilPath))
	stdout, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			t.Fatalf("前端英文渲染脚本执行失败: %v stderr=%s", err, ee.Stderr)
		}
		t.Fatalf("前端英文渲染脚本执行失败: %v", err)
	}
	var rendered []string
	if err := json.Unmarshal(stdout, &rendered); err != nil {
		t.Fatalf("解析英文渲染结果失败: %v output=%s", err, stdout)
	}
	return rendered
}

func p3impAssertEnglishRendered(t *testing.T, label string, nodes []any) {
	t.Helper()
	if len(nodes) == 0 {
		t.Fatalf("%s: 未收集到任何结构化文案节点", label)
	}
	rendered := p3impRenderNodesEnglish(t, nodes)
	han := regexp.MustCompile(`\p{Han}`)
	zhPunct := regexp.MustCompile(`[、；，：（）]`)
	enWord := regexp.MustCompile(`[A-Za-z]{3,}`)
	for i, text := range rendered {
		raw, _ := json.Marshal(nodes[i])
		if strings.TrimSpace(text) == "" {
			t.Errorf("%s[%d]: 英文渲染结果为空（节点未登记词条或参数槽位不匹配）node=%s", label, i, raw)
			continue
		}
		if han.MatchString(text) || zhPunct.MatchString(text) {
			t.Errorf("%s[%d]: 英文界面渲染结果仍夹带中文: %q (node=%s)", label, i, text, raw)
		}
		if !enWord.MatchString(text) {
			t.Errorf("%s[%d]: 英文渲染结果不含英文说明文字: %q (node=%s)", label, i, text, raw)
		}
	}
}

// p3impExtractWarningNodes 从响应 data 中找结构化告警节点列表（兼容多种字段命名）。
func p3impExtractWarningNodes(data map[string]any) []any {
	isNodeLike := func(v any) bool {
		m, ok := v.(map[string]any)
		if !ok {
			return false
		}
		if k, _ := m["key"].(string); k != "" {
			return true
		}
		if k, _ := m["message_key"].(string); k != "" {
			return true
		}
		if _, ok := m["parts"]; ok {
			return true
		}
		return false
	}
	for _, field := range []string{"warning_nodes", "warnings_nodes", "warnings", "notices"} {
		list, ok := data[field].([]any)
		if !ok || len(list) == 0 {
			continue
		}
		out := make([]any, 0, len(list))
		for _, item := range list {
			if !isNodeLike(item) {
				out = nil
				break
			}
			out = append(out, item)
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// p3impExtractConflictNodes 从 disabled_conflicts 提取冲突原因的结构化节点，并返回缺少节点化的冲突数。
func p3impExtractConflictNodes(data map[string]any) (nodes []any, conflicts int, missing int) {
	appendNodeish := func(v any) int {
		switch n := v.(type) {
		case map[string]any:
			if k, _ := n["key"].(string); k != "" {
				nodes = append(nodes, n)
				return 1
			}
			if k, _ := n["message_key"].(string); k != "" {
				nodes = append(nodes, n)
				return 1
			}
			if _, ok := n["parts"]; ok {
				nodes = append(nodes, n)
				return 1
			}
		case []any:
			cnt := 0
			for _, item := range n {
				if m, ok := item.(map[string]any); ok {
					if k, _ := m["key"].(string); k != "" {
						nodes = append(nodes, m)
						cnt++
					} else if k, _ := m["message_key"].(string); k != "" {
						nodes = append(nodes, m)
						cnt++
					}
				}
			}
			return cnt
		}
		return 0
	}
	list, _ := data["disabled_conflicts"].([]any)
	for _, raw := range list {
		c, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		conflicts++
		found := 0
		found += appendNodeish(c["reason_node"])
		found += appendNodeish(c["reasons"])
		found += appendNodeish(c["reason"])
		if ops, ok := c["conflicts_with"].([]any); ok {
			for _, opr := range ops {
				if op, ok := opr.(map[string]any); ok {
					found += appendNodeish(op["reason_node"])
					found += appendNodeish(op["reason"])
					found += appendNodeish(op["reasons"])
				}
			}
		}
		if found == 0 {
			missing++
		}
	}
	return nodes, conflicts, missing
}

// 导入策略边界：cc_detect_enabled 数值 1（int/int64/float64）与 human_verify_mode=off 的组合
// 必须与布尔 true 同样归一（human 终态 off 时 cc 落库 0）；human 合法模式（auto/force）
// 下 cc=1 保持开启并真正落库为 1。
func TestP3ImportCCCarrierNumericWithHumanOff(t *testing.T) {
	runUnit := func(human any, withHuman bool, cc any) (any, error) {
		row := map[string]any{"name": "cc-numeric-unit", "mode": "blocking", "cc_detect_enabled": cc}
		if withHuman {
			row["human_verify_mode"] = human
		}
		tables := map[string][]map[string]any{"security_policies": {row}}
		err := validateV2BackupSecurityPolicies(tables, false)
		return row["cc_detect_enabled"], err
	}

	for _, tc := range []struct {
		label     string
		human     any
		withHuman bool
	}{
		{"human=off", "off", true},
		{"human=空串", "", true},
		{"human 缺省", nil, false},
	} {
		for _, cc := range []any{int(1), int64(1), float64(1), true} {
			t.Run(fmt.Sprintf("unit_%s_cc=%T_%v", tc.label, cc, cc), func(t *testing.T) {
				got, err := runUnit(tc.human, tc.withHuman, cc)
				if err != nil {
					t.Fatalf("数值/bool CC 载体应走归一而非报错: %v", err)
				}
				if backupBooleanEnabled(got) {
					t.Fatalf("human_verify_mode=%v 时 cc 形态 %v(%T) 未归一为关闭（落库仍开启）", tc.human, got, got)
				}
			})
		}
	}
	for _, human := range []string{"auto", "force"} {
		got, err := runUnit(human, true, float64(1))
		if err != nil || !backupBooleanEnabled(got) {
			t.Fatalf("human=%s 时 cc=1 应保持开启，got=%v err=%v", human, got, err)
		}
	}

	// 全链路导入：JSON 数值 1 落库后 DB 终态与面板开关语义一致。
	for _, tc := range []struct {
		name      string
		human     string
		wantCCInt int
	}{
		{"import_human_off_numeric_cc1", "off", 0},
		{"import_human_auto_numeric_cc1", "auto", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newBackupTestHandlers(t)
			h.cfg.DataDir = t.TempDir()
			seedAdminShared(t)
			body := buildBackup(t, backupFixtureOptions{
				Sections: []string{"security"},
				Tables: map[string][]map[string]any{
					"security_policies": {{
						"id": 71, "name": tc.name, "mode": "blocking",
						"human_verify_mode": tc.human, "cc_detect_enabled": 1,
					}},
				},
				EmptyConfigIfNil: true,
			})
			rec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/config/import", body)
			if rec.Code != http.StatusOK {
				t.Fatalf("导入 status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			var cc int
			var mode string
			if err := db.DB.QueryRow(`SELECT COALESCE(cc_detect_enabled,0), COALESCE(human_verify_mode,'') FROM security_policies WHERE id=71`).Scan(&cc, &mode); err != nil {
				t.Fatalf("读取导入策略: %v", err)
			}
			if cc != tc.wantCCInt {
				t.Fatalf("导入后 cc_detect_enabled=%d human_verify_mode=%q, want cc=%d（宣称防护必须与引擎载体一致）", cc, mode, tc.wantCCInt)
			}
		})
	}
}

// 导入策略边界：预览 warnings 与预览/导入结果 disabled_conflicts 原因必须下发结构化文案节点，
// 使前端 renderMessageNode 在英文 locale 下渲染出无汉字的英文说明（兼容保留中文母本字段）。
func TestP3ImportPreviewAndResultConflictWarningsRenderEnglish(t *testing.T) {
	build := func(t *testing.T) string {
		t.Helper()
		backup := buildBackupStruct(t, backupFixtureOptions{
			Tables: map[string][]map[string]any{
				"lb_rules": {
					{"caddy_id": "p3_dup_a", "name": "p3-dup-a", "protocol": "http", "domain": "p3-dup.example.test", "listen_port": 18094, "enabled": true},
					{"caddy_id": "p3_dup_b", "name": "p3-dup-b", "protocol": "http", "domain": "p3-dup.example.test", "listen_port": 18094, "enabled": true},
				},
				"upstreams": {
					{"rule_id": "p3_dup_a", "host": "127.0.0.1", "port": 9201, "weight": 1, "enabled": 1},
					{"rule_id": "p3_dup_b", "host": "127.0.0.1", "port": 9202, "weight": 1, "enabled": 1},
				},
			},
			Sections:         []string{"rules"},
			EmptyConfigIfNil: true,
		})
		backup.Meta.AppVersion = "v0.0.1"
		return marshalJSONForTest(t, backup)
	}
	body := build(t)

	// 预览响应
	hPreview := newBackupTestHandlers(t)
	hPreview.cfg.DataDir = t.TempDir()
	hPreview.cfg.Version = "v9.9.9"
	seedAdminShared(t)
	rec := p3impDoJSON(p3impRouter(hPreview), http.MethodPost, "/config/import/validate", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("预览 status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	pData := p3impDataMap(t, rec)
	if valid, _ := pData["valid"].(bool); !valid {
		t.Fatalf("预览应 valid=true, data=%v", pData)
	}
	if warnStrings, _ := pData["warnings"].([]any); len(warnStrings) == 0 {
		t.Fatalf("夹具未触发预览告警: %s", rec.Body.String())
	}
	warnNodes := p3impExtractWarningNodes(pData)
	if len(warnNodes) == 0 {
		t.Errorf("预览响应只下发中文母本字符串 warnings，缺少结构化 warning_nodes/warnings_nodes 字段: warnings=%v", pData["warnings"])
	} else {
		p3impAssertEnglishRendered(t, "preview.warnings", warnNodes)
	}
	pNodes, pConflicts, pMissing := p3impExtractConflictNodes(pData)
	if pConflicts == 0 {
		t.Fatalf("预览未产生冲突置禁用明细: %s", rec.Body.String())
	}
	if pMissing > 0 || len(pNodes) == 0 {
		t.Errorf("预览 disabled_conflicts 缺少结构化冲突原因节点: 共 %d 条冲突，其中 %d 条无结构化原因（仅中文 reason 字符串）", pConflicts, pMissing)
	} else {
		p3impAssertEnglishRendered(t, "preview.conflicts", pNodes)
	}

	// 正式导入结果响应（独立库）
	hImport := newBackupTestHandlers(t)
	hImport.cfg.DataDir = t.TempDir()
	hImport.cfg.Version = "v9.9.9"
	seedAdminShared(t)
	irec := p3impDoJSON(p3impRouter(hImport), http.MethodPost, "/config/import", body)
	if irec.Code != http.StatusOK {
		t.Fatalf("导入 status=%d body=%s, want 200", irec.Code, irec.Body.String())
	}
	iData := p3impDataMap(t, irec)
	iNodes, iConflicts, iMissing := p3impExtractConflictNodes(iData)
	if iConflicts == 0 {
		t.Fatalf("导入结果未返回 disabled_conflicts: %s", irec.Body.String())
	}
	if iMissing > 0 || len(iNodes) == 0 {
		t.Errorf("导入结果 disabled_conflicts 缺少结构化冲突原因节点: 共 %d 条冲突，其中 %d 条无结构化原因", iConflicts, iMissing)
	} else {
		p3impAssertEnglishRendered(t, "import.conflicts", iNodes)
	}
}

// 导入策略边界：规则、安全策略、拦截页的 name 为 ""、纯空白或省略键时，预览 valid=false 且给出
// 字段/行错误提示；正式导入统一 400（带稳定 message_key，绝不 500 或落库空名）；合法非空名对照通过。
func TestP3ImportBlankOrMissingNamesRejectedBeforeRestore(t *testing.T) {
	specs := []struct {
		table   string
		section string
		cnLabel string
		validID int
		row     func(name any, withName bool) map[string]any
	}{
		{
			table: "lb_rules", section: "rules", cnLabel: "规则", validID: 91,
			row: func(name any, withName bool) map[string]any {
				m := map[string]any{"id": 91, "caddy_id": "p3_name_gate_rule", "protocol": "http", "domain": "p3-name-gate.example.test", "listen_port": 18095, "enabled": 0}
				if withName {
					m["name"] = name
				}
				return m
			},
		},
		{
			table: "security_policies", section: "security", cnLabel: "安全策略", validID: 92,
			row: func(name any, withName bool) map[string]any {
				m := map[string]any{"id": 92, "mode": "blocking"}
				if withName {
					m["name"] = name
				}
				return m
			},
		},
		{
			table: "security_block_pages", section: "security", cnLabel: "拦截页面", validID: 93,
			row: func(name any, withName bool) map[string]any {
				m := map[string]any{"id": 93, "content": "<p>block</p>", "is_default": 0}
				if withName {
					m["name"] = name
				}
				return m
			},
		},
	}

	badCases := []struct {
		label    string
		name     any
		withName bool
	}{
		{"空串名", "", true},
		{"纯空格名", "   ", true},
		{"省略name键", nil, false},
	}

	for _, spec := range specs {
		for _, bc := range badCases {
			t.Run(spec.table+"/"+bc.label, func(t *testing.T) {
				h := newBackupTestHandlers(t)
				h.cfg.DataDir = t.TempDir()
				seedAdminShared(t)
				body := buildBackup(t, backupFixtureOptions{
					Sections:         []string{spec.section},
					Tables:           map[string][]map[string]any{spec.table: {spec.row(bc.name, bc.withName)}},
					EmptyConfigIfNil: true,
				})

				prec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/config/import/validate", body)
				if prec.Code != http.StatusOK {
					t.Fatalf("预览 HTTP status=%d body=%s, want 200 且 data.valid=false", prec.Code, prec.Body.String())
				}
				pData := p3impDataMap(t, prec)
				pValid, _ := pData["valid"].(bool)
				pErr, _ := pData["error"].(string)
				if pValid {
					t.Errorf("预览对 %s 的 %s 报 valid=true（应在预览即标 valid=false 并给字段错误提示）", spec.table, bc.label)
				}
				if strings.TrimSpace(pErr) == "" ||
					(!strings.Contains(pErr, spec.table) && !strings.Contains(pErr, spec.cnLabel)) ||
					(!strings.Contains(pErr, "name") && !strings.Contains(pErr, "名称")) {
					t.Errorf("预览错误提示未点名表/行与 name 字段: %q", pErr)
				}

				irec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/config/import", body)
				if irec.Code != http.StatusBadRequest {
					t.Errorf("导入 %s %s 返回 status=%d（want 400，绝不 500 或 200 落库）body=%s", spec.table, bc.label, irec.Code, irec.Body.String())
				} else {
					var envelope map[string]any
					_ = json.Unmarshal(irec.Body.Bytes(), &envelope)
					if key, _ := envelope["message_key"].(string); key == "" {
						t.Errorf("导入 400 响应缺少稳定 message_key: %s", irec.Body.String())
					}
				}
				var blankCount int
				if err := db.DB.QueryRow(`SELECT COUNT(*) FROM ` + spec.table + ` WHERE TRIM(COALESCE(name,'')) = ''`).Scan(&blankCount); err != nil {
					t.Fatal(err)
				}
				if blankCount != 0 {
					t.Errorf("导入后 %s 残留 %d 条空名称记录", spec.table, blankCount)
				}
			})
		}

		t.Run(spec.table+"/合法非空名对照", func(t *testing.T) {
			h := newBackupTestHandlers(t)
			h.cfg.DataDir = t.TempDir()
			seedAdminShared(t)
			const goodName = "valid-import-name"
			body := buildBackup(t, backupFixtureOptions{
				Sections:         []string{spec.section},
				Tables:           map[string][]map[string]any{spec.table: {spec.row(goodName, true)}},
				EmptyConfigIfNil: true,
			})
			prec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/config/import/validate", body)
			pData := p3impDataMap(t, prec)
			if pValid, _ := pData["valid"].(bool); !pValid {
				t.Fatalf("合法非空名 %s 预览被拒: error=%v body=%s", spec.table, pData["error"], prec.Body.String())
			}
			irec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/config/import", body)
			if irec.Code != http.StatusOK {
				t.Fatalf("合法非空名 %s 导入被拒: status=%d body=%s", spec.table, irec.Code, irec.Body.String())
			}
			var gotName string
			if err := db.DB.QueryRow(`SELECT name FROM `+spec.table+` WHERE id=?`, spec.validID).Scan(&gotName); err != nil {
				t.Fatalf("读取导入后的 %s 行: %v", spec.table, err)
			}
			if gotName != goodName {
				t.Fatalf("落库 name=%q, want %q", gotName, goodName)
			}
		})
	}
}

// 导入策略边界：导入包不含默认拦截页且 id=1 被自定义页占用时，导入完成后库内仍恒恰好有 1 个可用
// is_default=1 默认页（内容非空、补种幂等不重复），且新建普通拦截页接口仍可正常创建。
func TestP3ImportDefaultBlockPageSurvivesOccupiedIDOne(t *testing.T) {
	h := newBackupTestHandlers(t)
	h.cfg.DataDir = t.TempDir()
	seedAdminShared(t)
	if _, err := db.DB.Exec(`DELETE FROM security_block_pages`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`INSERT INTO security_block_pages (id, name, content, is_default) VALUES (1, 'local-custom-occupying', '<p>local</p>', 0)`); err != nil {
		t.Fatalf("本地预置占用 id=1 的自定义页失败: %v", err)
	}

	body := buildBackup(t, backupFixtureOptions{
		Sections: []string{"security"},
		Tables: map[string][]map[string]any{
			"security_block_pages": {{
				"id": 1, "name": "backup-custom-occupying", "content": "<p>custom</p>", "is_default": 0,
			}},
		},
		EmptyConfigIfNil: true,
	})
	rec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/config/import?sections=security", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("导入 status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}

	var defaultCount int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_block_pages WHERE is_default=1`).Scan(&defaultCount); err != nil {
		t.Fatal(err)
	}
	if defaultCount != 1 {
		t.Errorf("导入不含默认页且 id=1 被占用后，库内 is_default=1 行数=%d, want 恒恰好 1 条默认拦截页", defaultCount)
	}
	var defID int
	var defName, defContent string
	if err := db.DB.QueryRow(`SELECT id, COALESCE(name,''), COALESCE(content,'') FROM security_block_pages WHERE is_default=1 ORDER BY id LIMIT 1`).Scan(&defID, &defName, &defContent); err == nil {
		if strings.TrimSpace(defName) == "" || strings.TrimSpace(defContent) == "" {
			t.Errorf("补种默认页内容不可用: id=%d name=%q contentLen=%d", defID, defName, len(defContent))
		}
	}

	// SeedDefaultBlockPage 后仍应保持唯一默认页且幂等不报错。
	if _, err := p3impSeedDefaultBlockPage(t); err != nil {
		t.Errorf("SeedDefaultBlockPage 执行报错: %v", err)
	}
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_block_pages WHERE is_default=1`).Scan(&defaultCount); err != nil {
		t.Fatal(err)
	}
	if defaultCount != 1 {
		t.Errorf("SeedDefaultBlockPage 后 is_default=1 行数=%d, want 1", defaultCount)
	}

	// 面板/API 新建普通拦截页接口仍正常工作（无 PK/默认页状态冲突）。
	crec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/security/block-pages", `{"name":"post-import-new-page","content":"<p>new</p>"}`)
	if crec.Code != http.StatusOK {
		t.Errorf("导入后新建普通拦截页 status=%d（want 200）body=%s", crec.Code, crec.Body.String())
	}
}

// p3impSeedDefaultBlockPage 包装生产函数 SeedDefaultBlockPage 便于统一调用。
func p3impSeedDefaultBlockPage(t *testing.T) (bool, error) {
	t.Helper()
	return SeedDefaultBlockPage(t.TempDir())
}

// 导入策略边界：本地存活 IPv6 节点（规范写法 A）与备份等价异写 IPv6 地址（大写/全展开 B）匹配时，
// 本地 live cluster_token_hash 不得被备份旧哈希覆盖，节点审批状态保留，且不产生重复节点行；
// 对照：全新节点（本地无该存活记录）沿用备份携带的令牌哈希（灾备路径）。
func TestP3ImportIPv6EquivalentAddressKeepsLiveNodeToken(t *testing.T) {
	for _, tc := range []struct {
		label  string
		backup string
	}{
		{"大写等价写法", "2001:DB8::2"},
		{"全展开等价写法", "2001:0DB8:0000:0000:0000:0000:0000:0002"},
	} {
		t.Run("存活节点_"+tc.label, func(t *testing.T) {
			h := newBackupTestHandlers(t)
			h.cfg.DataDir = t.TempDir()
			seedAdminShared(t)
			if _, err := db.DB.Exec(`INSERT INTO nodes (id, name, mode, ip_address, port, protocol, is_approved, status, cluster_token_hash, cluster_token_delivered)
				VALUES (501, 'edge-v6', 'slave', '2001:db8::2', 8000, 'https', 1, 'online', 'live-token-hash', 1)`); err != nil {
				t.Fatalf("预置本地存活节点: %v", err)
			}
			body := buildBackup(t, backupFixtureOptions{
				Sections: []string{"cluster"},
				Tables: map[string][]map[string]any{
					"nodes": {{
						"id": 501, "name": "edge-v6", "mode": "slave", "ip_address": tc.backup,
						"port": 8000, "protocol": "https", "is_approved": 1,
						"cluster_token_hash": "stale-backup-hash",
					}},
				},
				EmptyConfigIfNil: true,
			})
			rec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/config/import?sections=cluster", body)
			if rec.Code != http.StatusOK {
				t.Fatalf("导入 status=%d body=%s, want 200", rec.Code, rec.Body.String())
			}
			rows, err := db.DB.Query(`SELECT id, ip_address, COALESCE(port,8000), COALESCE(cluster_token_hash,''), COALESCE(is_approved,0) FROM nodes`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			matched := 0
			total := 0
			var gotHash string
			var gotApproved int
			for rows.Next() {
				var id, port, approved int
				var ip, hash string
				if err := rows.Scan(&id, &ip, &port, &hash, &approved); err != nil {
					t.Fatal(err)
				}
				total++
				parsed := net.ParseIP(ip)
				if parsed != nil && parsed.String() == "2001:db8::2" && port == 8000 {
					matched++
					gotHash, gotApproved = hash, approved
				}
			}
			if matched != 1 || total != 1 {
				t.Errorf("IPv6 等价异写导入后节点行异常: total=%d matched=%d（等价地址不得落成多条节点）", total, matched)
			}
			if gotHash != "live-token-hash" || gotApproved != 1 {
				t.Errorf("存活节点令牌被备份旧值覆盖或审批状态漂移: hash=%q approved=%d, want hash=live-token-hash approved=1", gotHash, gotApproved)
			}
		})
	}

	t.Run("对照_全新非存活节点沿用备份令牌", func(t *testing.T) {
		h := newBackupTestHandlers(t)
		h.cfg.DataDir = t.TempDir()
		seedAdminShared(t)
		if _, err := db.DB.Exec(`INSERT INTO nodes (id, name, mode, ip_address, port, protocol, is_approved, status, cluster_token_hash)
			VALUES (502, 'edge-old', 'slave', '2001:db8::99', 8000, 'https', 1, 'offline', 'other-local-hash')`); err != nil {
			t.Fatal(err)
		}
		body := buildBackup(t, backupFixtureOptions{
			Sections: []string{"cluster"},
			Tables: map[string][]map[string]any{
				"nodes": {{
					"id": 503, "name": "edge-new", "mode": "slave", "ip_address": "2001:DB8::42",
					"port": 8000, "protocol": "https", "is_approved": 1,
					"cluster_token_hash": "backup-disaster-recovery-hash",
				}},
			},
			EmptyConfigIfNil: true,
		})
		rec := p3impDoJSON(p3impRouter(h), http.MethodPost, "/config/import?sections=cluster", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("导入 status=%d body=%s, want 200", rec.Code, rec.Body.String())
		}
		var hash string
		found := false
		rows, err := db.DB.Query(`SELECT ip_address, COALESCE(cluster_token_hash,'') FROM nodes`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var ip, hval string
			if err := rows.Scan(&ip, &hval); err != nil {
				t.Fatal(err)
			}
			if parsed := net.ParseIP(ip); parsed != nil && parsed.String() == "2001:db8::42" {
				found, hash = true, hval
			}
		}
		if !found || hash != "backup-disaster-recovery-hash" {
			t.Fatalf("全新灾备节点应沿用备份令牌哈希: found=%v hash=%q, want backup-disaster-recovery-hash", found, hash)
		}
	})
}
