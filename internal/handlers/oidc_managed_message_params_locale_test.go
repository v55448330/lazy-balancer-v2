package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// renderOIDCRejectionsInEnglish 用前端真实 apiMessageText（locale='en'）渲染接口响应体；
// 若响应改走结构化文案节点，则用同一前端的 renderMessageNode 渲染。
func renderOIDCRejectionsInEnglish(t *testing.T, bodies []json.RawMessage) []string {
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
const bodies = JSON.parse(fs.readFileSync(0, 'utf8'));
const findNode = (v) => {
  if (!v || typeof v !== 'object') return null;
  if (typeof v.key === 'string' || Array.isArray(v.parts)) return v;
  for (const child of Object.values(v)) {
    const hit = findNode(child);
    if (hit) return hit;
  }
  return null;
};
const out = bodies.map((body) => {
  const direct = apiMessageText(body, 'en');
  if (direct !== null) return direct;
  const node = findNode(body.data) || findNode(body.message_node) || findNode(body.error_node);
  if (node) {
    const rendered = renderMessageNode(node, 'en');
    if (rendered !== null) return rendered;
  }
  return typeof body.message === 'string' ? body.message : '';
});
process.stdout.write(JSON.stringify(out));
`
	payload, err := json.Marshal(bodies)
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

func TestOIDCManagedWriteGate_EnglishRendersWithoutChineseParams(t *testing.T) {
	h := newBackupTestHandlers(t)
	seedUserAuditTest(t, 1, "admin", "admin", true)
	if _, err := db.DB.Exec(`INSERT INTO users (id,username,password_hash,display_name,role,is_enabled,auth_provider) VALUES (7,'sso-alice','hash','Old Name','user',1,'oidc')`); err != nil {
		t.Fatal(err)
	}

	// Given：OIDC 托管用户（username/display_name/password 均由 IdP 托管）与三条触发写保护的真实接口请求。
	requests := []struct {
		name    string
		method  string
		path    string
		body    string
		actorID int
		role    string
		admin   bool
	}{
		{"admin_rename_username_and_display_name", http.MethodPut, "/users/7", `{"username":"renamed","display_name":"New Name"}`, 1, "admin", true},
		{"self_change_display_name", http.MethodPatch, "/users/me", `{"display_name":"New Nick"}`, 7, "user", false},
		{"self_change_password", http.MethodPatch, "/users/me", `{"password":"NewPass1234"}`, 7, "user", false},
	}

	bodies := make([]json.RawMessage, 0, len(requests))
	rawBodies := make([]string, 0, len(requests))
	for _, tc := range requests {
		// When：调用管理员修改或自助修改接口，触发 OIDC 托管字段写保护 400。
		var code int
		var raw []byte
		if tc.admin {
			rec := serveUserMutation(h, tc.method, tc.path, tc.body, tc.actorID, h.UpdateUser)
			code, raw = rec.Code, rec.Body.Bytes()
		} else {
			rec := serveUserMutationAs(h, tc.method, tc.path, tc.body, tc.actorID, tc.role, h.UpdateCurrentUser)
			code, raw = rec.Code, rec.Body.Bytes()
		}
		// Then 1：HTTP 状态为 400 且响应携带稳定 message_key。
		if code != http.StatusBadRequest {
			t.Fatalf("%s: 期望 400，实际 %d body=%s", tc.name, code, raw)
		}
		var parsed map[string]any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			t.Fatalf("%s: 响应非 JSON: %v", tc.name, err)
		}
		if key, _ := parsed["message_key"].(string); key == "" {
			t.Errorf("%s: 响应缺少稳定 message_key: %s", tc.name, raw)
		}
		bodies = append(bodies, json.RawMessage(append([]byte(nil), raw...)))
		rawBodies = append(rawBodies, string(raw))
	}

	// Then 2：前端按英文词条渲染后的最终提示不含中文汉字或中文标点。
	rendered := renderOIDCRejectionsInEnglish(t, bodies)
	han := regexp.MustCompile(`\p{Han}`)
	zhPunct := regexp.MustCompile(`[、；，：（）]`)
	for i, text := range rendered {
		if text == "" {
			t.Errorf("%s: 英文渲染结果为空（回落或模板槽位不匹配）body=%s", requests[i].name, rawBodies[i])
			continue
		}
		if han.MatchString(text) || zhPunct.MatchString(text) {
			t.Errorf("%s: 英文界面 OIDC 托管字段拒绝提示夹带中文: %q (wire=%s)", requests[i].name, text, rawBodies[i])
		}
	}
}
