package handlers

// 自定义规则的来源 IP 条件引用 IP 名单：保存时名单必须存在；被启用规则引用的名单
// 禁止删除；名单的引用面展示包含规则引用。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func newCustomRuleFullRouter(t *testing.T) *gin.Engine {
	t.Helper()
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(fakeCaddy.Close)
	gin.SetMode(gin.TestMode)
	h := &Handlers{caddyService: services.NewCaddyService(fakeCaddy.URL)}
	router := gin.New()
	router.POST("/security/custom-rules", h.CreateSecurityCustomRule)
	router.PUT("/security/custom-rules/:id", h.UpdateSecurityCustomRule)
	router.GET("/security/ip-lists", h.ListIPLists)
	router.POST("/security/ip-lists", h.CreateIPList)
	router.DELETE("/security/ip-lists/:id", h.DeleteIPList)
	return router
}

type ruleTestResponse struct {
	Code       int    `json:"code"`
	MessageKey string `json:"message_key"`
	Data       struct {
		Matched     bool `json:"matched"`
		Interrupted bool `json:"interrupted"`
		Action      string
		Conditions  []struct {
			Index int  `json:"index"`
			Hit   bool `json:"hit"`
		} `json:"conditions"`
		Request struct {
			Method string `json:"method"`
			URI    string `json:"uri"`
		} `json:"request"`
	} `json:"data"`
}

func postJSONRaw(t *testing.T, g *gin.Engine, path string, body any) (int, ruleTestResponse, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	g.ServeHTTP(rec, req)
	var out ruleTestResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out, rec.Body.String()
}

// 保存规则：引用的 IP 名单必须存在（禁用→启用同样过这道门）。
func TestCustomRule_ipListRefsMustExistOnSave(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	g := newCustomRuleFullRouter(t)
	body := func(ids []int64) map[string]any {
		return map[string]any{
			"name": "名单拦截", "action": "block", "score": 5,
			"conditions": []map[string]any{{"target": "client_ip", "operator": "in", "ip_list_ids": ids}},
		}
	}
	// When 引用不存在的名单
	code, out, raw := postJSONRaw(t, g, "/security/custom-rules", body([]int64{999}))
	if code != http.StatusBadRequest || out.MessageKey != "security.customRuleIpListNotFound" {
		t.Fatalf("引用不存在的名单 status=%d key=%q body=%s", code, out.MessageKey, raw)
	}
	var count int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_custom_rules`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("被拒的规则不得落库: %d", count)
	}
	// Then 引用在位的名单可保存
	updateRule := func(id int64, body map[string]any) (int, string, string) {
		traw, _ := json.Marshal(body)
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/security/custom-rules/%d", id), bytes.NewReader(traw))
		req.Header.Set("Content-Type", "application/json")
		g.ServeHTTP(rec, req)
		var out ruleTestResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out.MessageKey, rec.Body.String()
	}
	// 禁用中的规则可以保留悬挂引用继续编辑（只在重新启用时拦截）
	if _, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled) VALUES ('禁用带悬挂', '[{"target":"client_ip","operator":"in","ip_list_ids":[999]}]', 'block', 5, 0)`); err != nil {
		t.Fatal(err)
	}
	var disabledID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_custom_rules WHERE name='禁用带悬挂'`).Scan(&disabledID); err != nil {
		t.Fatal(err)
	}
	if code, key, body := updateRule(disabledID, map[string]any{"description": "只改描述"}); code != http.StatusOK {
		t.Fatalf("禁用规则带悬挂引用改描述应可保存: status=%d key=%s body=%s", code, key, body)
	}
	if code, key, body := updateRule(disabledID, map[string]any{"enabled": true}); code != http.StatusBadRequest || key != "security.customRuleIpListNotFound" {
		t.Fatalf("悬挂引用的禁用规则不应可启用: status=%d key=%s body=%s", code, key, body)
	}

	res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, entries) VALUES ('办公网', '["203.0.113.0/24"]')`)
	if err != nil {
		t.Fatal(err)
	}
	listID, _ := res.LastInsertId()
	code, _, raw = postJSONRaw(t, g, "/security/custom-rules", body([]int64{listID}))
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("引用在位名单应可保存 status=%d body=%s", code, raw)
	}
	// Then 名单随后被删：规则仍在但引用悬挂 → 重新保存/启用该规则被拒
	var ruleID int64
	if err := db.DB.QueryRow(`SELECT id FROM security_custom_rules LIMIT 1`).Scan(&ruleID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`DELETE FROM security_ip_lists WHERE id=?`, listID); err != nil {
		t.Fatal(err)
	}
	raw2, _ := json.Marshal(map[string]any{"enabled": true})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/security/custom-rules/%d", ruleID), bytes.NewReader(raw2))
	req.Header.Set("Content-Type", "application/json")
	g.ServeHTTP(rec, req)
	var out2 ruleTestResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &out2)
	if rec.Code != http.StatusBadRequest || out2.MessageKey != "security.customRuleIpListNotFound" {
		t.Fatalf("悬挂引用的规则不应被重新启用 status=%d key=%q body=%s", rec.Code, out2.MessageKey, rec.Body.String())
	}
}

// 被启用规则引用的名单禁止删除（与策略引用同口径 409）；禁用规则不阻止。
func TestDeleteIPList_blockedByEnabledCustomRuleRef(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	g := newIPListRouter(t)
	newList := func(t *testing.T) int64 {
		t.Helper()
		res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, entries) VALUES ('名单', '["203.0.113.1"]')`)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	del := func(t *testing.T, id int64) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/security/ip-lists/%d", id), nil))
		return rec.Code, rec.Body.String()
	}
	enabledID := newList(t)
	if _, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled) VALUES ('引用名单', ?, 'block', 5, 1)`, fmt.Sprintf(`[{"target":"client_ip","operator":"in","ip_list_ids":[%d]}]`, enabledID)); err != nil {
		t.Fatal(err)
	}
	if code, body := del(t, enabledID); code != http.StatusConflict || !bytes.Contains([]byte(body), []byte("security.ipListInUseByCustomRules")) {
		t.Fatalf("被启用规则引用的名单应 409: status=%d body=%s", code, body)
	}
	// 名单的引用面展示包含规则
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/security/ip-lists", nil))
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"ref_custom_rules":[{"id":`)) {
		t.Fatalf("名单引用面未包含规则引用: %s", rec.Body.String())
	}
	// 禁用规则不阻止删除
	disabledID := newList(t)
	if _, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled) VALUES ('已禁用', ?, 'block', 5, 0)`, fmt.Sprintf(`[{"target":"client_ip","operator":"in","ip_list_ids":[%d]}]`, disabledID)); err != nil {
		t.Fatal(err)
	}
	if code, body := del(t, disabledID); code != http.StatusOK {
		t.Fatalf("仅禁用规则引用的名单应可删除: status=%d body=%s", code, body)
	}
}

// 只被自定义规则引用的名单，「引用数」要把规则引用算进去——此前引用数只数策略引用，
// 列表显示 0、悬浮却列出引用它的规则、删除被 409 拒绝（同一行的三个事实互相矛盾）。
func TestIPListRefView_countsCustomRuleReferences(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	g := newCustomRuleFullRouter(t)
	res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, entries) VALUES ('只被规则引用', '["203.0.113.1"]')`)
	if err != nil {
		t.Fatal(err)
	}
	listID, _ := res.LastInsertId()
	if _, err := db.DB.Exec(`INSERT INTO security_custom_rules (name, conditions, action, score, enabled) VALUES ('引用名单', ?, 'block', 5, 1)`, fmt.Sprintf(`[{"target":"client_ip","operator":"in","ip_list_ids":[%d]}]`, listID)); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/security/ip-lists", nil))
	var out struct {
		Data []struct {
			ID              int               `json:"id"`
			RefCount        int               `json:"ref_count"`
			RefCountEnabled int               `json:"ref_count_enabled"`
			RefCustomRules  []json.RawMessage `json:"ref_custom_rules"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("parse: %v (%s)", err, rec.Body.String())
	}
	found := false
	for _, row := range out.Data {
		if row.ID != int(listID) {
			continue
		}
		found = true
		if row.RefCount != 1 || row.RefCountEnabled != 1 || len(row.RefCustomRules) != 1 {
			t.Fatalf("只被启用规则引用的名单: ref_count=%d ref_count_enabled=%d ref_custom_rules=%d，应为 1/1/1", row.RefCount, row.RefCountEnabled, len(row.RefCustomRules))
		}
	}
	if !found {
		t.Fatalf("列表里没有这条名单: %s", rec.Body.String())
	}

	// 三类引用并存：策略引用（含禁用的）+ 规则引用 + 受信代理——引用数是总和，启用数只数启用的
	row := ipListRow{ID: 5}
	applyIPListRefView(&row,
		map[int64][]ipListRefPolicy{5: {{ID: 1, Enabled: true}, {ID: 2, Enabled: false}}},
		map[int64]bool{5: true},
		map[int64][]ipListRefCustomRule{5: {{ID: 7, Enabled: true}, {ID: 8, Enabled: false}}})
	if row.RefCount != 5 || row.RefCountEnabled != 3 {
		t.Fatalf("三类引用并存: ref_count=%d ref_count_enabled=%d，应为 5/3", row.RefCount, row.RefCountEnabled)
	}
	// 没有任何引用：两个计数都是 0
	zero := ipListRow{ID: 6}
	applyIPListRefView(&zero, map[int64][]ipListRefPolicy{}, map[int64]bool{}, map[int64][]ipListRefCustomRule{})
	if zero.RefCount != 0 || zero.RefCountEnabled != 0 {
		t.Fatalf("无引用: ref_count=%d ref_count_enabled=%d，应为 0/0", zero.RefCount, zero.RefCountEnabled)
	}
}

func TestImportedCustomRuleIPListRefs_mustExist(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	rows := []map[string]any{{"id": float64(1), "name": "r", "conditions": `[{"target":"client_ip","operator":"in","ip_list_ids":[5]}]`, "action": "block", "score": float64(5), "enabled": float64(1)}}
	if err := validateImportedCustomRuleIPListRefs(context.Background(), db.DB, map[string][]map[string]any{"security_custom_rules": rows, "security_ip_lists": {{"id": float64(6)}}}); err == nil {
		t.Fatal("引用备份内不存在的名单应被拒绝")
	}
	if err := validateImportedCustomRuleIPListRefs(context.Background(), db.DB, map[string][]map[string]any{"security_custom_rules": rows, "security_ip_lists": {{"id": float64(5)}}}); err != nil {
		t.Fatalf("引用备份内名单应通过: %v", err)
	}
	// 未携带名单表：以当前库为准（库里没有 id 999999 的名单 → 拒绝）
	missingRows := []map[string]any{{"id": float64(1), "name": "r", "conditions": `[{"target":"client_ip","operator":"in","ip_list_ids":[999999]}]`}}
	if err := validateImportedCustomRuleIPListRefs(context.Background(), db.DB, map[string][]map[string]any{"security_custom_rules": missingRows}); err == nil {
		t.Fatal("未携带名单表时应按当前库校验")
	}
}

// 场景拥有的地址列表禁止删除（与托管策略同口径）：此前只靠「被托管策略
// 引用」间接拦——场景一关就能删，下次应用又被重建。普通自定义名单不受影响。
func TestDeleteIPList_blockedForScenarioOwnedList(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	g := newIPListRouter(t)
	del := func(t *testing.T, id int64) (int, string) {
		t.Helper()
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/security/ip-lists/%d", id), nil))
		return rec.Code, rec.Body.String()
	}
	owned, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, entries, scenario_key) VALUES ('信任名单地址列表', '["203.0.113.1"]', 'trustSources')`)
	if err != nil {
		t.Fatal(err)
	}
	ownedID, _ := owned.LastInsertId()
	code, body := del(t, ownedID)
	if code != http.StatusBadRequest || !strings.Contains(body, "security.scenarioPolicyLocked") {
		t.Fatalf("场景名单必须拒删 status=%d body=%s", code, body)
	}
	var still int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE id=?`, ownedID).Scan(&still); err != nil || still != 1 {
		t.Fatalf("被拒后名单必须仍在 rows=%d err=%v", still, err)
	}
	// 回归：普通自定义名单照常可删。
	plain, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, entries) VALUES ('办公网', '["10.0.0.0/8"]')`)
	if err != nil {
		t.Fatal(err)
	}
	plainID, _ := plain.LastInsertId()
	if code, body := del(t, plainID); code != http.StatusOK {
		t.Fatalf("普通名单必须可删 status=%d body=%s", code, body)
	}
}
