package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

func seedListEntriesByID(t *testing.T, id int, entries string) {
	t.Helper()
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`, entries, id); err != nil {
		t.Fatal(err)
	}
}

// 名单原子批量导入（2026-12-31 裁定）：一次事务写入全部新增条目，任一非法整批回滚零落库；
// 已存在/批次内重复幂等跳过；只读系统名单拒绝；自动封禁预置名单按手动封禁备注处理。

func readIPListEntriesByID(t *testing.T, id int) []models.IPListEntry {
	t.Helper()
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE id=?`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var out []models.IPListEntry
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func ensureCustomTestList(t *testing.T, name string) int {
	t.Helper()
	var id int
	err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, name).Scan(&id)
	if err == nil {
		return id
	}
	res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, description, category, entries, system, created_at, updated_at) VALUES (?, '', '自定义', '[]', 0, datetime('now'), datetime('now'))`, name)
	if err != nil {
		t.Fatal(err)
	}
	newID, _ := res.LastInsertId()
	return int(newID)
}

func TestBatchAddIPsToList_AtomicAllOrNothing(t *testing.T) {
	router := newAutobanTestEnv(t)
	id := ensureCustomTestList(t, "批量原子测试名单")
	seedListEntriesByID(t, id, `[]`)

	// 含 1 条非法 IP（夹在中间）：必须整批 400 且一条都不落库。
	badResp := postJSON(t, router, fmt.Sprintf("/security/ip-lists/%d/ips/batch", id), map[string]any{
		"values": []string{"203.0.113.1", "203.0.113.2", "999.999.1.1", "203.0.113.4"},
	})
	if badResp.Code != http.StatusBadRequest {
		t.Fatalf("batch containing invalid IP must return 400, got %d body=%s", badResp.Code, badResp.Body.String())
	}
	if got := readIPListEntriesByID(t, id); len(got) != 0 {
		t.Fatalf("atomic batch must NOT persist any prefix items on failure, found %d entries: %+v", len(got), got)
	}

	// 全部合法时一次提交写入全部 4 条。
	okResp := postJSON(t, router, fmt.Sprintf("/security/ip-lists/%d/ips/batch", id), map[string]any{
		"values": []string{"203.0.113.1", "203.0.113.2", "198.51.100.0/24", " 203.0.113.5 "},
	})
	if okResp.Code != http.StatusOK {
		t.Fatalf("valid batch must return 200, got %d body=%s", okResp.Code, okResp.Body.String())
	}
	entries := readIPListEntriesByID(t, id)
	if len(entries) != 4 {
		t.Fatalf("expected 4 entries after valid batch, got %d: %+v", len(entries), entries)
	}
}

func TestBatchAddIPsToList_IdempotentSkipAndDuplicateDedup(t *testing.T) {
	router := newAutobanTestEnv(t)
	id := ensureCustomTestList(t, "批量幂等测试名单")
	seedListEntriesByID(t, id, `[{"value":"203.0.113.10","remark":"已有"}]`)

	resp := postJSON(t, router, fmt.Sprintf("/security/ip-lists/%d/ips/batch", id), map[string]any{
		"values": []string{"203.0.113.10", "203.0.113.11", "203.0.113.11", "203.0.113.12"},
	})
	if resp.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s, want 200", resp.Code, resp.Body.String())
	}
	entries := readIPListEntriesByID(t, id)
	if len(entries) != 3 {
		t.Fatalf("expected 3 unique entries after dedup + existing skip, got %d: %+v", len(entries), entries)
	}
	bodyMap := map[string]any{}
	_ = json.Unmarshal(resp.Body.Bytes(), &bodyMap)
	data, _ := bodyMap["data"].(map[string]any)
	if data == nil || fmt.Sprint(data["added"]) != "2" {
		t.Fatalf("expected response data.added == 2, got %s", resp.Body.String())
	}
}

func TestBatchAddIPsToList_RejectsEmptyAndSystemReadOnly(t *testing.T) {
	router := newAutobanTestEnv(t)
	id := ensureCustomTestList(t, "批量只读测试名单")
	emptyResp := postJSON(t, router, fmt.Sprintf("/security/ip-lists/%d/ips/batch", id), map[string]any{"values": []string{}})
	if emptyResp.Code != http.StatusBadRequest {
		t.Fatalf("empty values array must return 400, got %d", emptyResp.Code)
	}

	// 系统只读威胁名单（非自动封禁预置名单）拒绝写入。
	roID := ensureCustomTestList(t, "测试只读威胁库名单")
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET system=1, name='测试只读威胁库名单' WHERE id=?`, roID); err != nil {
		t.Fatal(err)
	}
	seedListEntriesByID(t, roID, `[]`)
	roResp := postJSON(t, router, fmt.Sprintf("/security/ip-lists/%d/ips/batch", roID), map[string]any{"values": []string{"203.0.113.99"}})
	if roResp.Code != http.StatusBadRequest {
		t.Fatalf("system read-only list batch add must return 400, got %d body=%s", roResp.Code, roResp.Body.String())
	}
	if got := readIPListEntriesByID(t, roID); len(got) != 0 {
		t.Fatalf("system read-only list must stay untouched, got %+v", got)
	}

	// 自动封禁预置名单允许手动批量追加，备注与单条手动追加同口径（手动封禁）。
	abID := autobanPresetID(t)
	abResp := postJSON(t, router, fmt.Sprintf("/security/ip-lists/%d/ips/batch", abID), map[string]any{"values": []string{"192.0.2.55"}})
	if abResp.Code != http.StatusOK {
		t.Fatalf("autoban preset list manual batch add must succeed, got %d body=%s", abResp.Code, abResp.Body.String())
	}
	abEntries := readIPListEntriesByID(t, abID)
	foundManual := false
	for _, e := range abEntries {
		if e.Value == "192.0.2.55" && e.Remark == services.AutobanManualUnbanRemark {
			foundManual = true
		}
	}
	if !foundManual {
		t.Fatalf("autoban preset manual entry must carry remark=%q, got %+v", services.AutobanManualUnbanRemark, abEntries)
	}
}
