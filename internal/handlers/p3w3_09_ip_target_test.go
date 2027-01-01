package handlers

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func p3w3_09_seedPlainList(t *testing.T, name, value string) int64 {
	t.Helper()
	res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system) VALUES (?,'','自定义',?,0)`, name, fmt.Sprintf(`[{"value":%q}]`, value))
	if err != nil {
		t.Fatalf("seed ip list: %v", err)
	}
	id, _ := res.LastInsertId()
	return id
}

func p3w3_09_listEntries(t *testing.T, id int64) string {
	t.Helper()
	var s string
	if err := db.DB.QueryRow(`SELECT entries FROM security_ip_lists WHERE id=?`, id).Scan(&s); err != nil {
		t.Fatalf("query entries: %v", err)
	}
	return s
}

// 目标：显式给出不存在的正数 target_list_id 时，即使带了另一已有列表的 name 也必须报 not_found，不得回退覆盖同名列表。
func TestP3W3_09_SyncIPExplicitIDMismatchRejected(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	listID := p3w3_09_seedPlainList(t, "办公网目标", "1.1.1.1")

	payload := `{"entries":["8.8.8.8"],"target_list_id":999999,"target_list_name":"办公网目标","write_mode":"replace"}`
	v, err := host.SyncIPListTarget(json.RawMessage(payload))

	stored := p3w3_09_listEntries(t, listID)
	if err == nil || !strings.Contains(err.Error(), "target_list_not_found") {
		t.Errorf("显式不存在 ID 与同名另一列表同传应报 target_list_not_found，实际 v=%v err=%v", v, err)
	}
	if !strings.Contains(stored, "1.1.1.1") || strings.Contains(stored, "8.8.8.8") {
		t.Errorf("已有列表条目不得被错位载荷覆盖，实际 entries=%s", stored)
	}
}

// 正常对照：只传名称（ID=0）仍可定位并追加；显式正确 ID 也可正常写入。
func TestP3W3_09_SyncIPNameOnlyStillWorks(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	listID := p3w3_09_seedPlainList(t, "办公网正常", "1.1.1.1")

	m := mustSyncList(t, host, `{"entries":["2.2.2.2"],"target_list_name":"办公网正常","write_mode":"append"}`)
	if m["list_id"] != float64(listID) && toInt(m["list_id"]) != int(listID) {
		t.Fatalf("按名称定位到错误列表: %+v", m)
	}
	if got := p3w3_09_listEntries(t, listID); !strings.Contains(got, "1.1.1.1") || !strings.Contains(got, "2.2.2.2") {
		t.Fatalf("按名称追加应保留原条目并加入新条目，got %s", got)
	}

	m2 := mustSyncList(t, host, fmt.Sprintf(`{"entries":["3.3.3.3"],"target_list_id":%d,"target_list_name":"办公网正常","write_mode":"replace"}`, listID))
	if toInt(m2["current_count"]) != 1 {
		t.Fatalf("正确 ID 与一致名称写入失败: %+v", m2)
	}
}
