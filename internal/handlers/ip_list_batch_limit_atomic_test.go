package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// BatchAddIPsToList 生效条目上限（2000）与原子回滚契约：
// 上限按「生效中」条目计（AutobanActiveEntries 同源，已到期未清理条目不占名额）；
// 事务内每次净增生效条目（全新追加或覆盖已到期条目）都必须计入 activeCount，
// 一旦整批写入后生效数将超过上限，立即整批拒绝（400 security.ipListActiveEntryLimitReached）
// 并经事务回滚保证零部分落库；未超上限的正常批次与重复幂等跳过不受影响。

func ipListLimitTestIP(i int) string {
	return fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
}

func seedIPListLimitFixture(t *testing.T, name string, activeN int, expiredValues []string) (int, string) {
	t.Helper()
	id := ensureCustomTestList(t, name)
	entries := make([]models.IPListEntry, 0, activeN+len(expiredValues))
	for i := 1; i <= activeN; i++ {
		entries = append(entries, models.IPListEntry{Value: ipListLimitTestIP(i), Remark: "测试", CreatedAt: "2026-01-01 00:00:00"})
	}
	past := time.Now().UTC().Add(-2 * time.Hour).Format("2006-01-02 15:04:05")
	for _, v := range expiredValues {
		entries = append(entries, models.IPListEntry{Value: v, Remark: "已到期自动封禁", CreatedAt: "2026-01-01 00:00:00", ExpiresAt: past})
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	seedListEntriesByID(t, id, string(raw))
	return id, string(raw)
}

func readRawIPListEntries(t *testing.T, id int) string {
	t.Helper()
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE id=?`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestBatchAddIPsToList_ActiveEntryLimitAccounting(t *testing.T) {
	batchPath := func(id int) string { return fmt.Sprintf("/security/ip-lists/%d/ips/batch", id) }

	t.Run("brand_new_batch_crossing_2000_cap_rejected_atomically", func(t *testing.T) {
		// Given 名单已有 1999 条生效条目
		router := newAutobanTestEnv(t)
		id, beforeRaw := seedIPListLimitFixture(t, "批量上限原子拒绝A", 1999, nil)

		// When 单次批量提交 5 个全新 IP（落库后将为 2004 条生效）
		vals := make([]string, 0, 5)
		for i := 10001; i <= 10005; i++ {
			vals = append(vals, ipListLimitTestIP(i))
		}
		resp := postJSON(t, router, batchPath(id), map[string]any{"values": vals})

		// Then 400 稳定上限键拒绝，且整批零落库（仍为 1999 条生效、原始行未变）
		if resp.Code != http.StatusBadRequest {
			t.Errorf("1999 active + 5 new batch status=%d body=%s, want 400 limit rejection", resp.Code, resp.Body.String())
		}
		if resp.Code == http.StatusBadRequest && !strings.Contains(resp.Body.String(), "security.ipListActiveEntryLimitReached") {
			t.Errorf("400 must carry security.ipListActiveEntryLimitReached key, body=%s", resp.Body.String())
		}
		if got := len(services.AutobanActiveEntries(readIPListEntriesByID(t, id))); got != 1999 {
			t.Errorf("active entries after rejected batch = %d, want unchanged 1999", got)
		}
		if afterRaw := readRawIPListEntries(t, id); afterRaw != beforeRaw {
			t.Errorf("rejected batch must not dirty-write entries column (partial batch persisted)")
		}
	})

	t.Run("mixed_duplicates_overwrites_and_new_values_respect_atomic_cap", func(t *testing.T) {
		// Given 1995 条生效 + 3 条已到期未清理同名候选（不在生效集）
		router := newAutobanTestEnv(t)
		expiredVals := []string{ipListLimitTestIP(5001), ipListLimitTestIP(5002), ipListLimitTestIP(5003)}
		id, beforeRaw := seedIPListLimitFixture(t, "批量上限混合回滚B", 1995, expiredVals)

		// When 批量包含：1 个已生效重复项（跳过不占额度）+ 3 个覆盖已到期项（净增生效）+ 3 个全新项
		// 净增生效 = 3 + 3 = 6 → 1995 + 6 = 2001 超上限，应整批回滚（连已到期覆盖也不得提交一半）
		vals := []string{ipListLimitTestIP(10), expiredVals[0], expiredVals[1], expiredVals[2],
			ipListLimitTestIP(10001), ipListLimitTestIP(10002), ipListLimitTestIP(10003)}
		resp := postJSON(t, router, batchPath(id), map[string]any{"values": vals})

		// Then 整批 400 且零落库（生效仍 1995，原始 JSON 逐字不变）
		if resp.Code != http.StatusBadRequest {
			t.Errorf("mixed batch exceeding 2000 after net-new accounting status=%d body=%s, want 400", resp.Code, resp.Body.String())
		}
		if resp.Code == http.StatusBadRequest && !strings.Contains(resp.Body.String(), "security.ipListActiveEntryLimitReached") {
			t.Errorf("400 must carry limit key, body=%s", resp.Body.String())
		}
		if got := len(services.AutobanActiveEntries(readIPListEntriesByID(t, id))); got != 1995 {
			t.Errorf("active count after atomic rollback = %d, want 1995 (no half-applied expired overwrites)", got)
		}
		if afterRaw := readRawIPListEntries(t, id); afterRaw != beforeRaw {
			t.Errorf("mixed rejected batch must leave stored entries byte-identical")
		}
	})

	t.Run("exact_2000_boundary_allowed_and_list_remains_consistent", func(t *testing.T) {
		// Given 1995 条生效
		router := newAutobanTestEnv(t)
		id, _ := seedIPListLimitFixture(t, "批量上限边界C", 1995, nil)

		// When 批量追加 5 个全新 IP 恰好达到 2000
		vals := make([]string, 0, 5)
		for i := 10001; i <= 10005; i++ {
			vals = append(vals, ipListLimitTestIP(i))
		}
		resp := postJSON(t, router, batchPath(id), map[string]any{"values": vals})
		// Then 200 放行，生效恰为 2000（不超也不多算）
		if resp.Code != http.StatusOK {
			t.Fatalf("1995 + 5 batch should succeed at exact cap, got %d body=%s", resp.Code, resp.Body.String())
		}
		if got := len(services.AutobanActiveEntries(readIPListEntriesByID(t, id))); got != 2000 {
			t.Fatalf("active entries after exact-cap batch = %d, want 2000", got)
		}

		// And 此后单条添加仍按上限 400、名单可读可删可恢复
		single := postJSON(t, router, fmt.Sprintf("/security/ip-lists/%d/ips", id), map[string]any{"value": ipListLimitTestIP(10006)})
		if single.Code != http.StatusBadRequest {
			t.Fatalf("single add above cap must stay 400, got %d body=%s", single.Code, single.Body.String())
		}
		rem := postJSON(t, router, fmt.Sprintf("/security/ip-lists/%d/remove-ip", id), map[string]any{"value": ipListLimitTestIP(1)})
		if rem.Code != http.StatusOK {
			t.Fatalf("remove-ip must remain usable to recover from cap: %d %s", rem.Code, rem.Body.String())
		}
		afterOne := postJSON(t, router, batchPath(id), map[string]any{"values": []string{ipListLimitTestIP(10007)}})
		if afterOne.Code != http.StatusOK {
			t.Fatalf("batch add below cap after removal must succeed: %d %s", afterOne.Code, afterOne.Body.String())
		}
	})

	t.Run("under_cap_batch_with_duplicates_succeeds", func(t *testing.T) {
		// Given 1998 条生效
		router := newAutobanTestEnv(t)
		id, _ := seedIPListLimitFixture(t, "批量未达上限D", 1998, nil)
		// When 批次带 2 个已生效重复值 + 1 个全新值
		resp := postJSON(t, router, batchPath(id), map[string]any{
			"values": []string{ipListLimitTestIP(1), ipListLimitTestIP(2), ipListLimitTestIP(10001)},
		})
		// Then 200 且只新增 1 条
		if resp.Code != http.StatusOK {
			t.Fatalf("under-cap batch must succeed, got %d body=%s", resp.Code, resp.Body.String())
		}
		if got := len(services.AutobanActiveEntries(readIPListEntriesByID(t, id))); got != 1999 {
			t.Fatalf("active entries = %d, want 1999", got)
		}
	})
}
