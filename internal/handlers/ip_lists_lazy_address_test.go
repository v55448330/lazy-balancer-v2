package handlers

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// Lazy 地址名单（商业 IP 情报库的两个分级）是文件化的系统名单：DB 行 entries 恒为
// 空，名单列表接口的条数不得停留在 0，须取最近一次同步的真实条数；显示键须稳定，
// 前端才能按语言显示「Lazy 地址库（一级/二级）」而不是库存母本名。
func TestListIPLists_lazyAddressTiersCarrySyncedEntryCountsAndPresetKeys(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newIPListRouter(t)
	lists := db.CommercialSystemLists()
	if len(lists) != 2 {
		t.Fatalf("商业地址名单种子数=%d, want 2", len(lists))
	}
	for _, item := range lists {
		if _, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, entries, system) VALUES (?, '', 1)`, item.Name); err != nil {
			t.Fatalf("seed %s: %v", item.Name, err)
		}
	}
	if _, err := db.DB.Exec(`UPDATE lazysoft_ip_feed SET version='2026.12.19.test', tier1_count=7, tier2_count=3, synced_at='2026-12-19 03:00:00' WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	rec := getRequest(t, router, "/security/ip-lists")
	if rec.Code != http.StatusOK {
		t.Fatalf("list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data []struct {
			Name       string `json:"name"`
			NameKey    string `json:"name_key"`
			EntryCount int    `json:"entry_count"`
			System     bool   `json:"system"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{lists[0].Name: 7, lists[1].Name: 3}
	wantKey := map[string]string{
		lists[0].Name: "default_preset.lazyAddressTier1",
		lists[1].Name: "default_preset.lazyAddressTier2",
	}
	seen := map[string]bool{}
	for _, row := range resp.Data {
		if _, ok := want[row.Name]; !ok {
			continue
		}
		seen[row.Name] = true
		if !row.System {
			t.Errorf("%s 须为系统名单", row.Name)
		}
		if row.EntryCount != want[row.Name] {
			t.Errorf("%s 条数=%d, want %d（取最近一次同步的真实条数）", row.Name, row.EntryCount, want[row.Name])
		}
		if row.NameKey != wantKey[row.Name] {
			t.Errorf("%s 显示键=%q, want %q", row.Name, row.NameKey, wantKey[row.Name])
		}
	}
	for name := range want {
		if !seen[name] {
			t.Errorf("名单列表缺少 %s", name)
		}
	}
}

// writeLazyTierFilesForTest 在当前 waf 目录写入两级名单文件（installed 要求本地数据在位）。
func writeLazyTierFilesForTest(t *testing.T) {
	t.Helper()
	for _, item := range db.CommercialSystemLists() {
		if err := os.WriteFile(filepath.Join(services.WafDir(), "threat-"+item.Source+".iplist"), []byte("203.0.113.0/24\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// 内置地址名单目录的 installed 必须同时满足「库内有同步状态」与「本地名单文件在位」：
// 引用名单据 installed 决定两级名单可选与否；waf 目录未持久化或还原剥离了付费内容的
// 备份之后，只剩库内状态的节点不得把名单当成已有数据。
func TestListBuiltinThreatLists_installedRequiresLocalData(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newIPListRouter(t)
	router.GET("/security/threat-lists/builtin", (&Handlers{}).ListBuiltinThreatLists)
	if _, err := db.DB.Exec(`UPDATE lazysoft_ip_feed SET version='2026.12.19.test', tier1_count=7, tier2_count=3, synced_at='2026-12-19 03:00:00' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	installed := func() bool {
		rec := getRequest(t, router, "/security/threat-lists/builtin")
		if rec.Code != http.StatusOK {
			t.Fatalf("builtin status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp struct {
			Data struct {
				Installed bool `json:"installed"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp.Data.Installed
	}
	if installed() {
		t.Fatal("库内有同步状态但名单文件不在：installed 不得为 true")
	}
	restore := services.OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	writeLazyTierFilesForTest(t)
	if !installed() {
		t.Fatal("同步状态与名单文件都在：installed 应为 true")
	}
}
