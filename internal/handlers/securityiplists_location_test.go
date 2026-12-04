package handlers

// 名单详情按需富化归属地（2026-12-04 用户需求：封禁控制台「当前封禁」列表与 IP 快捷
// 弹框显示归属地，且不影响性能）：
//   GET /security/ip-lists/:id                  —— 不富化（其他名单页载荷与开销不变）
//   GET /security/ip-lists/:id?with_location=1  —— entries[].ip_location 与累犯表/事件日志
//       同源（enrichIPLocation 单源：保留地址前置拦截、无 xdb 降级空串、永不报错）；
//       CIDR 条目取掩码前的地址查（自动封禁 IPv6 按 /64 记账，带掩码查不出）。

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

type ipListEntryLocation struct {
	Value      string `json:"value"`
	IPLocation string `json:"ip_location"`
}

// Given 预置名单四条条目：保留地址 / 公网 / IPv6 /64 CIDR / 文档段 CIDR。
// When 分别不带参数、with_location=0、with_location=1 读详情。
// Then 前两次载荷不含 ip_location 且不查归属地；第三次逐条带 ip_location，
//
//	公网与 CIDR 条目各查一次库，CIDR 以掩码前的地址查。
func TestGetIPList_withLocationEnrichesEntries(t *testing.T) {
	// 改写 enrichIPLocationLookup 缝：本函数显式隔离（夹具内部那次不算，守卫只看本函数体）。
	withIsolatedGlobal(t)
	router := newAutobanTestEnv(t)
	id := autobanPresetID(t)
	seed := `[{"value":"10.1.2.3","remark":""},{"value":"93.184.216.77","remark":""},{"value":"2606:4700:abcd:1234::/64","remark":""},{"value":"203.0.113.0/24","remark":""}]`
	if _, err := db.DB.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`, seed, id); err != nil {
		t.Fatalf("seed entries: %v", err)
	}
	services.ResetIP2RegionSearcherForTest()
	t.Cleanup(services.ResetIP2RegionSearcherForTest)
	var lookedUp []string
	oldLookup := enrichIPLocationLookup
	enrichIPLocationLookup = func(ip string) string {
		lookedUp = append(lookedUp, ip)
		return "美国|0|0|0|US"
	}
	t.Cleanup(func() { enrichIPLocationLookup = oldLookup })
	enrichLocationCache.Lock()
	enrichLocationCache.entries = make(map[string]enrichLocationCacheEntry)
	enrichLocationCache.Unlock()
	t.Cleanup(func() {
		enrichLocationCache.Lock()
		enrichLocationCache.entries = make(map[string]enrichLocationCacheEntry)
		enrichLocationCache.Unlock()
	})

	path := "/security/ip-lists/" + strconv.Itoa(id)
	for _, query := range []string{"", "?with_location=0"} {
		rec := getRequest(t, router, path+query)
		if rec.Code != http.StatusOK {
			t.Fatalf("query=%q status=%d body=%s", query, rec.Code, rec.Body.String())
		}
		var resp struct {
			Data struct {
				Entries []map[string]json.RawMessage `json:"entries"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("query=%q parse: %v body=%s", query, err, rec.Body.String())
		}
		if len(resp.Data.Entries) != 4 {
			t.Fatalf("query=%q entries=%d, want 4", query, len(resp.Data.Entries))
		}
		for i, e := range resp.Data.Entries {
			if _, has := e["ip_location"]; has {
				t.Fatalf("query=%q entries[%d] 不应下发 ip_location: %s", query, i, e["ip_location"])
			}
		}
	}
	if len(lookedUp) != 0 {
		t.Fatalf("不带 with_location 时查了归属地: %v", lookedUp)
	}

	rec := getRequest(t, router, path+"?with_location=1")
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Data struct {
			Entries []ipListEntryLocation `json:"entries"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("parse: %v body=%s", err, rec.Body.String())
	}
	want := []ipListEntryLocation{
		{Value: "10.1.2.3", IPLocation: "保留地址"},
		{Value: "93.184.216.77", IPLocation: "美国"},
		{Value: "2606:4700:abcd:1234::/64", IPLocation: "美国"},
		{Value: "203.0.113.0/24", IPLocation: "保留地址"},
	}
	got := resp.Data.Entries
	if len(got) != len(want) {
		t.Fatalf("entries=%d, want %d body=%s", len(got), len(want), rec.Body.String())
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entries[%d]=%+v, want %+v", i, got[i], want[i])
		}
	}
	// 保留地址前置拦截、不进查库缝；CIDR 以掩码前的地址查。
	if want := []string{"93.184.216.77", "2606:4700:abcd:1234::"}; len(lookedUp) != 2 || lookedUp[0] != want[0] || lookedUp[1] != want[1] {
		t.Fatalf("查库地址=%v, want %v", lookedUp, want)
	}
}
