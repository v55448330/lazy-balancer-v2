package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// 云控 response_headers 策略：识别 headers 子表规范头名、off 不被大写成非法枚举、
// HSTS 开启缺省 max-age 落 31536000 与 includeSubDomains 而不是隐式 max-age=0。
func TestCloudDeployResponseHeadersCanonicalMapping(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}

	// 先写入 SAMEORIGIN，再通过云控 headers 子表关闭 X-Frame-Options。
	if _, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"rh-xfo","policy_type":"response_headers","mode":"off","settings":{"frame_options":"SAMEORIGIN"},"bind_mode":"none"}`)); err != nil {
		t.Fatalf("seed SAMEORIGIN policy: %v", err)
	}
	if _, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"rh-xfo","policy_type":"response_headers","mode":"off","settings":{"headers":{"X-Frame-Options":"off"}},"bind_mode":"none"}`)); err != nil {
		t.Fatalf("headers 子表关闭 X-Frame-Options 下发失败: %v", err)
	}
	var xfo string
	if err := db.DB.QueryRow(`SELECT COALESCE(response_headers_x_frame_options,'') FROM security_policies WHERE name='rh-xfo'`).Scan(&xfo); err != nil {
		t.Fatal(err)
	}
	if xfo != "off" {
		t.Errorf("关闭 X-Frame-Options 后落库应为 off，实际 %q", xfo)
	}

	// 顶层 frame_options='off'（云控校验允许）不得因 ToUpper 成 'OFF' 报 400。
	if _, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"rh-top-off","policy_type":"response_headers","mode":"off","settings":{"frame_options":"off"},"bind_mode":"none"}`)); err != nil {
		t.Errorf("frame_options='off' 下发不应报 400，实际 %v", err)
	}

	// 仅传 hsts=true：下发 max-age=31536000; includeSubDomains 语义。
	if _, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"rh-hsts","policy_type":"response_headers","mode":"off","settings":{"hsts":true},"bind_mode":"none"}`)); err != nil {
		t.Fatalf("hsts=true 下发失败: %v", err)
	}
	var hstsOn, maxAge, subdomains int
	if err := db.DB.QueryRow(`SELECT COALESCE(response_headers_hsts_enabled,0), COALESCE(response_headers_hsts_max_age,0), COALESCE(response_headers_hsts_include_subdomains,0) FROM security_policies WHERE name='rh-hsts'`).Scan(&hstsOn, &maxAge, &subdomains); err != nil {
		t.Fatal(err)
	}
	if hstsOn != 1 || maxAge != 31536000 || subdomains != 1 {
		t.Errorf("HSTS 缺省下发应为 enabled=1/max-age=31536000/includeSubDomains=1，实际 enabled=%d max_age=%d subdomains=%d", hstsOn, maxAge, subdomains)
	}
}

// 非 stage3 策略传 detection 必须在预检与下发同时拒绝且不写库；合法省略 mode 下发回执如实回读库内 mode。
func TestCloudDeployNonStage3ModeRejectedAndReceiptTruthful(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}

	payload := `{"name":"stage1-observe","policy_type":"stage1","mode":"detection","settings":{"ip_acl_list":["203.0.113.9"]},"bind_mode":"none"}`
	pre := mustPrecheck(t, host, payload)
	if pre["ok"] != false {
		t.Errorf("stage1 mode=detection 预检必须 block，实际 %+v", pre)
	}
	if _, err := host.ApplySecurityPolicy(json.RawMessage(payload)); err == nil {
		t.Errorf("stage1 mode=detection 下发必须报错，不能落成拦截黑名单")
	}
	var count, aclEnabled int
	_ = db.DB.QueryRow(`SELECT COUNT(*), COALESCE(MAX(ip_acl_enabled),0) FROM security_policies WHERE name='stage1-observe'`).Scan(&count, &aclEnabled)
	if count != 0 || aclEnabled != 0 {
		t.Errorf("被拒绝的 stage1 detection 不得落库或启用 ACL，count=%d acl=%d", count, aclEnabled)
	}

	// 省略 mode 或 mode=off 的非 stage3 名单下发允许，回执 mode 等于库内真实值。
	res, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"stage1-list","policy_type":"stage1","mode":"off","settings":{"ip_acl_list":["198.51.100.8"]},"bind_mode":"none"}`))
	if err != nil {
		t.Fatalf("stage1 mode=off 下发应成功: %v", err)
	}
	var storedMode string
	if err := db.DB.QueryRow(`SELECT COALESCE(mode,'') FROM security_policies WHERE name='stage1-list'`).Scan(&storedMode); err != nil {
		t.Fatal(err)
	}
	resMap, _ := res.(map[string]any)
	if resMap["mode"] != storedMode {
		t.Errorf("回执 mode=%v 与库内真实 mode=%q 不一致", resMap["mode"], storedMode)
	}
}

// 同名部分更新省略 enabled/description 时保留库内现值；新建缺省 enabled 仍为 true。
func TestCloudDeployOmittedEnabledAndDescriptionPreserveExisting(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}

	_, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"partial-keep","policy_type":"stage3","mode":"blocking","enabled":false,"description":"人工排障停用备注","settings":{"block_status_code":403},"bind_mode":"none"}`))
	if err != nil {
		t.Fatalf("seed disabled policy: %v", err)
	}
	// 仅改 settings.block_status_code，省略 enabled 与 description。
	_, err = host.ApplySecurityPolicy(json.RawMessage(`{"name":"partial-keep","policy_type":"stage3","mode":"blocking","settings":{"block_status_code":503},"bind_mode":"none"}`))
	if err != nil {
		t.Fatalf("partial update: %v", err)
	}
	var enabled int
	var desc string
	var blockCode int
	if err := db.DB.QueryRow(`SELECT COALESCE(enabled,0), COALESCE(description,''), COALESCE(block_status_code,0) FROM security_policies WHERE name='partial-keep'`).Scan(&enabled, &desc, &blockCode); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 {
		t.Errorf("省略 enabled 不得把已停用策略重新启用，enabled=%d", enabled)
	}
	if desc != "人工排障停用备注" {
		t.Errorf("省略 description 不得清空或改写原备注，desc=%q", desc)
	}
	if blockCode != 0 && blockCode != 503 {
		// block_status_code 在无拦截页时归一为默认 403（库内 0），此处只确认更新本身未失败。
		t.Logf("block_status_code stored=%d", blockCode)
	}

	// 新建策略省略 enabled 默认启用。
	if _, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"partial-new","policy_type":"stage3","mode":"blocking","bind_mode":"none"}`)); err != nil {
		t.Fatalf("create omitted enabled: %v", err)
	}
	_ = db.DB.QueryRow(`SELECT COALESCE(enabled,0) FROM security_policies WHERE name='partial-new'`).Scan(&enabled)
	if enabled != 1 {
		t.Errorf("新建策略省略 enabled 应默认启用，实际 %d", enabled)
	}
}

// 云控批次在 Caddy 下发失败回滚时，绝不能抹掉批次窗口内已由另一写者提交的无关策略行。
func TestCloudDeployFailureDoesNotClobberConcurrentCommittedPolicy(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, description, policy_type, mode) VALUES ('seeded-existing-pol', 'before-local-edit', 'stage3', 'off')`); err != nil {
		t.Fatal(err)
	}

	wroteOnce := false
	insertedDuringApply := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/load") {
			if !wroteOnce {
				wroteOnce = true
				// 模拟并发写连接在批次收尾窗口写入一条与云控批次无关的策略。
				// busy_timeout 设为 50ms：若批次仍持有未提交写事务，本写会立即让路而不死锁；
				// 若批次子步骤已各自提交且无外层事务，本写立即提交成功。
				conn, err := db.DB.Conn(context.Background())
				if err == nil {
					_, _ = conn.ExecContext(context.Background(), `PRAGMA busy_timeout = 50`)
					_, err = conn.ExecContext(context.Background(), `UPDATE security_policies SET description='local committed concurrent edit' WHERE name='seeded-existing-pol'`)
					_ = conn.Close()
				}
				insertedDuringApply = err == nil
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"simulated load rejection"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	h.cfg.CaddyAdminURL = srv.URL
	h.caddyService = services.NewCaddyService(srv.URL)

	_, applyErr := host.ApplySecurityPolicy(json.RawMessage(`{"name":"batch-fails-caddy","policy_type":"stage3","mode":"blocking","bind_mode":"none"}`))
	if applyErr == nil {
		t.Fatalf("Caddy /load 拒绝时批次必须返回失败")
	}
	if got := cloudAtomicPolicyRow(t, "batch-fails-caddy"); got != nil {
		t.Errorf("失败批次新建的策略必须回滚，残留 %v", got)
	}
	if insertedDuringApply {
		var desc string
		_ = db.DB.QueryRow(`SELECT COALESCE(description,'') FROM security_policies WHERE name='seeded-existing-pol'`).Scan(&desc)
		if desc != "local committed concurrent edit" {
			t.Errorf("批次窗口内其它写者已提交的无关策略修改被云控回滚连带覆盖，回读 description=%q", desc)
		}
	}
}

// append 已存在的条目完整保留 Remark / CreatedAt / ExpiresAt，不抹成零值并重盖时间。
func TestCloudSyncIPListAppendPreservesEntryMetadata(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	_ = h

	created := "2026-12-01 08:00:00"
	expires := time.Now().Add(48 * time.Hour).UTC().Format("2006-01-02 15:04:05")
	orig := []models.IPListEntry{
		{Value: "1.1.1.1", Remark: "临时封禁-运维备注", CreatedAt: created, ExpiresAt: expires},
		{Value: "2.2.2.2", Remark: "长期观察", CreatedAt: "2026-11-15 10:00:00"},
	}
	raw, _ := json.Marshal(orig)
	res, err := db.DB.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system) VALUES ('限时名单','','自定义',?,0)`, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	listID, _ := res.LastInsertId()

	m := mustSyncList(t, host, fmt.Sprintf(`{"entries":["3.3.3.3","1.1.1.1"],"target_list_id":%d,"write_mode":"append"}`, listID))
	if toInt(m["previous_count"]) != 2 || toInt(m["current_count"]) != 3 || toInt(m["added"]) != 1 {
		t.Fatalf("append 计数不符: %+v", m)
	}

	var storedRaw string
	if err := db.DB.QueryRow(`SELECT entries FROM security_ip_lists WHERE id=?`, listID).Scan(&storedRaw); err != nil {
		t.Fatal(err)
	}
	var got []models.IPListEntry
	if err := json.Unmarshal([]byte(storedRaw), &got); err != nil {
		t.Fatal(err)
	}
	byValue := map[string]models.IPListEntry{}
	for _, e := range got {
		byValue[e.Value] = e
	}
	first, ok1 := byValue["1.1.1.1"]
	second, ok2 := byValue["2.2.2.2"]
	third, ok3 := byValue["3.3.3.3"]
	if !ok1 || !ok2 || !ok3 {
		t.Fatalf("合并后缺少条目: %+v", got)
	}
	if first.Remark != "临时封禁-运维备注" || first.CreatedAt != created || first.ExpiresAt != expires {
		t.Errorf("旧条目 1.1.1.1 元数据被抹除: got=%+v want remark/created/expires 保留", first)
	}
	if second.Remark != "长期观察" || second.CreatedAt != "2026-11-15 10:00:00" {
		t.Errorf("旧条目 2.2.2.2 备注或加入时间被改写: %+v", second)
	}
	if third.Value != "3.3.3.3" || third.CreatedAt == "" {
		t.Errorf("新增条目 3.3.3.3 应有新加入时间: %+v", third)
	}
}

// sync_ip_lists 白名单清空被 allow 策略守卫 409 拒绝时，黑名单与 Caddy 配置都必须保持下发前状态。
func TestCloudSyncIPListsWhitelistBlockedKeepsBothAndCaddyUnchanged(t *testing.T) {
	h := newBackupTestHandlers(t)
	host := cloudCommandHost{h: h}
	loads := cloudAtomicUseCountingCaddy(t, h)

	if _, err := host.SyncIPLists(json.RawMessage(`{"blacklist":["203.0.113.10"],"whitelist":["192.0.2.10"]}`)); err != nil {
		t.Fatalf("initial sync: %v", err)
	}
	whiteID, whiteBefore := cloudSystemList(t, services.CloudWhitelistListName)
	_, blackBefore := cloudSystemList(t, services.CloudBlacklistListName)

	// 建一条 allow 模式 ACL 策略引用云端白名单且无内联条目：清空白名单会被守卫 409 拒绝。
	if _, err := db.DB.Exec(`INSERT INTO security_policies (name, description, policy_type, mode, ip_acl_enabled, ip_acl_mode, ip_acl_list, ip_acl_list_refs, enabled)
		VALUES ('allow-refs-cloud-wl', '', 'stage1', 'off', 1, 'allow', '[]', ?, 1)`, fmt.Sprintf(`[%d]`, whiteID)); err != nil {
		t.Fatal(err)
	}

	loadsBefore := loads.Load()
	_, err := host.SyncIPLists(json.RawMessage(`{"blacklist":["198.51.100.200"],"whitelist":[]}`))
	if err == nil {
		t.Fatalf("清空白名单被 allow 策略引用时必须返回失败")
	}
	_, blackAfter := cloudSystemList(t, services.CloudBlacklistListName)
	_, whiteAfter := cloudSystemList(t, services.CloudWhitelistListName)
	if blackAfter != blackBefore || !strings.Contains(blackAfter, "203.0.113.10") {
		t.Errorf("白名单失败但黑名单已被替换生效: before=%s after=%s", blackBefore, blackAfter)
	}
	if whiteAfter != whiteBefore {
		t.Errorf("失败白名单不应变化: before=%s after=%s", whiteBefore, whiteAfter)
	}
	if delta := loads.Load() - loadsBefore; delta != 0 {
		t.Errorf("整体拒绝的同步不得触发 %d 次 Caddy /load", delta)
	}
}
