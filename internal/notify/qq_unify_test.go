package notify

// QQ 通道一律带属主自己绑定的机器人（2026-12-07 用户裁定）：发送不再回退全局凭据；
// 靠回退发送的存量通道在进程启动时（Bootstrap）一次性钉入当前全局凭据。

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/i18n"
)

// isolateQQREST 把 QQ 的令牌与接口端点指到本机桩：零外呼，并记录是否被打到。
func isolateQQREST(t *testing.T) *atomic.Int32 {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"stub-token","expires_in":7200}`))
	}))
	oldToken, oldAPI := qqTokenURL, qqAPIBase
	qqTokenURL, qqAPIBase = srv.URL+"/app/getAppAccessToken", srv.URL
	t.Cleanup(func() {
		qqTokenURL, qqAPIBase = oldToken, oldAPI
		srv.Close()
	})
	return &hits
}

func TestQQResolveCred_noGlobalFallback(t *testing.T) {
	newNotifyConnectorDB(t)
	if err := SetSettings(map[string]string{"notify.qq_appid": "global-app", "notify.qq_secret": "global-sec"}); err != nil {
		t.Fatalf("set global qq cred: %v", err)
	}
	// When 通道没带凭据
	appid, secret := qqResolveCred("", "")
	// Then 不再回退全局（裁定：QQ 通道一律带属主自己绑定的机器人）
	if appid != "" || secret != "" {
		t.Fatalf("qqResolveCred 空 → %q/%q, want 不回退（空）", appid, secret)
	}
	// 回归形状：通道自带凭据原样使用
	if a, s := qqResolveCred("own-app", "own-sec"); a != "own-app" || s != "own-sec" {
		t.Fatalf("qqResolveCred 自带 → %q/%q, want 原样", a, s)
	}
}

func TestQQSender_unboundChannelFailsBeforeAnyRequest(t *testing.T) {
	newNotifyConnectorDB(t)
	if err := SetSettings(map[string]string{"notify.qq_appid": "global-app", "notify.qq_secret": "global-sec"}); err != nil {
		t.Fatalf("set global qq cred: %v", err)
	}
	hits := isolateQQREST(t)
	const target = `{"openid":"o1"}`
	want := i18n.T("notify.qqBotUnbound")
	calls := []struct {
		name string
		call func() error
	}{
		{"通道发送", func() error { return (qqSender{}).Send(context.Background(), target, Message{Title: "t", Body: "b"}) }},
		{"通道测试", func() error { return (qqSender{}).Test(context.Background(), target) }},
		{"SendQQC2C", func() error { return SendQQC2C(context.Background(), target, "hi") }},
		{"SendQQC2CMarkdown", func() error { return SendQQC2CMarkdown(context.Background(), target, "hi") }},
	}
	for _, c := range calls {
		if err := c.call(); err == nil || err.Error() != want {
			t.Errorf("%s: err=%v, want %q", c.name, err, want)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("未绑定机器人的通道发出了 %d 次 QQ 请求, want 0", n)
	}
}

func TestPinLegacyQQChannels_pinsGlobalIntoRowsLackingCredentials(t *testing.T) {
	newNotifyConnectorDB(t)
	if err := SetSettings(map[string]string{"notify.qq_appid": "global-app", "notify.qq_secret": "global-sec"}); err != nil {
		t.Fatalf("set global qq cred: %v", err)
	}
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'qq', 'legacy-no-cred', '{"openid":"o1"}', 1),
		(8, 'qq', 'legacy-disabled', '{"openid":"o2","note":"x"}', 0),
		(7, 'qq', 'already-pinned', '{"openid":"o3","appid":"own-app","secret":"own-sec"}', 1),
		(7, 'qq', 'variant-pinned', '{"openid":"o4","AppID":"v-app","Secret":"v-sec"}', 1),
		(7, 'qq', 'partial', '{"openid":"o5","appid":"half-app"}', 1)`)
	target := func(name string) string {
		t.Helper()
		var raw string
		if err := db.DB.QueryRow(`SELECT target FROM notification_channels WHERE name=?`, name).Scan(&raw); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return raw
	}

	// When 进程启动时的一次性迁移
	if n, _ := pinLegacyQQChannels(context.Background()); n != 3 {
		t.Fatalf("钉入 %d 条, want 3（缺凭据 / 已停用的缺凭据 / 只带一半）", n)
	}
	// Then 缺凭据的行钉入当前全局凭据，其它键保留
	if got := target("legacy-no-cred"); got != `{"appid":"global-app","openid":"o1","secret":"global-sec"}` {
		t.Errorf("缺凭据行=%s", got)
	}
	if got := target("legacy-disabled"); got != `{"appid":"global-app","note":"x","openid":"o2","secret":"global-sec"}` {
		t.Errorf("已停用的缺凭据行=%s", got)
	}
	// 只带一半凭据的行整体钉入全局（留下不配套的 appid + 全局 secret 会鉴权失败）
	if got := target("partial"); got != `{"appid":"global-app","openid":"o5","secret":"global-sec"}` {
		t.Errorf("半凭据行=%s", got)
	}
	// 回归形状：自带凭据（含大小写变体键）的行不动
	for name, want := range map[string]string{
		"already-pinned": `{"openid":"o3","appid":"own-app","secret":"own-sec"}`,
		"variant-pinned": `{"openid":"o4","AppID":"v-app","Secret":"v-sec"}`,
	} {
		if got := target(name); got != want {
			t.Errorf("%s=%s, want 不变 %s", name, got, want)
		}
	}
	// 幂等：再跑一次不改任何行
	if again, _ := pinLegacyQQChannels(context.Background()); again != 0 {
		t.Fatalf("第二次迁移又钉入 %d 条, want 0", again)
	}
}

func TestPinLegacyQQChannels_noGlobalLeavesRowsAlone(t *testing.T) {
	newNotifyConnectorDB(t)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'qq', 'legacy-no-cred', '{"openid":"o1"}', 1)`)
	// When 全局凭据未配置：没有可钉入的东西
	if n, _ := pinLegacyQQChannels(context.Background()); n != 0 {
		t.Fatalf("钉入 %d 条, want 0", n)
	}
	var raw string
	if err := db.DB.QueryRow(`SELECT target FROM notification_channels WHERE name='legacy-no-cred'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw != `{"openid":"o1"}` {
		t.Fatalf("全局未配置时仍改写了通道: %s", raw)
	}
}

// target 解析不了或是字面量 null 的行（只有直接改库才会出现）：跳过不动、不计入，
// 不 panic——迁移挂在启动链上，一条坏行不能让投递起不来。
func TestPinLegacyQQChannels_skipsUnparseableAndNullRows(t *testing.T) {
	newNotifyConnectorDB(t)
	if err := SetSettings(map[string]string{"notify.qq_appid": "global-app", "notify.qq_secret": "global-sec"}); err != nil {
		t.Fatalf("set global qq cred: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'qq', 'null-target', 'null', 1),
		(7, 'qq', 'string-target', '"o1"', 1),
		(7, 'qq', 'array-target', '["o1"]', 1),
		(7, 'qq', 'broken-target', '{"openid":', 1),
		(7, 'qq', 'good-target', '{"openid":"o9"}', 1)`); err != nil {
		t.Fatalf("seed unparseable rows: %v", err)
	}
	if n, _ := pinLegacyQQChannels(context.Background()); n != 1 {
		t.Fatalf("钉入 %d 条, want 1（只有能解析的那一行）", n)
	}
	for name, want := range map[string]string{
		"null-target":   "null",
		"string-target": `"o1"`,
		"array-target":  `["o1"]`,
		"broken-target": `{"openid":`,
		"good-target":   `{"appid":"global-app","openid":"o9","secret":"global-sec"}`,
	} {
		var raw string
		if err := db.DB.QueryRow(`SELECT target FROM notification_channels WHERE name=?`, name).Scan(&raw); err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if raw != want {
			t.Errorf("%s=%s, want %s", name, raw, want)
		}
	}
}

// 通道没带机器人凭据的投递失败带稳定键：全部通道都是这个原因 → 投递行落 error_key
// （英文界面按词条渲染）；与其它发送器错误混在一起 → 仍落拼接原文、无键。
func TestDeliverOne_unboundQQFailureIsKeyed(t *testing.T) {
	newNotifyTestDB(t)
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (7,'bob','user',1),(8,'carol','user',1)`)
	mustExec(t, db.DB, `INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES
		(7, 'qq', 'bob-qq', '{"openid":"o1"}', 1),
		(8, 'qq', 'carol-qq', '{"openid":"o2"}', 1),
		(8, 'webhook', 'carol-hook', '{"url":"http://127.0.0.1:1/h"}', 1)`)
	idAll, idMixed := insertPendingDelivery(t, 7, ""), insertPendingDelivery(t, 8, "")
	msg := Message{EventType: EvtUserStatusChanged, Level: "warn", Title: "用户状态变更", Body: "正文"}
	deliverOne(context.Background(), idAll, 7, msg)
	deliverOne(context.Background(), idMixed, 8, msg)

	wantKeyedReason(t, idAll, "failed", "notify.qqBotUnbound", i18n.T("notify.qqBotUnbound"))
	got := readKeyedReason(t, idMixed)
	if got.status != "failed" || got.hasKey {
		t.Fatalf("混合失败 status=%s key=%q, want failed/无键", got.status, got.key)
	}
	if !strings.Contains(got.text, "qq: "+i18n.T("notify.qqBotUnbound")) || !strings.Contains(got.text, "webhook: ") {
		t.Fatalf("混合失败原文=%q, want 含 qq 与 webhook 两段失败原因", got.text)
	}
}

// 存量迁移必须挂在进程启动链上（Bootstrap）：挪回投递循环的话，投递任务停用时存量
// 通道就一直「未绑定机器人」。Bootstrap 会装配全局总线、不能在测试里调用，所以按
// 源码钉调用关系。
func TestBootstrap_pinsLegacyQQChannels(t *testing.T) {
	parsed, err := parser.ParseFile(token.NewFileSet(), "bus.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, decl := range parsed.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "Bootstrap" {
			continue
		}
		called := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if ident, ok := call.Fun.(*ast.Ident); ok && ident.Name == "pinLegacyQQChannels" {
					called = true
				}
			}
			return !called
		})
		if !called {
			t.Fatal("Bootstrap 没有调用 pinLegacyQQChannels：存量 QQ 通道的迁移不在启动链上")
		}
		return
	}
	t.Fatal("bus.go 里没有 Bootstrap 函数")
}

// 通道测试留痕：带稳定键的失败把原因与键落到主行（列表接口据此把键带给分通道结果，
// 英文界面按词条渲染）；不带键的失败主行仍不写原因（原文只在分通道结果行）。
func TestRecordChannelTestDelivery_keyedFailureWritesReasonOnRow(t *testing.T) {
	newNotifyTestDB(t)
	mustExec(t, db.DB, `INSERT INTO users (id, username, role, is_enabled) VALUES (7,'bob','user',1)`)
	if err := RecordChannelTestDelivery(7, 5, "qq", "未绑定QQ", false, i18n.T("notify.qqBotUnbound"), "notify.qqBotUnbound"); err != nil {
		t.Fatal(err)
	}
	if err := RecordChannelTestDelivery(7, 6, "webhook", "钩子", false, "dial timeout", ""); err != nil {
		t.Fatal(err)
	}
	rows, err := db.DB.Query(`SELECT id FROM notification_deliveries WHERE user_id=7 ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	if len(ids) != 2 {
		t.Fatalf("留痕行数=%d, want 2", len(ids))
	}
	wantKeyedReason(t, ids[0], "failed", "notify.qqBotUnbound", i18n.T("notify.qqBotUnbound"))
	if got := readKeyedReason(t, ids[1]); got.status != "failed" || got.hasKey || got.text != "" {
		t.Fatalf("不带键的留痕主行 status=%s key=%q text=%q, want failed/无键/空", got.status, got.key, got.text)
	}
}
