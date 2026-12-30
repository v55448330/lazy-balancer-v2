package services

// Caddy admin 端点原文只能留在服务端日志，
// 全员可见面（操作审计 detail / 后台重载失败横幅）必须剥离后再落盘。

import (
	"errors"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

const adminTransportErrorText = `Post "http://10.20.30.40:2019/load": dial tcp 10.20.30.40:2019: connect: connection refused`

func TestRedactCaddyAdminEndpoint_shapes(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []string
		deny  []string
	}{
		{
			name:  "URL 与拨号地址",
			input: adminTransportErrorText,
			want:  []string{"<Caddy admin 端点>", "connection refused"},
			deny:  []string{"10.20.30.40", "2019"},
		},
		{
			name:  "IPv6 拨号地址",
			input: `Get "http://[::1]:2019/config/": dial tcp [::1]:2019: connect: connection refused`,
			want:  []string{"<Caddy admin 端点>"},
			deny:  []string{"[::1]"},
		},
		{
			name:  "域名解析失败",
			input: `Post "http://caddy.internal.example:2019/load": dial tcp: lookup caddy.internal.example: no such host`,
			want:  []string{"<Caddy admin 端点>"},
			deny:  []string{"caddy.internal.example"},
		},
		{
			// *url.Error 的 Verb 取自请求方法原文：非标准方法（如 WebDAV/代理
			// 自定义动词）或小写形态不得让引号内 URL 逃过脱敏。
			name:  "小写/非标准方法",
			input: `post "http://10.20.30.40:2019/load": dial tcp 10.20.30.40:2019: connect: connection refused`,
			want:  []string{"<Caddy admin 端点>", "connection refused"},
			deny:  []string{"10.20.30.40", "2019"},
		},
		{
			name:  "无地址文本原样返回",
			input: "Caddy 配置应用失败（旧配置已保留）：配置被拒绝",
			want:  []string{"Caddy 配置应用失败（旧配置已保留）：配置被拒绝"},
			deny:  []string{"<Caddy admin 端点>"},
		},
	}
	for _, testCase := range cases {
		got := RedactCaddyAdminEndpoint(testCase.input)
		for _, want := range testCase.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: %q 缺 %q", testCase.name, got, want)
			}
		}
		for _, deny := range testCase.deny {
			if strings.Contains(got, deny) {
				t.Errorf("%s: %q 仍含 %q", testCase.name, got, deny)
			}
		}
	}
}

// 数据类更新（IP 库/CRS）触发的后台重载失败审计同样是全员可见面。
func TestRecordReloadAuditEntry_redactsAdminEndpoint(t *testing.T) {
	initializeRedactTestDB(t)

	recordReloadAuditEntry(ReloadAuditMeta{Source: "crs_update"}, errors.New(adminTransportErrorText))

	var detail string
	if err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE action='重载失败' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatalf("读取重载失败审计: %v", err)
	}
	if strings.Contains(detail, "10.20.30.40") || strings.Contains(detail, "2019") {
		t.Fatalf("审计 detail=%q, want 不含 admin 端点地址/端口", detail)
	}
	if !strings.Contains(detail, "<Caddy admin 端点>") || !strings.Contains(detail, "connection refused") {
		t.Fatalf("审计 detail=%q, want 占位短语 + 保留底层原因", detail)
	}
}

// 后台数据类重载失败横幅（/caddy/status 的 background_apply_error）同样全员可见。
func TestBackgroundApplyFailureBanner_redactsAdminEndpoint(t *testing.T) {
	initializeRedactTestDB(t)
	ClearBackgroundApplyFailure(BackgroundApplyCertDeploy)
	t.Cleanup(func() { ClearBackgroundApplyFailure(BackgroundApplyCertDeploy) })

	RecordBackgroundApplyFailure(BackgroundApplyCertDeploy, errors.New(adminTransportErrorText))

	banner := BackgroundApplyFailureBanner()
	if banner == "" {
		t.Fatal("横幅为空，want 失败可见")
	}
	if strings.Contains(banner, "10.20.30.40") || strings.Contains(banner, "2019") {
		t.Fatalf("横幅=%q, want 不含 admin 端点地址/端口", banner)
	}
	if !strings.Contains(banner, "<Caddy admin 端点>") {
		t.Fatalf("横幅=%q, want 占位短语", banner)
	}
}

// 渲染降级的持久化写点（后台 apply 的 persist 分支）与「应用失败」通知、
// 「应用降级」审计同属全员可见面：降级文本可能携带指向 admin 端点的传输
// 失败原文（渲染器把 /load 的 *url.Error 拼进降级说明），落库/发事件前必须
// 与 handlers 写路径同口径经 RedactCaddyAdminEndpoint 剥离。
func TestApplyRenderDegradationState_redactsAdminEndpoint(t *testing.T) {
	initializeRedactTestDB(t)
	oldPublisher := caddyApplyFailedPublisher
	var published string
	caddyApplyFailedPublisher = func(detail string) { published = detail }
	t.Cleanup(func() { caddyApplyFailedPublisher = oldPublisher })
	setLastRenderDegradation("")
	t.Cleanup(func() { setLastRenderDegradation("") })

	applyRenderDegradationState(map[string]interface{}{
		caddyConfigDegradationKey: adminTransportErrorText,
	}, true)

	var banner string
	if err := db.DB.QueryRow(`SELECT COALESCE(caddy_apply_error,'') FROM global_config WHERE id=1`).Scan(&banner); err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if strings.Contains(banner, "10.20.30.40") || strings.Contains(banner, "2019") {
		t.Fatalf("渲染降级横幅持久化=%q, want 不含 admin 端点地址/端口", banner)
	}
	if !strings.Contains(banner, "<Caddy admin 端点>") {
		t.Fatalf("渲染降级横幅持久化=%q, want 占位短语", banner)
	}
	if strings.Contains(published, "10.20.30.40") || strings.Contains(published, "2019") {
		t.Fatalf("应用失败通知=%q, want 不含 admin 端点地址/端口", published)
	}
	if published == "" {
		t.Fatal("空→置值的新失败必须发布应用失败通知（正控）")
	}
	var detail string
	if err := db.AuditDB.QueryRow(`SELECT detail FROM audit_log WHERE action='应用降级' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if strings.Contains(detail, "10.20.30.40") || strings.Contains(detail, "2019") {
		t.Fatalf("降级审计 detail=%q, want 不含 admin 端点地址/端口", detail)
	}
}

// 事务内 apply（persist=false）经 LastRenderDegradation 与 TakePendingRenderDegradationAudit
// 交给 commit 后收尾落横幅与审计——快照入口本身必须已脱敏，避免延迟补落审计漏出端点。
func TestApplyRenderDegradationState_persistFalseRedactsPendingAudit(t *testing.T) {
	setLastRenderDegradation("")
	t.Cleanup(func() { setLastRenderDegradation("") })

	applyRenderDegradationState(map[string]interface{}{
		caddyConfigDegradationKey: adminTransportErrorText,
	}, false)

	last := LastRenderDegradation()
	if strings.Contains(last, "10.20.30.40") || strings.Contains(last, "2019") || !strings.Contains(last, "<Caddy admin 端点>") {
		t.Fatalf("LastRenderDegradation()=%q, want 已脱敏占位短语", last)
	}
	pending := TakePendingRenderDegradationAudit()
	if strings.Contains(pending, "10.20.30.40") || strings.Contains(pending, "2019") || !strings.Contains(pending, "<Caddy admin 端点>") {
		t.Fatalf("TakePendingRenderDegradationAudit()=%q, want 已脱敏占位短语", pending)
	}
}

func initializeRedactTestDB(t *testing.T) {
	t.Helper()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize test database: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
		db.DB, db.MetricsDB, db.AuditDB = oldDB, oldMetricsDB, oldAuditDB
		db.SetDB(oldDB)
	})
}
