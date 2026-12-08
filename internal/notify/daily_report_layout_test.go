package notify

// 飞书日报布局契约（2026-12-08 六轮实测裁定：飞书卡片单卡表格上限 3 张——
// 11310 card table number over limit，日报 11 张表整卡拒收）。飞书分支：
// 仅「服务状态/全局概览」两张指标表，其余分节一律「## 分节 + 加粗标签列表」，
// 多值（top_ips/top_paths/cert_expiring/nodes_summary）不注入 md 表格，
// 以原始多行列表呈现；模板模式的多值注入同样不对 feishu 生效。

import (
	"strings"
	"testing"
)

func TestRenderDailyFeishu_tableCapAndListSections(t *testing.T) {
	values := map[string]string{
		"cluster_status": "正常（主节点）", "uptime": "0 小时 0 分", "app_version": "v2.4.6-beta",
		"requests": "0", "allowed": "0", "distinct_ips": "0", "bandwidth": "0 B", "peak_qps": "0",
		"blocked": "3", "logged": "7", "attack_top": "SQLi × 3",
		"top_ips": "1.2.3.4 × 99\n5.6.7.8 × 12", "top_paths": "/login × 20",
		"cc_triggered": "0", "autoban": "0", "threat_db": "CRS 4.0",
		"cert_status": "OK",
		"api_calls":   "12", "mcp_calls": "3", "task_status": "成功 2 / 失败 0", "backup_status": "成功 1 / 失败 0",
		"login_status": "成功 4 / 失败 0",
	}
	items := []string{"cluster_status", "nodes_summary", "uptime", "app_version", "requests", "allowed", "distinct_ips", "bandwidth", "peak_qps", "blocked", "logged", "attack_top", "top_ips", "top_paths", "cc_triggered", "autoban", "threat_db", "cert_status", "api_calls", "mcp_calls", "task_status", "backup_status", "login_status"}
	got := renderDailyMarkdownFeishu("2026-12-07", values, items)
	if tables := strings.Count(got, "| :---"); tables != 2 {
		t.Fatalf("飞书日报表格数=%d, want 2（服务状态/全局概览）: %q", tables, got)
	}
	for _, sec := range []string{"## 🛡 安全风险", "## 🔒 证书状态", "## 🔌 接入与任务", "## 👤 用户认证"} {
		if !strings.Contains(got, sec) {
			t.Errorf("缺分节标题 %q", sec)
		}
	}
	if !strings.Contains(got, "- **拦截次数**：3") || !strings.Contains(got, "- **API 调用(今日)**：12") {
		t.Errorf("非表分节应为加粗标签列表: %q", got)
	}
	// 多值不注入表格：原始多行以列表行呈现，且表格行计数不被多值表撑爆
	if !strings.Contains(got, "- 1.2.3.4 × 99") {
		t.Errorf("多值应保持原始多行列表（不注入表格）: %q", got)
	}
}
