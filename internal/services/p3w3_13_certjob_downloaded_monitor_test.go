package services

// 证书部署生命周期（downloaded / cleanup_dns / cleanup_warning）尚未完成部署且后台仍在退避重试，
// 任务监控状态列必须与通用非终态口径一致显示运行中（running），终态成功（issued）才是空闲。

import (
	"fmt"
	"testing"
)

func p3w13CollectCertRowsByDomain(t *testing.T) map[string]TaskInfo {
	t.Helper()
	rows, _ := collectCertJobRows()
	out := map[string]TaskInfo{}
	for _, r := range rows {
		out[r.Name] = r
	}
	return out
}

func TestCertJobMonitorDownloadedPendingDeploymentIsRunning(t *testing.T) {
	setupIsolatedDB(t)
	seedCertJobRowForTaskMonitor(t, "p3w3_cert_dl", "downloaded-pending.example.com", "downloaded")

	byName := p3w13CollectCertRowsByDomain(t)
	row, ok := byName["ACME 签发 · downloaded-pending.example.com"]
	if !ok {
		t.Fatalf("downloaded 证书工作项行缺失")
	}
	if row.Status != TaskStatusRunning {
		t.Errorf("downloaded（待部署/部署退避窗口内、仍在自动重试）状态列=%q，want %q（不得提前显示空闲/已完成）",
			row.Status, TaskStatusRunning)
	}
}

func TestCertJobMonitorLifecycleStatusControls(t *testing.T) {
	setupIsolatedDB(t)
	cases := []struct {
		status string
		want   TaskStatus
	}{
		{"issued", TaskStatusIdle},
		{"failed", TaskStatusFailed},
		{"disabled", TaskStatusIdle},
		{"queued", TaskStatusRunning},
		{"cleanup_dns", TaskStatusRunning},
		{"cleanup_warning", TaskStatusRunning},
	}
	for i, tc := range cases {
		seedCertJobRowForTaskMonitor(t, "p3w3_cert_ctl", fmt.Sprintf("ctl-%d.example.com", i), tc.status)
	}
	byName := p3w13CollectCertRowsByDomain(t)
	for i, tc := range cases {
		row, ok := byName[fmt.Sprintf("ACME 签发 · ctl-%d.example.com", i)]
		if !ok {
			t.Fatalf("%s 对照行缺失", tc.status)
		}
		if row.Status != tc.want {
			t.Errorf("对照状态 %s 的状态列=%q, want %q", tc.status, row.Status, tc.want)
		}
	}
}
