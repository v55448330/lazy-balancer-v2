package appupgrade

import "testing"

// 版本比较是防降级与「有无可升级版本」的唯一判据（节点服务与宿主执行器共用），
// 原钉测在 services 包；节点不再经 services 比较版本后迁到这里。
func TestIsNewerVersion_table(t *testing.T) {
	cases := []struct {
		current, candidate string
		want               bool
	}{
		{"v2.4.6", "v2.4.7", true},
		{"v2.4.6", "v2.5.0", true},
		{"v2.4.6", "v10.0.0", true},
		{"v2.4.6", "v2.4.6", false},
		{"v2.4.6", "v2.4.5", false},
		// 同版本号：测试版 → 正式版是升级；正式版不提示「升级」到测试版。
		{"v2.4.6-beta", "v2.4.6", true},
		{"v2.4.6", "v2.4.6-beta", false},
		{"v2.4.6-beta", "v2.4.7-beta", true},
		{"v2.4.6-beta", "v2.4.6-beta", false},
		// 预发布段按点分标识符比较：数字段按数值（beta.10 比 beta.2 新），数字段低于字母段，
		// 段数少者为低。按字符串比较会把 beta.10 判成比 beta.2 旧，进而让更旧的已签清单被当成更新。
		{"v2.5.1-beta.2", "v2.5.1-beta.10", true},
		{"v2.5.1-beta.10", "v2.5.1-beta.2", false},
		{"v2.5.1-beta.9", "v2.5.1-beta.10", true},
		{"v2.5.1-beta.10", "v2.5.1-beta.10", false},
		{"v2.5.1-beta", "v2.5.1-beta.1", true},
		{"v2.5.1-beta.1", "v2.5.1-beta", false},
		{"v2.5.1-beta.1", "v2.5.1-beta.1.0", true},
		{"v2.5.1-beta.99", "v2.5.1-rc.1", true},
		{"v2.5.1-rc.1", "v2.5.1-beta.99", false},
		{"v2.5.1-alpha", "v2.5.1-beta", true},
		{"v2.5.1-beta.2", "v2.5.1-rc", true},
		// 版本未注入的构建不提示更新。
		{"unknown", "v9.0.0", false},
		{"", "v9.0.0", false},
		{"v2.4.6", "garbage", false},
		{"v2.4.6", "", false},
		{"2.4.6", "v2.4.7", true},
	}
	for _, tc := range cases {
		if got := IsNewerVersion(tc.current, tc.candidate); got != tc.want {
			t.Errorf("IsNewerVersion(%q, %q)=%v, want %v", tc.current, tc.candidate, got, tc.want)
		}
	}
}
