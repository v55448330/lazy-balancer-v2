package main

import (
	"testing"

	"lazy-balancer-v2/internal/lazysoftsig"
)

// 更新器验发布清单用的信任根来自 LAZYSOFT_RELEASE_PUBLIC_KEY；没配时用镜像内置的官方
// 发布清单专用公钥——沿用旧 compose 文件的部署不至于因为变量名变了而无法升级。
// 授权 / 规则库用的根公钥变量（LAZYSOFT_PUBLIC_KEY）不再被更新器读取。
func TestTrustRootFromEnv(t *testing.T) {
	t.Setenv("LAZYSOFT_RELEASE_PUBLIC_KEY", "")
	t.Setenv("LAZYSOFT_PUBLIC_KEY", "")
	if got := trustRootFromEnv(); got != lazysoftsig.DefaultReleasePublicKeyB64 {
		t.Fatalf("没配环境变量时应为内置的发布清单专用公钥，实际 %q", got)
	}
	t.Setenv("LAZYSOFT_RELEASE_PUBLIC_KEY", "  YWJj  ")
	if got := trustRootFromEnv(); got != "YWJj" {
		t.Fatalf("应取去空白后的覆盖值，实际 %q", got)
	}
	t.Setenv("LAZYSOFT_RELEASE_PUBLIC_KEY", "")
	t.Setenv("LAZYSOFT_PUBLIC_KEY", "ZWZl")
	if got := trustRootFromEnv(); got != lazysoftsig.DefaultReleasePublicKeyB64 {
		t.Fatalf("LAZYSOFT_PUBLIC_KEY 不应影响发布清单的信任根，实际 %q", got)
	}
}
