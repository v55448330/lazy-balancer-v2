package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnifiedImage_proSourcesAreCompiledIntoEveryImage 防止统一镜像退化为不带
// Provider/lbpro 模块的社区构建，或重新出现绕过主 Dockerfile 的 Pro 构建入口。
func TestUnifiedImage_proSourcesAreCompiledIntoEveryImage(t *testing.T) {
	// Given 主 Dockerfile、compose 与发布脚本
	root := repoRootForVersionTest(t)
	read := func(name string) string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(data)
	}
	dockerfile := read("Dockerfile")
	compose := read("docker-compose.yml")
	release := read("scripts/release-finalize.sh")

	// When 构建统一镜像
	// Then Pro Caddy 插件、运行期 Provider 与离线授权实现均来自命名 pro 上下文，
	// 且不存在按 Edition 参数裁掉这些源码的分支。
	dockerfileContracts := []string{
		"COPY --from=pro go.mod go.sum ./pro/",
		"COPY --from=pro pkg/ ./pro/pkg/",
		"--replace lazybalancerpro=/app/pro",
		"--with lazybalancerpro/pkg/caddylbpro=./pro/pkg/caddylbpro",
		"COPY --from=pro overlay/internal/prooverlay/ ./internal/prooverlay/",
		"COPY --from=pro overlay/cmd/server/pro_overlay.go ./cmd/server/pro_overlay.go",
		"go mod edit -require=lazybalancerpro@v0.0.0 -replace=lazybalancerpro=/app/pro",
	}
	for _, contract := range dockerfileContracts {
		if !strings.Contains(dockerfile, contract) {
			t.Errorf("Dockerfile 缺少统一镜像契约 %q", contract)
		}
	}
	if strings.Contains(dockerfile, "ARG EDITION") || strings.Contains(dockerfile, "ARG PRO_") {
		t.Error("Dockerfile 不得用构建参数裁剪 Pro 能力；版本必须由运行期签名授权决定")
	}

	// Then 本地 compose 与 release buildx 都必须显式提供同一 pro 构建上下文。
	if !strings.Contains(compose, "additional_contexts:") ||
		!strings.Contains(compose, "pro: ${PRO_REPO:-../lazy-balancer-pro}") {
		t.Error("compose 必须提供可用 PRO_REPO 覆盖的命名 pro 构建上下文")
	}
	if got := strings.Count(release, `--build-context "pro=$PRO_REPO"`); got < 2 {
		t.Errorf("release 的 Dockerfile 检查与 buildx 推送都必须传 pro 上下文，命中 %d 次，want ≥2", got)
	}
}
