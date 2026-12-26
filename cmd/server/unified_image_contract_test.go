package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestUnifiedImage_proSourcesAreCompiledIntoEveryImage 统一镜像约定：每一条镜像都带完整的
// Pro 来源（Caddy 插件、运行期 Provider、离线授权），版本能力由运行期签名授权决定，
// 不由构建参数裁剪。只读主 Dockerfile 与 compose，不依赖任何流程脚本。
func TestUnifiedImage_proSourcesAreCompiledIntoEveryImage(t *testing.T) {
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

	// Pro 来源全部经命名 pro 构建上下文进入镜像。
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
			t.Errorf("Dockerfile 缺少统一镜像约定 %q", contract)
		}
	}
	// 不得按构建参数裁掉这些来源。
	if strings.Contains(dockerfile, "ARG EDITION") || strings.Contains(dockerfile, "ARG PRO_") {
		t.Error("Dockerfile 不得用构建参数裁剪 Pro 能力；版本能力由运行期签名授权决定")
	}

	// 本地 compose 必须显式提供可覆盖的 pro 构建上下文。
	if !strings.Contains(compose, "additional_contexts:") ||
		!strings.Contains(compose, "pro: ${PRO_REPO:-../lazy-balancer-pro}") {
		t.Error("compose 必须提供可用 PRO_REPO 覆盖的命名 pro 构建上下文")
	}
}
