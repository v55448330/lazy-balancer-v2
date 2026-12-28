package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestComposeEndpointEnvPresentOnAllNodeServices 验证受控 compose 文件在所有节点服务段显式声明
// 云服务与检查更新目录环境变量，方便部署方直接在 compose 中修改，所有相关功能读取同一变量。
func TestComposeEndpointEnvPresentOnAllNodeServices(t *testing.T) {
	root := repoRootForVersionTest(t)
	for _, file := range []string{"docker-compose.yml", "docker-compose.dev.yml"} {
		raw, err := os.ReadFile(filepath.Join(root, file))
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("yaml %s: %v", file, err)
		}
		svcs, _ := doc["services"].(map[string]any)
		for name, v := range svcs {
			m, _ := v.(map[string]any)
			img, _ := m["image"].(string)
			if !strings.Contains(img, "lazy-balancer-v2:") {
				continue
			}
			entry := m["entrypoint"]
			// 守护容器 entrypoint 为 lazy-balancer-updater，不消费云服务/目录 endpoint，跳过
			if s, ok := entry.([]any); ok && len(s) > 0 && strings.Contains(toStr(s[0]), "updater") {
				continue
			}
			envList, _ := m["environment"].([]any)
			joined := map[string]string{}
			for _, e := range envList {
				parts := strings.SplitN(toStr(e), "=", 2)
				if len(parts) == 2 {
					joined[parts[0]] = parts[1]
				}
			}
			if got := joined["LAZYSOFT_CLOUD_URL"]; !strings.Contains(got, "https://cloud.lazysoft.io") {
				t.Errorf("%s 服务 %s 缺少 LAZYSOFT_CLOUD_URL 默认官方云端地址，实际 %q", file, name, got)
			}
			if got := joined["LAZYSOFT_CATALOG_URL"]; !strings.Contains(got, "https://www.lazybalancer.org/versions.json") {
				t.Errorf("%s 服务 %s 缺少 LAZYSOFT_CATALOG_URL 默认官网版本目录地址，实际 %q", file, name, got)
			}
		}
	}
}

func toStr(v any) string {
	s, _ := v.(string)
	return s
}
