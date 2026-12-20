package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

// GET /license 文档示例里的能力目录必须与真实目录（entitlement.AllFeatures）同序同项。
// 一项能力退出目录后示例曾残留旧键——照文档生成客户端的人会以为什么都没变。
func TestAPIDocRoutes_licenseExampleListsTheRealFeatureCatalog(t *testing.T) {
	var example string
	for _, route := range apiDocRoutes {
		if route.Method == http.MethodGet && route.Path == "/license" {
			example = route.Response
		}
	}
	if example == "" {
		t.Fatal("找不到 GET /license 的文档条目")
	}
	var payload struct {
		Data struct {
			Status struct {
				FeatureCatalog []struct {
					Key string `json:"key"`
				} `json:"feature_catalog"`
			} `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(example), &payload); err != nil {
		t.Fatalf("示例不是合法 JSON: %v", err)
	}
	var keys []string
	for _, entry := range payload.Data.Status.FeatureCatalog {
		keys = append(keys, entry.Key)
	}
	if len(keys) == 0 {
		t.Fatal("判定自检失败：示例里没有解析到能力目录")
	}
	if strings.Join(keys, ",") != strings.Join(entitlement.AllFeatures, ",") {
		t.Fatalf("GET /license 示例的能力目录与真实目录不一致：\n 示例 %v\n 目录 %v", keys, entitlement.AllFeatures)
	}
}
