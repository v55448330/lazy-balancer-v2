package handlers

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/mcpserver"
)

// GET /mcp/tools 描述中的读探测 POST 工具清单是生产单一事实源
// （mcpserver.ReadOnlyProbeTools）的文档快照：数量与名单必须与单源集合精确
// 对账（增删任一工具即红），且按字典序稳定输出——手写平行清单/乱序清单会让
// 文档教给调用方与运行期可见性过滤不一致的能力认知（弱子串断言对清单漂移
// 与顺序漂移均不设防）。
func TestAPIDocRoutes_mcpToolsDescriptionProbeListMatchesSingleSource(t *testing.T) {
	var description string
	for _, route := range apiDocRoutes {
		if route.Method == "GET" && route.Path == "/mcp/tools" {
			description = route.Description
			break
		}
	}
	if description == "" {
		t.Fatal("apiDocRoutes 缺少 GET /mcp/tools 条目")
	}
	found := regexp.MustCompile(`(\d+) 个读探测 POST 工具 ([a-z_/]+)`).FindStringSubmatch(description)
	if found == nil {
		t.Fatalf("描述缺少读探测 POST 工具清单片段: %q", description)
	}
	count, err := strconv.Atoi(found[1])
	if err != nil {
		t.Fatalf("清单数量 %q 非整数: %v", found[1], err)
	}
	got := strings.Split(found[2], "/")
	want := make([]string, 0, len(mcpserver.ReadOnlyProbeTools))
	for name := range mcpserver.ReadOnlyProbeTools {
		want = append(want, name)
	}
	sort.Strings(want)
	if count != len(want) {
		t.Errorf("清单数量 %d 与单源 %d 不一致（单源增删工具未同步到文档描述）", count, len(want))
	}
	if joinedGot, joinedWant := strings.Join(got, "/"), strings.Join(want, "/"); joinedGot != joinedWant {
		t.Errorf("工具清单与单源不一致：描述=%s want=%s（须精确对账且字典序稳定）", joinedGot, joinedWant)
	}
}
