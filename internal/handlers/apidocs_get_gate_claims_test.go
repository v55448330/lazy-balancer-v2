package handlers

import (
	"net/http"
	"strings"
	"testing"
)

// 接口文档的错误表不得给非敏感 GET 登记「只有写方法才可达」的门（audit167
// A167-H01-P3-01）：只读 Key 门与 MFA step-up 门只拦写请求，此前 GET
// /notification/feishu/pair 的文档却登记了 403 read_only_key_or_slave 与
// 428 mfa_step_up_required——按文档生成客户端的人会为纯轮询写多余处理。
// 既有 TestAPIDocRoutes_writeEndpointsDocumentMFAStepUp 只钉正向（写端点必须
// 登记 428），这里是反向派生门。
func TestAPIDocRoutes_nonSensitiveGetRoutesDoNotClaimWriteOnlyGates(t *testing.T) {
	sensitive := sensitiveExportGetRoutesForDocs(t, false)
	var flagged []string
	for _, route := range apiDocRoutes {
		if route.Method != http.MethodGet || sensitive[route.Path] {
			continue
		}
		for _, e := range route.Errors {
			if strings.Contains(e, "mfa_step_up_required") || strings.Contains(e, "read_only_key_or_slave") {
				flagged = append(flagged, "GET "+route.Path+": "+e)
			}
		}
	}
	if len(flagged) > 0 {
		t.Fatalf("非敏感 GET 文档登记了仅写门可达的错误 %d 处:\n%s", len(flagged), strings.Join(flagged, "\n"))
	}
	// 判别自检：探针确实在扫文档表（非敏感 GET 条目存在且可遍历）。
	gets := 0
	for _, route := range apiDocRoutes {
		if route.Method == http.MethodGet && !sensitive[route.Path] {
			gets++
		}
	}
	if gets == 0 {
		t.Fatal("判定自检失败：没有遍历到任何非敏感 GET 文档条目")
	}
}
