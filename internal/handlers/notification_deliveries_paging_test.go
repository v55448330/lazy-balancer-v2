package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// 投递流水分页必须走统一解析口径（parsePaginationParam）：page 给出但非整数时
// 400，与同函数 page_size 及其余 6 处列表端点一致——此前 page 畸形静默当第 1
// 页（调用方拼写错误无信号），是全仓唯一绕开分页单源的端点。
func TestListNotificationDeliveries_malformedPageReturns400(t *testing.T) {
	h := newBackupTestHandlers(t)
	router := newNotificationSemanticsRouter(h, 1, "admin")
	for _, query := range []string{"page=abc", "page_size=abc", "page=1.5", "page=1e3"} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/notification/deliveries?"+query, nil))
		if recorder.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d body=%s, want 400", query, recorder.Code, recorder.Body.String())
		}
	}

	// 回归形状：缺省 / 合法 / <1 回落默认值仍 200
	for _, query := range []string{"", "page=2&page_size=10", "page=0", "page_size=999&page=1"} {
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/notification/deliveries?"+query, nil))
		if recorder.Code != http.StatusOK {
			t.Errorf("%q: status=%d body=%s, want 200", query, recorder.Code, recorder.Body.String())
		}
	}
}
