package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
)

// 只读规模预览端点：按草稿 level/params 返回与模板同源的四档实际生效值，畸形参数/未知键返回 400。
func TestSecurityScenarioScalePreviewEndpoint_realValuesAndValidation(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	h := newFakeCaddyHandlers(t)
	r := gin.New()
	r.GET("/security/scenarios/scale-preview", h.PreviewSecurityScenarioScale)

	do := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/security/scenarios/scale-preview"+query, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	q := "?key=cc&level=relaxed&params=" + url.QueryEscape(`{"cc_4xx_ratio":70}`)
	rec := do(q)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Code int `json:"code"`
		Data struct {
			Key   string `json:"key"`
			Items []struct {
				RPSLimit int `json:"rps_limit"`
				Ratio4xx int `json:"ratio_4xx"`
				Window   int `json:"window"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if body.Code != 0 || body.Data.Key != "cc" || len(body.Data.Items) != 4 {
		t.Fatalf("unexpected envelope: %+v", body)
	}
	wantRPS := []int{40, 80, 240, 200}
	for i, it := range body.Data.Items {
		if it.RPSLimit != wantRPS[i] || it.Ratio4xx != 70 {
			t.Fatalf("items[%d] = %+v, want rps=%d ratio=70", i, it, wantRPS[i])
		}
	}

	// 非 cc 场景返回空 items。
	recNon := do("?key=errorRateLimit")
	if recNon.Code != http.StatusOK {
		t.Fatalf("non-cc status=%d", recNon.Code)
	}

	// 畸形 params 非 JSON 对象 → 400。
	if recBad := do("?params=" + url.QueryEscape(`[1,2]`)); recBad.Code != http.StatusBadRequest {
		t.Fatalf("array params want 400, got %d", recBad.Code)
	}
	// 未知场景键 → 400。
	if recKey := do("?key=noSuchScenario"); recKey.Code != http.StatusBadRequest {
		t.Fatalf("unknown key want 400, got %d", recKey.Code)
	}
	// 越界参数（cc_4xx_ratio=150）→ 400 稳定键。
	if recOver := do("?params=" + url.QueryEscape(`{"cc_4xx_ratio":150}`)); recOver.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range want 400, got %d (%s)", recOver.Code, recOver.Body.String())
	}
}
