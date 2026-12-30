package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

	q := "?key=cc&level=relaxed&params=" + url.QueryEscape(`{"cc_window_sec":10}`)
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
		if it.RPSLimit != wantRPS[i] || it.Window != 10 {
			t.Fatalf("items[%d] = %+v, want rps=%d window=10", i, it, wantRPS[i])
		}
	}

	// 异常行为限制卡预览（带 level 倍率与卡 2 参数覆盖）返回合并后四档。
	recAnom := do("?key=cc&level=relaxed&params=" + url.QueryEscape(`{"cc_4xx_ratio":70}`))
	if recAnom.Code != http.StatusOK {
		t.Fatalf("errorRateLimit preview status=%d body=%s", recAnom.Code, recAnom.Body.String())
	}
	var anomBody struct {
		Data struct {
			Items []struct {
				RPSLimit int `json:"rps_limit"`
				Ratio4xx int `json:"ratio_4xx"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recAnom.Body.Bytes(), &anomBody); err != nil {
		t.Fatalf("decode anomaly preview: %v", err)
	}
	if len(anomBody.Data.Items) != 4 || anomBody.Data.Items[0].Ratio4xx != 70 || anomBody.Data.Items[0].RPSLimit != 40 {
		t.Fatalf("anomaly preview items mismatch: %+v", anomBody.Data.Items)
	}

	// cc_rps_limit 显式覆盖预览原样返回；越界 0 / 100001 返回 400。
	recRPS := do("?key=cc&params=" + url.QueryEscape(`{"scale_mode":"manual","cc_rps_limit":123}`))
	if recRPS.Code != http.StatusOK {
		t.Fatalf("cc_rps_limit preview status=%d body=%s", recRPS.Code, recRPS.Body.String())
	}
	var rpsBody struct {
		Data struct {
			Items []struct {
				RPSLimit int `json:"rps_limit"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recRPS.Body.Bytes(), &rpsBody); err != nil || len(rpsBody.Data.Items) != 4 {
		t.Fatalf("decode rps preview: %v (%s)", err, recRPS.Body.String())
	}
	for i, it := range rpsBody.Data.Items {
		if it.RPSLimit != 123 {
			t.Fatalf("rps preview items[%d].RPSLimit=%d, want 123", i, it.RPSLimit)
		}
	}
	if recBadRPS := do("?key=cc&params=" + url.QueryEscape(`{"cc_rps_limit":0}`)); recBadRPS.Code != http.StatusBadRequest {
		t.Fatalf("cc_rps_limit=0 want 400, got %d", recBadRPS.Code)
	}
	if recHighRPS := do("?key=cc&params=" + url.QueryEscape(`{"cc_rps_limit":100001}`)); recHighRPS.Code != http.StatusBadRequest {
		t.Fatalf("cc_rps_limit=100001 want 400, got %d", recHighRPS.Code)
	}

	// 非 CC/异常卡场景返回空 items。
	recNon := do("?key=loginProtect")
	if recNon.Code != http.StatusOK {
		t.Fatalf("loginProtect preview status=%d", recNon.Code)
	}
	if strings.Contains(recNon.Body.String(), `"rps_limit":40`) {
		t.Fatalf("loginProtect preview must return empty items, got %s", recNon.Body.String())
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
	if recOver := do("?key=errorRateLimit&params=" + url.QueryEscape(`{"cc_4xx_ratio":150}`)); recOver.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range want 400, got %d (%s)", recOver.Code, recOver.Body.String())
	}
}
