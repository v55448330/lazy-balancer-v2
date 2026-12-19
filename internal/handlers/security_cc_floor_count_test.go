package handlers

// CC 样本下限与 4xx 次数阈值写侧契约（Create/Update 单源归一）：
//   - cc_min_requests：≤0 回落缺省 20；[1,4] 抬到下限 5；>500 钳 500；
//   - cc_4xx_count：0=关（缺省）；<0 归 0；[1,4] 抬到 5；>500 钳 500。
// 下限 5 防单次 404 即挑战的误伤面；上界 500 防阈值形同虚设。

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func TestSecurityPolicy_ccMinRequestsAnd4xxCountNormalization(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	useCRSRuleIndexFixture(t)
	router := newSecurityRouter(t)

	minCases := []struct{ input, want int }{
		{0, 20}, {-5, 20}, {3, 5}, {5, 5}, {30, 30}, {500, 500}, {99999, 500},
	}
	for _, tc := range minCases {
		t.Run("min/"+fmt.Sprint(tc.input), func(t *testing.T) {
			cid := createTestPolicy(t, router, map[string]any{
				"name": fmt.Sprintf("cc-min-c-%d", tc.input), "policy_type": "stage2", "cc_detect_enabled": true,
				"cc_min_requests": tc.input,
			})
			if got := ccContractInt(t, cid, "cc_min_requests"); got != tc.want {
				t.Fatalf("POST cc_min_requests=%d stored=%d, want %d", tc.input, got, tc.want)
			}
			uid := createTestPolicy(t, router, map[string]any{
				"name": fmt.Sprintf("cc-min-u-%d", tc.input), "policy_type": "stage2", "cc_detect_enabled": true,
			})
			rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", uid), map[string]any{
				"policy_type": "stage2", "cc_min_requests": tc.input,
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("PUT cc_min_requests=%d status=%d body=%s", tc.input, rec.Code, rec.Body.String())
			}
			if got := ccContractInt(t, uid, "cc_min_requests"); got != tc.want {
				t.Fatalf("PUT cc_min_requests=%d stored=%d, want %d（须与 Create 同口径）", tc.input, got, tc.want)
			}
		})
	}

	countCases := []struct{ input, want int }{
		{0, 0}, {-5, 0}, {2, 5}, {5, 5}, {42, 42}, {99999, 500},
	}
	for _, tc := range countCases {
		t.Run("count/"+fmt.Sprint(tc.input), func(t *testing.T) {
			cid := createTestPolicy(t, router, map[string]any{
				"name": fmt.Sprintf("cc-cnt-c-%d", tc.input), "policy_type": "stage2", "cc_detect_enabled": true,
				"cc_4xx_count": tc.input,
			})
			if got := ccContractInt(t, cid, "cc_4xx_count"); got != tc.want {
				t.Fatalf("POST cc_4xx_count=%d stored=%d, want %d", tc.input, got, tc.want)
			}
			uid := createTestPolicy(t, router, map[string]any{
				"name": fmt.Sprintf("cc-cnt-u-%d", tc.input), "policy_type": "stage2", "cc_detect_enabled": true,
			})
			rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", uid), map[string]any{
				"policy_type": "stage2", "cc_4xx_count": tc.input,
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("PUT cc_4xx_count=%d status=%d body=%s", tc.input, rec.Code, rec.Body.String())
			}
			if got := ccContractInt(t, uid, "cc_4xx_count"); got != tc.want {
				t.Fatalf("PUT cc_4xx_count=%d stored=%d, want %d（须与 Create 同口径）", tc.input, got, tc.want)
			}
		})
	}

	t.Run("defaults", func(t *testing.T) {
		// Create 省略 → 下限 20（缺省）/ 次数 0（关）。
		cid := createTestPolicy(t, router, map[string]any{
			"name": "cc-fc-def-c", "policy_type": "stage2", "cc_detect_enabled": true,
		})
		if got := ccContractInt(t, cid, "cc_min_requests"); got != db.DefaultCCMinRequests {
			t.Fatalf("POST 省略 cc_min_requests stored=%d, want %d", got, db.DefaultCCMinRequests)
		}
		if got := ccContractInt(t, cid, "cc_4xx_count"); got != db.DefaultCC4xxCount {
			t.Fatalf("POST 省略 cc_4xx_count stored=%d, want %d（关）", got, db.DefaultCC4xxCount)
		}
		// Update 省略 → 保持存量值。
		uid := createTestPolicy(t, router, map[string]any{
			"name": "cc-fc-def-u", "policy_type": "stage2", "cc_detect_enabled": true,
			"cc_min_requests": 30, "cc_4xx_count": 9,
		})
		rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", uid), map[string]any{
			"policy_type": "stage2", "cc_rps_limit": 60, // 不带两字段
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
		}
		if got := ccContractInt(t, uid, "cc_min_requests"); got != 30 {
			t.Fatalf("省略 cc_min_requests 后 stored=%d, want 保持 30", got)
		}
		if got := ccContractInt(t, uid, "cc_4xx_count"); got != 9 {
			t.Fatalf("省略 cc_4xx_count 后 stored=%d, want 保持 9", got)
		}
	})
}

// 阶段外归零矩阵覆盖两字段：stage2 建策略（下限 30 / 次数 9）后 PUT 改
// stage3 → 落零值 20 / 0；stage3 请求显式带非零值 → 400 并指引阶段 2。
func TestSecurityPolicy_stageZeroCoversMinRequestsAnd4xxCount(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	useCRSRuleIndexFixture(t)
	router := newSecurityRouter(t)

	uid := createTestPolicy(t, router, map[string]any{
		"name": "fc-zero", "policy_type": "stage2", "human_verify_mode": "force", "cc_detect_enabled": true,
		"cc_min_requests": 30, "cc_4xx_count": 9,
	})
	rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", uid), map[string]any{
		"policy_type": "stage3", "mode": "blocking",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := ccContractInt(t, uid, "cc_min_requests"); got != db.DefaultCCMinRequests {
		t.Fatalf("阶段外 cc_min_requests=%d, want %d", got, db.DefaultCCMinRequests)
	}
	if got := ccContractInt(t, uid, "cc_4xx_count"); got != db.DefaultCC4xxCount {
		t.Fatalf("阶段外 cc_4xx_count=%d, want %d", got, db.DefaultCC4xxCount)
	}

	for field, value := range map[string]any{"cc_min_requests": 30, "cc_4xx_count": 9} {
		id := createTestPolicy(t, router, map[string]any{
			"name": "fc-conf-" + field, "policy_type": "stage2", "human_verify_mode": "force", "cc_detect_enabled": true,
		})
		body := map[string]any{"policy_type": "stage3", "mode": "blocking", field: value}
		rec := putJSON(t, router, fmt.Sprintf("/security/policies/%d", id), body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT %s=%v status=%d body=%s, want 400（阶段外 CC 显式生效）", field, value, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "阶段 2") {
			t.Fatalf("body=%s, want 指引阶段 2", rec.Body.String())
		}
	}
}
