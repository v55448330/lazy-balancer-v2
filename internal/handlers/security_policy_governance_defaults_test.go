package handlers

// 安全策略写侧缺省值契约：写侧一切「缺省/越界回落」必须跟随治理常量
// db.DefaultHumanVerifyTTL（15）/ db.DefaultCC4xxRatio（80）——DDL newColumns、
// 阶段归零矩阵、导入归一、集群快照已全部单源到常量，写侧还钉着历史字面量
// 30/70，同一个「缺省 TTL」在不同入口读出两个值。
// (a) API 创建 stage2 策略省略 human_verify_ttl → 落库 == db.DefaultHumanVerifyTTL；
//     省略 cc_4xx_ratio → 落库 == db.DefaultCC4xxRatio；
// (b) PUT human_verify_ttl=0/99999（越下界/越上界）归一结果 == db.DefaultHumanVerifyTTL；
// (c) 存量 mixed 策略拆分出的 stage1/stage3 子策略 ttl/4xx == 两个治理常量
//     （stage2 子策略继承母策略，亦同值）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// newPolicyDefaultsRouter 创建/更新/拆分测试路由（fake Caddy）。
func newPolicyDefaultsRouter(t *testing.T) *gin.Engine {
	t.Helper()
	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fakeCaddy.Close)
	gin.SetMode(gin.TestMode)
	h := &Handlers{caddyService: services.NewCaddyService(fakeCaddy.URL)}
	router := gin.New()
	router.POST("/security/policies", h.CreateSecurityPolicy)
	router.PUT("/security/policies/:id", h.UpdateSecurityPolicy)
	router.POST("/security/policies/:id/split", h.SplitSecurityPolicy)
	return router
}

// storedPolicyDefaults 读策略落库的 ttl/4xx/类型终值。
func storedPolicyDefaults(t *testing.T, id int) (ttl, ratio int, ptype string) {
	t.Helper()
	if err := db.DB.QueryRow(`SELECT COALESCE(human_verify_ttl,0), COALESCE(cc_4xx_ratio,0), COALESCE(policy_type,'')
		FROM security_policies WHERE id=?`, id).Scan(&ttl, &ratio, &ptype); err != nil {
		t.Fatalf("read policy %d: %v", id, err)
	}
	return
}

// (a) 创建省略字段：stage2（显式/推断）省略 human_verify_ttl 与 cc_4xx_ratio
// → 落库值等于治理常量。
func TestSecurityPolicy_createOmittedDefaultsFollowGovernanceConstants(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	useCRSRuleIndexFixture(t)
	router := newPolicyDefaultsRouter(t)

	cases := []struct {
		name string
		body map[string]any
	}{
		{"stage2-显式类型", map[string]any{"name": "gov-s2x", "policy_type": "stage2", "human_verify_mode": "force"}},
		{"stage2-能力推断", map[string]any{"name": "gov-s2i", "human_verify_mode": "force"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// When：创建策略，请求省略 human_verify_ttl 与 cc_4xx_ratio。
			id := createTestPolicy(t, router, tc.body)
			ttl, ratio, ptype := storedPolicyDefaults(t, id)

			// Then：落库值跟随治理常量。
			if ptype != "stage2" {
				t.Fatalf("policy_type=%s, want stage2", ptype)
			}
			if ttl != db.DefaultHumanVerifyTTL {
				t.Fatalf("创建省略 human_verify_ttl 落库 %d, want db.DefaultHumanVerifyTTL(%d)", ttl, db.DefaultHumanVerifyTTL)
			}
			if ratio != db.DefaultCC4xxRatio {
				t.Fatalf("创建省略 cc_4xx_ratio 落库 %d, want db.DefaultCC4xxRatio(%d)", ratio, db.DefaultCC4xxRatio)
			}
			var minReq, cnt4xx int
			if err := db.DB.QueryRow(`SELECT COALESCE(cc_min_requests,0), COALESCE(cc_4xx_count,0) FROM security_policies WHERE id=?`, id).Scan(&minReq, &cnt4xx); err != nil {
				t.Fatalf("read floor/count: %v", err)
			}
			if minReq != db.DefaultCCMinRequests || cnt4xx != db.DefaultCC4xxCount {
				t.Fatalf("创建省略 cc_min_requests/cc_4xx_count 落库 %d/%d, want %d/%d", minReq, cnt4xx, db.DefaultCCMinRequests, db.DefaultCC4xxCount)
			}
		})
	}
}

// (b) 更新越界归一：PUT human_verify_ttl=0/99999 → 归一结果等于治理常量。
func TestSecurityPolicy_updateTTLClampFollowsGovernanceConstant(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	useCRSRuleIndexFixture(t)
	router := newPolicyDefaultsRouter(t)

	for _, input := range []int{0, 99999} {
		t.Run("ttl="+strconv.Itoa(input), func(t *testing.T) {
			// Given：合法 stage2 策略。
			id := createTestPolicy(t, router, map[string]any{
				"name": "gov-put-" + strconv.Itoa(input), "policy_type": "stage2", "cc_detect_enabled": true,
			})
			// When：PUT 越界 TTL。
			rec := putJSON(t, router, "/security/policies/"+strconv.Itoa(id), map[string]any{
				"policy_type": "stage2", "human_verify_ttl": input,
			})
			if rec.Code != http.StatusOK {
				t.Fatalf("PUT human_verify_ttl=%d status=%d body=%s", input, rec.Code, rec.Body.String())
			}
			// Then：归一结果 == 治理常量。
			if ttl, _, _ := storedPolicyDefaults(t, id); ttl != db.DefaultHumanVerifyTTL {
				t.Fatalf("PUT human_verify_ttl=%d 归一落库 %d, want db.DefaultHumanVerifyTTL(%d)", input, ttl, db.DefaultHumanVerifyTTL)
			}
		})
	}
}

// (c) mixed 拆分子策略：stage1/stage3 子策略的 ttl/4xx 落治理常量
// （stage2 子策略继承母策略行列值，亦同值）。
func TestSecurityPolicy_splitChildrenDefaultsFollowGovernanceConstants(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newPolicyDefaultsRouter(t)

	// Given：存量 mixed 策略（行未显式携带 ttl/4xx → DDL 缺省=治理常量）。
	mixedID := seedSplitFixture(t)

	// When：一键拆分。
	req := httptest.NewRequest(http.MethodPost, "/security/policies/"+strconv.Itoa(mixedID)+"/split", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	byType := map[string]int{}
	for _, child := range payload.Data.Created {
		byType[child.PolicyType] = child.ID
	}

	// Then：三个子策略 ttl/4xx 均等于治理常量（stage1/stage3 此前落历史
	// 字面量 30/70，stage2 继承母策略=DDL 常量缺省）。
	for _, pt := range []string{"stage1", "stage2", "stage3"} {
		id, ok := byType[pt]
		if !ok {
			t.Fatalf("拆分未生成 %s 子策略: %+v", pt, payload.Data.Created)
		}
		ttl, ratio, _ := storedPolicyDefaults(t, id)
		if ttl != db.DefaultHumanVerifyTTL {
			t.Errorf("%s 子策略 human_verify_ttl=%d, want db.DefaultHumanVerifyTTL(%d)", pt, ttl, db.DefaultHumanVerifyTTL)
		}
		if ratio != db.DefaultCC4xxRatio {
			t.Errorf("%s 子策略 cc_4xx_ratio=%d, want db.DefaultCC4xxRatio(%d)", pt, ratio, db.DefaultCC4xxRatio)
		}
	}
}
