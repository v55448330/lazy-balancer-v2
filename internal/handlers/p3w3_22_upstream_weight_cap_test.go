package handlers

import (
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/models"
)

func weightCapMessageOk(msg string) bool {
	lower := strings.ToLower(msg)
	hasField := strings.Contains(msg, "权重") || strings.Contains(lower, "weight")
	hasBound := strings.Contains(msg, "上限") || strings.Contains(msg, "超出") || strings.Contains(msg, "最大") ||
		strings.Contains(lower, "maximum") || strings.Contains(lower, "limit") || strings.Contains(lower, "exceed")
	return hasField && hasBound
}

func postWeightCapRule(router *gin.Engine, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/rules", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestUpstreamWeightCap_ReasonableWeightsAccepted(t *testing.T) {
	// Given 正常范围权重（含远大于常规 100 分比的合法权重）
	// When 主上游保存门与备份导入门校验
	if _, err := validateRuleUpstreams("http", false, []models.Upstream{
		{Host: "127.0.0.1", Port: 8080, Weight: 1, Enabled: true, Protocol: "http"},
		{Host: "127.0.0.2", Port: 8080, Weight: 50000, Enabled: true, Protocol: "http"},
	}, true); err != nil {
		t.Fatalf("正常权重不应被拒：%v", err)
	}
	if _, err := validateRuleUpstreams("http", false, []models.Upstream{
		{Host: "127.0.0.1", Port: 8080, Weight: 0, Enabled: true, Protocol: "http"},
	}, true); err == nil {
		t.Fatal("weight<1 下限契约必须保持拒绝")
	}
	tables := ruleTablesShared()
	tables["upstreams"][0]["weight"] = int64(50000)
	if err := validateBackupRuleReferences(tables); err != nil {
		t.Fatalf("备份导入正常权重不应被拒：%v", err)
	}

	// Then HTTP 创建规则在常规大权重下仍成功落库并返回 201
	gin.SetMode(gin.TestMode)
	h := newRuleFeatureTestHandlers(t)
	router := gin.New()
	router.POST("/rules", h.CreateRule)
	rec := postWeightCapRule(router, `{"name":"wc-ok","protocol":"http","domain":"wc-ok.example.test","listen_port":19341,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"10.0.0.1","port":8080,"protocol":"http","enabled":true,"weight":50000}]}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("正常权重 50000 的 HTTP 创建应 201，实际 %d：%s", rec.Code, rec.Body.String())
	}
}

func TestUpstreamWeightCap_OverflowWeightsRejectedAtFieldGate(t *testing.T) {
	// Given 超出任何合理上限、可致权重和溢出的超大正权重
	overCap := int(math.MaxInt64)
	bigButFinite := 200_000_000

	t.Run("validateRuleUpstreams 字段门直接拒绝", func(t *testing.T) {
		for _, w := range []int{overCap, bigButFinite} {
			_, err := validateRuleUpstreams("http", false, []models.Upstream{
				{Host: "127.0.0.1", Port: 8080, Weight: w, Enabled: true, Protocol: "http"},
			}, true)
			if err == nil || !weightCapMessageOk(err.Error()) {
				t.Fatalf("weight=%d 应返回点名权重上限的字段错误，实际 err=%v", w, err)
			}
		}
		// TCP 侧同样拒绝，避免平滑加权轮询 current/total 溢出
		if _, err := validateRuleUpstreams("tcp", false, []models.Upstream{
			{Host: "127.0.0.1", Port: 9000, Weight: overCap, Enabled: true, Protocol: "tcp"},
		}, true); err == nil {
			t.Fatal("TCP 上游超大权重同样须在字段门拒绝")
		}
	})

	t.Run("HTTP 保存门与路径规则上游拒绝超大权重", func(t *testing.T) {
		gin.SetMode(gin.TestMode)
		h := newRuleFeatureTestHandlers(t)
		router := gin.New()
		router.POST("/rules", h.CreateRule)

		// When 主上游携带 MaxInt64 权重
		rec := postWeightCapRule(router, `{"name":"wc-main","protocol":"http","domain":"wc-main.example.test","listen_port":19342,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"10.0.0.1","port":8080,"protocol":"http","enabled":true,"weight":9223372036854775807}]}`)
		if rec.Code != http.StatusBadRequest || !weightCapMessageOk(rec.Body.String()) {
			t.Errorf("主上游超大权重应 400 且点名权重上限，实际 %d：%s", rec.Code, rec.Body.String())
		}

		// When 路径规则自定义上游携带超大权重
		pathRec := postWeightCapRule(router, `{"name":"wc-path","protocol":"http","domain":"wc-path.example.test","listen_port":19343,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"custom_routes_enabled":true,"upstreams":[{"host":"10.0.0.1","port":8080,"protocol":"http","enabled":true,"weight":10}],"path_rules":[{"sort_order":0,"match_type":"prefix","path":"/api/","upstreams":[{"address":"10.0.0.2","port":8081,"protocol":"http","weight":9223372036854775807}]}]}`)
		if pathRec.Code != http.StatusBadRequest || !weightCapMessageOk(pathRec.Body.String()) {
			t.Errorf("路径规则超大权重应 400 且点名权重上限，实际 %d：%s", pathRec.Code, pathRec.Body.String())
		}

		// 两个互质大权重（各自不溢出但总和超 int64）同样在字段门被拒
		twoRec := postWeightCapRule(router, fmt.Sprintf(`{"name":"wc-pair","protocol":"http","domain":"wc-pair.example.test","listen_port":19344,"health_check_interval":10,"health_check_timeout":2,"health_check_unhealthy_threshold":3,"health_check_healthy_threshold":2,"upstreams":[{"host":"10.0.0.1","port":8080,"protocol":"http","enabled":true,"weight":%d},{"host":"10.0.0.2","port":8080,"protocol":"http","enabled":true,"weight":%d}]}`, int64(math.MaxInt64/2)+1, int64(math.MaxInt64/2)-3))
		if twoRec.Code != http.StatusBadRequest || !weightCapMessageOk(twoRec.Body.String()) {
			t.Errorf("权重和溢出组合应 400 且点名权重上限，实际 %d：%s", twoRec.Code, twoRec.Body.String())
		}
	})

	t.Run("备份导入校验拒绝超大权重", func(t *testing.T) {
		for _, w := range []int64{int64(math.MaxInt64), int64(bigButFinite)} {
			tables := ruleTablesShared()
			tables["upstreams"][0]["weight"] = w
			err := validateBackupRuleReferences(tables)
			if err == nil || !weightCapMessageOk(err.Error()) {
				t.Fatalf("备份 weight=%d 应被上限门拒绝并点名权重上限，实际 err=%v", w, err)
			}
		}
	})
}
