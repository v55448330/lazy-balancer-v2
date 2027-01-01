package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

func setupIPListClaimEnv(t *testing.T) (string, *gin.Engine) {
	t.Helper()
	oldDB, oldMetrics := db.DB, db.MetricsDB
	oldCurrent := db.GetDB()
	dir := t.TempDir()
	if err := db.Initialize(dir); err != nil {
		t.Fatalf("Initialize: %v", err)
	}

	fakeCaddy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(func() {
		fakeCaddy.Close()
		_ = db.Close()
		db.DB, db.MetricsDB = oldDB, oldMetrics
		if oldCurrent != nil {
			db.SetDB(oldCurrent)
		}
	})

	gin.SetMode(gin.TestMode)
	h := &Handlers{caddyService: services.NewCaddyService(fakeCaddy.URL)}
	router := gin.New()
	router.POST("/security/ip-lists", h.CreateIPList)
	router.DELETE("/security/ip-lists/:id", h.DeleteIPList)
	return dir, router
}

func doIPListClaimReq(router *gin.Engine, method, path string, body any) (int, map[string]any, string) {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var parsed map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &parsed)
	return rec.Code, parsed, rec.Body.String()
}

func TestIPListScenarioClaim_UserSameNameListsKeepUserOwnershipAfterRestart(t *testing.T) {
	// Given: 全新初始化后库内尚无同名预置名单行，管理员通过正常新建接口自建两个同名的普通名单（system=0、scenario_key 为空）。
	dir, router := setupIPListClaimEnv(t)
	for _, name := range []string{db.DefaultTrustListSeedName, db.DefaultManualBlacklistListSeedName} {
		var cnt int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name=?`, name).Scan(&cnt); err != nil {
			t.Fatal(err)
		}
		if cnt != 0 {
			t.Fatalf("前置条件：新建库不应预播名单 %q，实际已有 %d 行", name, cnt)
		}
	}

	ids := map[string]int64{}
	for name, ip := range map[string]string{
		db.DefaultTrustListSeedName:           "198.51.100.7",
		db.DefaultManualBlacklistListSeedName: "203.0.113.9",
	} {
		code, body, raw := doIPListClaimReq(router, http.MethodPost, "/security/ip-lists", map[string]any{
			"name": name, "description": "管理员自建普通地址名单", "category": "自定义",
			"entries": `[{"value":"` + ip + `","remark":""}]`,
		})
		if code != http.StatusOK {
			t.Fatalf("创建名单 %s 失败：status=%d body=%s", name, code, raw)
		}
		data, ok := body["data"].(map[string]any)
		if !ok {
			t.Fatalf("创建名单响应缺 data：%s", raw)
		}
		ids[name] = int64(data["id"].(float64))
	}

	// When: 服务正常重启（关闭句柄后重新 Initialize，触发启动迁移链），随后尝试删除这两条自建名单。
	if err := db.Close(); err != nil {
		t.Fatalf("Close before restart: %v", err)
	}
	if err := db.Initialize(dir); err != nil {
		t.Fatalf("re-Initialize after restart: %v", err)
	}

	for name, id := range ids {
		var scenarioKey string
		if err := db.DB.QueryRow(`SELECT COALESCE(scenario_key,'') FROM security_ip_lists WHERE id=?`, id).Scan(&scenarioKey); err != nil {
			t.Fatal(err)
		}
		// Then: 普通同名自建名单不被场景认领，scenario_key 仍为空串。
		if scenarioKey != "" {
			t.Errorf("管理员自建同名名单 %q (#%d) 重启后被误认领：scenario_key=%q，期望空串", name, id, scenarioKey)
		}
		dCode, _, dRaw := doIPListClaimReq(router, http.MethodDelete, "/security/ip-lists/"+strconv.FormatInt(id, 10), nil)
		if dCode != http.StatusOK {
			t.Errorf("重启后删除自建名单 %q (#%d) 应成功(200)，实际 status=%d body=%s", name, id, dCode, dRaw)
		}
		var remain int
		if err := db.DB.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE id=?`, id).Scan(&remain); err != nil {
			t.Fatal(err)
		}
		if remain != 0 {
			t.Errorf("删除接口返回后自建名单 %q (#%d) 应已从库内删除，剩余行数=%d", name, id, remain)
		}
	}
}

func TestIPListScenarioClaim_ScenarioOwnedListsStayLockedAfterRestart(t *testing.T) {
	// Given: 场景应用建立并显式写入 scenario_key 的托管名单（模拟场景 Apply 建行后的状态）。
	dir, router := setupIPListClaimEnv(t)
	res1, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, category, entries, system, scenario_key) VALUES (?, '白名单', '[]', 0, ?)`,
		db.DefaultTrustListSeedName, models.SecurityScenarioTrustSources)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := db.DB.Exec(`INSERT INTO security_ip_lists (name, category, entries, system, scenario_key) VALUES (?, '黑名单', '[]', 0, ?)`,
		db.DefaultManualBlacklistListSeedName, models.SecurityScenarioThreatIntel)
	if err != nil {
		t.Fatal(err)
	}
	id1, _ := res1.LastInsertId()
	id2, _ := res2.LastInsertId()

	// When: 服务重启后查询归属并尝试删除。
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := db.Initialize(dir); err != nil {
		t.Fatalf("re-Initialize: %v", err)
	}

	// Then: 真托管名单的 scenario_key 保留且删除仍被场景禁删门拦截（对照用例）。
	for _, tc := range []struct {
		id  int64
		key string
	}{{id1, models.SecurityScenarioTrustSources}, {id2, models.SecurityScenarioThreatIntel}} {
		var gotKey string
		if err := db.DB.QueryRow(`SELECT COALESCE(scenario_key,'') FROM security_ip_lists WHERE id=?`, tc.id).Scan(&gotKey); err != nil {
			t.Fatal(err)
		}
		if gotKey != tc.key {
			t.Fatalf("已托管名单 #%d scenario_key 应保持 %q，实际 %q", tc.id, tc.key, gotKey)
		}
		dCode, _, dRaw := doIPListClaimReq(router, http.MethodDelete, "/security/ip-lists/"+strconv.FormatInt(tc.id, 10), nil)
		if dCode != http.StatusBadRequest || !strings.Contains(dRaw, "security.scenarioPolicyLocked") {
			t.Fatalf("已托管名单 #%d 应被禁删门拦截 400 scenarioPolicyLocked，实际 status=%d body=%s", tc.id, dCode, dRaw)
		}
	}
}
