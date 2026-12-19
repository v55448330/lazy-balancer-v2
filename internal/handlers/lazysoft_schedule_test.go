package handlers

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

// Lazy 威胁库定时更新排程端点：与其它规则库同构——星期多选 + HH:MM；
// 排程随授权状态载荷返回（更新详情弹框已在读该载荷）。

func newLazySoftScheduleTestRouter(t *testing.T) *gin.Engine {
	t.Helper()
	h := newBackupTestHandlers(t)
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/license", h.LicenseStatus)
	router.PUT("/license/managed-defense/schedule", h.LicenseManagedDefenseSchedule)
	return router
}

type lazySoftSchedulePayload struct {
	Data struct {
		ManagedDefense struct {
			ScheduleDays  []int  `json:"schedule_days"`
			ScheduleTime  string `json:"schedule_time"`
			ScheduleKnown bool   `json:"schedule_known"`
		} `json:"managed_defense"`
	} `json:"data"`
}

func getLazySoftSchedule(t *testing.T, router *gin.Engine) lazySoftSchedulePayload {
	t.Helper()
	recorder := getRequest(t, router, "/license")
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /license status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var payload lazySoftSchedulePayload
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("parse response: %v", err)
	}
	return payload
}

// Given 全新库
// Then 载荷给出默认排程（每天 04:00），且声明排程已知
func TestLicenseManagedDefenseSchedule_defaultsExposed(t *testing.T) {
	router := newLazySoftScheduleTestRouter(t)

	payload := getLazySoftSchedule(t, router)
	got := payload.Data.ManagedDefense
	if !got.ScheduleKnown {
		t.Fatal("排程可读时应声明 schedule_known=true")
	}
	if got.ScheduleTime != "04:00" || len(got.ScheduleDays) != 7 {
		t.Fatalf("默认排程=%v %q, want 每天 04:00", got.ScheduleDays, got.ScheduleTime)
	}
}

// Given 保存周二、周四 06:30
// Then 200；排程落库；载荷读回一致；威胁库与爬虫库排程不受影响
func TestLicenseManagedDefenseSchedule_saveAndReadBack(t *testing.T) {
	router := newLazySoftScheduleTestRouter(t)

	recorder := putJSON(t, router, "/license/managed-defense/schedule", map[string]any{"days": []int{2, 4}, "time": "06:30"})
	if recorder.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	var days, hhmm string
	if err := db.DB.QueryRow(`SELECT COALESCE(lazysoft_schedule_days,''), COALESCE(lazysoft_schedule_time,'') FROM global_config WHERE id=1`).
		Scan(&days, &hhmm); err != nil {
		t.Fatal(err)
	}
	if days != "2,4" || hhmm != "06:30" {
		t.Fatalf("schedule=(%q,%q), want (2,4,06:30)", days, hhmm)
	}
	payload := getLazySoftSchedule(t, router)
	got := payload.Data.ManagedDefense
	if got.ScheduleTime != "06:30" || len(got.ScheduleDays) != 2 || got.ScheduleDays[0] != 2 || got.ScheduleDays[1] != 4 {
		t.Fatalf("读回排程=%v %q, want [2 4] 06:30", got.ScheduleDays, got.ScheduleTime)
	}
	if threatDays, threatTime := services.ThreatSchedule(); len(threatDays) != 7 || threatTime != "04:00" {
		t.Fatalf("威胁库排程被 Lazy 保存污染: %v %q", threatDays, threatTime)
	}
	if crawlerDays, crawlerTime := services.CrawlerSchedule(); len(crawlerDays) != 7 || crawlerTime != "04:00" {
		t.Fatalf("爬虫库排程被 Lazy 保存污染: %v %q", crawlerDays, crawlerTime)
	}
}

// Given 畸形输入
// When 保存
// Then 400，且不改动已保存的排程
func TestLicenseManagedDefenseSchedule_rejectsInvalidInput(t *testing.T) {
	router := newLazySoftScheduleTestRouter(t)
	if recorder := putJSON(t, router, "/license/managed-defense/schedule", map[string]any{"days": []int{3}, "time": "05:15"}); recorder.Code != http.StatusOK {
		t.Fatalf("seed save status=%d body=%s", recorder.Code, recorder.Body.String())
	}

	cases := []struct {
		name string
		body map[string]any
	}{
		{"星期集为空", map[string]any{"days": []int{}, "time": "05:15"}},
		{"星期全非法", map[string]any{"days": []int{0, 8, 99}, "time": "05:15"}},
		{"时间格式错误", map[string]any{"days": []int{3}, "time": "25:00"}},
		{"时间缺冒号", map[string]any{"days": []int{3}, "time": "0515"}},
		{"时间缺失", map[string]any{"days": []int{3}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := putJSON(t, router, "/license/managed-defense/schedule", tc.body)
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status=%d, want 400 body=%s", recorder.Code, recorder.Body.String())
			}
		})
	}

	days, hhmm := services.LazySoftSchedule()
	if hhmm != "05:15" || len(days) != 1 || days[0] != 3 {
		t.Fatalf("非法输入不得改动排程，实际 %v %q", days, hhmm)
	}
}
