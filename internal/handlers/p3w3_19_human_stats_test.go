package handlers

import (
	"bytes"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/services"
)

type p3w3_19LockedLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *p3w3_19LockedLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *p3w3_19LockedLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type p3w3_19StatsEnvelope struct {
	Code int `json:"code"`
	Data struct {
		Challenges   int64            `json:"challenges"`
		Passes       int64            `json:"passes"`
		Fails        int64            `json:"fails"`
		QueueWaiting int64            `json:"queue_waiting"`
		CCTriggers   map[string]int64 `json:"cc_triggers"`
	} `json:"data"`
}

func p3w3_19ServeHumanStats(t *testing.T, h *Handlers) p3w3_19StatsEnvelope {
	t.Helper()
	rec := httptest.NewRecorder()
	router := gin.New()
	router.GET("/security/human/stats", h.GetHumanVerifyStats)
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/security/human/stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("human stats status=%d, want 200, body=%s", rec.Code, rec.Body.String())
	}
	var body p3w3_19StatsEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode human stats response: %v (body=%s)", err, rec.Body.String())
	}
	return body
}

func p3w3_19HumanStatsWarnCount(logs string) int {
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "WARNING:") &&
			(strings.Contains(line, "人机验证统计") || strings.Contains(line, "human-verify-stats")) {
			n++
		}
	}
	return n
}

func p3w3_19HumanStatsRecoveryCount(logs string) int {
	n := 0
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, "读取配置已恢复（human-verify-stats）") {
			n++
		}
	}
	return n
}

// 正常对照：上游返回合法 JSON 时原样透传计数与 cc_triggers。
func TestHumanVerifyStatsValidPayloadControl(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"challenges":42,"passes":30,"fails":12,"queue_waiting":3,"cc_triggers":{"rps_spike":2}}`))
	}))
	defer srv.Close()

	body := p3w3_19ServeHumanStats(t, &Handlers{cfg: &config.Config{CaddyAdminURL: srv.URL}})
	if body.Data.Challenges != 42 || body.Data.Passes != 30 || body.Data.Fails != 12 ||
		body.Data.QueueWaiting != 3 || body.Data.CCTriggers["rps_spike"] != 2 {
		t.Fatalf("合法上游统计未透传: %+v", body.Data)
	}
}

// 正常对照：上游健康连续轮询不写失败告警，响应计数正常。
func TestHumanVerifyStatsHealthyPollsSilentControl(t *testing.T) {
	gin.SetMode(gin.TestMode)
	services.ResetLogStateTransitionForTest("human-verify-stats")
	t.Cleanup(func() { services.ResetLogStateTransitionForTest("human-verify-stats") })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"challenges":5,"passes":5,"fails":0}`))
	}))
	defer srv.Close()

	var logs p3w3_19LockedLogBuf
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)

	h := &Handlers{cfg: &config.Config{CaddyAdminURL: srv.URL}}
	for i := range 3 {
		got := p3w3_19ServeHumanStats(t, h)
		if got.Data.Challenges != 5 || got.Data.Passes != 5 {
			t.Errorf("第 %d 次健康轮询计数异常: %+v", i+1, got.Data)
		}
	}
	log.SetOutput(prev)
	if n := p3w3_19HumanStatsWarnCount(logs.String()); n != 0 {
		t.Errorf("健康轮询产生 %d 条失败告警，期望 0；日志：\n%s", n, logs.String())
	}
}

// 上游字段类型不匹配导致解码失败时，响应数据必须与日志承诺一致为全零，
// 且 cc_triggers 非 nil（不得把部分解码的 challenges/fails 残留给面板）。
func TestHumanVerifyStatsTypeErrorReturnsAllZero(t *testing.T) {
	gin.SetMode(gin.TestMode)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"challenges":42,"passes":"oops","fails":9,"queue_waiting":7,"cc_triggers":{"rps_spike":3}}`))
	}))
	defer srv.Close()

	body := p3w3_19ServeHumanStats(t, &Handlers{cfg: &config.Config{CaddyAdminURL: srv.URL}})
	if body.Data.Challenges != 0 || body.Data.Passes != 0 || body.Data.Fails != 0 ||
		body.Data.QueueWaiting != 0 || len(body.Data.CCTriggers) != 0 {
		t.Errorf("解码失败响应非全零（与日志承诺「返回全零」矛盾）: %+v, body 应全零且 cc_triggers 为空集", body.Data)
	}
	if body.Data.CCTriggers == nil {
		t.Errorf("解码失败时 cc_triggers 为 nil，期望非 nil 空对象")
	}
}

// 上游持续 500 时按状态转换记日志（首次 warn、持续相同失败不重复刷 warn、
// 恢复记一次 info、再次失败再记 warn），与 human-live-challenges 同口径。
func TestHumanVerifyStatsRepeatedFailureLogsByTransition(t *testing.T) {
	gin.SetMode(gin.TestMode)
	services.ResetLogStateTransitionForTest("human-verify-stats")
	t.Cleanup(func() { services.ResetLogStateTransitionForTest("human-verify-stats") })

	var upstreamStatus atomic.Int32
	upstreamStatus.Store(http.StatusInternalServerError)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(int(upstreamStatus.Load()))
		if upstreamStatus.Load() == http.StatusOK {
			_, _ = w.Write([]byte(`{"challenges":1,"passes":1,"fails":0}`))
		}
	}))
	defer srv.Close()

	var logs p3w3_19LockedLogBuf
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })

	h := &Handlers{cfg: &config.Config{CaddyAdminURL: srv.URL}}
	for range 5 {
		p3w3_19ServeHumanStats(t, h)
	}
	log.SetOutput(prev)
	gotAfterFirstBurst := logs.String()
	if n := p3w3_19HumanStatsWarnCount(gotAfterFirstBurst); n != 1 {
		t.Errorf("持续 5 次 500 记录 %d 条失败 warn，期望首报仅 1 条；日志：\n%s", n, gotAfterFirstBurst)
	}

	upstreamStatus.Store(http.StatusOK)
	log.SetOutput(&logs)
	p3w3_19ServeHumanStats(t, h)
	log.SetOutput(prev)
	afterRecover := logs.String()
	if n := p3w3_19HumanStatsRecoveryCount(afterRecover); n != 1 {
		t.Errorf("上游恢复后记录 %d 条恢复 info，期望 1 条", n)
	}

	upstreamStatus.Store(http.StatusInternalServerError)
	log.SetOutput(&logs)
	for range 3 {
		p3w3_19ServeHumanStats(t, h)
	}
	log.SetOutput(prev)
	if n := p3w3_19HumanStatsWarnCount(logs.String()); n != 2 {
		t.Errorf("恢复后再次持续失败应累计 2 次首报 warn，实际 %d 条", n)
	}
}
