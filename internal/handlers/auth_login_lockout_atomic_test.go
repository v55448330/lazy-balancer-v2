package handlers

// 登录锁定并发原子性契约：「5 次失败锁 10 分钟」在并发错误密码与并发正确密码
// 交错时必须原子生效——单波并发超限请求不得全部穿透成 401 猜测额度，也不得在
// 锁定已形成后由在途正确密码签发 JWT 并清零锁状态。复用 newBackupTestHandlers
// 隔离库与真实 bcrypt，不挂 IP 限流桶以单独验证账户级锁定原子性。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/crypto/bcrypt"

	"lazy-balancer-v2/internal/db"
)

type lockoutHTTPResult struct {
	status     int
	token      string
	messageKey string
}

func setupLockoutAtomicRouter(t *testing.T) (*Handlers, *gin.Engine) {
	t.Helper()
	h := newBackupTestHandlers(t)
	h.cfg.JWTSecret = "lockout-atomic-test-secret"
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST("/auth/login", h.Login)
	if _, err := db.DB.Exec("UPDATE global_config SET mfa_lockout_enabled=1, is_master=1 WHERE id=1"); err != nil {
		t.Fatalf("enable login lockout switch: %v", err)
	}
	return h, router
}

func seedLockoutAccount(t *testing.T, password string) int {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("bcrypt hash: %v", err)
	}
	res, err := db.DB.Exec("INSERT INTO users (username,password_hash,role,is_enabled,password_version) VALUES (?,?,?,?,0)",
		"lockout-user", string(hash), "admin", 1)
	if err != nil {
		t.Fatalf("insert lockout user: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	return int(id)
}

func resetLockoutAccount(t *testing.T, userID int) {
	t.Helper()
	if _, err := db.DB.Exec("UPDATE users SET login_failed_attempts=0, login_locked_until=NULL WHERE id=?", userID); err != nil {
		t.Fatalf("reset lockout state: %v", err)
	}
}

func lockoutAccountLocked(t *testing.T, userID int) bool {
	t.Helper()
	var raw sql.NullString
	if err := db.DB.QueryRow("SELECT login_locked_until FROM users WHERE id=?", userID).Scan(&raw); err != nil {
		t.Fatalf("read locked_until: %v", err)
	}
	locked, err := loginLockedNow(raw)
	if err != nil {
		t.Fatalf("evaluate loginLockedNow: %v", err)
	}
	return locked
}

func doLoginRequest(router http.Handler, body string) lockoutHTTPResult {
	req := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var payload struct {
		Token      string `json:"token"`
		MessageKey string `json:"message_key"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &payload)
	return lockoutHTTPResult{status: rec.Code, token: payload.Token, messageKey: payload.MessageKey}
}

func loginBody(username, password string) string {
	b, _ := json.Marshal(map[string]string{"username": username, "password": password})
	return string(b)
}

func TestLogin_ConcurrentWrongPasswordsRespectAtomicLockoutBudget(t *testing.T) {
	const correctPassword = "CorrectHorse!42"
	for round := 1; round <= 2; round++ {
		t.Run(fmt.Sprintf("burst_round_%d", round), func(t *testing.T) {
			// Given：开启登录失败锁定，账户处于未锁且零失败计数状态
			_, router := setupLockoutAtomicRouter(t)
			userID := seedLockoutAccount(t, correctPassword)
			resetLockoutAccount(t, userID)

			// When：同一账户单波并发 14 个错误密码请求（远超 5 次阈值）
			const total = 2*loginLockMaxAttempts + 4
			results := make([]lockoutHTTPResult, total)
			start := make(chan struct{})
			var ready, wg sync.WaitGroup
			ready.Add(total)
			for i := range total {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					ready.Done()
					<-start
					results[idx] = doLoginRequest(router, loginBody("lockout-user", "WrongPassword!x"))
				}(i)
			}
			ready.Wait()
			close(start)
			wg.Wait()

			// Then：至多阈值个 401 进入失败计数，其余超限并发必须 429 锁定拒绝；全部无 JWT 且账户处于锁定
			unauthorized, tooMany, other, withToken := 0, 0, 0, 0
			for _, r := range results {
				switch r.status {
				case http.StatusUnauthorized:
					unauthorized++
				case http.StatusTooManyRequests:
					tooMany++
				default:
					other++
				}
				if r.token != "" {
					withToken++
				}
			}
			if withToken != 0 {
				t.Fatalf("round %d: 错误密码并发波中出现 %d 个签发 JWT 的响应", round, withToken)
			}
			if unauthorized > loginLockMaxAttempts || tooMany < total-loginLockMaxAttempts || other != 0 {
				t.Fatalf("并发失败次数突破锁定预算: got 401=%d, 429=%d, other=%d (total=%d, maxBudget=%d, want 401<=%d 且 429>=%d)",
					unauthorized, tooMany, other, total, loginLockMaxAttempts, loginLockMaxAttempts, total-loginLockMaxAttempts)
			}
			if !lockoutAccountLocked(t, userID) {
				t.Fatalf("并发达到锁定阈值后 DB login_locked_until 应处于生效锁定态")
			}
			follow := doLoginRequest(router, loginBody("lockout-user", correctPassword))
			if follow.status != http.StatusTooManyRequests || follow.token != "" {
				t.Fatalf("锁定形成后正确密码登录应 429 拒发会话: status=%d hasToken=%v", follow.status, follow.token != "")
			}
		})
	}
}

func TestLogin_ConcurrentCorrectPasswordCannotBypassFreshLock(t *testing.T) {
	const correctPassword = "CorrectHorse!42"

	t.Run("in_flight_correct_password_after_concurrent_failures_no_jwt", func(t *testing.T) {
		// Given：开启锁定，用户密码 bcrypt 为 DefaultCost（真实耗时窗口）
		_, router := setupLockoutAtomicRouter(t)
		userID := seedLockoutAccount(t, correctPassword)

		// When：先发一波并发错误密码，紧接着在 bcrypt 在途窗口内发并发正确密码请求
		for round := 1; round <= 3; round++ {
			resetLockoutAccount(t, userID)
			const wrongN, correctN = 12, 4
			correctRes := make([]lockoutHTTPResult, correctN)

			var wrongReady, wrongWG sync.WaitGroup
			wrongReady.Add(wrongN)
			wrongStart := make(chan struct{})
			for range wrongN {
				wrongWG.Add(1)
				go func() {
					defer wrongWG.Done()
					wrongReady.Done()
					<-wrongStart
					_ = doLoginRequest(router, loginBody("lockout-user", "WrongPassword!x"))
				}()
			}
			wrongReady.Wait()
			close(wrongStart)
			time.Sleep(15 * time.Millisecond)

			var correctReady, correctWG sync.WaitGroup
			correctReady.Add(correctN)
			correctStart := make(chan struct{})
			for i := range correctN {
				correctWG.Add(1)
				go func(idx int) {
					defer correctWG.Done()
					correctReady.Done()
					<-correctStart
					correctRes[idx] = doLoginRequest(router, loginBody("lockout-user", correctPassword))
				}(i)
			}
			correctReady.Wait()
			close(correctStart)
			correctWG.Wait()
			wrongWG.Wait()

			// Then：并发锁形成后不得有在途正确密码绕过锁定拿 JWT，也不得清掉已建立的锁
			issued := 0
			rejected429 := 0
			for _, r := range correctRes {
				if r.token != "" || r.status == http.StatusOK {
					issued++
				}
				if r.status == http.StatusTooManyRequests {
					rejected429++
				}
			}
			if issued > 0 {
				t.Fatalf("round %d: 5 次并发失败锁定窗口内仍有 %d 个在途正确密码拿到 200+JWT（锁定旁路）", round, issued)
			}
			if rejected429 != correctN || !lockoutAccountLocked(t, userID) {
				t.Fatalf("round %d: 并发失败后账户应保持锁定且正确密码全部 429: 429=%d/%d locked=%v",
					round, rejected429, correctN, lockoutAccountLocked(t, userID))
			}
		}
	})

	t.Run("sequential_under_threshold_wrong_then_correct_succeeds", func(t *testing.T) {
		// Given：开启锁定，干净账户
		_, router := setupLockoutAtomicRouter(t)
		userID := seedLockoutAccount(t, correctPassword)
		resetLockoutAccount(t, userID)

		// When：连续 3 次错误密码（未达阈值）后第 4 次输入正确密码
		for i := 1; i <= 3; i++ {
			r := doLoginRequest(router, loginBody("lockout-user", "WrongPassword!x"))
			if r.status != http.StatusUnauthorized || r.messageKey != "auth.invalidCredentials" {
				t.Fatalf("第 %d 次未达阈值错误应 401 auth.invalidCredentials: status=%d key=%q", i, r.status, r.messageKey)
			}
		}
		okRes := doLoginRequest(router, loginBody("lockout-user", correctPassword))

		// Then：正常登录成功签发 JWT，计数与锁定清零
		if okRes.status != http.StatusOK || okRes.token == "" {
			t.Fatalf("未达阈值后的正确密码应 200 签发 JWT: status=%d", okRes.status)
		}
		if lockoutAccountLocked(t, userID) {
			t.Fatalf("成功登录后账户不应残留锁定")
		}
		var attempts int
		if err := db.DB.QueryRow("SELECT COALESCE(login_failed_attempts,0) FROM users WHERE id=?", userID).Scan(&attempts); err != nil || attempts != 0 {
			t.Fatalf("成功登录后 login_failed_attempts=%d err=%v, want 0", attempts, err)
		}
	})

	t.Run("malformed_json_and_lockout_switch_off_boundaries", func(t *testing.T) {
		// Given：开启锁定的干净账户
		_, router := setupLockoutAtomicRouter(t)
		userID := seedLockoutAccount(t, correctPassword)
		resetLockoutAccount(t, userID)

		// When①：畸形 JSON 请求体
		bad := doLoginRequest(router, `{"username":`)

		// Then①：400 稳定错误键，不计入登录失败锁定计数
		if bad.status != http.StatusBadRequest || bad.messageKey != "common.malformedRequest" {
			t.Fatalf("畸形 JSON 应 400 common.malformedRequest: status=%d key=%q", bad.status, bad.messageKey)
		}
		var attempts int
		if err := db.DB.QueryRow("SELECT COALESCE(login_failed_attempts,0) FROM users WHERE id=?", userID).Scan(&attempts); err != nil || attempts != 0 {
			t.Fatalf("畸形请求不得增加失败计数: attempts=%d err=%v", attempts, err)
		}

		// When②：关闭「登录失败锁定」开关后 8 个并发错误密码
		if _, err := db.DB.Exec("UPDATE global_config SET mfa_lockout_enabled=0 WHERE id=1"); err != nil {
			t.Fatal(err)
		}
		statuses := make([]int, 8)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range 8 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				statuses[idx] = doLoginRequest(router, loginBody("lockout-user", "WrongPassword!x")).status
			}(i)
		}
		close(start)
		wg.Wait()

		// Then②：开关关闭只计数不锁定——无 429、DB 不落 locked_until
		for i, st := range statuses {
			if st != http.StatusUnauthorized {
				t.Fatalf("开关关闭时第 %d 个错误密码 status=%d, want 401（不置锁）", i, st)
			}
		}
		if lockoutAccountLocked(t, userID) {
			t.Fatalf("mfa_lockout_enabled=0 时不得置 login_locked_until")
		}
	})
}
