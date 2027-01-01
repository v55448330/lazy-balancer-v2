package handlers

// MFA 绑定 setup/activate 会话绑定契约：activate 用某次 setup 返回的 pending
// 密钥验证码通过验证后，只允许把「这一把已验证的 pending 密钥」转正；若另一
// 标签页并发再次 setup 覆盖了 pending，未经验证的并发新密钥绝不能被激活启用。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func decodeSetupSecretForBinding(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("setup status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var body struct {
		Data struct {
			Secret string `json:"secret"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode setup response: %v", err)
	}
	if body.Data.Secret == "" {
		t.Fatalf("setup response missing secret: %s", rec.Body.String())
	}
	return body.Data.Secret
}

func readMFABindingState(t *testing.T, userID int) (enabled int, secret, pending string) {
	t.Helper()
	if err := db.DB.QueryRow("SELECT COALESCE(mfa_enabled,0), COALESCE(mfa_secret,''), COALESCE(mfa_pending_secret,'') FROM users WHERE id=?",
		userID).Scan(&enabled, &secret, &pending); err != nil {
		t.Fatalf("read MFA binding DB state: %v", err)
	}
	return enabled, secret, pending
}

func TestMFAActivate_ConcurrentSetupNeverActivatesUnverifiedSecret(t *testing.T) {
	t.Run("concurrent_setup_during_activate_binds_only_verified_secret", func(t *testing.T) {
		// Given：已播种未启用 MFA 的用户，复用同一隔离库与完整 handler 链跑多轮并发交错
		h := newBackupTestHandlers(t)
		seedMfaSetupUser(t)
		router := mfaActivateTestRouter(h)

		// When：每轮初始 setup 得 S1，随后同时起跑「并发新 setup」与「用 S1 验证码的 activate」
		const maxRounds = 200
		for round := 1; round <= maxRounds; round++ {
			services.MFAResetVerifyAttemptsForTest()
			if _, err := db.DB.Exec(`UPDATE users SET mfa_enabled=0, mfa_secret='', mfa_pending_secret='',
				mfa_pending_fails=0, mfa_recovery_codes='[]', mfa_last_timestep=0 WHERE id=1`); err != nil {
				t.Fatalf("round %d reset user: %v", round, err)
			}
			s1 := decodeSetupSecretForBinding(t, postRaw(router, "/auth/mfa/setup", `{}`))
			codeS1 := currentTOTPCode(t, s1)
			activateBody := fmt.Sprintf(`{"code":%q}`, codeS1)

			// 并发槽位：0 号=activate（验 S1），1、2 号=并发 setup（写新 pending）
			recs := make([]*httptest.ResponseRecorder, 3)
			start := make(chan struct{})
			var ready, wg sync.WaitGroup
			ready.Add(len(recs))
			for i := range len(recs) {
				wg.Add(1)
				go func(idx int) {
					defer wg.Done()
					ready.Done()
					<-start
					if idx == 0 {
						recs[idx] = postRaw(router, "/auth/mfa/activate", activateBody)
					} else {
						recs[idx] = postRaw(router, "/auth/mfa/setup", `{}`)
					}
				}(i)
			}
			ready.Wait()
			close(start)
			wg.Wait()

			// Then：凡 mfa_enabled=1，启用的 mfa_secret 必须是已验码的 S1，绝不能是未验证的新密钥
			enabled, secret, pending := readMFABindingState(t, 1)
			if enabled == 1 && secret != s1 {
				t.Fatalf("第 %d 轮命中跨会话竞态：activate 提交的是 S1 的验证码，DB 却启用了未验证密钥（mfa_secret==并发setup1返回密钥: %v，activate HTTP=%d，pending 非空=%v）——用户验证器持旧密钥将永久登不上",
					round, secret == extractConcurrentSetupSecret(recs[1], recs[2]), recs[0].Code, pending != "")
			}
			if recs[0].Code == http.StatusOK && (enabled != 1 || secret != s1) {
				t.Fatalf("第 %d 轮 activate 返回 200 但 DB 启用态与已验密钥不一致: enabled=%d secretMatchesS1=%v",
					round, enabled, secret == s1)
			}
		}
	})

	t.Run("sequential_setup_then_activate_enables_matching_secret", func(t *testing.T) {
		// Given：干净未绑定用户
		h := newBackupTestHandlers(t)
		seedMfaSetupUser(t)
		router := mfaActivateTestRouter(h)

		// When：正常单标签页先 setup 再 activate
		secret := decodeSetupSecretForBinding(t, postRaw(router, "/auth/mfa/setup", `{}`))
		act := postRaw(router, "/auth/mfa/activate", fmt.Sprintf(`{"code":%q}`, currentTOTPCode(t, secret)))

		// Then：200、恢复码 10 个、正式密钥恰为该 pending、pending 清空
		if act.Code != http.StatusOK {
			t.Fatalf("正常顺序绑定应 200: status=%d body=%s", act.Code, act.Body.String())
		}
		var body struct {
			Code int `json:"code"`
			Data struct {
				RecoveryCodes []string `json:"recovery_codes"`
			} `json:"data"`
		}
		if err := json.Unmarshal(act.Body.Bytes(), &body); err != nil || body.Code != 0 || len(body.Data.RecoveryCodes) != 10 {
			t.Fatalf("activate 成功响应应 code=0 且含 10 个恢复码: err=%v code=%d len=%d", err, body.Code, len(body.Data.RecoveryCodes))
		}
		enabled, storedSecret, pending := readMFABindingState(t, 1)
		if enabled != 1 || storedSecret != secret || pending != "" {
			t.Fatalf("DB 终态应为启用已验密钥且清空 pending: enabled=%d secretMatch=%v pendingEmpty=%v", enabled, storedSecret == secret, pending == "")
		}
	})

	t.Run("wrong_code_and_malformed_json_never_enable_pending", func(t *testing.T) {
		// Given：已通过 setup 生成 pending 密钥的用户
		h := newBackupTestHandlers(t)
		seedMfaSetupUser(t)
		router := mfaActivateTestRouter(h)
		secret := decodeSetupSecretForBinding(t, postRaw(router, "/auth/mfa/setup", `{}`))
		wrongCode := "000000"
		if currentTOTPCode(t, secret) == wrongCode {
			wrongCode = "000001"
		}

		// When：错误验证码与畸形 JSON 两种畸形/失败输入
		wrong := postRaw(router, "/auth/mfa/activate", fmt.Sprintf(`{"code":%q}`, wrongCode))
		malformed := postRaw(router, "/auth/mfa/activate", `{"code":`)

		// Then：分别 400（稳定键）且绝不启用 MFA，原 pending 不被错误码作废前清除
		if wrong.Code != http.StatusBadRequest || malformed.Code != http.StatusBadRequest {
			t.Fatalf("错误码与畸形 JSON 应返回 400: wrong=%d malformed=%d", wrong.Code, malformed.Code)
		}
		var badEnvelope struct {
			MessageKey string `json:"message_key"`
		}
		if err := json.Unmarshal(malformed.Body.Bytes(), &badEnvelope); err != nil || badEnvelope.MessageKey != "common.malformedRequest" {
			t.Fatalf("畸形 JSON 应给稳定 message_key=common.malformedRequest: key=%q err=%v", badEnvelope.MessageKey, err)
		}
		enabled, storedSecret, pending := readMFABindingState(t, 1)
		if enabled != 0 || storedSecret != "" || pending != secret {
			t.Fatalf("失败/畸形输入后不得启用 MFA 且 pending 保留: enabled=%d secretEmpty=%v pendingKept=%v",
				enabled, storedSecret == "", pending == secret)
		}
	})
}

func extractConcurrentSetupSecret(recs ...*httptest.ResponseRecorder) string {
	for _, r := range recs {
		if r == nil || r.Code != http.StatusOK {
			continue
		}
		var body struct {
			Data struct {
				Secret string `json:"secret"`
			} `json:"data"`
		}
		if err := json.Unmarshal(r.Body.Bytes(), &body); err == nil && body.Data.Secret != "" {
			return body.Data.Secret
		}
	}
	return ""
}
