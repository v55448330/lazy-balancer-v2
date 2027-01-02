package notify

import (
	"bufio"
	"context"
	"encoding/base64"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// Exchange 等服务器把 AUTH LOGIN 的用户名提示写成 "User Name:"（带空格），
// 与标准 "Username:" 都应通过认证；异常提示必须拒绝，不能静默放行。
type loginPromptSMTPServer struct {
	ln         net.Listener
	userPrompt string

	mu      sync.Mutex
	gotUser string
	gotPass string
	authOK  bool
}

func newLoginPromptSMTPServer(t *testing.T, userPrompt string) *loginPromptSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &loginPromptSMTPServer{ln: ln, userPrompt: userPrompt}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *loginPromptSMTPServer) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	w := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	reader := bufio.NewReader(conn)

	w("220 prompt-smtp ESMTP")
	inData := false
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if inData {
			if line == "." {
				inData = false
				w("250 OK")
			}
			continue
		}
		u := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(u, "EHLO"):
			w("250-prompt-smtp")
			w("250-AUTH LOGIN")
			w("250 OK")
		case strings.HasPrefix(u, "AUTH LOGIN"):
			w("334 " + base64.StdEncoding.EncodeToString([]byte(s.userPrompt)))
			resp1, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			resp1 = strings.TrimRight(resp1, "\r\n")
			if strings.TrimSpace(resp1) == "*" {
				w("501 auth cancelled")
				continue
			}
			w("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			resp2, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			resp2 = strings.TrimRight(resp2, "\r\n")
			u1, err1 := base64.StdEncoding.DecodeString(resp1)
			p1, err2 := base64.StdEncoding.DecodeString(resp2)
			s.mu.Lock()
			s.gotUser, s.gotPass = string(u1), string(p1)
			s.mu.Unlock()
			if err1 != nil || err2 != nil || string(u1) != "noreply@example.com" || string(p1) != "secret" {
				w("535 5.7.8 authentication failed")
				continue
			}
			s.mu.Lock()
			s.authOK = true
			s.mu.Unlock()
			w("235 2.7.0 authenticated")
		case strings.HasPrefix(u, "MAIL FROM:"), strings.HasPrefix(u, "RCPT TO:"):
			w("250 OK")
		case u == "DATA":
			w("354 end with <CR><LF>.<CR><LF>")
			inData = true
		case u == "QUIT":
			w("221 bye")
			return
		default:
			w("250 OK")
		}
	}
}

func TestSendSMTPMailAuthLoginPromptVariants(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prompt string
		wantOK bool
	}{
		{name: "exchange spaced User Name prompt", prompt: "User Name:", wantOK: true},
		{name: "standard Username prompt regression", prompt: "Username:", wantOK: true},
		{name: "case folded tabs and spaces", prompt: "  user\tNAME :", wantOK: true},
		{name: "unexpected challenge prompt rejected", prompt: "Device Verification Code:", wantOK: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Given: 仅宣告 AUTH LOGIN、返回指定提示语的真实 SMTP 服务
			srv := newLoginPromptSMTPServer(t, tc.prompt)
			host, port, _ := net.SplitHostPort(srv.ln.Addr().String())
			// When: 走真实 SMTP 认证+投递对话
			err := sendSMTPMail(context.Background(), host, port, "noreply@example.com", "secret",
				"noreply@example.com", "ops@example.com", "SMTP LOGIN prompt", "body", false, false, false)
			// Then: 提示语按口径匹配时认证成功并送达正确账号密码，异常提示失败
			srv.mu.Lock()
			gotUser, gotPass, authOK := srv.gotUser, srv.gotPass, srv.authOK
			srv.mu.Unlock()
			if tc.wantOK {
				if err != nil {
					t.Fatalf("prompt %q 应认证成功, got err=%v", tc.prompt, err)
				}
				if !authOK || gotUser != "noreply@example.com" || gotPass != "secret" {
					t.Fatalf("prompt %q 凭据不符: authOK=%v user=%q pass=%q", tc.prompt, authOK, gotUser, gotPass)
				}
			} else {
				if err == nil || authOK {
					t.Fatalf("异常提示 %q 必须认证失败: err=%v authOK=%v", tc.prompt, err, authOK)
				}
			}
		})
	}
}
