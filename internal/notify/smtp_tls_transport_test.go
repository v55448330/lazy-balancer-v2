package notify

// SMTP TLS 传输契约：管理员开启 TLS 时，非 465 端口服务端未宣告 STARTTLS 必须
// fail-closed 报错，不得降级明文发送 AUTH 凭据或邮件正文；显式关闭 TLS 的内网
// 中继与正常 STARTTLS 升级两条路径保持可用。用本地假 SMTP 服务器直接观测线上
// 是否收到 AUTH 凭据与 DATA 正文。

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type tlsContractSMTPServer struct {
	ln                net.Listener
	advertiseStartTLS bool
	authMechanisms    string // 空串 = EHLO 不宣告 AUTH
	tlsConfig         *tls.Config

	mu           sync.Mutex
	authCmds     int
	authSecrets  []string // 线上收到的已解码认证载荷（仅计数断言，不外打内容）
	mailFromCmds int
	dataMessages []string
	starttlsSeen int
}

func newTLSContractSMTPServer(t *testing.T, advertiseStartTLS bool, authMechanisms string) *tlsContractSMTPServer {
	t.Helper()
	probe := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	cert := probe.TLS.Certificates[0]
	probe.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake smtp: %v", err)
	}
	s := &tlsContractSMTPServer{
		ln:                ln,
		advertiseStartTLS: advertiseStartTLS,
		authMechanisms:    authMechanisms,
		tlsConfig:         &tls.Config{Certificates: []tls.Certificate{cert}},
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *tlsContractSMTPServer) hostPort(t *testing.T) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(s.ln.Addr().String())
	if err != nil {
		t.Fatalf("split smtp addr: %v", err)
	}
	return host, port
}

func (s *tlsContractSMTPServer) serve(raw net.Conn) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	conn := raw
	br := bufio.NewReader(conn)
	w := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	w("220 fake ESMTP ready")
	writeEHLO := func() {
		ext := []string{"fake ESMTP"}
		if s.advertiseStartTLS {
			ext = append(ext, "STARTTLS")
		}
		if s.authMechanisms != "" {
			ext = append(ext, "AUTH "+s.authMechanisms)
		}
		for i, line := range ext {
			if i == len(ext)-1 {
				w("250 " + line)
			} else {
				w("250-" + line)
			}
		}
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(trimmed)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			writeEHLO()
		case upper == "STARTTLS":
			if !s.advertiseStartTLS {
				w("454 4.7.0 TLS not available")
				continue
			}
			w("220 2.0.0 Ready to start TLS")
			tlsConn := tls.Server(conn, s.tlsConfig)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
			s.mu.Lock()
			s.starttlsSeen++
			s.mu.Unlock()
			conn = tlsConn
			br = bufio.NewReader(conn)
		case strings.HasPrefix(upper, "AUTH"):
			s.mu.Lock()
			s.authCmds++
			s.mu.Unlock()
			switch {
			case strings.Contains(upper, "LOGIN"):
				w("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
				uRaw, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if u, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(uRaw)); derr == nil {
					s.mu.Lock()
					s.authSecrets = append(s.authSecrets, string(u))
					s.mu.Unlock()
				}
				w("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
				pRaw, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if p, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(pRaw)); derr == nil {
					s.mu.Lock()
					s.authSecrets = append(s.authSecrets, string(p))
					s.mu.Unlock()
				}
				w("235 2.7.0 Authentication successful")
			case strings.Contains(upper, "PLAIN"):
				parts := strings.Fields(trimmed)
				if len(parts) >= 3 {
					if p, derr := base64.StdEncoding.DecodeString(parts[2]); derr == nil {
						s.mu.Lock()
						s.authSecrets = append(s.authSecrets, string(p))
						s.mu.Unlock()
					}
					w("235 2.7.0 Authentication successful")
				} else {
					w("334 ")
					pRaw, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if p, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(pRaw)); derr == nil {
						s.mu.Lock()
						s.authSecrets = append(s.authSecrets, string(p))
						s.mu.Unlock()
					}
					w("235 2.7.0 Authentication successful")
				}
			default:
				w("504 5.5.4 Unrecognized authentication type")
			}
		case strings.HasPrefix(upper, "MAIL FROM"):
			s.mu.Lock()
			s.mailFromCmds++
			s.mu.Unlock()
			w("250 2.1.0 OK")
		case strings.HasPrefix(upper, "RCPT TO"):
			w("250 2.1.1 OK")
		case upper == "DATA":
			w("354 End data with <CR><LF>.<CR><LF>")
			var sb strings.Builder
			for {
				dl, err := br.ReadString('\n')
				if err != nil {
					return
				}
				clean := strings.TrimRight(dl, "\r\n")
				if clean == "." {
					break
				}
				sb.WriteString(clean + "\n")
			}
			s.mu.Lock()
			s.dataMessages = append(s.dataMessages, sb.String())
			s.mu.Unlock()
			w("250 2.0.0 Ok: queued")
		case upper == "QUIT":
			w("221 2.0.0 Bye")
			return
		default:
			w("250 OK")
		}
	}
}

type smtpWireSnapshot struct {
	authCmds     int
	secretCount  int
	passwordSeen bool
	mailFromCmds int
	dataCount    int
	starttlsSeen int
}

func (s *tlsContractSMTPServer) snapshot(wantPass string) smtpWireSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := smtpWireSnapshot{
		authCmds:     s.authCmds,
		secretCount:  len(s.authSecrets),
		mailFromCmds: s.mailFromCmds,
		dataCount:    len(s.dataMessages),
		starttlsSeen: s.starttlsSeen,
	}
	for _, v := range s.authSecrets {
		if v == wantPass {
			out.passwordSeen = true
		}
	}
	return out
}

func TestSendSMTPMail_StartTLSMissingNeverLeaksCredentialsOrBody(t *testing.T) {
	const passSentinel = "smtp-pass-sentinel-9f2c"
	for _, tc := range []struct {
		name string
		auth string
	}{
		{name: "login_and_plain_advertised", auth: "LOGIN PLAIN"},
		{name: "plain_only_advertised", auth: "PLAIN"},
		{name: "no_auth_advertised_body_still_protected", auth: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Given：TLS 开启、非 465 端口、服务端 EHLO 未宣告 STARTTLS（含认证剥离形态）
			srv := newTLSContractSMTPServer(t, false, tc.auth)
			host, port := srv.hostPort(t)
			if port == "465" {
				t.Fatalf("unexpected implicit TLS port %s", port)
			}

			// When：发送带账号密码与正文的邮件
			err := sendSMTPMail(context.Background(), host, port, "smtp-user", passSentinel,
				"from@example.com", "to@example.com", "tls-required", "PRIVATE-BODY-SENTINEL",
				false, true, true)

			// Then：报错拒发，线上不出现 AUTH 凭据、MAIL 投递或 DATA 正文
			if err == nil {
				t.Errorf("TLS 开启且服务端未宣告 STARTTLS 时应 fail-closed 报错，实际 err=nil（降级明文）")
			}
			wire := srv.snapshot(passSentinel)
			if wire.authCmds != 0 || wire.secretCount != 0 || wire.passwordSeen {
				t.Errorf("未建立 TLS 前不得发出 AUTH 凭据: authCmds=%d credentialPayloads=%d passwordSent=%v",
					wire.authCmds, wire.secretCount, wire.passwordSeen)
			}
			if wire.mailFromCmds != 0 || wire.dataCount != 0 {
				t.Errorf("TLS 未生效时不得明文投递正文: mailFromCmds=%d dataMessages=%d", wire.mailFromCmds, wire.dataCount)
			}
		})
	}
}

func TestSendSMTPMail_TLSTransportContractShapes(t *testing.T) {
	t.Run("smtp_connectivity_draft_tls_true_refuses_plaintext", func(t *testing.T) {
		// Given：连通性测试草稿 TLS=true，目标 SMTP 服务端未宣告 STARTTLS（用户点「测试」同路径）
		srv := newTLSContractSMTPServer(t, false, "LOGIN PLAIN")
		host, port := srv.hostPort(t)
		draft := &SMTPDraft{
			Host: host, Port: port, User: "smtp-user", Pass: "draft-pass-sentinel",
			From: "from@example.com", TLS: true, Insecure: false,
		}

		// When
		err := SmtpConnectivityTest(context.Background(), "to@example.com", draft)

		// Then：测试连接同样 fail-closed，不得明文认证或显示测试成功
		if err == nil {
			t.Errorf("草稿 TLS=true 且无 STARTTLS 时 SmtpConnectivityTest 应报错，实际 err=nil（测试误报成功）")
		}
		if wire := srv.snapshot("draft-pass-sentinel"); wire.authCmds != 0 || wire.passwordSeen || wire.dataCount != 0 {
			t.Errorf("草稿 TLS=true 未建立加密通道时不得发出认证凭据或正文: %+v", wire)
		}
	})

	t.Run("explicit_tls_disabled_allows_plaintext_local_relay", func(t *testing.T) {
		// Given：管理员显式配置 tls=false 的本机明文 SMTP 中继（无 STARTTLS）
		srv := newTLSContractSMTPServer(t, false, "LOGIN PLAIN")
		host, port := srv.hostPort(t)

		// When
		err := sendSMTPMail(context.Background(), host, port, "relay-user", "relay-pass",
			"from@example.com", "to@example.com", "plain relay", "relay-body",
			false, false, false)

		// Then：显式明文配置正常认证投递，回归不误伤
		if err != nil {
			t.Fatalf("显式 tls=false 的本机中继应可正常发信，got err=%v", err)
		}
		wire := srv.snapshot("relay-pass")
		if wire.authCmds != 1 || !wire.passwordSeen || wire.dataCount != 1 || wire.starttlsSeen != 0 {
			t.Errorf("显式明文配置应走 AUTH LOGIN 并投递 1 封正文: %+v", wire)
		}
	})

	t.Run("starttls_advertised_upgrades_before_auth_and_delivery", func(t *testing.T) {
		// Given：TLS 开启且服务端宣告 STARTTLS（自签证书，insecure=true）
		srv := newTLSContractSMTPServer(t, true, "LOGIN PLAIN")
		host, port := srv.hostPort(t)

		// When
		err := sendSMTPMail(context.Background(), host, port, "smtp-user", "secret-pass",
			"from@example.com", "to@example.com", "secure", "secure-body",
			false, true, true)

		// Then：先 STARTTLS 升级成功，再在加密通道内完成认证与投递
		if err != nil {
			t.Fatalf("有 STARTTLS 时正常升级发信应成功，got err=%v", err)
		}
		wire := srv.snapshot("secret-pass")
		if wire.starttlsSeen != 1 || wire.authCmds != 1 || !wire.passwordSeen || wire.dataCount != 1 {
			t.Errorf("STARTTLS 升级后应完成 1 次认证与 1 封投递: %+v", wire)
		}
	})
}
