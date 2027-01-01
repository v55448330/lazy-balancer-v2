// Package lbhuman 人机验证网关（CC 防护）：挑战-放行底座。
//
//   - http.handlers.lb_human：阶段 2（限流）与阶段 3（WAF）之间的人机区分
//     处理器——有效验证 cookie 直通；CC 触发（突刺/4xx 比例/会话异常）或
//     force 模式 → 挑战页；挑战通过发签名 cookie。
//   - admin.api.lb_human：GET /lb/human/stats 挑战/通过/失败计数端点
//     （TrafficStatsAdmin 同模式：admin.api 模块随编译自动挂载）。
//   - 等待室（queue_config）：站点维度容量准入——名额内签发通行 cookie，
//     超额会话进有界 FIFO 排队并自动轮询 /__lb/human/queue；路径规则
//     （cc_path_rules）按前缀+方法独立滑窗限速，动作复用 challenge/queue/reject。
//
// 设计约定（2026-11-12）：检测在自动封禁配置（global_config），
// 策略只配模式/方式/有效期/豁免；挑战页并入拦截页模块（M2 滑块）。
// 零磁盘 I/O：计数器/挑战 token/cookie nonce 全部进程内内存。
//
// 集群限制（如实披露）：挑战材料（JS PoW token / 滑块拼图）进程本地，
// 不跨节点共享。验证通过 cookie 以集群同步的 human_secret 签名，任意节点
// 可校验放行；但「挑战发放」与「校验提交」必须落在同一节点——多节点且无
// 会话亲和（LB 按请求轮询/随机分发）时，校验可能落到未发放该挑战的节点，
// 表现为一次性失败/换新图重试。需要跨节点无缝验证时，应在上游负载均衡
// 配置源 IP 亲和（或等价会话保持）；本模块不做跨节点材料同步。
package lbhuman

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// cookieName 验证通过 cookie 名（下划线前缀=用户自定义 header 不可伪造）。
const cookieName = "__lb_human"

// normalizeIP IPv6 按 /64 归一（隐私扩展地址漂移不误判）；IPv4 原样。
func normalizeIP(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if parsed.To4() != nil {
		return ip
	}
	// IPv6：取前 64 位（/64 前缀）作身份锚
	return parsed.Mask(net.CIDRMask(64, 128)).String()
}

// clientIPFrom 取真实客户端 IP：优先 Caddy client_ip 变量——trusted_proxies
// 启用时它经「回源网段 + 有序请求头」校验，伪造头不改变判定；变量缺席
// （非 Caddy 上下文/未启用受信代理）回落 RemoteAddr host。绝不采信裸
// X-Forwarded-For（直连客户端可任意伪造，与 caddygeoip.realClientIP 同口径）。
func clientIPFrom(r *http.Request) string {
	if ip, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		if net.ParseIP(r.RemoteAddr) != nil {
			return r.RemoteAddr
		}
		return ""
	}
	return host
}

// uaHash UA 指纹短哈希（cookie 绑定 UA 防转借，不存原文）。
func uaHash(ua string) string {
	sum := sha256.Sum256([]byte(ua))
	return hex.EncodeToString(sum[:8])
}

// 通行 cookie 用途位（签名覆盖，用途一经签发不可更改）：
//   - challenge：人机验证通过——跳过 CC/路径规则/等待室；
//   - room：等待室准入——只跳过等待室准入门，CC/路径规则照常判定
//     （等待室准入不得架空检测层）。
const (
	cookiePurposeChallenge = "challenge"
	cookiePurposeRoom      = "room"
)

// signCookie 签名通行 cookie：base64url(exp|purpose|nonce) + "." +
// HMAC-SHA256(secret, ip|uaHash|payload)。IP/UA 绑定，exp 固定到期（校验不
// 重签、不续期）。nonce 只作签名熵（同参数两次签发不同值）——
// verifyCookiePurpose 不做 nonce 重放检查，cookie 在 exp 前可重复使用
// （bearer 常态，非一次性凭证）。
func signCookie(secret []byte, ip, ua string, ttl time.Duration, purpose string) (value string, expiresAt time.Time) {
	expiresAt = timeNow().Add(ttl)
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	payload := fmt.Sprintf("%d|%s|%s", expiresAt.Unix(), purpose, hex.EncodeToString(nonce))
	mac := cookieMAC(secret, ip, ua, payload)
	return base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." + hex.EncodeToString(mac), expiresAt
}

func cookieMAC(secret []byte, ip, ua, payload string) []byte {
	h := hmac.New(sha256.New, secret)
	fmt.Fprintf(h, "%s|%s|%s", normalizeIP(ip), uaHash(ua), payload)
	return h.Sum(nil)
}

// setPassCookieHeader 写通行 cookie 响应头（挑战验证通过/等待室准入共用）。
// 代理 TLS 终止场景 r.TLS=nil：XFP=https 只增 Secure 不减（伪造方向无害——
// 最坏让 cookie 仅在 HTTPS 发送，不削弱任何安全属性）。
func setPassCookieHeader(w http.ResponseWriter, r *http.Request, value string, exp time.Time) {
	secure := ""
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		secure = "; Secure"
	}
	w.Header().Set("Set-Cookie", fmt.Sprintf("%s=%s; Path=/; HttpOnly; SameSite=Lax; Expires=%s%s", cookieName, value, exp.UTC().Format(http.TimeFormat), secure))
}

// verifyCookiePurpose 校验并返回用途：签名一致+未过期+IP/UA 绑定匹配。
// payload 形态 exp|purpose|nonce；legacy 两段形态（exp|nonce，无用途位）按
// challenge——既有通行 cookie 在升级窗口内不失效；非法用途值拒绝。
func verifyCookiePurpose(secret []byte, cookieValue, ip, ua string, now time.Time) (string, bool) {
	parts := strings.SplitN(cookieValue, ".", 2)
	if len(parts) != 2 {
		return "", false
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}
	mac, err := hex.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	payload := string(payloadRaw)
	expected := cookieMAC(secret, ip, ua, payload)
	if !hmac.Equal(mac, expected) {
		return "", false
	}
	fields := strings.Split(payload, "|")
	if len(fields) < 2 {
		return "", false
	}
	var exp int64
	if _, err := fmt.Sscanf(fields[0], "%d", &exp); err != nil {
		return "", false
	}
	if now.Unix() > exp {
		return "", false
	}
	purpose := cookiePurposeChallenge
	if len(fields) >= 3 {
		purpose = fields[1]
		if purpose != cookiePurposeChallenge && purpose != cookiePurposeRoom {
			return "", false
		}
	}
	return purpose, true
}

// —— 挑战 token 管理（PoW 挑战：token 一次性+TTL，nonce 防重放）——

const (
	challengeTokenTTL   = 5 * time.Minute
	challengeDifficulty = 4 // 前 4 位十六进制零（<1s 浏览器可算）
	// challengeMaterialCap 挑战材料表硬上限（与实时会话 challengeSessionCap
	// 同值）：匿名发放端点可被刷量，TTL 顺带清扫不构成容量保证；超限淘汰
	// 最旧条目，热路径内存有界。
	challengeMaterialCap = 2000
)

type challengeToken struct {
	issuedAt  time.Time
	expiresAt time.Time
	used      bool
}

var (
	challengeTokens     = map[string]challengeToken{}
	challengeTokensMu   sync.Mutex
	challengeTokensFIFO keyFIFO
)

// issueChallengeToken 签发 PoW 挑战 token（随机 16 字节 hex，5min TTL）。
func issueChallengeToken() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	token := hex.EncodeToString(raw)
	now := timeNow()
	challengeTokensMu.Lock()
	challengeTokensFIFO.resetIfMapEmpty(len(challengeTokens))
	challengeTokens[token] = challengeToken{issuedAt: now, expiresAt: now.Add(challengeTokenTTL)}
	challengeTokensFIFO.push(token)
	// 队头摊销清理过期/已用 token（同 TTL 插入序即到期序，遇首个未到期项即停）
	for {
		k, ok := challengeTokensFIFO.peek()
		if !ok {
			break
		}
		v, exists := challengeTokens[k]
		if !exists {
			challengeTokensFIFO.pop()
			continue
		}
		if !now.After(v.expiresAt) && !v.used {
			break
		}
		delete(challengeTokens, k)
		challengeTokensFIFO.pop()
	}
	evictOldestTokensLocked(challengeMaterialCap)
	challengeTokensMu.Unlock()
	return token
}

// evictOldestTokensLocked 超硬上限时按插入序从队头淘汰最旧条目（调用方持锁，摊销 O(1)）。
func evictOldestTokensLocked(limit int) {
	for len(challengeTokens) > limit {
		k, ok := challengeTokensFIFO.pop()
		if !ok {
			var oldestKey string
			var oldest challengeToken
			for key, v := range challengeTokens {
				if oldestKey == "" || v.issuedAt.Before(oldest.issuedAt) || (v.issuedAt.Equal(oldest.issuedAt) && key < oldestKey) {
					oldestKey, oldest = key, v
				}
			}
			delete(challengeTokens, oldestKey)
			continue
		}
		if _, exists := challengeTokens[k]; exists {
			delete(challengeTokens, k)
		}
	}
}

// consumeChallengeToken 校验并消费（一次性）。
func consumeChallengeToken(token string) bool {
	challengeTokensMu.Lock()
	defer challengeTokensMu.Unlock()
	t, ok := challengeTokens[token]
	if !ok || t.used || timeNow().After(t.expiresAt) {
		return false
	}
	challengeTokens[token] = challengeToken{issuedAt: t.issuedAt, expiresAt: t.expiresAt, used: true}
	return true
}

// powValid 校验 sha256(token+nonce) 前 challengeDifficulty 位十六进制为零。
func powValid(token, nonce string) bool {
	sum := sha256.Sum256([]byte(token + nonce))
	hexSum := hex.EncodeToString(sum[:])
	return strings.HasPrefix(hexSum, strings.Repeat("0", challengeDifficulty))
}
