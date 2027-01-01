package lbhuman

import (
	"encoding/json"
	"net/http"
	"sort"
	"sync"
	"time"
)

// 实时挑战运行态（只存在进程内存）：发放交互挑战时登记请求上下文，
// 校验/过期推进状态；已结束会话短保留供面板查看最近结果，不落库。
const (
	challengeSessionRetention = 5 * time.Minute
	// 会话上限（2026-11-13 约定提高：内存不是瓶颈，但热路径必须有界）。
	// 登记/清理只在挑战发放与校验路径触发，不在转发/WAF 热路径；满帽后按插入序
	// FIFO 队头摊销 O(1) 淘汰最旧项，不做全表扫描或排序。
	challengeSessionCap = 2000
)

const (
	challengeStatusWaiting = "waiting"
	challengeStatusPassed  = "passed"
	challengeStatusFailed  = "failed"
	challengeStatusExpired = "expired"
)

type challengeSession struct {
	ID          string
	Kind        string // slider | js
	RuleID      string
	ClientIP    string
	Method      string
	URI         string
	UserAgent   string
	IssuedAtMS  int64
	ExpiresAtMS int64
	UpdatedAtMS int64
	Attempts    int
	MaxAttempts int
	Status      string
	LastResult  string // pass | fail | ""
	// PassExpiresAtMS 放行到期时刻（签发 cookie 的真实 exp，策略 human_verify_ttl）。
	// 仅通过后登记；0=未通过。与挑战材料 ExpiresAtMS 语义不同，不可混用。
	PassExpiresAtMS int64
}

var (
	challengeSessions     = map[string]*challengeSession{}
	challengeSessionsMu   sync.Mutex
	challengeSessionsFIFO keyFIFO
)

// keyFIFO 记录插入序键，配合 map 做 O(1) 摊销的队头过期清理与满帽淘汰。
// 其它路径删除/替换 map 键后残留的队项在弹出时跳过；head 前移累积后原地压缩，内存有界。
type keyFIFO struct {
	keys []string
	head int
}

func (q *keyFIFO) resetIfMapEmpty(mapLen int) {
	if mapLen == 0 && len(q.keys) > 0 {
		clear(q.keys)
		q.keys = q.keys[:0]
		q.head = 0
	}
}

func (q *keyFIFO) push(key string) {
	q.keys = append(q.keys, key)
	if q.head >= 1024 && q.head*2 >= len(q.keys) {
		n := copy(q.keys, q.keys[q.head:])
		clear(q.keys[n:])
		q.keys = q.keys[:n]
		q.head = 0
	}
}

func (q *keyFIFO) pop() (string, bool) {
	if q.head >= len(q.keys) {
		clear(q.keys)
		q.keys = q.keys[:0]
		q.head = 0
		return "", false
	}
	k := q.keys[q.head]
	q.keys[q.head] = ""
	q.head++
	return k, true
}

func (q *keyFIFO) peek() (string, bool) {
	if q.head >= len(q.keys) {
		return "", false
	}
	return q.keys[q.head], true
}

// registerChallengeSession 登记一次交互挑战发放。ID=滑块 puzzle id / JS token，
// 与校验材料同生命周期；TTL 来自真实挑战材料（滑块 2min、JS PoW 5min）。
func registerChallengeSession(id, kind, ruleID, clientIP, method, uri, ua string, ttl time.Duration, maxAttempts int) {
	if id == "" {
		return
	}
	now := timeNow()
	s := &challengeSession{
		ID: id, Kind: kind, RuleID: ruleID, ClientIP: clientIP,
		Method: method, URI: uri, UserAgent: ua,
		IssuedAtMS: now.UnixMilli(), ExpiresAtMS: now.Add(ttl).UnixMilli(),
		UpdatedAtMS: now.UnixMilli(), MaxAttempts: maxAttempts,
		Status: challengeStatusWaiting, LastResult: "",
	}
	challengeSessionsMu.Lock()
	defer challengeSessionsMu.Unlock()
	challengeSessionsFIFO.resetIfMapEmpty(len(challengeSessions))
	_, existed := challengeSessions[id]
	challengeSessions[id] = s
	if !existed {
		challengeSessionsFIFO.push(id)
	}
	pruneChallengeSessionsLocked(now)
	for len(challengeSessions) > challengeSessionCap {
		key, ok := challengeSessionsFIFO.pop()
		if !ok {
			// 兜底：外部绕过 register 直写 map 导致队列缺项时单趟淘汰最旧一条（非热路径）
			var oldestKey string
			var oldest *challengeSession
			for k, v := range challengeSessions {
				if oldest == nil || v.IssuedAtMS < oldest.IssuedAtMS || (v.IssuedAtMS == oldest.IssuedAtMS && k < oldestKey) {
					oldestKey, oldest = k, v
				}
			}
			delete(challengeSessions, oldestKey)
			continue
		}
		if _, exists := challengeSessions[key]; exists {
			delete(challengeSessions, key)
		}
	}
}

// pruneChallengeSessionsLocked 从队头清理过期超过保留窗的会话（调用方持锁，摊销 O(1)）。
// 已通过会话按**放行到期**保留（约定 2026-11-13：放行有效期内必须仍能看到
// 倒计时，否则挑战材料 TTL 一到该行就消失）；其余按挑战材料到期保留。
func pruneChallengeSessionsLocked(now time.Time) {
	retentionMS := challengeSessionRetention.Milliseconds()
	nowMS := now.UnixMilli()
	for {
		id, ok := challengeSessionsFIFO.peek()
		if !ok {
			return
		}
		s, exists := challengeSessions[id]
		if !exists {
			challengeSessionsFIFO.pop()
			continue
		}
		deadline := s.ExpiresAtMS
		if s.Status == challengeStatusPassed && s.PassExpiresAtMS > deadline {
			deadline = s.PassExpiresAtMS
		}
		if nowMS-deadline <= retentionMS {
			return
		}
		delete(challengeSessions, id)
		challengeSessionsFIFO.pop()
	}
}

// markChallengeAttempt 记录一次校验尝试；非终态失败（滑块可重试）保持 waiting。
// passExpiresAt=通过时签发 cookie 的真实到期时刻（仅 pass=true 时有意义）。
func markChallengeAttempt(id string, pass, final bool, passExpiresAt time.Time) {
	challengeSessionsMu.Lock()
	defer challengeSessionsMu.Unlock()
	s, ok := challengeSessions[id]
	if !ok || s.Status != challengeStatusWaiting {
		return
	}
	s.Attempts++
	s.UpdatedAtMS = timeNow().UnixMilli()
	if pass {
		s.LastResult = "pass"
		s.Status = challengeStatusPassed
		s.PassExpiresAtMS = passExpiresAt.UnixMilli()
		return
	}
	s.LastResult = "fail"
	if final {
		s.Status = challengeStatusFailed
	}
}

// markChallengeInvalid 挑战材料缺失/耗尽/过期：结束 waiting 会话。
func markChallengeInvalid(id string) {
	challengeSessionsMu.Lock()
	defer challengeSessionsMu.Unlock()
	s, ok := challengeSessions[id]
	if !ok || s.Status != challengeStatusWaiting {
		return
	}
	s.Attempts++
	s.LastResult = "fail"
	s.UpdatedAtMS = timeNow().UnixMilli()
	if timeNow().UnixMilli() > s.ExpiresAtMS {
		s.Status = challengeStatusExpired
		return
	}
	s.Status = challengeStatusFailed
}

type challengeSessionJSON struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Status      string `json:"status"`
	LastResult  string `json:"last_result"`
	RuleID      string `json:"rule_id"`
	ClientIP    string `json:"client_ip"`
	Method      string `json:"method"`
	URI         string `json:"uri"`
	UserAgent   string `json:"user_agent"`
	IssuedAtMS  int64  `json:"issued_at_ms"`
	ExpiresAtMS int64  `json:"expires_at_ms"`
	RemainingMS int64  `json:"remaining_ms"`
	Attempts    int    `json:"attempts"`
	MaxAttempts int    `json:"max_attempts"`
	// 放行到期（仅已通过行非零）：面板据此显示「放行剩余 / 到期时刻」。
	PassExpiresAtMS int64 `json:"pass_expires_at_ms"`
	PassRemainingMS int64 `json:"pass_remaining_ms"`
}

// humanQueueLiveItem 排队会话行（运行态；位置 1 起按各站点 FIFO 顺序）。
type humanQueueLiveItem struct {
	Position    int    `json:"position"`
	EnteredAtMS int64  `json:"entered_at_ms"`
	ClientIP    string `json:"client_ip"`
	RuleID      string `json:"rule_id"`
}

type humanQueueLive struct {
	Waiting int                  `json:"waiting"`
	Items   []humanQueueLiveItem `json:"items"`
}

type challengeLiveJSON struct {
	NowMS       int64                  `json:"now_ms"`
	ActiveCount int                    `json:"active_count"`
	Sessions    []challengeSessionJSON `json:"sessions"`
	Queue       humanQueueLive         `json:"queue"`
}

// snapshotChallengeSessions 返回运行态副本；waiting 但超过 TTL 的会话按 expired 呈现。
func snapshotChallengeSessions(scope string) challengeLiveJSON {
	now := timeNow()
	nowMS := now.UnixMilli()
	challengeSessionsMu.Lock()
	pruneChallengeSessionsLocked(now)
	rows := make([]challengeSessionJSON, 0, len(challengeSessions))
	activeCount := 0
	for _, s := range challengeSessions {
		row := challengeSessionJSON{
			ID: s.ID, Kind: s.Kind, Status: s.Status, LastResult: s.LastResult,
			RuleID: s.RuleID, ClientIP: s.ClientIP, Method: s.Method, URI: s.URI,
			UserAgent: s.UserAgent, IssuedAtMS: s.IssuedAtMS, ExpiresAtMS: s.ExpiresAtMS,
			RemainingMS: s.ExpiresAtMS - nowMS, Attempts: s.Attempts, MaxAttempts: s.MaxAttempts,
			PassExpiresAtMS: s.PassExpiresAtMS,
		}
		if row.RemainingMS < 0 {
			row.RemainingMS = 0
		}
		// 放行剩余只对已通过行计算（未通过行恒 0，前端不得显示放行倒计时）。
		if s.PassExpiresAtMS > 0 {
			row.PassRemainingMS = s.PassExpiresAtMS - nowMS
			if row.PassRemainingMS < 0 {
				row.PassRemainingMS = 0
			}
		}
		if s.Status == challengeStatusWaiting {
			if row.RemainingMS > 0 {
				activeCount++
			} else {
				row.Status = challengeStatusExpired
			}
		}
		rows = append(rows, row)
	}
	challengeSessionsMu.Unlock()
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].IssuedAtMS != rows[j].IssuedAtMS {
			return rows[i].IssuedAtMS > rows[j].IssuedAtMS
		}
		return rows[i].ID > rows[j].ID
	})
	if scope != "recent" {
		filtered := rows[:0]
		for _, row := range rows {
			if row.Status == challengeStatusWaiting && row.RemainingMS > 0 {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	return challengeLiveJSON{NowMS: nowMS, ActiveCount: activeCount, Sessions: rows, Queue: snapshotWaitRooms()}
}

// serveHumanLive GET /lb/human/live?scope=active|recent。
func serveHumanLive(w http.ResponseWriter, r *http.Request) error {
	scope := r.URL.Query().Get("scope")
	if scope == "" {
		scope = "active"
	}
	if scope != "active" && scope != "recent" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid scope"}`))
		return nil
	}
	raw, err := json.Marshal(snapshotChallengeSessions(scope))
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"encode failed"}`))
		return nil
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
	return nil
}
