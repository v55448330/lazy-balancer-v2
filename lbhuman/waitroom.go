package lbhuman

// 等待室（queue_config，max_active>0 启用）：站点维度容量准入。有效通行
// 会话数（持有有效期内的通行 cookie，签发计数+到期回收）达到 max_active 后，
// 无 cookie 的新会话进入有界 FIFO 队列（按客户端 IP 去重），队满直接 429；
// 已有 cookie 的请求不受影响（cookie 判定先于本门）。等待页自动轮询
// /__lb/human/queue（admitted/position/eta_sec），轮到时下发通行 cookie
// （有效期=ttl_minutes），页面随后跳回原地址。
//
// 节点内独享：不做跨节点协调——集群容量 = 名额 × 节点数。
// 状态随站点（rule_id）隔离：房间注册表按 Provision/请求路径刷新 lastSeen，
// 配置消失的房间由 GC 回收（重载后可回收，无 goroutine 泄漏——单个常驻
// GC ticker，与 ccJanitor 同款模块级守护）。

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// humanQueuePath 等待页轮询端点（模块自带 JSON 端点；与校验端点同口径，
	// 判定先于豁免/cookie）。保留路径：/__lb/* 为本插件保留前缀，端点判定
	// 先于豁免与业务路由，站点业务不得占用（冲突即被插件遮蔽）。
	humanQueuePath = "/__lb/human/queue"
	// queuePollIntervalSec 等待页轮询间隔（秒）。
	queuePollIntervalSec = 3
	// queuePollStaleSec 排队条目活跃窗：超窗未轮询视为放弃，条目回收
	// （放弃的队首不死锁队列，队满容量按真实在线等待者计算）。
	queuePollStaleSec = 60
	// queueLimitMax 引擎侧配置硬上限（面板另有界面约束；队列条目约百字节，
	// 10 万条 ≈ 10MB 内存上界）。
	queueLimitMax = 100000
	// roomSessionCapFloor 会话表硬上限下限（超出名额的签发只来自 force/CC
	// 挑战路径；到期回收为主，超限按最早到期淘汰兜底）。
	roomSessionCapFloor = 2048
	// roomGCTick / roomGCIdle 房间 GC 周期与闲置判定（lastSeen 由
	// Provision/请求路径刷新）。
	roomGCTick = time.Minute
	roomGCIdle = 10 * time.Minute
)

// queueEntry 排队条目（按客户端 IP 去重，FIFO）。
type queueEntry struct {
	ip       string // normalizeIP 后（对外排队统计展示用纯 IP）
	key      string // queueIndex 复合键（IP@Host），跨站共用 ruleID 时索引互不串位
	entered  int64  // 入队时刻 unix 秒
	lastPoll int64  // 最近轮询/到达 unix 秒（活跃依据）
}

// siteRoom 单站点等待室。
type siteRoom struct {
	mu        sync.Mutex
	maxActive int
	capacity  int
	ttl       time.Duration
	// sessions 有效通行会话（key=normalizeIP|uaHash → cookie exp；只计
	// 等待室准入签发的 room 用途 cookie）：计数数据源（len = 有效通行会话数），
	// 到期由 prune 回收。
	sessions map[string]time.Time
	queue    []queueEntry
	// queueIndex ip→队列位置的 O(1) 索引；入队/出队/回收三处同步维护，
	// 队列本身保持 FIFO。
	queueIndex map[string]int
	// lastPrune 摊销回收基准：每房间至多每秒一次全量回收（热路径不做遍历）。
	lastPrune time.Time
	lastSeen  time.Time // Provision/请求路径刷新；GC 依据
}

var (
	waitRoomsMu sync.Mutex
	waitRooms   = map[string]*siteRoom{}
	// queueAdmittedTotal / queueRejectedTotal 队列准入与队满 429 累计
	// （进程累计，重启归零；直接准入不计入 admitted——该计数只度量队列吞吐）。
	queueAdmittedTotal atomic.Int64
	queueRejectedTotal atomic.Int64
)

// roomFor 取（或按当前配置更新）站点等待室；等待室未启用返回 nil。
// 注册表用 waitRoomsMu、房间内字段用 rm.mu（嵌套次序固定：先表后房间），
// roomDecide/GC 读写的字段全部在 rm.mu 下，配置刷新与判定无竞争。
func roomFor(ruleID string, cfg HumanQueueConfig) *siteRoom {
	if cfg.MaxActive <= 0 {
		return nil
	}
	waitRoomsMu.Lock()
	rm := waitRooms[ruleID]
	if rm == nil {
		rm = &siteRoom{sessions: map[string]time.Time{}, queueIndex: map[string]int{}}
		waitRooms[ruleID] = rm
	}
	waitRoomsMu.Unlock()
	rm.mu.Lock()
	rm.maxActive = cfg.MaxActive
	rm.capacity = cfg.Capacity
	rm.ttl = time.Duration(cfg.TTLMinutes) * time.Minute
	rm.lastSeen = timeNow()
	rm.mu.Unlock()
	return rm
}

func sessionKey(ip, ua, host string) string {
	return normalizeIP(ip) + "|" + uaHash(ua) + "|" + normalizeHostScopeName(host)
}

// registerSessionLocked 名额内准入登记（调用方持 rm.mu；含硬上限淘汰兜底）。
func (rm *siteRoom) registerSessionLocked(key string, exp time.Time) {
	rm.sessions[key] = exp
	c := rm.sessionCap()
	for len(rm.sessions) > c {
		oldestKey, oldest := "", time.Time{}
		for k, expAt := range rm.sessions {
			if oldestKey == "" || expAt.Before(oldest) {
				oldestKey, oldest = k, expAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(rm.sessions, oldestKey)
	}
}

func (rm *siteRoom) sessionCap() int {
	c := 4 * rm.maxActive
	if c < roomSessionCapFloor {
		c = roomSessionCapFloor
	}
	return c
}

// pruneLocked 到期回收：过期通行会话与超活跃窗的排队条目，并同步重建
// queueIndex（调用方持锁）。
func (rm *siteRoom) pruneLocked(now time.Time) {
	nowUnix := now.Unix()
	for k, exp := range rm.sessions {
		if now.After(exp) {
			delete(rm.sessions, k)
		}
	}
	kept := rm.queue[:0]
	for _, e := range rm.queue {
		if nowUnix-e.lastPoll <= queuePollStaleSec {
			kept = append(kept, e)
		} else {
			delete(rm.queueIndex, e.key)
		}
	}
	rm.queue = kept
	for i := range rm.queue {
		rm.queueIndex[rm.queue[i].key] = i
	}
}

// maybePruneLocked 回收按时间摊销：每房间至多每秒一次全量回收——热路径
// （每请求）只做 O(1) 索引查找与名额比较，不做表/队列遍历。
func (rm *siteRoom) maybePruneLocked(now time.Time) {
	if now.Sub(rm.lastPrune) < time.Second {
		return
	}
	rm.lastPrune = now
	rm.pruneLocked(now)
}

// releasePassSession 人机验证通过（签发 challenge 用途 cookie）后释放等待室
// 名额：等待室只计 room 用途准入，challenge 用途不再占用容量（站点未启用
// 等待室则为空操作）。
func (h *HumanHandler) releasePassSession(ip, ua, host string) {
	rm := roomFor(h.RuleID, h.QueueConfig)
	if rm == nil {
		return
	}
	rm.mu.Lock()
	delete(rm.sessions, sessionKey(ip, ua, host))
	rm.mu.Unlock()
}

// —— 准入门 ——

const (
	roomAdmitted = iota // 名额内准入（cookie 已写响应头，请求放行转发）
	roomQueued          // 进入排队（等待页 / 429 JSON）
	roomRejected        // 队满拒绝（429，沿用现有 reject 形态）
)

type roomGateOutcome struct {
	decision int
	position int    // 1-based 队列位置（queued 时有效）
	etaSec   int    // 预计等待秒数
	cookie   string // admitted 时非空（已持有 cookie 的重复请求为空）
	expires  time.Time
}

// serveRoomGate 等待室准入门（auto 模式路径；force 与 CC 触发在之前分支已返回，
// 故 force 人机验证与 CC 的 queue 动作均不进等待室）。
func (h *HumanHandler) serveRoomGate(w http.ResponseWriter, r *http.Request, ip string) int {
	rm := roomFor(h.RuleID, h.QueueConfig)
	if rm == nil {
		return roomAdmitted
	}
	out := h.roomDecide(rm, r, ip)
	switch out.decision {
	case roomAdmitted:
		if out.cookie != "" {
			setPassCookieHeader(w, r, out.cookie, out.expires)
		}
	case roomRejected:
		queueRejectedTotal.Add(1)
		// 队满 429 的重试基准：排队条目活跃窗（容量按真实在线等待者回收后再试）。
		h.serveRateReject(w, r, ip, queuePollStaleSec)
	default: // roomQueued：GET/HEAD 导航给等待页，API/XHR 与非幂等给 429 JSON
		if isIdempotentMethod(r.Method) && !wantsJSONRequest(r) {
			h.serveRoomWaitPage(w, r, ip, out.position, out.etaSec)
		} else {
			h.serveRateJSON(w, r, ip, max(out.etaSec, 1), "queue")
		}
	}
	return out.decision
}

// roomDecide 纯决策（状态变更全部在锁内）。准入条件：名额有余且（队列空 =
// 直接准入，或本客户端是队首 = FIFO）。队列非空时新会话一律入队——不许
// 跳过已排队者；队首的准入由其下一次轮询/请求完成。
func (h *HumanHandler) roomDecide(rm *siteRoom, r *http.Request, ip string) roomGateOutcome {
	ua := r.UserAgent()
	now := timeNow()
	rm.mu.Lock()
	rm.maybePruneLocked(now)
	key := sessionKey(ip, ua, r.Host)
	if _, active := rm.sessions[key]; active {
		// 已持有效通行会话（准入后重复轮询窗口）：不重签不续期。
		rm.mu.Unlock()
		return roomGateOutcome{decision: roomAdmitted}
	}
	nkey := normalizeIP(ip)
	// qkey 带 Host 维度：同一条 CC 策略行跨站共用 ruleID 时，排队索引按站点隔离不互占队位。
	qkey := nkey + "@" + normalizeHostScopeName(r.Host)
	idx, queued := rm.queueIndex[qkey]
	if queued {
		rm.queue[idx].lastPoll = now.Unix()
	}
	if len(rm.sessions) < rm.maxActive && (len(rm.queue) == 0 || (queued && idx == 0)) {
		if queued && idx == 0 {
			// 队首准入：出队并重建索引（准入速率=名额周转率，O(n) 可忽略）。
			head := rm.queue[0]
			rm.queue = rm.queue[1:]
			delete(rm.queueIndex, head.key)
			for i := range rm.queue {
				rm.queueIndex[rm.queue[i].key] = i
			}
			queueAdmittedTotal.Add(1)
		}
		value, exp := signCookie([]byte(h.Secret), ip, ua, rm.ttl, cookiePurposeRoom)
		rm.registerSessionLocked(key, exp)
		rm.mu.Unlock()
		return roomGateOutcome{decision: roomAdmitted, cookie: value, expires: exp}
	}
	if !queued {
		if len(rm.queue) >= rm.capacity {
			rm.mu.Unlock()
			return roomGateOutcome{decision: roomRejected}
		}
		rm.queue = append(rm.queue, queueEntry{ip: nkey, key: qkey, entered: now.Unix(), lastPoll: now.Unix()})
		rm.queueIndex[qkey] = len(rm.queue) - 1
		idx = len(rm.queue) - 1
	}
	pos := idx + 1
	eta := roomEtaSec(pos, rm.ttl, rm.maxActive)
	rm.mu.Unlock()
	return roomGateOutcome{decision: roomQueued, position: pos, etaSec: eta}
}

// roomEtaSec 预计等待秒数：前 pos-1 名按名额周转估算（每 ttl 轮转 maxActive
// 名），下限一次轮询间隔，封顶 1 小时。
func roomEtaSec(pos int, ttl time.Duration, maxActive int) int {
	if maxActive <= 0 || ttl <= 0 {
		return queuePollIntervalSec
	}
	total := pos * int(ttl/time.Second)
	eta := total / maxActive
	if total%maxActive > 0 {
		eta++
	}
	eta = max(eta, queuePollIntervalSec)
	return min(eta, 3600)
}

// serveQueueStatus 等待页轮询端点：GET /__lb/human/queue，恒 JSON。
// 轮到时响应附 Set-Cookie（复用通行 cookie 签名机制，有效期=ttl_minutes），
// 页面随后跳回原地址。
func (h *HumanHandler) serveQueueStatus(w http.ResponseWriter, r *http.Request, ip string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if !h.allowsQueueHost(r.Host) {
		_, _ = io.WriteString(w, `{"admitted":false,"position":-1,"eta_sec":`+strconv.Itoa(queuePollIntervalSec)+`}`)
		return
	}
	rm := roomFor(h.RuleID, h.QueueConfig)
	if rm == nil {
		// 等待室已停用（重载窗口）：不准入不排队，客户端按等待页逻辑重载原地址。
		_, _ = io.WriteString(w, `{"admitted":false,"position":-1,"eta_sec":`+strconv.Itoa(queuePollIntervalSec)+`}`)
		return
	}
	out := h.roomDecide(rm, r, ip)
	switch out.decision {
	case roomAdmitted:
		if out.cookie != "" {
			setPassCookieHeader(w, r, out.cookie, out.expires)
		}
		_, _ = io.WriteString(w, `{"admitted":true,"position":0,"eta_sec":0}`)
	case roomRejected:
		queueRejectedTotal.Add(1)
		_, _ = io.WriteString(w, `{"admitted":false,"position":-1,"eta_sec":`+strconv.Itoa(queuePollStaleSec)+`}`)
	default:
		_, _ = fmt.Fprintf(w, `{"admitted":false,"position":%d,"eta_sec":%d}`, out.position, out.etaSec)
	}
}

// serveRoomWaitPage 等待室排队页：沿用现有 queue 等待页的模板通道
// （{{queue_widget}}）与样式，内容为排队位置/前方人数/预计等待秒数并自动
// 轮询 humanQueuePath。与 CC queue 等待页同口径计挑战发放与事件。
func (h *HumanHandler) serveRoomWaitPage(w http.ResponseWriter, r *http.Request, ip string, position, etaSec int) {
	humanStats.Challenges.Add(1)
	reportHumanEvent(h.RuleID, ip, r.Method, r.URL.RequestURI(), "challenge")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK) // 等待页=200（与挑战页同语义，非错误）
	uriJSON, _ := json.Marshal(localRedirectTarget(r))
	epJSON, _ := json.Marshal(humanQueuePath)
	widget := fmt.Sprintf(roomWidgetHTML, position, position-1, etaSec, queuePollIntervalSec, string(uriJSON), string(epJSON))
	roomHTML := h.RoomPageHTML
	if roomHTML == "" {
		roomHTML = h.ChallengePageHTML
	}
	if roomHTML != "" && strings.Contains(roomHTML, "{{queue_widget}}") {
		_, _ = io.WriteString(w, strings.Replace(roomHTML, "{{queue_widget}}", widget, 1))
		return
	}
	_, _ = io.WriteString(w, fmt.Sprintf(roomWaitPage, widget))
}

// roomWidgetHTML 等待室排队组件：位置/前方人数/预计等待秒数展示 + 自动轮询。
// 轮询响应 admitted=true 时通行 cookie 已随该响应下发，跳回原地址即放行。
// 占位：位置、前方人数、预计秒数、轮询间隔、原 URI（JSON）、轮询端点（JSON）。
const roomWidgetHTML = `<div class="lb-room lb-queue" style="width:300px;max-width:100vw;margin:18px auto 0;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;text-align:center">
<div style="font-size:34px;font-weight:700;color:#2563eb" id="lb-room-pos">%d</div>
<div style="font-size:13px;color:#6b7280;margin-top:6px">You are in the queue — <span id="lb-room-ahead">%d</span> ahead of you, about <span id="lb-room-eta">%d</span>s to wait.</div>
<script>
(function(){
var poll=%d,uri=%s,ep=%s;
var pos=document.getElementById("lb-room-pos"),ahead=document.getElementById("lb-room-ahead"),eta=document.getElementById("lb-room-eta");
var t=setInterval(function(){
fetch(ep,{credentials:"same-origin"}).then(function(r){return r.json()}).then(function(d){
if(d.admitted){clearInterval(t);window.location.href=uri;return}
if(d.position<1){return}
pos.textContent=d.position;ahead.textContent=d.position-1;eta.textContent=d.eta_sec;
}).catch(function(){});
},poll*1000);
})();
</script>
</div>`

// roomWaitPage 内置等待室等待页回退（策略未配页/无占位符时；样式与 queue
// 等待页同族）。
const roomWaitPage = `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>You're in the queue</title></head>
<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#fffbeb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif">
<div style="text-align:center;padding:32px">
<div style="font-size:20px;font-weight:700;color:#b45309">The site is busy</div>
<div style="font-size:13px;color:#92400e;margin-top:8px">You are in the queue. This page updates automatically.</div>
%s
</div>
</body></html>`

// —— 配置校验 / 运行态快照 / GC ——

// validateQueueConfig Provision 阶段校验（仅启用时；max_active=0 其余字段不查）。
func (h *HumanHandler) validateQueueConfig() error {
	q := h.QueueConfig
	if !validHostScopeValues(q.Hosts) {
		return fmt.Errorf("lb_human queue_config: invalid hosts scope entry")
	}
	if q.MaxActive <= 0 {
		return nil
	}
	if q.MaxActive > queueLimitMax {
		return fmt.Errorf("lb_human queue_config: max_active must be 1..%d", queueLimitMax)
	}
	if q.Capacity <= 0 || q.Capacity > queueLimitMax {
		return fmt.Errorf("lb_human queue_config: capacity must be 1..%d", queueLimitMax)
	}
	if q.TTLMinutes <= 0 || q.TTLMinutes > 24*60 {
		return fmt.Errorf("lb_human queue_config: ttl_minutes must be 1..%d", 24*60)
	}
	return nil
}

// snapshotWaitRooms 排队运行态快照（各站点房间 FIFO 顺序，位置 1 起；
// 读取前先回收过期条目，统计与 /lb/human/live 同源）。
func snapshotWaitRooms() humanQueueLive {
	now := timeNow()
	waitRoomsMu.Lock()
	defer waitRoomsMu.Unlock()
	ids := make([]string, 0, len(waitRooms))
	for id := range waitRooms {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := humanQueueLive{Items: []humanQueueLiveItem{}}
	for _, id := range ids {
		rm := waitRooms[id]
		rm.mu.Lock()
		rm.pruneLocked(now)
		for i, e := range rm.queue {
			out.Items = append(out.Items, humanQueueLiveItem{
				Position:    i + 1,
				EnteredAtMS: e.entered * 1000,
				ClientIP:    e.ip,
				RuleID:      id,
			})
		}
		out.Waiting += len(rm.queue)
		rm.mu.Unlock()
	}
	return out
}

// gcWaitRooms 回收不再配置的站点房间：先回收过期会话与超活跃窗队列项，
// lastSeen 超过 roomGCIdle 未刷新且会话与队列均空才移除（持未过期准入会话的
// 长 TTL 房间保留名额账目直到自然到期；Provision 与 roomFor 刷新 lastSeen）。
func gcWaitRooms() {
	now := timeNow()
	waitRoomsMu.Lock()
	defer waitRoomsMu.Unlock()
	for id, rm := range waitRooms {
		rm.mu.Lock()
		rm.pruneLocked(now)
		stale := now.Sub(rm.lastSeen) > roomGCIdle && len(rm.sessions) == 0 && len(rm.queue) == 0
		rm.mu.Unlock()
		if stale {
			delete(waitRooms, id)
		}
	}
}

func init() {
	go func() {
		ticker := time.NewTicker(roomGCTick)
		for range ticker.C {
			gcWaitRooms()
		}
	}()
}
