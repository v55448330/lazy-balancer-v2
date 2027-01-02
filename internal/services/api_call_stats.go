package services

// REST API 调用统计（内存最近调用环+按日聚合）：API 接入页「接入统计」REST 列
// 与 MCP 列对称的数据源（今日调用/错误率/最近调用；趋势与今日调用同源取按日聚合，
// 覆盖近 7 个自然日、无调用日补 0；最近调用列表取最近 200 条内存环）。MCP 路由
// 不记入（已有专属统计），采集点在 apiKeyAuth 身份解析成功之后。
//
// 请求级回写：入环时分配单调 token，中间件保存并传给 RecordRESTAPICallStatus
// ——并发下环形尾不一定是当前请求，按尾回写会把状态码记到别人的记录上。

import (
	"sync"
	"time"
)

const apiCallRingSize = 200

type apiCallRecord struct {
	Token   uint64
	At      time.Time
	KeyName string
	Method  string
	Path    string
	IP      string
	Status  int
	IsError bool
}

// APICallToken 一次 REST 调用在环形内的身份（RecordRESTAPICallStart 分配，
// 请求结束回写状态码时凭它定位本请求记录；环被裁剪后回写变为空操作）。
type APICallToken uint64

var (
	apiCallMu   sync.Mutex
	apiCallSeq  uint64
	apiCallRing []apiCallRecord
	apiCallDay  = map[string][2]int64{} // date(YYYY-MM-DD) -> [calls, errors]（仅 REST）
)

// RecordRESTAPICallStart 采集一条 REST 调用（apiKeyAuth 身份解析成功后调用；
// MCP 路径在调用点排除）。状态码先按 200 占位入环，请求结束后由
// RecordRESTAPICallStatus 用返回的 token 回写真实状态码。
func RecordRESTAPICallStart(keyName, method, path, ip string) APICallToken {
	// 日键与展示基准走配置时区（CurrentLocation 单源）：运行期改时区不重启
	// 窗口内与面板其余页面（操作审计/自动封禁当日等）一致，不得按启动时的
	// 进程时区计算。
	now := time.Now().In(CurrentLocation())
	date := now.Format("2006-01-02")
	apiCallMu.Lock()
	defer apiCallMu.Unlock()
	apiCallSeq++
	rec := apiCallRecord{
		Token: apiCallSeq, At: now, KeyName: keyName, Method: method, Path: path, IP: ip,
		Status: 200, IsError: false,
	}
	apiCallRing = append(apiCallRing, rec)
	if len(apiCallRing) > apiCallRingSize {
		// 环形裁剪（有界内存取舍）：被挤出的旧记录若请求尚未结束（token 回写
		// 前已被裁），RecordRESTAPICallStatus 将定位不到行而成为空操作——该
		// 请求在当日聚合里按占位 200 计、其 ≥400 状态不入错误计数。error_rate
		// 因此是**低估面**（窗口 200 条远大于典型并发，只有「后续 200 个请求
		// 都完成回写仍未结束」的长尾请求会丢状态码；不得据此认为错误率恒精确）。
		apiCallRing = apiCallRing[len(apiCallRing)-apiCallRingSize:]
	}
	// 当日聚合只保留近 7 个自然日（固定 ≤7 个日期键，内存有界），供今日卡片与
	// 7 天趋势共同消费；新日期首次出现时顺手清理窗口外旧键。
	if _, seen := apiCallDay[date]; !seen {
		pruneAPICallDayLocked(now)
	}
	c := apiCallDay[date]
	c[0]++
	apiCallDay[date] = c
	return APICallToken(rec.Token)
}

// pruneAPICallDayLocked 删除早于「近 7 个自然日窗口首日」（今日-6 天）的日期键。
// 调用方必须持 apiCallMu（后缀 Locked 的契约；测试同样在锁内调用）。
func pruneAPICallDayLocked(now time.Time) {
	cutoff := now.AddDate(0, 0, -6).Format("2006-01-02")
	for d := range apiCallDay {
		if d < cutoff {
			delete(apiCallDay, d)
		}
	}
}

// RESTCallOverview 接入统计 REST 列数据（与 MCP 列对称）。
type RESTCallOverview struct {
	TodayCalls  int64                `json:"today_calls"`
	ErrorRate   float64              `json:"error_rate"`
	Trend       []RESTCallTrendPoint `json:"trend"`
	RecentCalls []RecentAPICall      `json:"recent_calls"`
	TrendNote   string               `json:"trend_note"`
}

type RESTCallTrendPoint struct {
	Date  string `json:"date"`
	Calls int64  `json:"calls"`
}

type RecentAPICall struct {
	Time    string `json:"time"`
	KeyName string `json:"key_name"`
	Method  string `json:"method"`
	Path    string `json:"path"`
	IP      string `json:"ip"`
	Status  int    `json:"status"`
}

// GetRESTCallOverview 汇总当日计数+7 日趋势（与今日调用同一按日聚合源，近 7 个
// 自然日升序、无调用日补 0）+最近调用（最近 200 条内存环尾部倒序，上限 50）。
func GetRESTCallOverview() RESTCallOverview {
	apiCallMu.Lock()
	defer apiCallMu.Unlock()
	// 日键/趋势/展示串与采集侧同一基准（配置时区，CurrentLocation 单源）。
	now := time.Now().In(CurrentLocation())
	today := now.Format("2006-01-02")
	c := apiCallDay[today]
	out := RESTCallOverview{TodayCalls: c[0], RecentCalls: []RecentAPICall{}}
	if c[0] > 0 {
		out.ErrorRate = float64(c[1]) / float64(c[0])
	}
	// 趋势：直接取 apiCallDay 按日计数（与 TodayCalls 同源同值，不受 200 条环裁剪影响）。
	out.Trend = make([]RESTCallTrendPoint, 0, 7)
	for i := 6; i >= 0; i-- {
		d := now.AddDate(0, 0, -i).Format("2006-01-02")
		out.Trend = append(out.Trend, RESTCallTrendPoint{Date: d, Calls: apiCallDay[d][0]})
	}
	// 最近调用（环形尾部倒序，上限 50）
	n := len(apiCallRing)
	start := n - 50
	if start < 0 {
		start = 0
	}
	for i := n - 1; i >= start; i-- {
		r := apiCallRing[i]
		out.RecentCalls = append(out.RecentCalls, RecentAPICall{
			// 展示串按配置时区预格式化（单源；r.At 自带位置可能是改时区前的
			// 旧基准，直接 Format 会显示旧墙钟）。
			Time: r.At.In(CurrentLocation()).Format("01-02 15:04:05"), KeyName: r.KeyName,
			Method: r.Method, Path: r.Path, IP: r.IP, Status: r.Status,
		})
	}
	out.TrendNote = "7d-daily-aggregate"
	return out
}

// RecordRESTAPICallStatus 请求结束后回写本请求的真实状态码：按 token 逆序
// 定位环形内本请求记录（并发请求各自持不同 token，环形尾即当前请求的旧
// 假设在并发下不成立）。记录已被环裁剪时为无操作。占位态 200 不计错误，
// 回写 ≥400 时补记当日错误计数。
func RecordRESTAPICallStatus(token APICallToken, status int) {
	apiCallMu.Lock()
	defer apiCallMu.Unlock()
	for i := len(apiCallRing) - 1; i >= 0; i-- {
		r := &apiCallRing[i]
		if r.Token != uint64(token) {
			continue
		}
		r.Status = status
		if status >= 400 && !r.IsError {
			r.IsError = true
			// 错误计数落配置时区日键（与采集侧同基准，CurrentLocation 单源）。
			date := r.At.In(CurrentLocation()).Format("2006-01-02")
			c := apiCallDay[date]
			c[1]++
			apiCallDay[date] = c
		}
		return
	}
}
