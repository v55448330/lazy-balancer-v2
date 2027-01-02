package caddyl4sec

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/caddyserver/caddy/v2"
)

// —— L4 安全事件 IPC 主路径 + fallback spool ——
//
// caddygeoip auditwriter 的 IPC 出货器移植（L4 子集）：连接关闭事件行攒批
// （条数/字节/周期三阈值先到者触发）POST 到 unix socket 的
// POST /security-events/ingest，**只有 204 才算成功**（204=本批 DB commit
// 完成，跨进程契约）；失败整批原样写 spool（active/sealed 两态）供面板补采；
// 400/413 是永久拒绝（毒批重试无意义）→ 按真丢计数；spool 满/写失败 →
// 未确认持久化的行（含缓冲滞留）无文件兜底（L4 事件线没有审计文件层），
// 按 spool_errors + dropped 计数——bufio 错误粘滞，失败批不做重试承诺。
//
// 与 HTTP 侧的两处有意差异：
//   - spool 目录独立为 /app/data/security-events-spool-l4（任务契约），
//     面板补采需扫描该目录（跨进程契约第三段的读侧职责）；
//   - IPC 显式关闭（env 置空串）= 纯丢弃模式（计数+节流告警），L4 无审计
//     文件兜底可用。
//
// 风暴自防（契约 C1）：2048 容量环形缓冲（满环覆写最旧，newest-wins）+
// 64KiB 单行上限——内存上界=容量×64KiB（≈128MiB，每槽都扩容到单行上限的
// 最坏形态），常驻量≈容量×槽预分配 8KiB（≈16MiB；实际行 ~300B）。单行上限
// 由 enqueueEvent 把守（环本身不限制槽长）；入队零阻塞恒定纳秒级（无入队
// 超时、无独立驻留字节预算——满环即覆写），覆写/超限丢弃并计数（dropped），
// 不无界驻留、不阻塞连接路径。

const (
	l4IPCSocketEnv        = "LB_SECURITY_EVENTS_IPC_SOCKET"
	l4SpoolMaxBytesEnv    = "LB_SECURITY_EVENTS_SPOOL_MAX_BYTES"
	l4SpoolMaxEntriesEnv  = "LB_SECURITY_EVENTS_SPOOL_MAX_ENTRIES"
	l4SpoolDirEnv         = "LB_SECURITY_EVENTS_L4_SPOOL_DIR"
	l4IPCIngestPath       = "/security-events/ingest"
	l4IPCSocketHost       = "unix"
	l4SpoolActivePrefix   = "active-"
	l4SpoolSealedPrefix   = "sealed-"
	l4SpoolFileSuffix     = ".jsonl"
	l4DefaultIPCSocket    = "/app/data/security-events.sock"
	l4DefaultSpoolDirPath = "/app/data/security-events-spool-l4"

	// l4LineMaxBytes 单行上限：合成行由标量字段构成（无 body/快照膨胀面），
	// 64KiB 足够容纳任何现实形态；超限行属上游契约破坏，按丢弃计数。
	l4LineMaxBytes = 64 << 10
)

var (
	// l4SpoolDir spool 目录（包级变量：ConfigureWafDirs 类自定义 data_dir
	// 部署由进程环境派生——本包从 env 读 socket，spool 路径单一默认 + 测试
	// 重定向）。
	l4SpoolDir = l4DefaultSpoolDirPath
	// 攒批/队列/spool 可调量（var：与 auditwriter 同形态，测试按需收窄；
	// 生产恒走默认值）。
	l4RingCapacity     = 2048
	l4RingSlotBytes    = 8 << 10
	l4BatchMaxLines    = 100
	l4BatchMaxBytes    = int64(1024 * 1024)
	l4FlushInterval    = 50 * time.Millisecond
	l4IPCTimeout       = 2 * time.Second
	l4SpoolRotateBytes = int64(8 << 20)
	l4SpoolMaxBytes    = int64(64 << 20)
	l4SpoolMaxEntries  = int64(100_000)
	l4SpoolIdleSeal    = 2 * time.Second
	// l4SpoolMaxActiveAge 与 HTTP auditSpoolMaxActiveAge 对齐：即使写入间隔始终小于 idle，
	// active 自首次写入满该存活上限也必须封存，避免面板只消费 sealed 导致行长期滞留。
	l4SpoolMaxActiveAge = 500 * time.Millisecond
	// l4SpoolBudgetRefreshInterval 预算核算节流窗口：窗口内连续 append 批次
	// 复用上次目录扫描结果（每批全量 ReadDir+lstat 在高频批次下是纯开销）。
	// 首批与预算临界（含窗口内陈旧核算超限）强制实测——正确性优先于节流。
	l4SpoolBudgetRefreshInterval = 5 * time.Second
	// l4SampleEvery 放行连接的国家归属采样间隔（契约 C3：每 16 连接取 1）。
	l4SampleEvery uint64 = 16
)

// l4SampleLookup 采样国家归属查库缝（连接期每 l4SampleEvery 放行连接调用一次，
// 经 sharedGeoIPSearcher 取进程级共享单例；测试重定向）。
// v6Path 为渲染侧 v6 开关的发射值（空=禁用，IPv6 连接查不到归属→ok=false
// 跳过桶计数——与 lb_geoip matcher 的哨兵/fail-open 语义同源）。
var l4SampleLookup = func(xdbPath, v6Path, ip string) (string, bool) {
	searcher, err := sharedGeoIPSearcher(xdbPath, v6Path)
	if err != nil {
		return "", false
	}
	region, err := searcher.Search(ip)
	if err != nil || region == "" {
		return "", false
	}
	row, ok := parseRegionRow(region)
	if !ok {
		return "", false
	}
	// country 已归一：中国/规范英文国名；空串=无效键（Reserved/畸形），不入桶。
	return row.country, row.country != ""
}

// envInt64 读取整型 env（未设置/非法/非正数时返回默认值）。
func envInt64(name string, def int64) int64 {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || v <= 0 {
		return def
	}
	return v
}

// resolveIPCConfig 解析 IPC 配置：env 显式空串=关闭（丢弃模式）；未设置=容器
// 默认 socket。与 auditwriter 同一 env 名（与面板同一跨进程契约）。
func resolveIPCConfig() (enabled bool, socket string) {
	if v, ok := os.LookupEnv(l4IPCSocketEnv); ok {
		socket = strings.TrimSpace(v)
		if socket == "" {
			return false, ""
		}
		return true, socket
	}
	return true, l4DefaultIPCSocket
}

// l4Throttle 告警节流：首次立即，其后每分钟至多一条并携带被抑制数。
type l4Throttle struct {
	mu    sync.Mutex
	last  time.Time
	since int
}

func (t *l4Throttle) report(now time.Time) (suppressed int, logNow bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.since++
	suppressed = t.since - 1
	logNow = t.last.IsZero() || now.Sub(t.last) >= time.Minute
	if logNow {
		t.last = now
		t.since = 0
	}
	return suppressed, logNow
}

// l4DropLogf/l4IOLogf 告警/错误日志缝（测试注入；缺省 caddy.Log）。与
// caddygeoip auditIOLogf 同形态——节流钉测经此缝捕获实际发射条数。
var l4DropLogf = func(format string, args ...any) {
	caddy.Log().Named("l4sec").Sugar().Warnf(format, args...)
}

var l4IOLogf = func(format string, args ...any) {
	caddy.Log().Named("l4sec").Sugar().Errorf(format, args...)
}

// —— spool（auditSpool 移植：active-<pid>-<seq>.jsonl → sealed-<unixnano>.jsonl）——

// l4Spool 是 IPC 失败行的本地暂存区（面板补采源）。预算按目录现存文件核算：
// 字节覆盖跨代残留（上一代遗留的补采队列同样受约束），条目记录本代已写行。
//
// pendingLines 是上次成功 flush 以来交给 bufio 的行数（成功 flush 清零；reset
// 放弃缓冲时清零）。bufio 错误粘滞：Flush 失败后缓冲内容已被丢弃且后续写入
// 只透传同一错误——滞留行不可恢复，失败路径必须把它们计入 l4SpoolLossError
// 显式交给调用方计数，杜绝「缓冲滞留即静默丢失」。
type l4Spool struct {
	mu            sync.Mutex
	dir           string
	maxBytes      int64
	maxEntries    int64
	rotateBytes   int64
	seq           uint64
	active        *os.File
	activePath    string
	bw            *bufio.Writer
	pendingLines  int
	activeBytes   int64
	totalBytes    int64
	totalEntries  int64
	entriesByFile map[string]int64
	// pendingSeal 待封存清单：reset 时封存故障遗留的 active 路径（句柄已
	// 关闭）。下一批写入前与 close 收尾重试封存——写侧存活期间补采端只消费
	// sealed，清零丢弃即孤儿（见 resetWriterLocked）。与 caddygeoip/auditwriter
	// 同构。
	pendingSeal []string
	lastWrite   time.Time
	activeSince time.Time
	closed      bool
	// now 时钟注入缝（生产 time.Now，测试推进节流窗口）；budgetRefreshedAt
	// 上次预算核算时刻——节流窗口内复用上次结果，不逐批扫目录。
	now               func() time.Time
	budgetRefreshedAt time.Time
	// sealLog 封存失败告警节流（首次立即，其后每分钟一条）：持续封存失败
	// 时每行重试不得逐行刷 ERROR 日志洪泛（与 spoolLog/dropLog 同口径）。
	sealLog l4Throttle
}

// l4SpoolLossError 携带一次失败 appendLines 丢弃的行数：滞留缓冲行 + 本批未
// 确认持久化的行。粘性错误下这些行不可恢复——调用方据此转真丢计数。
type l4SpoolLossError struct {
	Lost int
	Err  error
}

func (e *l4SpoolLossError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("l4sec: security-events spool lost %d line(s): %v", e.Lost, e.Err)
	}
	return fmt.Sprintf("l4sec: security-events spool lost %d line(s)", e.Lost)
}

func (e *l4SpoolLossError) Unwrap() error { return e.Err }

// openL4Spool 打开 spool 目录（0700，与面板侧 EnsureSecurityEventsSpoolDir
// 同权限口径）并核算跨代预算。
func openL4Spool(dir string, maxBytes, maxEntries int64) *l4Spool {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		l4IOLogf("l4sec: security-events spool dir unavailable at %s: %v", dir, err)
		return &l4Spool{dir: dir, maxBytes: -1, rotateBytes: l4SpoolRotateBytes, entriesByFile: map[string]int64{}, now: time.Now}
	}
	s := &l4Spool{
		dir:           dir,
		maxBytes:      maxBytes,
		maxEntries:    maxEntries,
		rotateBytes:   l4SpoolRotateBytes,
		entriesByFile: make(map[string]int64),
		now:           time.Now,
	}
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), l4SpoolFileSuffix) {
				continue
			}
			if info, ierr := e.Info(); ierr == nil {
				s.totalBytes += info.Size()
			}
		}
	}
	return s
}

// refreshBudgetLocked 让预算跟随面板的外部回收（sealed 被补采删除后释放）。
// 目录扫描失败保留上一份保守计数——观测失败不得放大预算（也不推进节流
// 时间戳，下一批重试实测）。成功扫描更新 budgetRefreshedAt 供节流判定；
// l4SpoolRefreshScanHook 为测试计数缝（生产恒 nil，零调用面）。
var l4SpoolRefreshScanHook func()

func (s *l4Spool) refreshBudgetLocked() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	if l4SpoolRefreshScanHook != nil {
		l4SpoolRefreshScanHook()
	}
	var totalBytes int64
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), l4SpoolFileSuffix) {
			continue
		}
		if info, statErr := entry.Info(); statErr == nil {
			totalBytes += info.Size()
		}
	}
	var totalEntries int64
	for path, count := range s.entriesByFile {
		if _, statErr := os.Stat(path); errors.Is(statErr, os.ErrNotExist) {
			delete(s.entriesByFile, path)
			continue
		}
		totalEntries += count
	}
	s.totalBytes = totalBytes
	s.totalEntries = totalEntries
	s.budgetRefreshedAt = s.now()
}

// openActiveLocked 以 O_EXCL 建本次 active 文件（seq 单调，同名即跳过）。
func (s *l4Spool) openActiveLocked() error {
	pid := os.Getpid()
	for s.seq < 1<<40 {
		s.seq++
		path := filepath.Join(s.dir, fmt.Sprintf("%s%d-%d%s", l4SpoolActivePrefix, pid, s.seq, l4SpoolFileSuffix))
		fd, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o640)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		s.active = fd
		s.activePath = path
		s.bw = bufio.NewWriterSize(fd, 32*1024)
		s.activeBytes = 0
		s.activeSince = time.Now()
		return nil
	}
	return fmt.Errorf("l4sec: security-events spool exhausted active names in %s", s.dir)
}

// lossErrLocked 构造携带丢失行数的错误：滞留缓冲行（上次成功 flush 以来交给
// bufio 的行）+ 本批未确认持久化的行（total-written）。必须在 reset 前调用
// （reset 清零 pendingLines）。
func (s *l4Spool) lossErrLocked(total, written int, cause error) *l4SpoolLossError {
	return &l4SpoolLossError{Lost: s.pendingLines + (total - written), Err: cause}
}

// appendLines 追加一批行（每行自带换行）。成功（err==nil）= 整批已持久化落盘
// 且滞留清零。任何失败路径都放弃缓冲并返回 l4SpoolLossError（粘性错误下缓冲
// 不可恢复）：Lost = 滞留缓冲行 + 本批未确认持久化的行。错误时 written 仅
// 表示已交给缓冲的行数，持久化结论以错误携带的 Lost 为准。单行顺序恒
// 「内容+换行」。
func (s *l4Spool) appendLines(lines [][]byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, errors.New("l4sec: security-events spool closed")
	}
	if s.maxBytes < 0 {
		return 0, errors.New("l4sec: security-events spool dir unavailable")
	}
	// 待封存清单先于新批重试：故障遗留的已落盘 active 尽快进补采可达面
	//（也先于预算核算——封存不改变目录字节总量，仅换名）。
	s.sealPendingLocked()
	if s.budgetRefreshedAt.IsZero() || s.now().Sub(s.budgetRefreshedAt) >= l4SpoolBudgetRefreshInterval {
		s.refreshBudgetLocked()
	}
	if s.active == nil {
		if err := s.openActiveLocked(); err != nil {
			return 0, err
		}
	}
	written := 0
	for _, line := range lines {
		size := int64(len(line)) + 1
		if s.totalBytes+size > s.maxBytes || s.totalEntries+1 > s.maxEntries {
			// 预算临界（含节流窗口内的陈旧核算超限）：缓冲清零（pendingLines==0
			// ⟺ 已写字节全部落盘）时强制实测一次——面板补采删除 sealed 文件
			// 释放的空间必须立即可见，不得因节流窗口把有空间的 spool 误判满；
			// 实测后仍超限才判满。缓冲非空时禁用强制实测：磁盘重扫只见已落
			// 盘字节，会把缓冲中未落盘的量丢出核算，使同批后续行越过字节预算。
			if s.pendingLines == 0 {
				s.refreshBudgetLocked()
			}
			if s.totalBytes+size > s.maxBytes || s.totalEntries+1 > s.maxEntries {
				// 预算耗尽：先尽力把已交缓冲行落盘；落盘失败则滞留+本批整批
				// 计丢并放弃缓冲（粘性错误不留给下一批）。
				if err := s.flushLocked(); err != nil {
					lossErr := s.lossErrLocked(len(lines), written, err)
					s.resetWriterLocked()
					return written, lossErr
				}
				return written, errL4SpoolFull
			}
		}
		if _, err := s.bw.Write(line); err != nil {
			// bufio 写失败后状态不可信（可能残留半行）且错误粘滞：放弃缓冲，
			// 丢失行数随错误显式携带。
			lossErr := s.lossErrLocked(len(lines), written, err)
			s.resetWriterLocked()
			return written, lossErr
		}
		if err := s.bw.WriteByte('\n'); err != nil {
			lossErr := s.lossErrLocked(len(lines), written, err)
			s.resetWriterLocked()
			return written, lossErr
		}
		written++
		s.totalBytes += size
		s.totalEntries++
		s.entriesByFile[s.activePath]++
		s.activeBytes += size
		s.pendingLines++
		s.lastWrite = time.Now()
		if s.activeBytes >= s.rotateBytes {
			pendingBeforeRotate := s.pendingLines
			if err := s.rotateLocked(); err != nil {
				// rotate 内部对 flush 失败形态已 reset（pendingLines 归零），
				// 丢失数按进入 rotate 前的滞留快照核算：flush 失败形态精确，
				// 成功 flush 后封存/重开失败的形态按滞留+未尝试保守计丢
				// （只多不少，不漏计）。
				return written, &l4SpoolLossError{
					Lost: pendingBeforeRotate + (len(lines) - written),
					Err:  err,
				}
			}
		}
	}
	if err := s.flushLocked(); err != nil {
		// 批末 flush 失败：整批（含已交缓冲行）随缓冲放弃而丢失——bufio
		// 粘性错误使重试只会透传同一错误，必须如实计丢并放弃缓冲。
		lossErr := s.lossErrLocked(len(lines), written, err)
		s.resetWriterLocked()
		return written, lossErr
	}
	return written, nil
}

var errL4SpoolFull = errors.New("l4sec: security-events spool full")

func (s *l4Spool) noteActiveRenameLocked(oldPath, newPath string) {
	if count := s.entriesByFile[oldPath]; count != 0 {
		delete(s.entriesByFile, oldPath)
		s.entriesByFile[newPath] = count
	}
}

func (s *l4Spool) resetWriterLocked() {
	if s.bw != nil {
		// 错误态下缓冲不可信且 bufio 错误粘滞：Flush 只透传同一错误、不落
		// 盘（缓冲内容已在失败 flush 时被 bufio 丢弃），补刷必然无效——
		// 丢失行数已由 appendLines 的 l4SpoolLossError 显式携带，这里直接
		// 放弃缓冲。封存让已落盘行进入补采可达面：遗留的 active 文件在写
		// 侧存活期间永不被补采且持续占用预算。
		s.bw = nil
	}
	s.pendingLines = 0
	if s.active != nil {
		_ = s.active.Close()
		s.active = nil
	}
	if s.activePath != "" {
		if newPath, serr := s.sealedPathLocked(); serr == nil && os.Rename(s.activePath, newPath) == nil {
			s.noteActiveRenameLocked(s.activePath, newPath)
		} else {
			// 封存失败（名字探测/改名故障）不得孤儿化：写侧存活期间补采端
			// 只消费 sealed，清零 activePath 即让已落盘行永不被补采。保留
			// 路径入待封存清单，下一批写入前重试（sealPendingLocked），close
			// 收尾兜底封存。
			s.pendingSeal = append(s.pendingSeal, s.activePath)
		}
		s.activePath = ""
	}
}

// sealPendingLocked 重试待封存清单（封存故障遗留的 active）：成功封存或
// 确认已被带外移除即出清单；仍失败的保留下批再试。调用方持 s.mu。清单内
// 路径的句柄已在 reset 时关闭，与当前 active 无写竞争。与 caddygeoip/auditwriter
// 同构。
func (s *l4Spool) sealPendingLocked() {
	if len(s.pendingSeal) == 0 {
		return
	}
	kept := s.pendingSeal[:0]
	for _, path := range s.pendingSeal {
		info, err := os.Stat(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				delete(s.entriesByFile, path)
				continue
			}
			kept = append(kept, path)
			continue
		}
		if info.Size() == 0 {
			_ = os.Remove(path)
			delete(s.entriesByFile, path)
			continue
		}
		newPath, serr := s.sealedPathLocked()
		if serr != nil || os.Rename(path, newPath) != nil {
			kept = append(kept, path)
			continue
		}
		s.noteActiveRenameLocked(path, newPath)
	}
	s.pendingSeal = kept
}

func (s *l4Spool) flushLocked() error {
	if s.bw == nil {
		return nil
	}
	err := s.bw.Flush()
	if err == nil {
		s.pendingLines = 0
	}
	return err
}

func (s *l4Spool) sealedPathLocked() (string, error) {
	for k := 0; k < 64; k++ {
		name := fmt.Sprintf("%s%d%s", l4SpoolSealedPrefix, time.Now().UnixNano(), l4SpoolFileSuffix)
		if k > 0 {
			name = fmt.Sprintf("%s%d-%d%s", l4SpoolSealedPrefix, time.Now().UnixNano(), k, l4SpoolFileSuffix)
		}
		path := filepath.Join(s.dir, name)
		err := func() error {
			_, statErr := os.Stat(path)
			return statErr
		}()
		if errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			// 非 NotExist（目录被带外替换为文件/权限丧失）：不持锁空转，
			// 交调用方既有的失败容忍路径（rename 跳过/尽力补刷已落盘）。
			return "", err
		}
	}
	return "", errors.New("l4sec: security-events spool exhausted sealed names")
}

// rotateLocked 把 active 原子封存为 sealed 并开新 active。封存失败不丢行：
// 继续在同一 active 上追加（数据完整性优先于单文件大小约束）。
func (s *l4Spool) rotateLocked() error {
	if err := s.flushLocked(); err != nil {
		s.resetWriterLocked()
		return err
	}
	if s.activePath != "" {
		oldPath := s.activePath
		newPath, serr := s.sealedPathLocked()
		if serr != nil {
			if _, logNow := s.sealLog.report(time.Now()); logNow {
				l4IOLogf("l4sec: security-events spool seal failed for %s (continuing on the same active): %v", s.activePath, serr)
			}
			return nil
		}
		if err := os.Rename(oldPath, newPath); err != nil {
			if _, logNow := s.sealLog.report(time.Now()); logNow {
				l4IOLogf("l4sec: security-events spool seal failed for %s (continuing on the same active): %v", s.activePath, err)
			}
			return nil
		}
		s.noteActiveRenameLocked(oldPath, newPath)
		s.activePath = ""
	}
	s.bw = nil
	if s.active != nil {
		if err := s.active.Close(); err != nil {
			s.active = nil
			return err
		}
		s.active = nil
	}
	return s.openActiveLocked()
}

// sealIfIdle 把静默超窗或存活已达最长存活上限的 active 封存：低失败量或持续亚 idle
// 失败间隔下 active 可能达不到字节轮转阈值，而补采端只消费 sealed——不按时间封存则兜底条目滞留。
func (s *l4Spool) sealIfIdle(now time.Time, idle time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.active == nil || s.activePath == "" || s.lastWrite.IsZero() {
		return nil
	}
	ageExceeded := !s.activeSince.IsZero() && now.Sub(s.activeSince) >= l4SpoolMaxActiveAge
	if now.Sub(s.lastWrite) < idle && !ageExceeded {
		return nil
	}
	if err := s.flushLocked(); err != nil {
		s.resetWriterLocked()
		return err
	}
	oldPath := s.activePath
	newPath, serr := s.sealedPathLocked()
	if serr != nil {
		return serr
	}
	if err := os.Rename(oldPath, newPath); err != nil {
		return err
	}
	s.noteActiveRenameLocked(oldPath, newPath)
	s.activePath = ""
	s.activeSince = time.Time{}
	s.bw = nil
	if s.active != nil {
		if err := s.active.Close(); err != nil {
			s.active = nil
			return err
		}
		s.active = nil
	}
	return nil
}

// close 收尾：刷盘 + 封存 active（本代最后一批不被封存则永不被补采）。
func (s *l4Spool) close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	// 待封存清单收尾重试：故障遗留的已落盘 active 不得以 active 形态留存
	// ——close 契约=本代全部行 sealed。
	s.sealPendingLocked()
	var err error
	if s.bw != nil {
		err = s.bw.Flush()
		s.bw = nil
	}
	if s.active != nil {
		if cerr := s.active.Close(); cerr != nil && err == nil {
			err = cerr
		}
		s.active = nil
	}
	if s.activePath != "" {
		oldPath := s.activePath
		newPath, sperr := s.sealedPathLocked()
		if sperr != nil {
			if err == nil {
				err = sperr
			}
		} else if rerr := os.Rename(oldPath, newPath); rerr == nil {
			s.noteActiveRenameLocked(oldPath, newPath)
			s.activePath = ""
		} else if err == nil {
			err = rerr
		}
	}
	return err
}

// —— 出货器（auditIPCShipper 移植）——

// l4Shipper 攒批 + POST + 失败落 spool。计数器是本进程投递/兜底过程量：
// 只供 shipper 与 /lb/l4-shipper-stats 观测（丢弃可观测要求），不写入跨进程
// 侧车（侧车契约属 HTTP 审计链）。
type l4Shipper struct {
	socket string
	client *http.Client
	spool  *l4Spool

	mu         sync.Mutex
	batch      [][]byte
	batchBytes int64
	batchSince time.Time

	// flushMu 串行化网络投递（mu 只保护批次缓冲，POST 期间不拖住 submit）。
	flushMu sync.Mutex

	sent   atomic.Uint64
	failed atomic.Uint64
	// spooled 只累计 appendLines 成功（err==nil）的行；失败批一行都不算
	// （诚实核算：未确认持久化 ≠ 已兜底）。spoolErrs 累计 spool 写失败丢弃
	// 的行数（滞留缓冲 + 失败批未确认持久化行）。
	spooled   atomic.Uint64
	spoolErrs atomic.Uint64

	// onDrop 是管线注入的丢弃计数回调（永久拒绝/兜底丢弃都汇入管线 dropped，
	// 统一对外口径）；nil=脱离管线构造（测试）。
	onDrop func(reason string, n int)

	spoolLog l4Throttle
	// idleSealLog idle 封存失败告警节流（首次立即，其后每分钟一条并携带
	// 被抑制数）：持续封存故障下 drain ticker 每 l4FlushInterval 重试一次，
	// 不节流即按 ticker 频率洪泛 ERROR（与 spoolLog/sealLog 同族同口径）。
	idleSealLog l4Throttle
}

// l4SpoolDirPath 解析 spool 目录：env LB_SECURITY_EVENTS_L4_SPOOL_DIR 优先
// （与面板补采侧同一 env 契约——写读分叉会让补采扫空目录），否则包级默认
// （容器契约路径）。
func l4SpoolDirPath() string {
	if v := strings.TrimSpace(os.Getenv(l4SpoolDirEnv)); v != "" {
		return v
	}
	return l4SpoolDir
}

// newL4Shipper 建出货器；spool 打不开不阻断投递（失败转真丢计数并告警，
// 否则「IPC 失败 + spool 缺失」会静默丢行）。
func newL4Shipper(socket string) *l4Shipper {
	s := &l4Shipper{
		socket: socket,
		client: &http.Client{
			Timeout: l4IPCTimeout,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", socket)
				},
				MaxIdleConns:       2,
				IdleConnTimeout:    30 * time.Second,
				DisableCompression: true,
			},
		},
	}
	s.spool = openL4Spool(l4SpoolDirPath(), envInt64(l4SpoolMaxBytesEnv, l4SpoolMaxBytes), envInt64(l4SpoolMaxEntriesEnv, l4SpoolMaxEntries))
	return s
}

// submit 把一行接入批次；批满（条数/字节）立即投递。
func (s *l4Shipper) submit(line []byte) {
	s.mu.Lock()
	s.batch = append(s.batch, line)
	s.batchBytes += int64(len(line) + 1)
	if s.batchSince.IsZero() {
		s.batchSince = time.Now()
	}
	full := len(s.batch) >= l4BatchMaxLines || s.batchBytes >= l4BatchMaxBytes
	s.mu.Unlock()
	if full {
		s.flush()
	}
}

// flushIfDue 周期触发：首行到达满 l4FlushInterval 即投递 + idle 封存 spool。
func (s *l4Shipper) flushIfDue(now time.Time) {
	if s.spool != nil {
		if err := s.spool.sealIfIdle(now, l4SpoolIdleSeal); err != nil {
			if suppressed, logNow := s.idleSealLog.report(now); logNow {
				l4IOLogf("l4sec: security-events spool idle seal failed (suppressed %d since last report): %v", suppressed, err)
			}
		}
	}
	s.mu.Lock()
	due := len(s.batch) > 0 && !s.batchSince.IsZero() && now.Sub(s.batchSince) >= l4FlushInterval
	s.mu.Unlock()
	if due {
		s.flush()
	}
}

// flush 投递当前批次（空批直接返回）。204=成功；400/413=永久拒绝（按真丢
// 计数，不进 spool）；其余失败整批落 spool。
func (s *l4Shipper) flush() {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.flushLocked()
}

// tryFlush 非阻塞领取 flushMu：在途慢 POST 持锁时立即返回 false，不阻塞调用方。
func (s *l4Shipper) tryFlush() bool {
	if !s.flushMu.TryLock() {
		return false
	}
	defer s.flushMu.Unlock()
	s.flushLocked()
	return true
}

// flushLocked 投递当前批次；调用方须已持有 flushMu。
func (s *l4Shipper) flushLocked() {
	s.mu.Lock()
	batch := s.batch
	s.batch = nil
	s.batchBytes = 0
	s.batchSince = time.Time{}
	s.mu.Unlock()
	if len(batch) == 0 {
		return
	}
	status, err := s.post(batch)
	switch {
	case err == nil:
		s.sent.Add(uint64(len(batch)))
	case status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge:
		s.failed.Add(uint64(len(batch)))
		s.noteDrop(fmt.Sprintf("security-events ingest permanently rejected batch (HTTP %d)", status), len(batch))
	default:
		s.failed.Add(uint64(len(batch)))
		s.spill(batch, err)
	}
}

// noteDrop 经管线回调累计丢弃计数（nil 安全：shipper 可脱离管线构造）。
func (s *l4Shipper) noteDrop(reason string, n int) {
	if s.onDrop != nil {
		s.onDrop(reason, n)
	}
}

// spill 把整批失败行写 spool。诚实核算：appendLines 报错即失败批一行都不算
// spooled，丢弃 = 错误携带的丢失数（滞留缓冲行 + 本批未确认持久化的行；错误
// 未携带时按整批保守计）。spool 不可用/满/写错的行无文件兜底（L4 无审计文件
// 层）→ spool_errors + dropped 计数（真丢必须可观测），无重试承诺——粘性
// 错误下重试只透传同一错误。
func (s *l4Shipper) spill(batch [][]byte, cause error) {
	if s.spool == nil {
		s.reportSpoolError(cause, errors.New("spool unavailable"), len(batch))
		s.spoolErrs.Add(uint64(len(batch)))
		s.noteDrop("spool unavailable", len(batch))
		return
	}
	written, err := s.spool.appendLines(batch)
	if err == nil {
		s.spooled.Add(uint64(written))
		return
	}
	if errors.Is(err, errL4SpoolFull) {
		// 预算耗尽：已写入行经批末 flush 落盘（appendLines 保证），必然被
		// 补采——按 spooled 如实计入；仅未写入行计丢（真见可观测，不虚增）。
		if written > 0 {
			s.spooled.Add(uint64(written))
		}
		remaining := len(batch) - written
		if remaining > 0 {
			s.reportSpoolError(cause, err, remaining)
			s.spoolErrs.Add(uint64(remaining))
			s.noteDrop("spool full", remaining)
		}
		return
	}
	var lossErr *l4SpoolLossError
	lost := len(batch)
	if errors.As(err, &lossErr) {
		lost = lossErr.Lost
	}
	s.reportSpoolError(cause, err, lost)
	s.spoolErrs.Add(uint64(lost))
	s.noteDrop("spool unavailable", lost)
}

// reportSpoolError spool 写失败节流告警（首次立即，其后每分钟一条）。文案
// 如实：written lines lost, no file fallback。
func (s *l4Shipper) reportSpoolError(cause, spoolErr error, lines int) {
	if _, logNow := s.spoolLog.report(time.Now()); logNow {
		l4IOLogf("l4sec: security-events spool write failed (%d written lines lost, no file fallback): ipc=%v spool=%v", lines, cause, spoolErr)
	}
}

// post 投递一批：body=换行分隔行+末尾 \n。返回 HTTP 状态码与错误（连接失败
// 状态码为 0）。只有 204 算成功。
func (s *l4Shipper) post(batch [][]byte) (int, error) {
	total := 0
	for _, line := range batch {
		total += len(line) + 1
	}
	buf := bytes.NewBuffer(make([]byte, 0, total))
	for _, line := range batch {
		buf.Write(line)
		buf.WriteByte('\n')
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		"http://"+l4IPCSocketHost+l4IPCIngestPath, buf)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusNoContent {
		return resp.StatusCode, fmt.Errorf("security-events ingest status %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// close 收尾：投递残留批、封存 spool、关空闲连接。
func (s *l4Shipper) close() {
	s.flush()
	if s.spool != nil {
		if err := s.spool.close(); err != nil {
			l4IOLogf("l4sec: security-events spool close failed: %v", err)
		}
	}
	if tr, ok := s.client.Transport.(*http.Transport); ok {
		tr.CloseIdleConnections()
	}
}

func (s *l4Shipper) counters() (sent, failed, spooled, spoolErrs uint64) {
	if s == nil {
		return 0, 0, 0, 0
	}
	return s.sent.Load(), s.failed.Load(), s.spooled.Load(), s.spoolErrs.Load()
}

// —— 管线（auditPipeline 子集：队列 + drain + 出货器；无文件模式、无侧车）——

// l4Pipeline 是进程级单例投递管线。生命周期与 auditwriter acquireAuditPipeline
// 同一裁决：drain 与 shipper 活到进程退出（Caddy 重载不回收——回收语义只在
// 计数层，见 stats.go beginLoad），杜绝 teardown 竞态丢事件。
type l4Pipeline struct {
	// ring=覆写环形缓冲（方案③）：入队永不阻塞（满环覆写最旧），内存上界=
	// 容量×单行上限（l4LineMaxBytes 由 enqueueEvent 把守）。
	ring   *l4Ring
	notify chan struct{} // cap 1 非阻塞唤启 drain（满时静默，drain 轮询兜底）
	// pending 是「已准入但尚未处理完」的行数：准入时递增（先于入队）、
	// submit 完成后递减、满环覆写逐出时递减。pending==0 蕴含环空且无在途
	// submit——收尾判据据此排空（只等环空会把已出队未提交的末行漏给下一轮
	// 周期刷新）。与 auditwriter.pending 同口径。
	pending atomic.Int64
	// dropped 丢弃事件行累计（满环覆写/单行上限/IPC 关闭/永久拒绝/
	// spool 失败），/lb/l4-shipper-stats 暴露。
	dropped atomic.Uint64

	shipper   *l4Shipper // nil = IPC 关闭（丢弃模式）
	dropLog   l4Throttle
	stopCh    chan struct{}
	done      chan struct{}
	paused    atomic.Bool // 测试缝：暂停 drain 消费（制造队列满）
	sinkMu    sync.Mutex
	sink      func([]byte) // 测试缝：drain submit 落点（nil=shipper/丢弃）
	startOnce sync.Once
}

var (
	l4PipelineMu     sync.Mutex
	l4GlobalPipeline *l4Pipeline
)

// acquirePipeline 返回进程级管线单例（首次创建时解析 IPC 配置并启动 drain）。
func acquirePipeline() *l4Pipeline {
	l4PipelineMu.Lock()
	defer l4PipelineMu.Unlock()
	if l4GlobalPipeline != nil {
		return l4GlobalPipeline
	}
	p := newL4Pipeline()
	l4GlobalPipeline = p
	p.start()
	return p
}

// newL4Pipeline 按当前 env/可调量构造管线（不启动 drain）。
func newL4Pipeline() *l4Pipeline {
	p := &l4Pipeline{
		ring:   newL4Ring(l4RingCapacity, l4RingSlotBytes),
		notify: make(chan struct{}, 1),
		stopCh: make(chan struct{}),
		done:   make(chan struct{}),
	}
	if enabled, socket := resolveIPCConfig(); enabled {
		p.shipper = newL4Shipper(socket)
		p.shipper.onDrop = p.reportDropped
	}
	return p
}

// currentL4Pipeline 返回进程级管线（未创建=nil）。
func currentL4Pipeline() *l4Pipeline {
	l4PipelineMu.Lock()
	defer l4PipelineMu.Unlock()
	return l4GlobalPipeline
}

// l4FlushDrainWait 是 FlushL4Pipeline 的有界排空等待上限：停机/Cleanup 时
// 环内+批内尾部行必须冲刷送达，不得静默丢失（镜像 HTTP FlushAuditPipelines）。
const l4FlushDrainWait = 2 * time.Second

// l4FlushCoalescedDrainWait 是合并窗口内（非首个）Cleanup 的小额有界排空
// 时间：管线是进程级单例（drain 单消费者），窗口内重复 Cleanup 共享一次
// 等待即可，把「窗口内紧跟进程停止」的丢失面从「全部在队行」收敛到窗口内
// 未处理的行（环容量 2048，正常流量下 200ms 足够排空）。镜像 HTTP
// auditFlushCoalescedDrainWait。
const l4FlushCoalescedDrainWait = 200 * time.Millisecond

// l4FlushCoalesceWindow 是 FlushL4Pipeline 的合并窗口：一次 Caddy reload/
// 优雅停机会让**每个安全路由实例**各调一次 Cleanup（实例数 = 安全路由数）。
// 持续事件流量下 pending 很难为 0，每个实例都等满 l4FlushDrainWait，收尾
// 成本即「实例数 × 2s」（管理面 /load 卡顿）。窗口内的重复调用跳过完整排空
// 等待（首个调用已把同一管线排空，其后的等待纯属叠加），但**不跳过冲刷
// 本身**——见 FlushL4Pipeline。
//
// 窗口取 2×l4FlushDrainWait（而非 HTTP 侧的 =drainWait）：L4 管线是进程级
// 单例，首个 Cleanup 等满 l4FlushDrainWait 返回时恰好落在 =drainWait 的窗口
// 边界，串行后续实例会重新领取资格再等满——合并失效。放宽到 2× 保证首个
// 等满返回后、后续实例仍落在窗口内快进（收尾总时长 ≈ 单窗口）。窗口仍远
// 小于两次 reload 的间隔，且周期刷新兜底尾部行。var 供测试收窄。
var l4FlushCoalesceWindow = 2 * l4FlushDrainWait

// l4LastFlushNano 是最近一次领到冲刷资格的时刻（单调读数，基线见
// l4FlushClockBase；0=从未冲刷）。CAS 领取保证并发 Cleanup 只有一个走完整
// 等待路径。单调时钟（不用挂钟 UnixNano）：NTP/手动回拨不会让 n-last 为负
// 而误判「窗口内」跳过排空。镜像 HTTP auditLastFlushNano。
var l4LastFlushNano atomic.Int64

// l4FlushClockBase 是单调时钟基线（包加载时取一次）。
var l4FlushClockBase = time.Now()

func l4MonotonicNowNano() int64 { return int64(time.Since(l4FlushClockBase)) }

// claimL4Flush 在合并窗口内领取一次冲刷资格；窗口内返回 false（本次
// Cleanup 走小额有界排空，见 FlushL4Pipeline）。无锁 CAS：并发调用者同刻
// 到达时只有一个成功。镜像 HTTP claimAuditFlush。
func claimL4Flush() bool {
	n := l4MonotonicNowNano()
	for {
		last := l4LastFlushNano.Load()
		if last != 0 && n-last < int64(l4FlushCoalesceWindow) {
			return false
		}
		if l4LastFlushNano.CompareAndSwap(last, n) {
			return true
		}
	}
}

// FlushL4Pipeline 冲刷进程级 L4 管线尾部行（有界排空+flushNowSafely）。
// Caddy 模块 Cleanup（reload/优雅停机）调用——不关闭管线（进程级单例裁决
// 不变，见 l4GlobalPipeline 注释），仅排空在途行防停机静默丢失。未创建=no-op。
//
// 合并窗口（claimL4Flush）：一次 reload 会按安全路由实例数调用 N 次本函数，
// 只有窗口内首个调用付出完整排空等待（l4FlushDrainWait），其余走小额有界
// 排空（l4FlushCoalescedDrainWait）——收尾成本与实例数解耦。窗口内若紧跟
// 进程停止，这次 Cleanup 就是唯一收尾机会：**省掉的只能是等待时长**，批内
// 滞留与已在队/在途行都要尽量冲刷送达。镜像 HTTP FlushAuditPipelines。
func FlushL4Pipeline() {
	p := currentL4Pipeline()
	if p == nil {
		return
	}
	if claimL4Flush() {
		p.flushQuiesced(l4FlushDrainWait)
		return
	}
	p.flushQuiesced(l4FlushCoalescedDrainWait)
}

func (p *l4Pipeline) start() {
	p.startOnce.Do(func() {
		go p.drain()
	})
}

// enqueueEvent 零阻塞入队：满环覆写最旧（newest-wins）并计数，单行超限
// 丢弃计数（风暴自防——连接路径恒定纳秒级，事件行恒定小体量）。
func (p *l4Pipeline) enqueueEvent(line []byte) {
	// 零阻塞（方案③）：结构上不存在等待——满环覆写最旧，连接路径恒定纳秒级
	// 返回（风暴不放大 fd/goroutine 驻留）。单行上限把守槽增长上界：环内
	// 不存在超界行。
	if int64(len(line)+1) > l4LineMaxBytes {
		p.reportDropped("line exceeds per-line cap", 1)
		return
	}
	// 准入即计（先于入队）：收尾以 pending==0 判定排空，不含「已准入未入队」漏窗。
	p.pending.Add(1)
	if evicted := p.ring.push(line); evicted > 0 {
		p.pending.Add(-int64(evicted))
		p.reportDropped("ring overwritten (oldest)", int(evicted))
	}
	select {
	case p.notify <- struct{}{}:
	default:
	}
}

// reportDropped 丢弃计数 + 节流告警（首次立即，其后每分钟一条）——丢弃必须
// 可观测。
func (p *l4Pipeline) reportDropped(reason string, n int) {
	if n <= 0 {
		return
	}
	total := p.dropped.Add(uint64(n))
	if suppressed, logNow := p.dropLog.report(time.Now()); logNow {
		l4DropLogf("l4sec: %s, dropped %d security event line(s) (total dropped %d, suppressed %d since last report)", reason, n, total, suppressed)
	}
}

// drain 专职投递 goroutine：消费队列 → submit → 周期 flush + idle 封存。
// stop 后先排空队列余量再收尾（flush + 封存 spool + 关连接）。暂停（测试缝）
// 在消费前判定——行留在队列里占位，保证「队列满」形态确定。
func (p *l4Pipeline) drain() {
	defer close(p.done)
	ticker := time.NewTicker(l4FlushInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			p.drainRemainder()
			return
		case <-p.notify:
		case <-ticker.C:
			p.flushIfDueSafely()
		}
		if p.paused.Load() {
			time.Sleep(time.Millisecond)
			continue
		}
		p.popAndSubmit()
	}
}

// popAndSubmit 弹出环形缓冲当前全部行并逐行 submit（批内由 shipper 攒批）。
func (p *l4Pipeline) popAndSubmit() {
	for {
		line, ok := p.ring.pop()
		if !ok {
			return
		}
		p.submit(line)
		p.pending.Add(-1)
		p.flushIfDueSafely()
	}
}

// drainRemainder 排空队列余量后收尾（flush 残留批 + 封存 spool + 关连接）。
func (p *l4Pipeline) drainRemainder() {
	for p.ring.depth() > 0 {
		line, ok := p.ring.pop()
		if !ok {
			break
		}
		p.submit(line)
		p.pending.Add(-1)
	}
	p.flushNowSafely()
	p.closeShipper()
}

func (p *l4Pipeline) submit(line []byte) {
	p.sinkMu.Lock()
	sink := p.sink
	p.sinkMu.Unlock()
	switch {
	case sink != nil:
		sink(line)
	case p.shipper != nil:
		p.shipper.submit(line)
	default:
		p.reportDropped("ipc disabled", 1)
	}
}

func (p *l4Pipeline) flushIfDueSafely() {
	if p.shipper == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			l4DropLogf("l4sec: recovered panic while shipping security events: %v", recovered)
		}
	}()
	p.shipper.flushIfDue(time.Now())
}

// flushNowSafely 收尾无条件冲刷（批龄门只适用于周期刷新）。
func (p *l4Pipeline) flushNowSafely() {
	if p.shipper == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			l4DropLogf("l4sec: recovered panic while flushing security events: %v", recovered)
		}
	}()
	p.shipper.flush()
}

func (p *l4Pipeline) closeShipper() {
	if p.shipper == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			l4DropLogf("l4sec: recovered panic while closing security-events shipper: %v", recovered)
		}
	}()
	p.shipper.close()
}

// flushQuiesced 限时等待「已准入事件全部处理完」（pending==0 蕴含环空且无
// 在途 submit）后冲刷残留批——批内滞留行由本次冲刷投递。只等环空不够：
// pop 与 submit 之间的在途行会在冲刷后才进批，被遗留给下一轮周期刷新。
func (p *l4Pipeline) flushQuiesced(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for p.pending.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	p.tryFlushUntil(deadline)
}

// tryFlushUntil 在截止时刻前尝试冲刷批内残留行：在途慢 POST 占用 flushMu 时
// 不无限期阻塞（窗口内实例共享在途冲刷结果），截止未取到锁则留给在途冲刷
// 完成后的周期刷新投递（批内行仍留缓冲不丢）。
func (p *l4Pipeline) tryFlushUntil(deadline time.Time) {
	if p.shipper == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			l4DropLogf("l4sec: recovered panic while flushing security events: %v", recovered)
		}
	}()
	for {
		if p.shipper.tryFlush() || !time.Now().Before(deadline) {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// shipperCounters 投递/兜底过程计数（/lb/l4-shipper-stats 消费）。
func (p *l4Pipeline) shipperCounters() (sent, failed, spooled, spoolErrs uint64) {
	if p.shipper == nil {
		return 0, 0, 0, 0
	}
	return p.shipper.counters()
}
