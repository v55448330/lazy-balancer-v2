package services

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"sync"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
)

type SyncResult struct {
	AppliedVersion int  `json:"applied_version"`
	Changed        bool `json:"changed"`
}

type SnapshotSchemaTooNewError struct {
	Actual    int
	Supported int
}

type SnapshotSchemaTooOldError struct {
	Actual    int
	Supported int
}

func (err *SnapshotSchemaTooOldError) Error() string {
	return fmt.Sprintf("快照 schema v%d 过旧：主节点需升级到支持 schema v%d 的版本", err.Actual, err.Supported)
}

type syncFailure struct {
	code models.SyncErrorCode
	err  error
}

// syncApplyGuard 是 Pull 在 admission 前复核通过的角色/凭据快照；applySnapshot
// 在事务内二次复核同一三元组：即使 Promote 在「复核通过 →
// 事务开启」之间翻转角色，旧拉取也不得把从节点数据写回已升主的库。
type syncApplyGuard struct {
	MasterURL string
	Token     string
}

// errSyncApplyRoleChanged 表示快照应用窗口内角色/主节点凭据已变更。
var errSyncApplyRoleChanged = errors.New("同步角色或主节点凭据已变更，拒绝应用快照")

func (failure *syncFailure) Error() string { return failure.err.Error() }
func (failure *syncFailure) Unwrap() error { return failure.err }

type syncLifecycleState uint32

const (
	syncStateStopped syncLifecycleState = iota
	syncStateRunning
	syncStateHalted
)

var errClusterPinMismatch = errors.New("主节点 TLS 证书指纹不匹配")

// ErrClusterPinMismatch 导出 errClusterPinMismatch，供 handler 侧识别服务控制
// 调用的指纹不匹配失败并返回可行动文案（主→从服务控制的 TOFU 钉扎）。
var ErrClusterPinMismatch = errClusterPinMismatch

// errSyncPullStopped 是 beginPull 在停机竞态（Stop 期间）下的哨兵错误：该路径
// 不得落库覆盖 apply_ok_reload_failed 标记（见 recordSyncError），错误本身仍
// 返回给调用方（含手动 Pull 的 API 响应）。
// ErrSlaveReadOnly 从节点尝试修改设置时的哨兵错误（替代字符串匹配，
// 改文案不再静默破坏 403 判定）。
var ErrSlaveReadOnly = errors.New("从节点不能修改集群设置")

var errSyncPullStopped = errors.New("集群同步已停止")

// errSyncTokenRevoked 表示主节点以 401/403 拒绝了本节点的快照拉取：
// 集群令牌已被撤销（节点被主节点删除或注册被拒），继续按周期重试只会
// 无限失败，属于需要人工介入（重新注册或提升为主节点）的终止类错误。
var errSyncTokenRevoked = errors.New("集群令牌已被主节点撤销，请重新注册或提升为主节点")

// errSyncMasterNoPull 表示主节点被调用 Pull：主节点没有同步对象，该错误
// 只返回调用方（手动同步 API），不得经 recordSyncError 落库污染
// last_sync_error（节点页面会持续显示且无自动清除路径）。
var errSyncMasterNoPull = errors.New("主节点不能从其他节点同步")

func (err *SnapshotSchemaTooNewError) Error() string {
	return fmt.Sprintf("主节点快照版本 v%d 超出本节点支持范围 v%d，请升级从节点", err.Actual, err.Supported)
}

type SyncService struct {
	db                   *sql.DB
	cfg                  *config.Config
	caddy                *CaddyService
	cluster              *ClusterService
	client               *http.Client
	smallClient          *http.Client
	transportOnce        sync.Once
	pinMu                sync.Mutex
	verifiedPins         map[string]string
	lifecycleMu          sync.Mutex
	pullAdmissionMu      sync.Mutex
	pullApplyMu          sync.Mutex
	pullMu               sync.Mutex
	wakeMu               sync.Mutex
	wakeCh               chan struct{}
	mu                   sync.Mutex
	cancel               context.CancelFunc
	done                 chan struct{}
	generation           uint64
	state                atomic.Uint32
	pullsStopped         bool
	pullWG               sync.WaitGroup
	reportAuditMu        sync.Mutex
	lastReportFailureMsg string
	// syncAuditMu/lastSyncFailureKeys 是同步失败操作审计的节流状态：
	// 按类别（WAF/重载/完整性）各记一个「动作+明细」键，同一类别内失败内容
	// 不变只写一条操作审计，内容变化或同步恢复成功后再失败时重记——与
	// Report 的 lastReportFailureMsg 同口径。主节点持续返回签名无效/schema
	// 不匹配/应用失败时 run 按 1s→30s 退避无限重试，此前每轮 1 条操作审计
	// （默认 60s 周期≈1440 条/天）；last_sync_error 与失败日志仍按轮刷新，
	// 页面可见性与取证面不变。单槽键在多类别交替失败时（安全数据失败与重载
	// 失败同轮先后出现，A→B→A→B）会每轮各记一条，故按类别分别记键。
	syncAuditMu            sync.Mutex
	lastSyncFailureKeys    map[string]string
	runFn                  func(context.Context)
	loadRunState           func(context.Context) (bool, string, int, error)
	waitRunDelay           func(context.Context, time.Duration) bool
	beforeBeginPull        func()
	afterStopAdmission     func()
	beforeApplySnapshot    func()
	beforeApplyWrite       func()
	beforeRecordSyncStatus func()
	// commitSnapshotTx 是提交结果不确定故障的确定性测试注入口；生产为 nil，
	// applySnapshot 回退 sql.Tx.Commit。任何错误都按结果不确定处理。
	commitSnapshotTx func(*sql.Tx) error
	// applyGuard 记录本次拉取在 admission 前复核通过的角色/凭据快照：
	// applySnapshot 在事务内二次复核，覆盖「复核通过 → 事务开启」
	// 之间角色被 Promote 翻转的窗口。零值=直接调用 applySnapshot 的测试路径，
	// 跳过复核（生产唯一调用方 Pull 恒填充）。
	applyGuard syncApplyGuard
	// wafRepullFailures 记录 WAF 文件兜底重拉的连续未收敛轮数（内存态，
	// atomic.Int32：常规读写发生在 Pull 的 pullMu 临界区内；startLocked/Stop
	// 的清零复位不持 pullMu，与 Halted 态手动 Pull 的临界区无共同互斥锁，
	// 故全部访问经原子操作避免数据竞争）。连续未收敛达到
	// wafRepullMaxFailures 轮后：把「安全数据持续同步失败」上表面到
	// last_sync_error（节点页面可见），并把兜底重拉降频为每 wafRepullEvery
	// 轮一次；收敛后清零恢复正常。
	wafRepullFailures atomic.Int32
	// crawlerSnapshotFailures 记录爬虫运行快照连续重建失败轮数；稳定 304
	// 也据此重试，达到阈值后与 WAF 一样显式报错并降频。
	crawlerSnapshotFailures atomic.Int32
	// reloadRepullFailures：重载失败 marker 触发的补偿
	// 全量重拉的连续失败计数——与 wafRepullFailures 同款节流（5 轮后降频为
	// 每 10 轮），防止 Caddy /load 持续故障时每同步周期全量重拉+全表重写+
	// 强制重载+2 条审计记录的次生负载（间隔下限实为 10s，非 60s）。
	reloadRepullFailures atomic.Int32
	// 从节点统计上报子步骤（cluster-sync 循环内）的状态与测试注入口。
	// nodeStatsNow 供循环测试注入口钟（生产恒 nil → time.Now）；
	// nodeStatsReportedDate 是最近一次成功上报的日期键（配置时区）：
	// 仅 run 循环 goroutine 读写，进程重启即失忆——同日重发无害
	// （主端按 (date,node) upsert），与「单飞单次」共同保证每日恰一次。
	nodeStatsNow          func() time.Time
	nodeStatsReportedDate string
	// licenseRevisionConflict 从节点「授权修订号高于主节点下发」冲突的在途
	// 标记：写侧在 applySnapshot（Pull 的 pullMu 临界区），读侧含 run 循环
	// 周期末与 Pull defer 两个无 pullMu 通道——与 wafRepullFailures 同款
	// atomic 口径。置位由 applySnapshot 按本轮授权步结果单写。
	licenseRevisionConflict atomic.Bool
	// wakePending 记录「已请求唤醒但尚未进入等待」的事件。
	// 仅靠 close+replacement 的 wakeCh 只能唤醒此刻已 select 在该通道上的
	// 等待者：Wake 若落在 run 的 Pull/Report 收尾期间（下次 waitDelay 尚未
	// 抓取通道），close 的旧通道随后被替换，唤醒被丢弃 → 最长延迟一个
	// sync_interval（上限 24h）。pending 标志把「唤醒先于等待」也覆盖。
	wakePending bool
}

func NewSyncService(database *sql.DB, cfg *config.Config, caddy *CaddyService) *SyncService {
	service := &SyncService{
		db: database, cfg: cfg, caddy: caddy,
		cluster: func() *ClusterService {
			dataDir := ""
			if cfg != nil {
				dataDir = cfg.DataDir
			}
			return NewClusterService(database, dataDir)
		}(),
	}
	service.initClusterClient()
	registerSyncDrainer(service)
	return service
}

func (s *SyncService) do(req *http.Request) (*http.Response, error) {
	return s.doWithClient(req, nil)
}

// doSmall 与 do 共用 pin 复核与重定向语义，但走小请求客户端：其 transport
// 携带首字节时限（见 initClusterClient）。注册/上报/注册状态轮询/注册确认
// 这类几百字节的请求必须走本入口——走大传输客户端时首字节之外没有任何
// transport 级兜底，只能靠调用方 ctx。
func (s *SyncService) doSmall(req *http.Request) (*http.Response, error) {
	s.initClusterClient()
	client := s.smallClient
	if client == nil {
		// 自定义 client 注入（测试）或初始化竞态：退回主客户端，ctx 截止仍在。
		client = s.client
	}
	return s.doWithClient(req, client)
}

// isHTTPRedirect 判定 3xx 重定向响应。同步客户端统一以
// CheckRedirect=ErrUseLastResponse 拿到未跟随的首个响应：同主机 http→https
// 升级已被 DoWithSameHostTLSUpgradeRedirect 按原方法重放，残留的 3xx（跨主机/
// 反代重定向）说明主节点地址形态需人工修正（通常是启用 HTTPS 后仍填 http://）。
// 这类响应既不是协议成功，也不是可解码的 JSON——所有调用点必须先按失败处理。
func isHTTPRedirect(status int) bool {
	// 304 Not Modified 落在 3xx 区间但不是重定向（无 Location、客户端应沿用
	// 缓存）：误判会让「主节点地址形态需改 https」提示对着一个正常响应出现。
	return status >= http.StatusMultipleChoices && status < http.StatusBadRequest &&
		status != http.StatusNotModified
}

func (s *SyncService) doWithClient(req *http.Request, client *http.Client) (*http.Response, error) {
	if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
		return nil, errors.New("集群主节点地址必须使用 HTTP 或 HTTPS")
	}
	s.initClusterClient()
	// 内存已验证指纹仅在 pin 文件「存在」时复核防篡改（存在+不一致 =
	// 发送令牌前拒绝，errClusterPinMismatch）；文件缺失（forget-pins 端点/手工
	// 清理）不回写重建——旧逻辑 verifyOrStoreClusterPin 会把删除动作立即用内存
	// 指纹撤销、TOFU 失去重钉入口，改为交由 transport 握手按当前证书重新钉扎
	// 并更新内存。verifiedPins 内存缓存由 ForgetPins/提升为主节点时清空。
	pinPath, err := s.clusterPinPath(req.URL.Host)
	if err != nil {
		return nil, err
	}
	s.pinMu.Lock()
	verifiedFingerprint, verified := s.verifiedPins[pinPath]
	s.pinMu.Unlock()
	if verified {
		if err := verifyClusterPinIfPresent(pinPath, verifiedFingerprint); err != nil {
			return nil, err
		}
	}
	if client == nil {
		client = s.client
	}
	return DoWithSameHostTLSUpgradeRedirect(client, req)
}

// verifyClusterPinIfPresent 校验 pin 文件与已验证指纹一致；文件缺失返回 nil
// （不创建、不写入——重钉交给 transport TOFU 路径），存在但不一致返回
// errClusterPinMismatch，读失败原样返回。
func verifyClusterPinIfPresent(path, fingerprint string) error {
	stored, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取主节点 TLS 证书指纹: %w", err)
	}
	if strings.TrimSpace(string(stored)) != fingerprint {
		return errClusterPinMismatch
	}
	return nil
}

func (s *SyncService) initClusterClient() {
	s.transportOnce.Do(func() {
		dataDir := ""
		if s.cfg != nil {
			dataDir = s.cfg.DataDir
		}
		recordVerifiedPin := func(pinPath, fingerprint string) {
			s.pinMu.Lock()
			s.verifiedPins[pinPath] = fingerprint
			s.pinMu.Unlock()
		}
		transport := newClusterTOFUTransport(dataDir, s.db, recordVerifiedPin)
		s.verifiedPins = make(map[string]string)
		if s.client == nil {
			// 不设 http.Client.Timeout：该客户端同时承载 256MB 快照与 64MB
			// 规则包拉取，30s 总超时（含读 body）与上限不相容（256MB/30s
			// ≈68Mbps、64MB/30s≈17Mbps），慢链路/大配置下从端同步会**永久**
			// 失败且无自愈路径。大体积传输仅由每次尝试的 ctx 截止兜底
			// （clusterLargeTransferTimeout）；注册/上报等小请求走 smallClient
			// （每请求 10s ctx + transport 首字节时限）。
			// 与 CRS 下载路径（crshttp.go 的 crsDownloadClient）同口径。
			s.client = &http.Client{}
		}
		s.client.Transport = transport
		s.client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		// 小请求客户端：与主客户端共用 TOFU 校验实现，但 transport 额外带
		// 首字节时限——ctx 截止覆盖整轮请求，本值是同一缺陷类的 transport 级
		// 兜底（未来新增的小请求漏套 ctx 时不会再次永久停摆）。大传输客户端
		// 刻意不设：主节点同步构建快照（BuildWafFileRef 全树哈希）后才写响应
		// 头，首字节时限会把慢主机构建的合法大响应误判为挂死。
		if s.smallClient == nil {
			s.smallClient = &http.Client{}
		}
		smallTransport := newClusterTOFUTransport(dataDir, s.db, recordVerifiedPin)
		smallTransport.ResponseHeaderTimeout = clusterSmallResponseHeaderTimeout
		s.smallClient.Transport = smallTransport
		s.smallClient.CheckRedirect = s.client.CheckRedirect
	})
}

// newClusterTOFUTransport 构建带 TOFU（首次信任）TLS 证书指纹校验的 transport，
// 供同步 Pull 使用，避免自签名主节点握手失败。
func newClusterTOFUTransport(dataDir string, database *sql.DB, onVerified func(pinPath, fingerprint string)) *http.Transport {
	return newClusterVerifyTransport(func(state tls.ConnectionState, address string) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("主节点未提供 TLS 证书")
		}
		pinPath, err := clusterPinPath(dataDir, database, address)
		if err != nil {
			return err
		}
		fingerprint := sha256.Sum256(state.PeerCertificates[0].Raw)
		encoded := hex.EncodeToString(fingerprint[:])
		if err := verifyOrStoreClusterPin(pinPath, encoded); err != nil {
			return err
		}
		if onVerified != nil {
			onVerified(pinPath, encoded)
		}
		return nil
	})
}

// newClusterDetachTransport 为提升后的脱离通知构建"仅比对不落盘"的 TLS 校验
// transport：提升时旧主节点 pin 文件已被删除，若复用 TOFU transport 会在握手时
// 把指纹重新写回、再次信任已脱离的旧主节点；此处仅与已知指纹比对，失败即拒绝。
func newClusterDetachTransport(expectedPin string) *http.Transport {
	return newClusterVerifyTransport(func(state tls.ConnectionState, _ string) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("主节点未提供 TLS 证书")
		}
		fingerprint := sha256.Sum256(state.PeerCertificates[0].Raw)
		if hex.EncodeToString(fingerprint[:]) != expectedPin {
			return errClusterPinMismatch
		}
		return nil
	})
}

func newClusterVerifyTransport(verify func(state tls.ConnectionState, address string) error) *http.Transport {
	tlsConfig := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	}
	transport := &http.Transport{
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		ForceAttemptHTTP2:     true,
		TLSClientConfig:       tlsConfig,
	}
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		configForAddress := tlsConfig.Clone()
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("解析主节点 TLS 地址: %w", err)
		}
		configForAddress.ServerName = host
		configForAddress.VerifyConnection = func(state tls.ConnectionState) error {
			return verify(state, address)
		}
		return (&tls.Dialer{Config: configForAddress}).DialContext(ctx, network, address)
	}
	return transport
}

func (s *SyncService) clusterPinPath(host string) (string, error) {
	dataDir := ""
	if s.cfg != nil {
		dataDir = s.cfg.DataDir
	}
	return clusterPinPath(dataDir, s.db, host)
}

// clusterPinDirectory 返回 pin 文件所在目录（<dataDir>/cluster_ca_pins）；
// dataDir 为空且带数据库时从数据库文件路径推导（与 clusterPinPath 既有口径
// 一致，抽出供 ForgetPins 整目录清理复用）。
func clusterPinDirectory(dataDir string, database *sql.DB) (string, error) {
	if dataDir == "" && database != nil {
		// 目录推导单源：与快照装载/apply 共用 clusterSnapshotDataDir
		// （*sql.DB 天然满足 snapshotStore），不另写第二份 PRAGMA 推导。
		if derived, err := clusterSnapshotDataDir(context.Background(), database); err == nil {
			dataDir = derived
		}
	}
	if dataDir == "" {
		return "", errors.New("无法确定集群证书指纹存储目录")
	}
	return filepath.Join(dataDir, "cluster_ca_pins"), nil
}

func clusterPinPath(dataDir string, database *sql.DB, host string) (string, error) {
	directory, err := clusterPinDirectory(dataDir, database)
	if err != nil {
		return "", err
	}
	parsed := &url.URL{Host: host}
	hostname := strings.ToLower(parsed.Hostname())
	if hostname == "" {
		return "", errors.New("主节点地址缺少主机名")
	}
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	hostHash := sha256.Sum256([]byte(net.JoinHostPort(hostname, port)))
	return filepath.Join(directory, hex.EncodeToString(hostHash[:])), nil
}

func verifyOrStoreClusterPin(path, fingerprint string) error {
	directory := filepath.Dir(path)
	if err := verifyClusterPinDirectory(directory); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	info, statErr := os.Lstat(path)
	if statErr == nil {
		if !info.Mode().IsRegular() {
			return errors.New("主节点 TLS 证书指纹必须是普通文件")
		}
		if info.Mode().Perm()&^os.FileMode(0600) != 0 {
			return fmt.Errorf("主节点 TLS 证书指纹文件权限过宽: %04o", info.Mode().Perm())
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("检查主节点 TLS 证书指纹: %w", statErr)
	}
	stored, err := os.ReadFile(path)
	if err == nil {
		if strings.TrimSpace(string(stored)) != fingerprint {
			return errClusterPinMismatch
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("读取主节点 TLS 证书指纹: %w", err)
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return fmt.Errorf("创建集群证书指纹目录: %w", err)
	}
	if err := verifyClusterPinDirectory(directory); err != nil {
		return err
	}
	return storeClusterPin(path, fingerprint, func(file *os.File) error {
		if _, err := file.WriteString(fingerprint + "\n"); err != nil {
			return fmt.Errorf("write fingerprint: %w", err)
		}
		return nil
	})
}

func storeClusterPin(path, fingerprint string, write func(*os.File) error) (err error) {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, ".cluster-pin-*")
	if err != nil {
		return fmt.Errorf("创建主节点 TLS 证书指纹临时文件: %w", err)
	}
	temporaryPath := temporary.Name()
	published := false
	defer func() {
		removeErr := os.Remove(temporaryPath)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		}
		if err != nil && published {
			if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				err = errors.Join(err, removeErr)
			}
		}
	}()
	if err := write(temporary); err != nil {
		return errors.Join(err, temporary.Close())
	}
	if err := temporary.Sync(); err != nil {
		return errors.Join(fmt.Errorf("同步主节点 TLS 证书指纹: %w", err), temporary.Close())
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("关闭主节点 TLS 证书指纹临时文件: %w", err)
	}
	if err := os.Link(temporaryPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return verifyOrStoreClusterPin(path, fingerprint)
		}
		return fmt.Errorf("发布主节点 TLS 证书指纹: %w", err)
	}
	published = true
	directoryHandle, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("打开集群证书指纹目录: %w", err)
	}
	if err := directoryHandle.Sync(); err != nil {
		return errors.Join(fmt.Errorf("同步集群证书指纹目录: %w", err), directoryHandle.Close())
	}
	if err := directoryHandle.Close(); err != nil {
		return fmt.Errorf("关闭集群证书指纹目录: %w", err)
	}
	return nil
}

func verifyClusterPinDirectory(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("集群证书指纹目录必须是普通目录")
	}
	if info.Mode().Perm()&^os.FileMode(0700) != 0 {
		return fmt.Errorf("集群证书指纹目录权限过宽: %04o", info.Mode().Perm())
	}
	return nil
}

func (s *SyncService) Start() {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.startLocked(false)
}

// syncResumeCalls 记录 Resume 调用次数（仅测试观测「角色切换后唯一复活点」
// ——Halted 态重新注册后循环永不重启的回归面；生产零消费）。
var syncResumeCalls atomic.Int64

// SyncResumeCallsForTest 返回 Resume 调用次数（仅测试使用）。
//
// testseam: 留驻产品文件的测试观测缝——计数器由生产路径（同步循环 Resume）
// 自增、handlers 测试跨包消费，宿主不可能在同包 *_test.go；已登记 services
// testonly 绊线名单。
func SyncResumeCallsForTest() int64 { return syncResumeCalls.Load() }

// IsHalted 报告同步循环是否已因终止类错误停摆，供任务监控投射真实状态。
func (s *SyncService) IsHalted() bool {
	return syncLifecycleState(s.state.Load()) == syncStateHalted
}

func (s *SyncService) Resume() {
	syncResumeCalls.Add(1)
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if syncLifecycleState(s.state.Load()) != syncStateHalted {
		// 健康的从节点重新注册时循环仍在旧 interval 的 sleep 中；
		// Resume 对非 Halted 态原本是 no-op，最长要等 sync_interval 才重读
		// 新 master_url/token。唤醒当前等待，让下一轮立即用新状态拉取。
		s.Wake()
		return
	}
	s.mu.Lock()
	done := s.done
	s.mu.Unlock()
	if done != nil {
		<-done
	}
	s.startLocked(true)
}

// Wake 中断当前同步循环的等待（不取消在途 Pull/Report）。调用方保证只在
// 需要立即重读集群状态时使用；唤醒后 run 的正常退避/interval 逻辑不变。
func (s *SyncService) Wake() {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	if s.wakeCh == nil {
		s.wakeCh = make(chan struct{})
	}
	// 同时置 pending——唤醒可能发生在 run 已离开等待、仍在
	// Pull/Report 的窗口，此时 close 旧通道后下一次等待拿到的是新通道，
	// 单靠通道会丢失本次唤醒。
	s.wakePending = true
	close(s.wakeCh)
	s.wakeCh = make(chan struct{})
}

func (s *SyncService) defaultWaitDelay(ctx context.Context, delay time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	s.wakeMu.Lock()
	if s.wakeCh == nil {
		s.wakeCh = make(chan struct{})
	}
	// 先消费「等待前已到达」的唤醒（与 Wake 同锁，二者之间不存在
	// 丢失窗口），再走通道等待。
	if s.wakePending {
		s.wakePending = false
		s.wakeMu.Unlock()
		return true
	}
	wake := s.wakeCh
	s.wakeMu.Unlock()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
		return true
	case <-timer.C:
		return true
	}
}

func (s *SyncService) startLocked(resume bool) {
	if syncLifecycleState(s.state.Load()) == syncStateHalted && !resume {
		return
	}
	s.mu.Lock()
	if s.cancel != nil {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	s.pullAdmissionMu.Lock()
	s.pullsStopped = false
	s.pullAdmissionMu.Unlock()
	// 新一轮循环从读态开始，启动前遗留的 pending 唤醒已无意义。
	s.wakeMu.Lock()
	s.wakePending = false
	s.wakeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	s.generation++
	generation := s.generation
	s.cancel = cancel
	done := make(chan struct{})
	s.done = done
	// 角色切换/重启复用同一实例：清零文件兜底重拉连续未收敛计数，
	// 避免陈旧计数让新会话首次补偿被降频延迟。
	s.wafRepullFailures.Store(0)
	s.crawlerSnapshotFailures.Store(0)
	s.reloadRepullFailures.Store(0)
	s.state.Store(uint32(syncStateRunning))
	go func() {
		if s.runFn != nil {
			s.runFn(ctx)
		} else {
			s.run(ctx)
		}
		s.finishRun(generation)
		close(done)
	}()
}

func (s *SyncService) finishRun(generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.generation == generation {
		s.cancel = nil
		s.done = nil
		if syncLifecycleState(s.state.Load()) != syncStateHalted {
			s.state.Store(uint32(syncStateStopped))
		}
	}
}

func (s *SyncService) Stop() {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	s.pullAdmissionMu.Lock()
	s.pullsStopped = true
	s.pullAdmissionMu.Unlock()
	if s.afterStopAdmission != nil {
		s.afterStopAdmission()
	}
	s.mu.Lock()
	cancel := s.cancel
	done := s.done
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
	s.pullWG.Wait()
	// 防御性清零：与 startLocked 配对，确保 Stop 后实例处于干净状态。
	s.wafRepullFailures.Store(0)
	s.crawlerSnapshotFailures.Store(0)
	s.reloadRepullFailures.Store(0)
	s.resetSyncFailureAuditThrottle()
	if syncLifecycleState(s.state.Load()) != syncStateHalted {
		s.state.Store(uint32(syncStateStopped))
	}
}

// syncDrainers 按数据库句柄登记同步服务实例，供 ClusterService.Promote 在
// 角色翻转前显式排干在途拉取。与集群服务表共用 clusterHandleRegistry：
// 按库保留全部实例（原「后注册覆盖」在测试或同库重建服务时只排干最后一个
// 实例，其余在途 apply 不受 drain 保护），显式注销与死句柄兜底回收同源。
var syncDrainerRegistry = clusterHandleRegistry[*SyncService]{}

func registerSyncDrainer(service *SyncService) {
	if service == nil {
		return
	}
	syncDrainerRegistry.register(service.db, service)
}

// unregisterSyncDrainer 移除单个实例：测试 teardown 与显式释放
// 路径调用，避免全局表强引用已 Close 的 *sql.DB。
func unregisterSyncDrainer(service *SyncService) {
	if service == nil || service.db == nil {
		return
	}
	syncDrainerRegistry.unregister(service.db, service)
	// NewSyncService 内建并登记一个 ClusterService（service.cluster）：
	// 只注销排干登记会让该内建实例连同其快照缓存继续驻留全局表——
	// 同步服务 teardown 时一并注销（unregisterClusterService 幂等，
	// 外部独立登记的 ClusterService 不受影响）。
	if service.cluster != nil {
		unregisterClusterService(service.cluster)
	}
}

// syncDrainersFor 返回该库登记的全部同步服务实例：Promote/BecomeSlave 必须
// 逐个排干（DrainPulls 幂等且可重入），不能只处理最后注册的一个。
func syncDrainersFor(database *sql.DB) []*SyncService {
	// 死句柄只在确定性关闭时剔除：1s 探活超时（长写事务/GC 停顿）保留登记项——
	// 否则本函数返回空，在途 Pull 不再排干（升主提交后旧从快照继续写库）。
	return syncDrainerRegistry.list(database)
}

// brandingDirectory 返回品牌配置文件所在数据目录（cfg 可能为 nil——构造契约
// 允许 NewSyncService(db, nil, nil)，此时按空目录跳过文件态操作）。
func (s *SyncService) brandingDirectory() string {
	if s == nil || s.cfg == nil {
		return ""
	}
	return s.cfg.DataDir
}

func (s *SyncService) reopenPullAdmission() {
	s.pullAdmissionMu.Lock()
	s.pullsStopped = false
	s.pullAdmissionMu.Unlock()
}

// DrainPulls 停止拉取准入并把在途 Pull 等到落定（含已通过 admission 的
// apply 临界区）。Promote 在提交主节点态之前调用：engine.StopLoop 只取消
// daemon ctx、daemon 的 Stop 在另一 goroutine 异步执行，不显式排干则旧拉取
// 可能在升主提交后继续把从节点数据写回库。
// ctx 到期返回其错误（调用方中止提升，不做半程角色翻转）。
func (s *SyncService) DrainPulls(ctx context.Context) error {
	s.pullAdmissionMu.Lock()
	s.pullsStopped = true
	s.pullAdmissionMu.Unlock()
	done := make(chan struct{})
	go func() {
		s.pullWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *SyncService) RegisterWithMaster(ctx context.Context, masterURL string, req models.ClusterRegisterRequest) (models.ClusterRegistration, error) {
	payload, err := json.Marshal(req)
	if err != nil {
		return models.ClusterRegistration{}, fmt.Errorf("编码注册请求: %w", err)
	}
	callCtx, cancel := newClusterSmallRequestContext(ctx)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(callCtx, http.MethodPost, strings.TrimRight(masterURL, "/")+"/api/v1/cluster/register", bytes.NewReader(payload))
	if err != nil {
		return models.ClusterRegistration{}, fmt.Errorf("创建注册请求: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	resp, err := s.doSmall(httpReq)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return models.ClusterRegistration{}, errors.New("连接主节点超时，请检查主节点地址与网络")
		}
		return models.ClusterRegistration{}, fmt.Errorf("连接主节点失败: %w", err)
	}
	defer resp.Body.Close()
	// 未跟随的 3xx(跨主机/反代重定向)在读 body 前拦截——
	// 同主机 https 升级已由 DoWithSameHostTLSUpgradeRedirect 重放,残留 3xx 的空 body
	// 落进 JSON 解析只会报「unexpected end of JSON input」;给与 Pull 3xx
	// 分支同款的可行动指引。
	if isHTTPRedirect(resp.StatusCode) {
		return models.ClusterRegistration{}, fmt.Errorf("主节点返回 %d 重定向(%s)——主节点启用 HTTPS 后请将主节点地址改为 https:// 并重新注册", resp.StatusCode, resp.Header.Get("Location"))
	}
	var envelope struct {
		Message string                     `json:"message"`
		Data    models.ClusterRegistration `json:"data"`
	}
	// +1 探针——裸 LimitReader 静默截断
	// 使超限响应被误诊为解析失败;先显式判定超限再解码。
	regBody, rerr := io.ReadAll(io.LimitReader(resp.Body, maxRegistrationResponseBytes+1))
	if rerr != nil {
		return models.ClusterRegistration{}, fmt.Errorf("读取注册响应体: %w", rerr)
	}
	if int64(len(regBody)) > maxRegistrationResponseBytes {
		return models.ClusterRegistration{}, fmt.Errorf("注册响应体超过 %d 字节上限", maxRegistrationResponseBytes)
	}
	if resp.StatusCode >= http.StatusBadRequest {
		// 先判状态码再解析（与 Pull / 状态轮询同序）：主节点前置反代/网关的
		// 非 JSON 错误页（502/503 HTML）必须以真实状态码报错，不得落进 JSON
		// 解析报「解析主节点注册响应」带偏排障；JSON 信封（主节点业务拒绝）
		// 仍透传 message。
		if json.Unmarshal(regBody, &envelope) == nil && envelope.Message != "" {
			return models.ClusterRegistration{}, errors.New(envelope.Message)
		}
		return models.ClusterRegistration{}, fmt.Errorf("主节点注册请求失败(%d): %s", resp.StatusCode, strings.TrimSpace(clipForLog(string(regBody), 200)))
	}
	if err := json.Unmarshal(regBody, &envelope); err != nil {
		return models.ClusterRegistration{}, fmt.Errorf("解析主节点注册响应: %w", err)
	}
	// 200 但载荷畸形（缺注册编号/注册密钥）不得静默
	// 落库——残缺注册信息会让后续 confirm/同步链路以零值凭据空转，显式报错。
	registration := envelope.Data
	if registration.RegistrationID <= 0 || registration.RegistrationSecret == "" {
		return models.ClusterRegistration{}, fmt.Errorf("解析主节点注册响应: 注册编号或注册密钥缺失（registration_id=%d）", registration.RegistrationID)
	}
	return registration, nil
}

// clusterLargeTransferTimeout 是单次大体积拉取（快照/规则包）attempt 的总时限。
// http.Client 无总超时（见 initClusterClient），截止全部由每尝试 ctx 承担：
// 既覆盖连接、首字节，也覆盖读 body（decodeSnapshotEnvelope/fetchWafFiles 在
// 该 ctx 下完成解码）。10 分钟对应 256MB 约 3.4Mbps 的持续吞吐下限，仍能拦住
// 无限悬挂的半开连接——慢但不死的链路可以拉完。
// 变量而非常量：测试注入短预算验证「越界即 ctx 截止」，避免 30s 级实测等待。
var clusterLargeTransferTimeout = 10 * time.Minute

// newClusterTransferContext 是大体积拉取尝试 ctx 的单源构造点（Pull 快照与
// WAF 规则包共用），测试经 clusterLargeTransferTimeout 覆盖预算。
func newClusterTransferContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, clusterLargeTransferTimeout)
}

// clusterSmallRequestTimeout 是集群小请求（注册、节点上报、注册状态轮询、
// 注册确认）的单次端到端时限。这类请求体只有几百字节，10s 覆盖慢链路仍有余
// 量；没有截止时对端「接受连接但永不响应」（进程挂起/反代后端挂死/连接黑洞）
// 会让同步 daemon 停在首字节之前——不拉取、不上报、不写 last_sync_error、
// 零日志，恢复只能靠进程重启。变量而非常量：测试注入短预算验证截止生效。
var clusterSmallRequestTimeout = 10 * time.Second

// clusterSmallResponseHeaderTimeout 是小请求 transport 的首字节时限，与
// ctx 截止互补（ctx 覆盖整轮，本值兜住后续新增小请求漏套 ctx 的形态）。
// 只挂在小请求 transport 上：快照/规则包的大传输在服务端同步构建后才写
// 响应头，首字节时限会把慢主机构建的合法大响应误判为挂死。
// 变量而非常量：测试注入短预算验证「transport 自身即截止」，避免 15s 级实测
// 等待（与 clusterSmallRequestTimeout 同形态）。
var clusterSmallResponseHeaderTimeout = 15 * time.Second

// newClusterSmallRequestContext 是小请求 ctx 的单源构造点，测试经
// clusterSmallRequestTimeout 覆盖预算。
func newClusterSmallRequestContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, clusterSmallRequestTimeout)
}

// maxSnapshotResponseBytes caps the Pull snapshot response body: 合法快照内嵌
// 证书 PEM 与 WAF 引用，256MB 留足余量，同时约束恶意/异常膨胀主节点的内存
// 占用（同链路 waf-files 端点为 64MB，仅承载规则包）。超限即解析失败。
var maxSnapshotResponseBytes int64 = 256 << 20

// maxRegistrationResponseBytes 注册/注册状态轮询响应体上限：与快照
// 拉取同威胁模型（主节点是该链路唯一对端），这两类响应实际仅数百字节。
var maxRegistrationResponseBytes int64 = 1 << 20

// decodeSnapshotEnvelope 解码 Pull 快照响应，响应体经 maxSnapshotResponseBytes
// 限流。多读 1 字节显式探测超限：LimitReader 静默截断会让超限与
// 网络截断共用「unexpected EOF」，运维无法区分主节点异常膨胀与链路故障。
func decodeSnapshotEnvelope(body io.Reader) (models.ClusterSnapshot, error) {
	raw, err := io.ReadAll(io.LimitReader(body, maxSnapshotResponseBytes+1))
	if err != nil {
		return models.ClusterSnapshot{}, fmt.Errorf("读取快照响应体: %w", err)
	}
	if int64(len(raw)) > maxSnapshotResponseBytes {
		return models.ClusterSnapshot{}, fmt.Errorf("快照响应体超过 %d 字节上限", maxSnapshotResponseBytes)
	}
	var envelope struct {
		Data models.ClusterSnapshot `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return models.ClusterSnapshot{}, err
	}
	return envelope.Data, nil
}

// syncRoundSuccessLines 同步轮成功分支的任务日志行（2026-10-03 约定
// 零噪音）：304 无变化轮零日志（存活证据=/cluster/status 最近同步时间+
// UI 轮询）；应用轮记版本；上轮失败后恢复记一次（在前）。
func syncRoundSuccessLines(prevFailed bool, res SyncResult) []string {
	var lines []string
	if prevFailed {
		lines = append(lines, "同步恢复正常：本轮拉取与应用成功")
	}
	if res.Changed {
		lines = append(lines, fmt.Sprintf("同步轮完成：已应用版本 %d（增量回放）", res.AppliedVersion))
	}
	return lines
}

// syncFailureAuditDue 判定本轮同步失败是否应写操作
// 同一类别内同一失败内容（动作+明细）只放行一次，内容变化或同步恢复后
// 清空，再次失败重新放行——与 Report 的 lastReportFailureMsg 同口径。
// WAF/重载/完整性三类失败各自记键、互不抑制；多类别交替失败（安全数据
// 失败 + 重载失败同轮出现）每类仍只留一条。字段级状态见
// SyncService.lastSyncFailureKeys。失败日志与
// last_sync_error 仍按轮刷新（页面可见性与取证面不变）。
// 调用方在放行分支内以字面量写 RecordAuditLog（操作标签/事件对象词汇守卫
// 只认字面量，动态透传会触发 audit_vocabulary 门禁）。
// syncFailureAuditDue 报告同一 category 的失败审计是否需要再次记录：判据是
// 明细的键化身份（段键 + 每段槽位）而非渲染文本——同一故障的重复轮次键参数
// 相同即视为同一条，文案调整/翻译不影响节流。
func (s *SyncService) syncFailureAuditDue(action, category string, detail AuditDetail) bool {
	key := action + "\x00" + detail.Identity()
	s.syncAuditMu.Lock()
	if s.lastSyncFailureKeys == nil {
		s.lastSyncFailureKeys = map[string]string{}
	}
	due := s.lastSyncFailureKeys[category] != key
	if due {
		s.lastSyncFailureKeys[category] = key
	}
	s.syncAuditMu.Unlock()
	return due
}

// resetSyncFailureAuditThrottle 清空失败去重状态：同步恢复成功后下一次失败
// 必须重新记录（与 Report 成功分支清空 lastReportFailureMsg 同语义）。
func (s *SyncService) resetSyncFailureAuditThrottle() {
	s.syncAuditMu.Lock()
	s.lastSyncFailureKeys = nil
	s.syncAuditMu.Unlock()
}

func (s *SyncService) Pull(ctx context.Context) (result SyncResult, err error) {
	if err := s.beginPull(); err != nil {
		err = newSyncFailure(models.SyncErrorCodeValidationFailed, err)
		if s.db != nil {
			s.recordSyncError(ctx, err, nil)
		}
		return SyncResult{}, err
	}
	defer s.pullWG.Done()

	s.pullMu.Lock()
	defer s.pullMu.Unlock()
	// 从端 pin 清理重试驱动（与主端 Snapshot/巡检对称）：降级节点 BecomeSlave
	// 尾部 pin 清理失败登记 pendingPins 后，从端身份期间主端两驱动都不运行——
	// 借从端每周期 Pull 重试，旧主 pin 残留不再等到再升主/forget-pins/重启。
	// 必须遍历本库登记的全部实例（与巡检 clusterServicesFor 同形态）：生产
	// 装配下 NewSyncService 自建内层 ClusterService，而 pendingPins 登记在
	// BecomeSlave 接收者（外层）——只打 s.cluster 恒触达内层空表，外层残留
	// 永不清理。
	for _, service := range clusterServicesFor(s.db) {
		service.retryPendingPinCleanup()
	}
	// wafRepullAttempted 标记本周期是否执行了 WAF 文件兜底全量重拉：重拉轮
	// 的 applySnapshot 会清空 last_sync_error（记录同步状态），安全数据若
	// 仍未收敛需在周期末重新上表面持续失败消息。
	wafRepullAttempted := false
	defer func() {
		if s.db != nil {
			if s.beforeRecordSyncStatus != nil {
				s.beforeRecordSyncStatus()
			}
			// 本周期 apply 成功但后置副作用失败（Caddy 重载/品牌落盘）时
			// applySnapshot 已写入对应补偿标记；成功路径直接清空会让 304 分支的
			// 标记检测同周期失效。真实拉取错误仍覆盖写入。
			if err == nil && s.syncPostCommitFailureMarkerPresent(ctx) {
				return
			}
			// WAF 兜底重拉轮：applySnapshot 已清空 last_sync_error，但安全
			// 数据仍未收敛（计数 ≥ 阈值）——重新上表面「安全数据持续同步
			// 失败」消息，保证节点页面可见；降频期轮次由 recordSyncError
			// 的空消息守卫保持不清空。
			if err == nil && wafRepullAttempted && s.wafRepullPersistentlyFailed() {
				s.persistWafRepullFailure(ctx)
				return
			}
			if err == nil && s.crawlerSnapshotPersistentlyFailed() {
				s.persistCrawlerSnapshotFailure(ctx)
				return
			}
			s.recordSyncError(ctx, err, nil)
		}
	}()

	var masterURL, token, fingerprint string
	var isMaster bool
	var appliedVersion int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(is_master,1), COALESCE(master_url,''), COALESCE(cluster_token,''), COALESCE(applied_version,0), COALESCE(sync_fingerprint,'') FROM global_config WHERE id=1`).Scan(&isMaster, &masterURL, &token, &appliedVersion, &fingerprint); err != nil {
		return SyncResult{}, newSyncFailure(models.SyncErrorCodeTransportError, fmt.Errorf("读取同步状态: %w", err))
	}
	if isMaster {
		return SyncResult{}, errSyncMasterNoPull
	}
	if masterURL == "" || token == "" {
		return SyncResult{}, errors.New("从节点尚未完成集群审批")
	}
	// 首轮按增量版本拉取；收到 304 且本地数据与同步记录不一致时，以
	// since_version=0 重拉一次全量快照，让应用路径强制重放漂移的节。
	sinceVersion, sinceFingerprint := appliedVersion, fingerprint
	var resp *http.Response
	// 每次尝试一个总时限：http.Client 无总超时（大体积传输由尝试 ctx 兜底），
	// 尝试 ctx 必须活到 body 解码结束（decodeSnapshotEnvelope 在循环外执行），
	// 因此取消函数在下一轮/函数返回时才调用。
	cancelAttempt := func() {}
	defer func() { cancelAttempt() }()
	for attempt := 0; ; attempt++ {
		cancelAttempt()
		attemptCtx, cancel := newClusterTransferContext(ctx)
		cancelAttempt = cancel
		endpoint := strings.TrimRight(masterURL, "/") + "/api/v1/cluster/sync/snapshot?since_version=" + strconv.Itoa(sinceVersion) + "&fingerprint=" + url.QueryEscape(sinceFingerprint)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			return SyncResult{}, newSyncFailure(models.SyncErrorCodeValidationFailed, fmt.Errorf("创建快照请求: %w", err))
		}
		req.Header.Set("X-Cluster-Token", token)
		resp, err = s.do(req)
		if err != nil {
			code := models.SyncErrorCodeTransportError
			if errors.Is(err, errClusterPinMismatch) {
				code = models.SyncErrorCodePinMismatch
			}
			return SyncResult{}, newSyncFailure(code, fmt.Errorf("拉取主节点快照: %w", err))
		}
		if resp.StatusCode == http.StatusNotModified && attempt == 0 {
			// 上一轮应用已提交但 Caddy 重载失败：运行配置与库数据不一致，
			// 需要全量重拉以补偿重试（不能靠 304 跳过期瞒）。
			var lastSyncErr string
			if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&lastSyncErr); err != nil {
				// 读失败=标记存在性未知：本轮无法判定是否需要补偿重拉，但下一
				// 周期/重启会重试；留痕避免补偿通道静默失明。
				Logf("warn", "读取 last_sync_error 失败（304 补偿重拉判定已跳过）: %v", err)
			} else {
				if msg, _ := decodeSyncError(lastSyncErr); syncPostCommitMarkerPrefix(msg) != "" {
					// 补偿重拉节流（与 WAF 兜底重拉同款）——
					// 持续失败 5 轮后降频为每 10 轮一次，避免后置副作用持续
					// 故障时每周期全量重拉打主从负载；last_sync_error 中的
					// marker 保持可见（节点页面），恢复后首轮重拉成功即自愈。
					// 品牌落盘失败、重载失败与提交结果不确定共用本补偿通道与退避计数器。
					failures := s.reloadRepullFailures.Add(1)
					if failures == wafRepullMaxFailures {
						Logf("error", "同步应用后后置操作持续失败（已连续 %d 轮，重载/品牌落盘/提交不确定），补偿全量重拉降频为每 %d 轮一次", wafRepullMaxFailures, wafRepullEvery)
					}
					if !backoffDue(failures) {
						// 降频期：本轮跳过补偿重拉，走 304 返回（marker 保持可见）。
					} else {
						Logf("warn", "检测到上次同步应用后后置操作失败（%s），全量重拉补偿重试", lastSyncErr)
						RecordAuditLog("system", "同步自愈", "集群同步", FormatAuditDetail(AuditTextPart("audit.postApplyOpFailed"), AuditTextPart("audit.configUnchangedPostStepsIncomplete")), "")
						resp.Body.Close()
						sinceVersion, sinceFingerprint = 0, ""
						continue
					}
				}
			}
			if drifted := s.driftedSections(ctx); drifted != "" {
				Logf("warn", "本地数据与同步记录不一致（%s），以全量快照重新同步", drifted)
				RecordAuditLog("system", "同步自愈", "集群同步", FormatAuditDetail(AuditTextPart("audit.localDataRecordMismatch", drifted), AuditTextPart("audit.configUnchangedLocalDataMissing")), "")
				// 漂移通知只在「无漂移→有漂移」转换轮发一次（持续漂移轮由上方
				// WARN/审计逐轮留痕，通知不逐轮重复）；收敛轮复位状态机。
				if logStateTransition("notify:cluster-sync-drift", true) == "warn" {
					notify.Publish(notify.Event{Type: notify.EvtClusterSyncDrift,
						Fields: map[string]string{"1": notify.LocalNodeName()}})
				}
				resp.Body.Close()
				sinceVersion, sinceFingerprint = 0, ""
				continue
			}
			logStateTransition("notify:cluster-sync-drift", false)
			// 品牌文件态自愈。304 稳态下 applySnapshot 不运行，品牌
			// 文件没有物化通道——文件被删除/损坏会永久停留默认品牌（进程重启时
			// EnsureBrandingFile 也只会写全空模板）。按 global_config.branding_json
			// 镜像重写文件，零 Caddy 重载；失败用状态转换日志限噪。
			if healed, herr := ReconcileBrandingFileDB(s.db, s.brandingDirectory()); herr != nil {
				if logStateTransition("cluster-branding-reconcile", true) != "" {
					Logf("warn", "同步周期品牌文件自愈失败（下轮重试）: %v", herr)
				}
			} else {
				if logStateTransition("cluster-branding-reconcile", false) != "" {
					Logf("info", "同步周期品牌文件自愈恢复")
				}
				if healed {
					Logf("warn", "本地品牌配置文件缺失或与主节点镜像不一致，已按同步镜像重建")
					RecordAuditLog("system", "同步自愈", "集群同步", FormatAuditDetail(AuditTextPart("audit.brandingConfigMissing"), AuditTextPart("audit.brandingRebuiltFromMaster")), "")
				}
			}
			// WAF 文件兜底：apply 期 fetchWafFiles/ApplyWafFileBundle
			// 失败仅记日志不向上传播（cluster_apply.go），记录哈希已提交而本地
			// 文件未收敛；三节 drift 检测不含 waf_files（文件态节），必须在此
			// 显式比对，否则从节点安全数据随主节点配置静默永久分叉。兜底重拉
			// 带连续失败计数：持续失败时上表面到 last_sync_error 并把
			// 重拉降频，避免每 60s 无限循环打主从负载。
			if s.trackWafRepullConvergence(ctx) {
				failures := s.wafRepullFailures.Add(1)
				if failures == wafRepullMaxFailures {
					Logf("error", "安全数据持续同步失败（已连续 %d 轮未收敛；若主节点本就无该组件数据则属预期形态，从节点残留文件不会被同步删除，属预期形态），兜底全量重拉降频为每 %d 轮一次", wafRepullMaxFailures, wafRepullEvery)
				}
				if s.wafRepullDue() {
					wafRepullAttempted = true
					Logf("warn", "本地 CRS/IP2Region 文件与同步记录不一致（上次同步安全数据失败），以全量快照重新拉取")
					RecordAuditLog("system", "同步自愈", "集群同步", FormatAuditDetail(AuditTextPart("audit.localSecurityFileMismatch"), AuditTextPart("audit.configUnchangedSecurityFilesUnconverged")), "")
					resp.Body.Close()
					sinceVersion, sinceFingerprint = 0, ""
					continue
				}
				// 持续失败降频期：本轮跳过兜底重拉（last_sync_error 已保持
				// 「安全数据持续同步失败」可见，每 wafRepullEvery 轮再尝试）。
			}
			s.reconcileCrawlerSnapshotAfterFailure(ctx)
		}
		break
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		// 304=主节点确认本地版本与指纹一致：同步链路健康，清空失败去重状态
		// （恢复后再次失败必须重新记录）。同时按响应头跟随主节点云服务有效开关。
		s.resetSyncFailureAuditThrottle()
		convergeSlaveCloudServicesFromHeader(resp.Header.Get("X-LB-Cloud-Opt-In"))
		return SyncResult{AppliedVersion: appliedVersion}, nil
	}
	// 未跟随的重定向(跨主机):给可行动错误,而非让空 body 落进 JSON 解析报
	//「unexpected end of JSON input」(2026-09-18 实测)
	if isHTTPRedirect(resp.StatusCode) {
		// 自愈类错误：运维改回主节点地址即恢复，必须保留后置副作用标记
		// （304 补偿重拉的唯一触发器）。
		return SyncResult{}, newSyncFailure(models.SyncErrorCodeTransportError,
			fmt.Errorf("主节点返回 %d 重定向(%s)——主节点启用 HTTPS 后请将主节点地址改为 https:// 并重新注册", resp.StatusCode, resp.Header.Get("Location")))
	}
	if resp.StatusCode >= http.StatusBadRequest {
		// body 截断至 200B 并回退到合法 UTF-8 边界：错误消息经 last_sync_error
		// 落库（512B 有界设计）并随 Report 上报主节点，超长 body 会击穿有界
		// 并随 60s 周期持续膨胀主节点库。复用 pollRegistration 的
		// 既有截断模式（本文件 :1111-1113）。
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		body = truncateValidUTF8Tail(body)
		// 401/403 表示主节点已拒绝本节点凭据（节点被删除或注册被拒），
		// 重试不可能自愈：返回终止类错误，由 run 循环 halt 等待人工介入。
		// 例外：目标节点已降级为从节点时 requireMaster 同返 403，但令牌仍有效；
		// 这不是撤销，必须保持可重试，待对方重新升主后自动恢复。
		if resp.StatusCode == http.StatusForbidden && (resp.Header.Get("X-LB-Error-Code") == models.MasterRequiredErrorCode || strings.Contains(string(body), ErrNotMasterNode.Error())) {
			// 自愈类错误：对方重新升主即恢复，保留后置副作用标记（304 补偿触发器）。
			return SyncResult{}, newSyncFailure(models.SyncErrorCodeTransportError,
				fmt.Errorf("目标主节点已降级为从节点(%d): %s", resp.StatusCode, strings.TrimSpace(string(body))))
		}
		if resp.StatusCode == http.StatusUnauthorized {
			// 只有能证明是本服务鉴权拒绝的 401 才判终止：服务端在 401 上带
			// X-LB-Error-Code=cluster_token_invalid（旧主节点无该头时按既有
			// 「集群凭证无效」文案兜底识别）。无码 401 只可能来自主节点前置
			// 代理/身份网关的鉴权——它不代表令牌撤销，终止会让从节点永久停
			// 同步且文案误导（与裸 403 同口径：可重试）。
			revoked := resp.Header.Get("X-LB-Error-Code") == ClusterTokenInvalidErrorCode ||
				strings.Contains(string(body), "集群凭证无效")
			if revoked {
				return SyncResult{}, newSyncFailure(models.SyncErrorCodeValidationFailed,
					fmt.Errorf("主节点拒绝本节点访问(%d): %w", resp.StatusCode, errSyncTokenRevoked))
			}
			return SyncResult{}, newSyncFailure(models.SyncErrorCodeTransportError,
				fmt.Errorf("主节点或其前置代理返回 401（非令牌撤销，稍后自动重试）: %s", strings.TrimSpace(string(body))))
		}
		if resp.StatusCode == http.StatusForbidden {
			// 裸 403 不停留在本服务内：requireMaster 的 403 恒带
			// X-LB-Error-Code=master_required（已在上分支按「目标降级」自愈）。
			// 因此无码 403 只可能来自前置代理/网关维护页——它不代表令牌撤销，
			// 终止会让从节点停摆到人工介入，故保持可重试并给出区分文案。
			return SyncResult{}, newSyncFailure(models.SyncErrorCodeTransportError,
				fmt.Errorf("主节点或其前置代理拒绝快照请求(%d，非令牌撤销，稍后自动重试): %s", resp.StatusCode, strings.TrimSpace(string(body))))
		}
		return SyncResult{}, newSyncFailure(models.SyncErrorCodeTransportError, fmt.Errorf("主节点快照请求失败(%d): %s", resp.StatusCode, strings.TrimSpace(string(body))))
	}
	snapshot, err := decodeSnapshotEnvelope(resp.Body)
	if err != nil {
		// 反代错误页/响应截断/网关维护页：下一周期自然恢复，保留后置副作用
		// 标记（304 补偿重拉的唯一触发器）。
		return SyncResult{}, newSyncFailure(models.SyncErrorCodeTransportError, fmt.Errorf("解析集群快照: %w", err))
	}
	var currentMasterURL, currentToken string
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(is_master,1), COALESCE(master_url,''), COALESCE(cluster_token,''), COALESCE(applied_version,0) FROM global_config WHERE id=1`).Scan(&isMaster, &currentMasterURL, &currentToken, &appliedVersion); err != nil {
		return SyncResult{}, newSyncFailure(models.SyncErrorCodeTransportError, fmt.Errorf("重读同步状态: %w", err))
	}
	if isMaster || currentMasterURL != masterURL || currentToken != token {
		return SyncResult{}, newSyncFailure(models.SyncErrorCodeValidationFailed, errSyncApplyRoleChanged)
	}
	// 记录复核通过的守卫三元组，applySnapshot 在事务内二次复核。
	s.applyGuard = syncApplyGuard{MasterURL: currentMasterURL, Token: currentToken}
	verifiedSnapshot, err := verifiedSnapshotIntegrity(snapshot, token, appliedVersion)
	if err != nil {
		// 同一失败内容不按重试轮重复写操作审计。
		detail := FormatAuditDetail(AuditTextPart("audit.version", snapshot.Version), AuditRawPart(err.Error()))
		if s.syncFailureAuditDue("同步失败", "集群同步", detail) {
			RecordAuditLog("system", "同步失败", "集群同步", detail, "")
		}
		// last_sync_error 落库由下方 Pull defer 统一覆盖（err != nil 时执行，
		// 主节点节点列表经 Report 通道可见真实失败原因）：此处不再显式写，
		// 避免同一错误单周期重复 UPDATE。
		return SyncResult{}, err
	}
	snapshot = verifiedSnapshot
	if s.beforeApplySnapshot != nil {
		s.beforeApplySnapshot()
	}
	var pulledStopped bool
	var applyErr error
	pulledStopped, applyErr = s.pullAndApplyLocked(ctx, snapshot)
	if pulledStopped {
		// 复用 errSyncPullStopped 哨兵包装：errors.Is(pullErr, errSyncPullStopped)
		// 依赖哨兵识别停机而非普通 validation 失败；此前以
		// ValidationFailed 落库会覆盖 apply_ok_reload_failed 标记（标记必须跨停机
		// 存活才能触发 304 补偿重拉）。
		return SyncResult{}, newSyncFailure(models.SyncErrorCodeValidationFailed, errSyncPullStopped)
	}
	if applyErr != nil {
		// 同内容失败（含补偿重拉轮）只留一条操作审计。
		detail := FormatAuditDetail(AuditTextPart("audit.version", snapshot.Version), AuditRawPart(applyErr.Error()))
		if s.syncFailureAuditDue("同步失败", "集群同步", detail) {
			RecordAuditLog("system", "同步失败", "集群同步", detail, "")
		}
		return SyncResult{}, newSyncFailure(models.SyncErrorCodeApplyFailed, applyErr)
	}
	// 本轮应用成功=同步恢复：清空失败去重状态，下一次失败重新记录
	// （与 Report 成功分支同语义）。
	s.resetSyncFailureAuditThrottle()
	// 每次成功应用后核对 WAF 文件态：已收敛则清零连续失败计数，恢复正常的
	// 兜底重拉频率与 last_sync_error 语义。
	s.trackWafRepullConvergence(ctx)
	s.trackReloadRepullConvergence(ctx)
	return SyncResult{AppliedVersion: snapshot.Version, Changed: true}, nil
}

// pullAndApplyLocked 在 pullApplyMu 临界区内做停机复核与快照应用：
// defer 释放是硬要求——本路径可从 gin 路由（手动同步端点）进入，panic 被
// gin.Recovery 恢复为 500 时裸 Unlock 永不执行，实例级锁永久泄漏，之后所有
// 同步/提升排干全部阻塞。返回 stopped 表示停机哨兵（调用方按原语义包装）。
func (s *SyncService) pullAndApplyLocked(ctx context.Context, snapshot models.ClusterSnapshot) (stopped bool, applyErr error) {
	s.pullApplyMu.Lock()
	defer s.pullApplyMu.Unlock()
	s.pullAdmissionMu.Lock()
	pullsStopped := s.pullsStopped
	s.pullAdmissionMu.Unlock()
	if pullsStopped {
		return true, nil
	}
	// 测试缝：admission 已通过、进入 apply 之前的阻塞点（Promote 排干
	// 语义用例——此处无事务在手，Promote 若不排干会先返回）。
	if s.beforeApplyWrite != nil {
		s.beforeApplyWrite()
	}
	return false, s.applySnapshot(ctx, snapshot)
}

// driftedSections 用本地数据重建节哈希，与已应用记录比对；不一致说明
// 本地数据在同步之外丢失或被改动，返回漂移节名（空串表示无漂移）。
// 仅覆盖 rules/users/security 三个纯全量替换节（见 driftGuardSections）。
// 重建必须绕过快照缓存：从节点本地写入不递增 cluster_version，命中缓存会把
// 稳态漂移永久掩盖。但漂移比对只消费三节哈希，故改用轻量 driftGuardSectionHashes
// （只重建三节 payload，不含 WAF 文件哈希与证书解析），而非全量快照重建。
// 开关关闭的节跳过比对（镜像 computeSectionSkips
// 语义），避免「曾同步→开关关闭→本地改动」时每轮都触发全量重拉、apply 又跳过
// 该节导致的死循环。
func (s *SyncService) driftedSections(ctx context.Context) string {
	if s.cluster == nil || s.db == nil {
		return ""
	}
	local, err := s.cluster.driftGuardSectionHashes(ctx)
	if err != nil {
		Logf("warn", "本地漂移守卫哈希重建失败，跳过漂移检测: %v", err)
		return ""
	}
	applied := readAppliedSectionHashes(ctx, s.db)
	switches, err := readSyncSwitches(ctx, s.db)
	if err != nil {
		// 读失败回退全开是保守形态（宁可多比对不漏漂移），但不得静默——
		// 与 wafFilesDrifted 的开关读失败 warn 同族，持续故障有信号可查。
		Logf("warn", "读取同步开关失败，漂移检测按全开处理: %v", err)
		switches = SyncSwitches{Users: true, Rules: true, Security: true}
	}
	var drifted []string
	for _, key := range driftGuardSections {
		if !switches.sectionEnabled(key) {
			continue
		}
		if localHash := local[key]; localHash != "" && applied[key] != "" && localHash != applied[key] {
			drifted = append(drifted, key)
		}
	}
	return strings.Join(drifted, "、")
}

// wafRepullMaxFailures 定义 WAF 文件兜底重拉「连续未收敛」的阈值：达到后
// 上表面「安全数据持续同步失败」到 last_sync_error（节点页面可见），并把
// 兜底重拉降频为每 wafRepullEvery 轮一次，避免持续打主从负载。
const wafRepullMaxFailures = 5

// wafRepullEvery 是持续失败期兜底重拉的降频周期（以同步轮为单位）。
const wafRepullEvery = 10

// backoffDue判定连续失败计数下本轮是否应执行重拉
// 未达 wafRepullMaxFailures 时恒执行；达到后降频为每 wafRepullEvery 轮一次。
// WAF 兜底重拉（wafRepullDue）与 304 补偿重拉两处降频共用本单源判定。
func backoffDue(failures int32) bool {
	return failures <= wafRepullMaxFailures || failures%wafRepullEvery == 0
}

// wafRepullDue 判定本轮 304 是否执行 WAF 文件兜底全量重拉：降频口径见
// backoffDue。
func (s *SyncService) wafRepullDue() bool {
	return backoffDue(s.wafRepullFailures.Load())
}

// wafRepullPersistentlyFailed 报告 WAF 兜底重拉是否已连续失败达到阈值。
func (s *SyncService) wafRepullPersistentlyFailed() bool {
	return s.wafRepullFailures.Load() >= wafRepullMaxFailures
}

const crawlerSnapshotFailureMessagePrefix = "爬虫运行快照重建失败"

func (s *SyncService) crawlerSnapshotPersistentlyFailed() bool {
	return s.crawlerSnapshotFailures.Load() >= wafRepullMaxFailures
}

// reconcileCrawlerSnapshotAfterFailure 在安全节已应用但运行快照写失败后，
// 让稳定 304 也推进补偿；计数兼作退避时钟，安全开关关闭时不写文件。
func (s *SyncService) reconcileCrawlerSnapshotAfterFailure(ctx context.Context) {
	failures := s.crawlerSnapshotFailures.Load()
	if failures == 0 {
		return
	}
	switches, err := readSyncSwitches(ctx, s.db)
	if err != nil {
		Logf("warn", "读取同步开关失败，爬虫运行快照补偿本轮跳过: %v", err)
		return
	}
	if !switches.Security {
		return
	}
	next := failures + 1
	if !backoffDue(next) {
		s.crawlerSnapshotFailures.Store(next)
		return
	}
	s.rebuildCrawlerSnapshotForSyncWithState(ctx)
}

func (s *SyncService) rebuildCrawlerSnapshotForSyncWithState(ctx context.Context) {
	if err := rebuildCrawlerSnapshotForSync(); err != nil {
		s.crawlerSnapshotFailures.Add(1)
		Logf("warn", "集群同步：爬虫运行快照重建失败（DB 已应用，插件按旧快照运行至下次收敛）: %v", err)
		if s.crawlerSnapshotPersistentlyFailed() {
			s.persistCrawlerSnapshotFailure(ctx)
		}
		return
	}
	s.crawlerSnapshotFailures.Store(0)
	s.clearSyncFailureMessage(ctx, crawlerSnapshotFailureMessagePrefix)
}

func (s *SyncService) persistCrawlerSnapshotFailure(ctx context.Context) {
	message := fmt.Sprintf("%s（已连续 %d 轮未收敛）", crawlerSnapshotFailureMessagePrefix, s.crawlerSnapshotFailures.Load())
	s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeTransportError)
}

// wafRepullFailureMessagePrefix 是「安全数据持续同步失败」上表面文案的前缀：
// 计数清零时必须同时剥离该文案，否则运营方手工修复文件后错误永驻。
const wafRepullFailureMessagePrefix = "安全数据持续同步失败"

// trackWafRepullConvergence 核对 WAF 文件态是否已收敛（本地文件 == 已应用
// 文件态记账），返回 drifted。未漂移时清零连续失败计数并清空 last_sync_error
// 中的 WAF 专项文案——304 分支（运营方手工修复文件后主节点无变更）与 apply
// 成功路径共用本单源。仅 Pull 的
// pullMu 临界区内调用。
func (s *SyncService) trackWafRepullConvergence(ctx context.Context) bool {
	if s.wafFilesDrifted(ctx) {
		return true
	}
	s.wafRepullFailures.Store(0)
	s.clearSyncFailureMessage(ctx, wafRepullFailureMessagePrefix)
	return false
}

// clearSyncFailureMessage 从 last_sync_error 中剥离指定自愈文案：
// · 仅有该文案 → 整体清空；
// · 与 apply_ok_reload_failed 标记组合时只保留标记段，补偿重拉语义不变。
func (s *SyncService) clearSyncFailureMessage(ctx context.Context, prefix string) {
	var stored string
	if err := s.db.QueryRowContext(context.WithoutCancel(ctx), "SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		// 读失败=无法判定文案形态：本轮跳过清理（方向安全），留痕避免自愈
		// 文案永久残留却无信号。
		Logf("warn", "读取 last_sync_error 失败（同步专项文案清理已跳过）: %v", err)
		return
	}
	if stored == "" {
		return
	}
	msg, _ := decodeSyncError(stored)
	if !strings.Contains(msg, prefix) {
		return
	}
	if idx := strings.Index(msg, " | "); idx >= 0 {
		head := msg[:idx]
		if syncPostCommitMarkerPrefix(head) != "" {
			s.persistSyncError(ctx, head, models.SyncErrorCodeApplyFailed)
			return
		}
	}
	s.persistSyncError(ctx, "", "")
}

// trackReloadRepullConvergence：快照成功应用且全部后置补偿标记消失时，
// 清零补偿重拉计数。
func (s *SyncService) trackReloadRepullConvergence(ctx context.Context) {
	var lastSyncErr string
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&lastSyncErr); err != nil {
		// 读失败=收敛判定未知：计数器不复位（方向安全），但必须留痕，否则
		// 「持续失败降频」的复位通道静默失明。
		Logf("warn", "读取 last_sync_error 失败（补偿重拉计数复位已跳过）: %v", err)
		return
	}
	if msg, _ := decodeSyncError(lastSyncErr); syncPostCommitMarkerPrefix(msg) == "" {
		s.reloadRepullFailures.Store(0)
	}
}

// persistWafRepullFailure 把「安全数据持续同步失败（已连续 N 轮未收敛）」上表面到
// last_sync_error（节点页面可见）。计数器兼作退避时钟，N 的语义是「自首次检测到
// 漂移起的同步轮数」而非真实重拉次数。经 combineOrReplaceSyncError 复用
// apply_ok_reload_failed 标记保护语义：TransportError 属可恢复类，标记存在
// 时组合保留，不破坏 304 补偿通道。
func (s *SyncService) persistWafRepullFailure(ctx context.Context) {
	message := fmt.Sprintf("安全数据持续同步失败（已连续 %d 轮未收敛）", s.wafRepullFailures.Load())
	s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeTransportError)
}

// wafFilesNullRefHash 是 waf_files 节哈希的「空引用」基准：主节点侧无任何
// WAF 文件时快照 ref 为 nil，节哈希即 sha256(json(nil))==sha256("null")。
// 该值无文件态可比对，且全量重拉也无法收敛本地残留文件，必须跳过兜底检测
// 以免永久重拉循环。
var wafFilesNullRefHash = func() string {
	sum := sha256.Sum256([]byte("null"))
	return hex.EncodeToString(sum[:])
}()

// wafFilesSectionHash 以 ComputeSnapshotSectionHashes 的同一口径（sha256 of
// sectionPayloadFor("waf_files") JSON）计算本地 ref 的节哈希。本地文件与
// 已应用 ref 一致时两哈希必然相等，文件分叉时必然不等——比对口径与主节点
// 记录完全对齐。
func wafFilesSectionHash(ref *models.ClusterWafFilesRef) (string, error) {
	data, err := json.Marshal(sectionPayloadFor("waf_files", &models.ClusterSnapshot{WafFiles: ref}))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// wafFilesDrifted 报告本地 CRS/IP2Region 文件态是否与已应用的文件态记账
// 分叉(三分类合并·方案A:global_config.applied_waf_ref_hash,哈希域=纯
// ref 含版本标签)。开关关闭的节跳过比对(镜像 driftedSections 语义,防
// 「曾同步→开关关闭→本地改动」死循环)——文件态随安全防护开关:security
// 关闭时文件与版本行均不受同步管辖,UI 版本显示与磁盘文件一致性由开关
// 打开后的差分重放收敛。
func (s *SyncService) wafFilesDrifted(ctx context.Context) bool {
	if s.db == nil {
		return false
	}
	switches, err := readSyncSwitches(ctx, s.db)
	if err != nil {
		// 与 driftedSections 的「重建失败，跳过漂移检测」同族：静默返回 false
		// 会把 WAF 文件态检测无声关闭，本地文件与主端永久分叉而无任何信号。
		Logf("warn", "读取同步开关失败，跳过 WAF 文件漂移检测: %v", err)
		return false
	}
	if !switches.Security {
		return false
	}
	appliedHash := readAppliedWafRefHash(ctx, s.db)
	if appliedHash == "" || appliedHash == wafFilesNullRefHash {
		// 主节点无任何 WAF 文件(记账=nullRef 基准):无文件态可比对,
		// 全量重拉也无法收敛本地残留,必须豁免(否则 404 重拉死循环)。
		return false
	}
	localRef := BuildWafFileRef()
	if localRef == nil {
		// 主节点有文件而本地一个都没有：必然分叉，全量重拉触发重新拉取。
		return true
	}
	localHash, err := wafFilesSectionHash(localRef)
	if err != nil {
		return false
	}
	return localHash != appliedHash
}

// readAppliedWafRefHash 读取文件态记账哈希(方案A 列,替代旧 waf_files
// 记账行);空串=从未记录。读失败必须留痕：静默按「从未记录」处理会让检测
// 无声跳过（同 driftedSections 的读失败 warn 家族）。
func readAppliedWafRefHash(ctx context.Context, dbh *sql.DB) string {
	if dbh == nil {
		return ""
	}
	var hash sql.NullString
	if err := dbh.QueryRowContext(ctx, `SELECT applied_waf_ref_hash FROM global_config WHERE id=1`).Scan(&hash); err != nil || !hash.Valid {
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			Logf("warn", "读取文件态记账哈希失败，WAF 文件漂移检测按未记录处理: %v", err)
		}
		return ""
	}
	return strings.TrimSpace(hash.String)
}

func (s *SyncService) beginPull() error {
	if s.beforeBeginPull != nil {
		s.beforeBeginPull()
	}
	s.pullAdmissionMu.Lock()
	defer s.pullAdmissionMu.Unlock()
	if s.pullsStopped {
		return errSyncPullStopped
	}
	s.pullWG.Add(1)
	return nil
}

// recordSyncError surfaces pull/report failures in last_sync_error so the
// node page shows the real problem instead of a silently stuck state;
// a fully successful cycle clears it.
func newSyncFailure(code models.SyncErrorCode, err error) error {
	return &syncFailure{code: code, err: err}
}

func syncErrorCode(err error) models.SyncErrorCode {
	if err == nil {
		return ""
	}
	var schemaTooNew *SnapshotSchemaTooNewError
	if errors.As(err, &schemaTooNew) {
		return models.SyncErrorCodeSchemaTooNew
	}
	var schemaTooOld *SnapshotSchemaTooOldError
	if errors.As(err, &schemaTooOld) {
		return models.SyncErrorCodeSchemaTooOld
	}
	var failure *syncFailure
	if errors.As(err, &failure) {
		return failure.code
	}
	return models.SyncErrorCodeValidationFailed
}

type persistedSyncError struct {
	Code    models.SyncErrorCode `json:"code"`
	Message string               `json:"message"`
}

func encodeSyncError(message string, code models.SyncErrorCode) string {
	if message == "" {
		return ""
	}
	encoded, err := json.Marshal(persistedSyncError{Code: code, Message: message})
	if err != nil {
		return message
	}
	return string(encoded)
}

func decodeSyncError(stored string) (string, models.SyncErrorCode) {
	if stored == "" {
		return "", ""
	}
	var persisted persistedSyncError
	if json.Unmarshal([]byte(stored), &persisted) == nil && persisted.Message != "" {
		return persisted.Message, persisted.Code
	}
	return stored, ""
}

// syncReloadFailureMarkerPrefix 标记「快照已应用但 Caddy 重载失败」：
// applySnapshot 写入，Pull 的 304 分支识别后全量重拉补偿；Pull 成功路径
// 清空 last_sync_error 前必须保留该标记到下周期。
const syncReloadFailureMarkerPrefix = "apply_ok_reload_failed"

// syncBrandingFailureMarkerPrefix 标记「快照已提交但品牌配置文件未落盘」：
// 与 apply_ok_reload_failed 同族——304 分支识别后全量重拉，让 apply 在下一轮
// 重试品牌落盘；成功路径（事务内 last_sync_error=”）自动清除。
const syncBrandingFailureMarkerPrefix = "apply_ok_branding_failed"

// syncCommitUncertainMarkerPrefix 标记「快照 Commit 返回错误，真实提交结果
// 不确定」。证书与 DNS 文件保持本轮内容，304 分支必须全量重拉重放；
// 下一次成功应用由事务内 last_sync_error=” 清除标记。
const syncCommitUncertainMarkerPrefix = "snapshot_commit_uncertain"

// MarkStartupFallbackPending 在启动 last-good 回退成功后写入与 applySnapshot
// 同语义的 apply_ok_reload_failed 补偿标记（约定 2026-09-07）：Pull 的 304
// 分支识别该标记后全量重拉，使从节点在主节点无变更时也能收敛到 DB 最新渲染，
// 消除「同步正常 + 运行旧配置」的静默窗口。主节点写入无害（从不 Pull，标记
// 由下次成功 apply 的 recordCaddyApplyResult(nil) 清除语义覆盖，此处仅从节点
// 调用方使用）。db 为 nil 时静默跳过（启动极早期）。
func MarkStartupFallbackPending(ctx context.Context, database *sql.DB) error {
	if database == nil {
		return nil
	}
	markerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, err := database.ExecContext(markerCtx, "UPDATE global_config SET last_sync_error=? WHERE id=1 AND "+slaveRoleConditionSQL,
		encodeSyncError("apply_ok_reload_failed: 启动时数据库渲染被拒，已回退 last-known-good（运行配置与数据库分叉，已排队补偿重拉）", models.SyncErrorCodeApplyFailed))
	return err
}

// MarkStartupFallbackFailed 在「启动渲染被拒且 last-known-good 回退也失败」的
// 双失败路径写入与 applySnapshot 同语义的 apply_ok_reload_failed 补偿标记
// 此时运行配置与数据库处于未知分叉态，而 Pull 的
// 304 分支只认该标记——无标记则自愈失明（「同步正常+运行未知旧配置」静默存活
// 到下次真实变更或重启）；标记触发下轮全量重拉补偿。与 MarkStartupFallbackPending
// 同约束：仅从节点调用方使用；db 为 nil 时静默跳过（启动极早期）。
func MarkStartupFallbackFailed(ctx context.Context, database *sql.DB, cause error) error {
	if database == nil {
		return nil
	}
	markerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_, err := database.ExecContext(markerCtx, "UPDATE global_config SET last_sync_error=? WHERE id=1 AND "+slaveRoleConditionSQL,
		encodeSyncError(fmt.Sprintf("apply_ok_reload_failed: 启动时数据库渲染被拒且 last-known-good 回退失败（运行配置与数据库分叉，已排队补偿重拉）: %v", cause), models.SyncErrorCodeApplyFailed))
	return err
}

// syncFailureCountPrefix/syncFailureCountSuffix 界定组合消息中的「连续失败计数」
// 片段：组合时只保留标记段首个失败原因 + 递增计数，消息长度因此有界，不会随
// 连续失败把整条历史追加为前缀（O(n²) 累计写入，且经 Report 上抛膨胀主节点库）。
const (
	syncFailureCountPrefix = "同步失败（已连续 "
	syncFailureCountSuffix = " 次）"
)

// syncPostCommitMarkerPrefixes 是提交后副作用失败或提交结果不确定的可重试
// 标记族：全部要求 304 分支全量重拉补偿，且必须跨停机/跨周期存活到下一次成功。
var syncPostCommitMarkerPrefixes = []string{syncReloadFailureMarkerPrefix, syncBrandingFailureMarkerPrefix, syncCommitUncertainMarkerPrefix}

// syncPostCommitMarkerPrefix 返回消息命中的后置副作用标记前缀（无则空串）。
func syncPostCommitMarkerPrefix(message string) string {
	for _, prefix := range syncPostCommitMarkerPrefixes {
		if strings.HasPrefix(message, prefix) {
			return prefix
		}
	}
	return ""
}

// readSyncMarkerMessage 单次读取 last_sync_error 并返回解码后的消息；
// known=false 表示读取失败（标记存在性未知，不等于「不存在」）。
// 读侧用 WithoutCancel——Stop 的 cancel 在 apply 提交与 defer 检查之间到达时，
// 可取消 ctx 会读失败；与写侧（persistSyncError WithoutCancel）对齐后，
// 「刚写入即被误判不存在」的窗口也一并关闭。
// 读失败必须与「标记不存在」区分：把未知当不存在会让调用方执行清空/覆盖写，
// 静默销毁 304 补偿重拉的唯一触发器——此后主节点无新变更时恒 304，
// 「库=新版本、Caddy=旧运行配置」的分叉存活到下次真实变更或重启。
//
// 单次读取是刻意的：三个后置副作用标记同住 last_sync_error 同一行同一列，
// 此前每个判定点各发一条 SELECT（apply 侧 3 条 + Pull defer 3 条 + run 周期末
// 3 条 = 每同步周期 6–9 次独立点查），且「标记族」的判定语义散在多处，新增
// 第四个标记要逐处改。
func (s *SyncService) readSyncMarkerMessage(ctx context.Context) (string, bool) {
	var stored string
	if err := s.db.QueryRowContext(context.WithoutCancel(ctx), "SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
		Logf("warn", "读取 last_sync_error 标记失败：存在性未知，按存在处理: %v", err)
		return "", false
	}
	msg, _ := decodeSyncError(stored)
	return msg, true
}

// syncPostCommitFailureMarkerPresent 报告是否存在任一后置副作用失败标记
// （单次读取后本地判族，见 readSyncMarkerMessage）。
func (s *SyncService) syncPostCommitFailureMarkerPresent(ctx context.Context) bool {
	msg, known := s.readSyncMarkerMessage(ctx)
	return !known || syncPostCommitMarkerPrefix(msg) != ""
}

// persistSyncError 是从端同步状态的唯一写入口（写入错误与成功清空同口）。
// UPDATE 带从端角色谓词：升主后主节点不得再出现从端同步错误——在途 Report/
// Pull 的失败回调可能在 Promote 提交后落库（WithoutCancel 正是为跨 Stop 取消
// 存活而设），无谓词就会把「状态上报失败」写回刚被清空的行，而全仓没有第二处
// 清空点。命中 0 行=本节点已升主，属预期 no-op。
func (s *SyncService) persistSyncError(ctx context.Context, message string, code models.SyncErrorCode) {
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(persistCtx, "UPDATE global_config SET last_sync_error=? WHERE id=1 AND "+slaveRoleConditionSQL, encodeSyncError(message, code)); err != nil {
		Logf("error", "cluster sync error persistence failed: %v", err)
	}
}

// updateSlaveConfig 是从端专有 global_config 记账（注册/确认/同步错误）的唯一
// 写入口：统一附加从端角色谓词。Promote 会一次性清空这些列，而从端 daemon 的
// Stop 取消是异步的、驱动对已进入执行的语句是否响应 ctx 取消并无保证，因此在途
// 写可能在升主提交后落库；无谓词就会把旧集群令牌与明文注册密钥写回新主节点，
// 而全仓没有第二处清空点。返回 applied=false 表示本节点已升主，属预期 no-op。
// setClause 只允许包内常量（不做参数化拼接）。
func (s *SyncService) updateSlaveConfig(ctx context.Context, setClause string, args ...any) (bool, error) {
	result, err := s.db.ExecContext(ctx, "UPDATE global_config SET "+setClause+" WHERE id=1 AND "+slaveRoleConditionSQL, args...)
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows > 0, nil
}

func (s *SyncService) recordSyncError(ctx context.Context, pullErr, reportErr error) {
	msg := ""
	code := models.SyncErrorCode("")
	if pullErr != nil {
		// 停机竞态（Stop 期间 beginPull 被拒）不落库：进程即将退出，且写入
		// ValidationFailed 会覆盖重载失败标记——标记必须跨重启存活以触发首轮
		// 304 全量重拉补偿；错误本身已返回给调用方（含手动 Pull 的 API 响应）。
		if errors.Is(pullErr, errSyncPullStopped) {
			return
		}
		// 主节点手动调用 Pull 不落库：主节点无同步对象，错误只返回 API
		// 调用方；落库会让节点页面持续显示一个无自愈路径的假错误。
		if errors.Is(pullErr, errSyncMasterNoPull) {
			return
		}
		msg = "同步拉取失败: " + pullErr.Error()
		code = syncErrorCode(pullErr)
	} else if reportErr != nil {
		msg = "状态上报失败: " + reportErr.Error()
		code = models.SyncErrorCodeTransportError
	}
	if msg == "" {
		// 成功路径不得清掉后置副作用失败标记（Caddy 重载/品牌落盘）：它们必须在
		// 下一周期 304 分支触发全量重拉补偿（run 循环已在调用点跳过，此处兜底）。
		if s.syncPostCommitFailureMarkerPresent(ctx) {
			return
		}
		// 授权修订号回退冲突在途期间同样不清空：告警必须保持到「首个无冲突
		// 的应用周期」——清除由 applySnapshot 事务内 last_sync_error='' 承担
		// （无冲突应用时写入），304 稳态轮不得抹掉。
		if s.licenseRevisionConflict.Load() {
			return
		}
		// 安全数据/爬虫运行快照持续失败期间（达到连续失败阈值）：
		// 不清空 last_sync_error，保持专项失败消息在节点页面可见。
		if s.wafRepullPersistentlyFailed() || s.crawlerSnapshotPersistentlyFailed() {
			return
		}
		s.persistSyncError(ctx, "", "")
		return
	}
	s.combineOrReplaceSyncError(ctx, msg, code)
}

// combineOrReplaceSyncError 是 last_sync_error 落库的共享核心：自愈类错误
// （传输/指纹/主节点侧暂时性版本或形态问题，见 syncErrorPreservesReloadMarker）
// 组合保留 apply_ok_reload_failed 标记，终止类错误直接覆盖；空消息直接跳过
// （成功路径的清空由调用方另行处理）。
// recordSyncError、run 循环 loadState 失败路径与 pollRegistration 共用，确保
// 所有可恢复类错误走同一标记保护语义。
func (s *SyncService) combineOrReplaceSyncError(ctx context.Context, message string, code models.SyncErrorCode) {
	if message == "" {
		return
	}
	if syncErrorPreservesReloadMarker(code) {
		var stored string
		// 读侧 WithoutCancel（与 readSyncMarkerMessage 的读侧同口径）——可取消读
		// 在 Stop cancel 落窗时失败，误跳过组合使标记被覆盖。
		if err := s.db.QueryRowContext(context.WithoutCancel(ctx), "SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1").Scan(&stored); err != nil {
			// 读失败=标记存在性未知：跳过覆盖（fail-closed）。否则可能把仍存活
			// 的后置副作用标记替换成普通错误消息，304 补偿通道随即失明。
			Logf("warn", "读取 last_sync_error 失败（跳过覆盖以保留可能存在的后置副作用标记）: %v", err)
			return
		}
		// 自愈类错误不得覆盖重载失败标记：标记是全量重拉补偿的唯一触发器，
		// 覆盖后下一周期 304 将跳过补偿，陈旧运行配置保持到下次真实变更。
		// 组合只保留首个失败原因 + 计数。
		if storedMsg, _ := decodeSyncError(stored); syncPostCommitMarkerPrefix(storedMsg) != "" {
			message = combineSyncErrorWithMarker(storedMsg, message)
		}
	}
	s.persistSyncError(ctx, message, code)
}

// syncErrorPreservesReloadMarker 判定错误是否属于「自愈类」：标记存活期间期望
// 自动重试的错误必须保留重载失败标记——传输故障/主节点指纹不匹配/主节点侧暂时
// 性版本或形态问题（主节点旧 schema、快照签名无效，主节点升级后自动恢复 304），
// 以及应用失败（ApplyFailed，2026-09-05 集群审计）：补偿重拉窗口内的应用
// 瞬时失败（SQLITE_BUSY/磁盘写失败等回滚路径）发生时 applied_version 与指纹
// 已与主节点对齐，标记是 304 全量重拉补偿的唯一残留触发器，覆盖后下周期 304
// 无标记即返回 no-change，DB=新版本而 Caddy=旧运行配置的分叉将静默存活到下次
// 真实变更；应用失败经 combineSyncErrorWithMarker 组合（首个失败原因+计数），
// 补偿重拉成功后照常清除。需人工介入或语义已定的错误（schema 过新需本节点
// 升级、令牌撤销、校验失败）仍允许覆盖。快照读取/解析失败、未跟随的重定向
// （主节点启用管理 HTTPS）与对端已降级三类均属可自愈面，统一归 TransportError
// 以复用本条保留语义，不得落成 ValidationFailed。审计 旧注释「终止类让 run 循环
// halt 等待人工介入」的依据在后不再成立——SchemaTooOld/SignatureInvalid
// 降级重试不 halt，覆盖标记将丢失 304 全量重拉补偿。
func syncErrorPreservesReloadMarker(code models.SyncErrorCode) bool {
	return code == models.SyncErrorCodeTransportError || code == models.SyncErrorCodePinMismatch ||
		code == models.SyncErrorCodeSchemaTooOld || code == models.SyncErrorCodeSignatureInvalid ||
		code == models.SyncErrorCodeApplyFailed
}

// combineSyncErrorWithMarker 在重载失败标记上追加新的可恢复类错误：标记段只保留
// 首个失败原因（按 " | " 切分取第一段，丢弃历史累加的传输错误部分），传输错误以
// 「已连续 N 次」计数表示（旧消息已含计数则递增），消息长度因此有界。
func combineSyncErrorWithMarker(storedMsg, newMsg string) string {
	prefix := syncPostCommitMarkerPrefix(storedMsg)
	if prefix == "" {
		return newMsg
	}
	markerSegment := storedMsg
	if idx := strings.Index(storedMsg, " | "); idx >= 0 {
		markerSegment = storedMsg[:idx]
	}
	reason := strings.TrimSpace(strings.TrimPrefix(markerSegment, prefix))
	reason = strings.TrimSpace(strings.TrimPrefix(reason, ":"))
	count := syncFailureCountIn(storedMsg) + 1
	return prefix + ": " + reason + " | " + syncFailureCountPrefix + strconv.Itoa(count) + syncFailureCountSuffix + ": " + newMsg
}

// syncFailureCountIn 从旧消息解析「已连续 N 次」计数；消息不含计数片段时返回 0。
func syncFailureCountIn(message string) int {
	start := strings.Index(message, syncFailureCountPrefix)
	if start < 0 {
		return 0
	}
	digits := message[start+len(syncFailureCountPrefix):]
	end := strings.Index(digits, syncFailureCountSuffix)
	if end < 0 {
		return 0
	}
	count, err := strconv.Atoi(strings.TrimSpace(digits[:end]))
	if err != nil || count < 0 {
		return 0
	}
	return count
}

func verifiedSnapshotIntegrity(snapshot models.ClusterSnapshot, clusterToken string, appliedVersion int) (models.ClusterSnapshot, error) {
	// The signature is mandatory: it is the only authenticity proof over the
	//  transport, and an unsigned payload could be forged
	// by any on-path actor. Masters that predate signing must be upgraded.
	if snapshot.Signature == "" {
		return models.ClusterSnapshot{}, newSyncFailure(models.SyncErrorCodeSignatureInvalid, errors.New("快照缺少签名：主节点版本过旧，请先升级主节点"))
	}
	// v2 形态旧主节点快照（有签名、无 canonical_payload）此前
	// 落入 verifySnapshotSignature 的空载荷拒绝，误报「签名校验失败」且提示语不
	// 指明升级动作。刻意保持非终止（可重试）而非恢复 halted 终止
	// ① 该形态无法在本节点验签（v2 扁平签名路径已于移除），终止化会让
	// 任何能注入同步流量的攻击者用伪造 schema<3 载荷把从节点永久停摆；② 非终止
	// 重试在主节点升级到 v3 后自动恢复，运维代价更低。原分支因验签前置
	// 不可达，已移除。
	if snapshot.SchemaVersion < CurrentSnapshotSchema && len(snapshot.CanonicalPayload) == 0 {
		return models.ClusterSnapshot{}, newSyncFailure(models.SyncErrorCodeSignatureInvalid, errors.New("主节点为旧版本（schema v2 快照形态，缺少 canonical_payload）：请先升级主节点，从节点将在主节点升级后自动恢复同步"))
	}
	if err := verifySnapshotSignature(snapshot, clusterToken); err != nil {
		return models.ClusterSnapshot{}, err
	}
	// 指纹可选：签名（HMAC 覆盖 canonical）已保证来源与完整性，指纹是加值
	// 校验。旧主节点可能只签名不写指纹——空指纹跳过比对（历史兼容；升级
	// 顺序从节点在先时不得因此永久 validation_failed）。非空指纹必须匹配。
	if snapshot.Fingerprint != "" {
		if err := verifySnapshotFingerprint(snapshot); err != nil {
			return models.ClusterSnapshot{}, err
		}
	}
	var canonical models.ClusterSnapshot
	if err := json.Unmarshal(snapshot.CanonicalPayload, &canonical); err != nil {
		return models.ClusterSnapshot{}, newSyncFailure(models.SyncErrorCodeValidationFailed, fmt.Errorf("解析规范快照内容: %w", err))
	}
	if len(canonical.CanonicalPayload) > 0 || canonical.Version != snapshot.Version || canonical.SchemaVersion != snapshot.SchemaVersion || canonical.MinReaderVersion != snapshot.MinReaderVersion {
		return models.ClusterSnapshot{}, newSyncFailure(models.SyncErrorCodeValidationFailed, errors.New("快照规范内容与元数据不一致"))
	}
	canonical.Fingerprint = snapshot.Fingerprint
	canonical.Signature = snapshot.Signature
	canonical.CanonicalPayload = append(json.RawMessage(nil), snapshot.CanonicalPayload...)
	snapshot = canonical
	// 只有验签且外层/canonical 元数据一致性通过后，才允许进入
	// schema_too_new 终止路径。此处 snapshot.MinReaderVersion 已绑定签名内容；
	// 被篡改的外层值只能得到可重试的 validation_failed，永不触发 halted。
	if snapshot.MinReaderVersion > CurrentSnapshotSchema {
		return models.ClusterSnapshot{}, &SnapshotSchemaTooNewError{Actual: snapshot.MinReaderVersion, Supported: CurrentSnapshotSchema}
	}
	if snapshot.SchemaVersion > CurrentSnapshotSchema {
		return models.ClusterSnapshot{}, &SnapshotSchemaTooNewError{Actual: snapshot.SchemaVersion, Supported: CurrentSnapshotSchema}
	}
	if snapshot.SchemaVersion < CurrentSnapshotSchema {
		// 生产不可达（当前主节点 buildFullSnapshot 恒写 SchemaVersion=3）：真实
		// 旧主节点（v2 二进制）的快照没有 canonical_payload，会在上方
		// 「schema<3 且无 canonical_payload」门以 SignatureInvalid（非终止，
		// 文案指明升级主节点）返回——那是运维实际看到的路径。本分支只有在
		// 「schema<3 且携带合法 canonical+HMAC」时可达，当前仅测试夹具
		// （signedSnapshotV2Fixture）能构造；语义是「签名合法但 schema 回退」
		// 的纵深防护，保留以防未来主节点降级写旧 schema。
		return models.ClusterSnapshot{}, &SnapshotSchemaTooOldError{Actual: snapshot.SchemaVersion, Supported: CurrentSnapshotSchema}
	}
	// 验签通过即代表快照来自真实主节点，HMAC 签名是唯一真实性闸门：从节点
	// 始终跟随主节点。主节点从旧备份恢复时其 cluster_version 会低于从节点
	// 已应用版本，此时照常应用快照，仅对严格回退打印告警。
	if appliedVersion > 0 && snapshot.Version < appliedVersion {
		Logf("error", "⚠️ 警告：检测到主节点配置版本回退（恢复场景）：收到快照版本 %d，本节点已应用版本 %d，从节点继续跟随主节点", snapshot.Version, appliedVersion)
	}
	verifySnapshotConsistency(snapshot)
	if err := validateSnapshotACMEState(snapshot); err != nil {
		return models.ClusterSnapshot{}, newSyncFailure(models.SyncErrorCodeValidationFailed, err)
	}
	return snapshot, nil
}

func verifySnapshotFingerprint(snapshot models.ClusterSnapshot) error {
	// 历史 schema v3 已强制要求 CanonicalPayload，移除 v1/v2 扁平回退路径。
	// 空载荷形态由调用链上一跳 verifySnapshotSignature 拦下（SignatureInvalid），
	// 故此处的 CanonicalPayload 恒非空——不再保留恒不可达的空分支（它会让读者
	// 误以为存在「校验失败」的第三条路径）。
	hash := sha256.Sum256(snapshot.CanonicalPayload)
	if hex.EncodeToString(hash[:]) != snapshot.Fingerprint {
		return newSyncFailure(models.SyncErrorCodeValidationFailed, fmt.Errorf("快照指纹校验失败：数据可能被截断或篡改"))
	}
	return nil
}

// verifySnapshotSignature recomputes the master's HMAC-SHA256 over the
// canonical snapshot using this node's cluster token as the key.
func verifySnapshotSignature(snapshot models.ClusterSnapshot, clusterToken string) error {
	if clusterToken == "" {
		return newSyncFailure(models.SyncErrorCodeSignatureInvalid, fmt.Errorf("快照签名校验失败：本节点缺少集群令牌"))
	}
	// 历史 schema v3 已强制要求 CanonicalPayload，移除 v1/v2 扁平回退路径。
	if len(snapshot.CanonicalPayload) == 0 {
		return newSyncFailure(models.SyncErrorCodeSignatureInvalid, fmt.Errorf("快照缺少 canonical_payload（schema v3 强制要求）"))
	}
	content := []byte(snapshot.CanonicalPayload)
	mac := hmac.New(sha256.New, []byte(clusterToken))
	mac.Write(content)
	expected := hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(expected), []byte(snapshot.Signature)) {
		return newSyncFailure(models.SyncErrorCodeSignatureInvalid, fmt.Errorf("快照签名校验失败：来源无法验证，可能存在中间人攻击"))
	}
	return nil
}

// verifySnapshotConsistency 记录快照中的数据漂移。启用但零上游的规则通常是
// 历史数据或导入残留，需要人工清理；生成端已对该类规则跳过并告警，此处不再
// 拒绝快照，避免主节点可运行而从节点永久降级。
//
// 无返回值是刻意的：本函数的语义是「留痕」，不存在失败通道——此前签名返回
// error 且恒为 nil，调用方还包了一层 ValidationFailed 映射，读代码的人会误以为
// 这里可能拒绝快照（实际只有 warning）。
func verifySnapshotConsistency(snapshot models.ClusterSnapshot) {
	for _, rule := range snapshot.Rules {
		if rule.Enabled && len(rule.Upstreams) == 0 {
			Logf("error", "⚠️ 警告：快照中启用规则 %s 没有上游（数据漂移，需人工清理），生成配置时将跳过该规则", rule.CaddyID)
		}
	}
}

func (s *SyncService) run(ctx context.Context) {
	prevRoundFailed := false // 失败→成功跃迁记一次恢复（零噪音约定配套）
	loadState := s.loadRunState
	if loadState == nil {
		loadState = func(ctx context.Context) (bool, string, int, error) {
			var isMaster bool
			var token string
			var interval int
			err := s.db.QueryRowContext(ctx, "SELECT COALESCE(is_master,1), COALESCE(cluster_token,''), COALESCE(sync_interval,?) FROM global_config WHERE id=1", db.DefaultSyncInterval).Scan(&isMaster, &token, &interval)
			return isMaster, token, interval, err
		}
	}
	waitDelay := s.waitRunDelay
	if waitDelay == nil {
		waitDelay = s.defaultWaitDelay
	}
	retryDelay := time.Second
	for {
		isMaster, token, interval, err := loadState(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			message := "读取同步状态失败: " + err.Error()
			Logf("error", "cluster sync state read failed; retrying: %v", err)
			// 瞬时 DB 读错（SQLITE_BUSY 等）属可恢复类：直接覆盖会抹掉
			// apply_ok_reload_failed 标记（304 全量重拉补偿的唯一触发器），
			// 改走共享组合保留逻辑。
			s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeTransportError)
			if !waitDelay(ctx, retryDelay) {
				return
			}
			if retryDelay < 30*time.Second {
				retryDelay *= 2
				if retryDelay > 30*time.Second {
					retryDelay = 30 * time.Second
				}
			}
			continue
		}
		if isMaster {
			return
		}
		pullFailed := false
		if token == "" {
			s.pollRegistration(ctx)
			// 注册终止轨道（5 连败）置 Halted 后 run 必须退出，与 Pull 终止
			// 轨道同构：Halted 而 run 仍存活时 finishRun 不清 cancel/done，
			// Resume 的 <-done 前提永不成立——重新注册（BecomeSlave→Resume）
			// 死锁，只能重启进程。
			if s.IsHalted() {
				return
			}
		} else if s.retryPendingRegistrationConfirm(ctx) {
			// 注册确认终止轨道已清空集群令牌：本轮不再按失效令牌拉取，
			// 下一轮 loadState 按未注册态处理（终止文案不被覆盖）。
			token = ""
			// 同口径：confirm 重试的 5 连败同样置 Halted，run 必须退出，
			// 否则 Resume 死锁（与上方 pollRegistration 分支同一前提）。
			if s.IsHalted() {
				return
			}
		} else {
			// 从节点统计上报子步骤（每日一报）：先于本轮拉取评估——长快照
			// 拉取不得吞掉当日报槽宽限窗；失败处理见 reportNodeStatsIfDue。
			s.reportNodeStatsIfDue(ctx)
			// 304「配置无变化」是稳态事件，不留审计（曾按周期刷屏，移除）；
			// 有意义的状态跃迁（漂移自愈、失败）仍在各自路径留痕。
			pullRes, pullErr := s.Pull(ctx)
			var schemaTooNew *SnapshotSchemaTooNewError
			// SnapshotSchemaTooOldError 同样保持非终止（仅终止 schemaTooNew 与
			// 令牌撤销）。注意实际可达路径：真实旧主节点（v2 二进制）的快照没有
			// canonical_payload，会在 verifiedSnapshotIntegrity 的
			// 「schema<3 且无 canonical_payload」门以可重试的 SignatureInvalid
			// 返回；SnapshotSchemaTooOldError 需要「schema<3 且携带合法
			// canonical+HMAC」（当前仅测试夹具可构造），属 schema 回退的纵深防护。
			// 两条路径都非终止，故先升级从节点的滚动升级不会停摆（终止化只能靠
			// 人工 Resume/改模式/重启恢复）。
			terminal := errors.As(pullErr, &schemaTooNew)
			if terminal || errors.Is(pullErr, errSyncTokenRevoked) {
				s.state.Store(uint32(syncStateHalted))
			}
			if errors.Is(pullErr, errSyncTokenRevoked) {
				// 主节点已撤销本节点令牌：上报必然再次被拒，跳过 Report
				// 直接终止（错误已由 Pull 落库），等待人工重新注册或提升为主节点。
				return
			}
			reportErr := s.Report(ctx)
			// 本周期 apply 成功但 Caddy 重载失败时 Pull 已落库 apply_ok_reload_failed
			// 标记（Pull defer 为此保留它）；周期末的空错误清空会让 304 分支的
			// 标记检测同周期失效，自愈补偿永远不触发。与 Pull defer 同口径跳过。
			// pullErr 非空时 Pull 内部 defer 已按错误分类落库（含快照完整性失败，
			// 收敛单写），周期末不再重复写；reportErr 仅在 pullErr 为空时
			// 参与落库，此处跳过无信息损失。
			if pullErr == nil {
				if reportErr != nil || !s.syncPostCommitFailureMarkerPresent(ctx) {
					s.recordSyncError(ctx, nil, reportErr)
				}
			}
			if terminal {
				return
			}
			if pullErr != nil || reportErr != nil {
				prevRoundFailed = true
				pullFailed = pullErr != nil
				if pullErr == nil {
					// 上报侧故障与主链路退避解耦——拉取已恢复即复位
					// 快速重试起点，否则历史拉取失败累积的 retryDelay 会被后续
					// 上报故障"继承"，下次真实拉取故障从 30s 才起跳。
					retryDelay = time.Second
				}
				// 按实际失败侧拼接文案——最常见的拉取类失败下
				// reportErr 为 nil，原格式会在业务摘要行打出字面量「/ <nil>」。
				TaskLogf("cluster-sync", "sync", "%s", clusterSyncFailureSummary(pullErr, reportErr))
			} else {
				s.state.Store(uint32(syncStateRunning))
				retryDelay = time.Second
				// 2026-10-03 约定零噪音：304 无变化轮零日志（原每轮刷
				// 「同步轮完成」且 304/增量回放合并一句，无法区分也无信息量）。
				for _, line := range syncRoundSuccessLines(prevRoundFailed, pullRes) {
					TaskLogf("cluster-sync", "sync", "%s", line)
				}
				prevRoundFailed = false
			}
		}
		// 存量脏数据兜底：<10s 归 60s，>86400s 归 24h，
		// 与 Status/节点离线阈值/快照入站同一实现，避免展示、运行与在线判定分叉。
		interval = normalizeSyncInterval(interval)
		delay := time.Duration(interval) * time.Second
		if token == "" {
			delay = 10 * time.Second
		} else if pullFailed {
			// 仅主链路（拉取）失败才启用 1s→30s 快速退避；上报失败
			// 时拉取仍健康（304），加速轮询不能修复上报，反而把用户可见的
			// 「同步间隔」压到 30s 以内（interval=86400 时达 2880×）并放大已
			// 故障主节点负载。退避同时以配置间隔为上限（min(retryDelay,
			// interval)），任何恢复路径都不反超用户配置的节奏。
			delay = retryDelay
			if configured := time.Duration(interval) * time.Second; delay > configured {
				delay = configured
			}
		}
		// 统计上报子步骤的等待收口：下一上报槽更近时把本轮等待压到槽点前
		// （长 sync_interval 下循环仍按日槽醒来）；宽限窗内失败按短重试等待
		// 重投。注册轮询与失败退避的更短等待不受影响（只取更小值）。
		if capDelay := s.nodeStatsWaitCap(s.nodeStatsNowTime()); capDelay > 0 && capDelay < delay {
			delay = capDelay
		}
		if !waitDelay(ctx, delay) {
			return
		}
		if pullFailed && retryDelay < 30*time.Second {
			retryDelay *= 2
			if retryDelay > 30*time.Second {
				retryDelay = 30 * time.Second
			}
		}
	}
}

// nodeStatsSyncRetryDelay 统计上报子步骤在槽宽限窗内的重试等待：窗内失败后
// 尽快重投；窗口关闭（nodeStatsSlotAt 返回次日槽）后自然停止、顺延次日槽，
// 与既有任务语义（1 分钟宽限）同源。
const nodeStatsSyncRetryDelay = 10 * time.Second

// nodeStatsLocation 统计上报子步骤的时区单源：与 nextNodeStatsSlot 同口径
// （配置时区；未配置回退本地时区）。日期键与槽点必须同一时区，否则容器
// TZ≠配置时区时「到期判定」与「当日已报」会互相矛盾。
func nodeStatsLocation() *time.Location {
	if loc := CurrentLocation(); loc != nil {
		return loc
	}
	return time.Local
}

// nodeStatsDateKey 当日日期键（loc 口径）。
func nodeStatsDateKey(now time.Time, loc *time.Location) string {
	return now.In(loc).Format("2006-01-02")
}

// nodeStatsReportDue 判定从节点统计上报在 now 是否到期（cluster-sync 循环
// 子步骤单源）。槽语义与既有 nodeStatsSlotAt 同源：每日 00:05（配置时区）
// + 1 分钟宽限；lastReported 为最近一次成功上报的日期键——到期槽（≤now）
// 且当日尚未成功上报才到期，宽限窗内的多轮循环靠该键保证单飞单次。
func nodeStatsReportDue(now time.Time, loc *time.Location, lastReported string) bool {
	slot := nodeStatsSlotAt(now, loc)
	if slot.After(now) {
		return false // 当日槽未到；或已过宽限（函数返回次日槽）——当日放弃
	}
	return nodeStatsDateKey(now, loc) != lastReported
}

// nodeStatsNowTime 子步骤时钟（测试注入口，生产 time.Now）。
func (s *SyncService) nodeStatsNowTime() time.Time {
	if s.nodeStatsNow != nil {
		return s.nodeStatsNow()
	}
	return time.Now()
}

// reportNodeStatsIfDue cluster-sync 循环的从节点统计上报子步骤：到期即采集
// 昨日统计块并 POST 主节点（链路自带 5s 有界超时）。循环体串行执行——
// 天然单飞，绝不与自身并发。失败只留本任务日志告警：不得影响同步轮结果、
// 不得落 last_sync_error、不得改动 SyncResult；宽限窗内下一轮重试。
// 主节点角色到不了这里（run 在角色门返回）；守护停止即 ctx 取消，不再上报。
func (s *SyncService) reportNodeStatsIfDue(ctx context.Context) {
	now := s.nodeStatsNowTime()
	loc := nodeStatsLocation()
	if !nodeStatsReportDue(now, loc, s.nodeStatsReportedDate) {
		return
	}
	stats, err := notify.CollectNodeStats(ctx, now)
	if err == nil {
		err = notify.ReportNodeStatsToMaster(ctx, stats)
	}
	if err != nil {
		TaskLogfWarn("cluster-sync", "sync", "节点统计上报失败（不影响本轮同步，稍后重试）: %v", err)
		return
	}
	s.nodeStatsReportedDate = nodeStatsDateKey(now, loc)
	TaskLogf("cluster-sync", "sync", "节点统计已上报: %s", s.nodeStatsReportedDate)
}

// nodeStatsWaitCap 统计上报子步骤对本轮等待的收口：
//   - 下一日槽在未来：取「到槽点」等待（长 sync_interval 下循环仍按日槽醒来）；
//   - 已入槽宽限窗且当日尚未成功上报：取窗内短重试等待（失败后的重投节奏）；
//   - 其余形态返回 0（不收口）。
//
// 调用方只取 min(收口, 既定等待)，不改变注册轮询/失败退避的更短等待。
func (s *SyncService) nodeStatsWaitCap(now time.Time) time.Duration {
	slot := nextNodeStatsSlot(now)
	if slot.After(now) {
		return slot.Sub(now)
	}
	if nodeStatsReportDue(now, nodeStatsLocation(), s.nodeStatsReportedDate) {
		return nodeStatsSyncRetryDelay
	}
	return 0
}

func (s *SyncService) pollRegistration(ctx context.Context) {
	var masterURL, secret string
	var registrationID int
	// DB 读取失败与「未处于注册态」（字段为空）拆分——前者静默返回
	// 会在持续性本地 DB 故障期间零留痕（状态面与日志均无信号）；行为不变
	//（下周期照常重试），仅补日志。
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(master_url,''), COALESCE(registration_id,0), COALESCE(registration_secret,'') FROM global_config WHERE id=1").Scan(&masterURL, &registrationID, &secret); err != nil {
		Logf("error", "注册状态轮询：读取 global_config 失败，本周期跳过: %v", err)
		return
	}
	if masterURL == "" || registrationID == 0 || secret == "" {
		return
	}
	// 小请求截止：状态轮询每 10s 一轮，对端挂起时无截止会让注册态节点永久
	// 卡在首字节之前（不写 last_sync_error、无日志），只能重启进程。
	callCtx, cancel := newClusterSmallRequestContext(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(callCtx, http.MethodGet, fmt.Sprintf("%s/api/v1/cluster/register/%d/status", strings.TrimRight(masterURL, "/"), registrationID), nil)
	if err != nil {
		return
	}
	req.Header.Set("X-Registration-Secret", secret)
	resp, err := s.doSmall(req)
	if err != nil {
		// 主节点 5xx/网络故障在注册轮询期同样要可见（否则节点页显示正常但一直
		// 注册中）；随 401/404/410 走同一 persistSyncError 通道。
		message := "查询注册状态失败: " + err.Error()
		s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeTransportError)
		return
	}
	defer resp.Body.Close()
	// 3xx 必须先于成功分支判定（与 RegisterWithMaster 同口径）：未跟随的重定向
	// 体不是审批响应，落进下方 decode 只得到「解析失败」的静默轮询；而 approved
	// 链路的 200 分支会据响应清空 registration_secret——重定向页永远不该具备
	// 「确认注册」的能力。地址形态可人工修正，因此按可重试失败上报、不推进
	// confirm 五连败终止轨道（重定向不得拥有摧毁注册态的能力）。
	if isHTTPRedirect(resp.StatusCode) {
		message := fmt.Sprintf("查询注册状态被重定向（HTTP %d → %s）——主节点启用 HTTPS 后请将主节点地址改为 https:// 并重新注册", resp.StatusCode, resp.Header.Get("Location"))
		s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeTransportError)
		return
	}
	if resp.StatusCode >= http.StatusBadRequest {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
			message := "注册已被主节点拒绝或移除，请重新注册或提升为主节点"
			// 状态轮询的 401/404/410 复用 confirm 路径的 5 连败终止设计
			// （bumpRegistrationConfirmFailure）——此前该分支每 10s 无限重试：每周期
			// 一条「注册失败」审计日志（~8640 条/天噪音）且永不退出注册循环；
			// 达到上限后落终止文案并清 registration_*（退出循环），运维提示与
			// confirm 路径一致。1-4 次期间 last_sync_error 持续显示可行动文案
			// （combineOrReplaceSyncError 幂等覆盖），审计留痕收敛到终止时一条。
			// 写序与 confirm 路径一致：先落通用文案再累计——第 5 次时 bump 的
			// 终止文案（含连续失败次数与人工介入指引）覆盖通用文案；反向顺序
			// 会让终止文案被通用文案冲掉。
			s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeValidationFailed)
			s.bumpRegistrationConfirmFailure(ctx, fmt.Sprintf("注册状态轮询被主节点拒绝（HTTP %d）", resp.StatusCode))
			return
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		body = truncateValidUTF8Tail(body)
		message := fmt.Sprintf("查询注册状态失败（主节点返回 %d）：%s", resp.StatusCode, strings.TrimSpace(string(body)))
		s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeTransportError)
		return
	}
	var envelope struct {
		Data models.ClusterRegistrationStatus `json:"data"`
	}
	// decode 失败（主节点 200 但 body 非 envelope——反代错误页/网关维护
	// 页等）此前静默 return，节点零留痕轮询、表面状态不变；仅记日志不改状态机
	// 行为（下周期照常重试，≥400 与 rejected 分支已有各自可观测动作）。
	// +1 探针——裸 LimitReader 静默截断
	// 使超限响应被误诊为解析失败;先显式判定超限再解码。
	regBody, rerr := io.ReadAll(io.LimitReader(resp.Body, maxRegistrationResponseBytes+1))
	if rerr != nil {
		s.combineOrReplaceSyncError(ctx, fmt.Sprintf("读取注册状态响应体失败: %v", rerr), models.SyncErrorCodeTransportError)
		return
	}
	if int64(len(regBody)) > maxRegistrationResponseBytes {
		s.combineOrReplaceSyncError(ctx, fmt.Sprintf("注册状态响应体超过 %d 字节上限（主节点异常或被代理替换）", maxRegistrationResponseBytes), models.SyncErrorCodeTransportError)
		return
	}
	if err := json.Unmarshal(regBody, &envelope); err != nil {
		Logf("error", "注册状态轮询响应解析失败（HTTP %d，主节点可能被前置代理替换响应）: %v", resp.StatusCode, err)
		s.combineOrReplaceSyncError(ctx, fmt.Sprintf("注册状态响应解析失败（HTTP %d，主节点可能被前置代理替换响应）", resp.StatusCode), models.SyncErrorCodeTransportError)
		return
	}
	if envelope.Data.Status != "pending" && envelope.Data.Status != "approved" && envelope.Data.Status != "rejected" {
		s.combineOrReplaceSyncError(ctx, fmt.Sprintf("注册状态响应缺少有效 status（%q，主节点可能被前置代理替换响应）", envelope.Data.Status), models.SyncErrorCodeTransportError)
		return
	}
	if envelope.Data.Status == "rejected" {
		// 200 "rejected" 出现于「registrationAuth 通过后、RegistrationStatus
		// 事务 SELECT 前节点行被删」的交错窗口（单发瞬态，下一轮即 401 走
		// 终止轨道）。显式处理消除该轮的无痕迹轮询并给出准确文案（否则 401 轨道
		// 的文案会误报为「HTTP 401 被拒绝」）。
		// 先落通用文案再累计（与 401/404/410 分支同序）：第 5 次时 bump 的
		// 终止文案覆盖通用文案，否则「已停止自动重试」提示会被冲掉。
		s.combineOrReplaceSyncError(ctx, "注册已被主节点拒绝，请重新注册或提升为主节点", models.SyncErrorCodeValidationFailed)
		s.bumpRegistrationConfirmFailure(ctx, "主节点已拒绝该注册（节点记录不存在）")
		return
	}
	if envelope.Data.Status == "approved" && envelope.Data.ClusterToken == "" {
		// approved 但未携带集群令牌：解析器对其余畸形响应均 fail-visible
		//（未知 status / 超限 / 解析失败走各自可重试错误通道），该不完整成功态
		// 却静默空转——节点页持续「注册中」且无失败原因，每 10s 零留痕重轮询。
		// 走现有可重试失败通道留痕（自愈类语义，保留重载失败标记）；注册密钥
		// 保留、不推进五连败终止轨道（畸形响应不得拥有摧毁注册态的能力）。
		// 响应恢复合法后自愈：下轮 approved+token 分支照常落令牌并完成
		// confirm，last_sync_error 由后续成功拉取的 recordSyncError 清空。
		s.combineOrReplaceSyncError(ctx, "主节点已批准注册但响应未携带集群令牌（主节点可能被前置代理替换响应），稍后自动重试", models.SyncErrorCodeTransportError)
		TaskLogfStateCtx(ctx, "cluster-sync", "sync", "warn", "注册状态轮询：响应 status=approved 但缺少 cluster_token，本周期未处理，稍后自动重试")
		return
	}
	if envelope.Data.Status == "approved" && envelope.Data.ClusterToken != "" {
		// 令牌落库先于 confirm——主节点 confirm 成功即消费
		// registration_secret（cluster_snapshot.go ConfirmRegistration 置 NULL），
		// 若本地令牌 UPDATE 在 confirm 之后瞬时失败（SQLITE_BUSY/进程退出），
		// 下周期以已消费的 secret 轮询 → 401 五连败 → 以「被拒绝/移除」的
		// 误导文案清空注册态，需人工重新注册。前置落库后失败面收敛为「多一次
		// confirm 请求」或「confirm 失败走 bump 轨道」，轨道自愈。令牌在主节点
		// 审批时刻即有效（Pull 鉴权只查 cluster_token_hash），confirm 仅是冗余
		// 交付确认（首个签名快照亦会清 secret），前置无安全影响。
		// registration_secret 必须保留到 confirm 成功：此前在同一条 UPDATE 里清空，
		// 一旦 confirm 网络/4xx 失败，下轮因 secret=="" 早退，confirm 永不重试且
		// 「连续 5 次失败止环」轨道（bumpRegistrationConfirmFailure）在 confirm 轴上
		// 不可达（计数至多 1）。保留后每同步周期重试一次（令牌已落库的轮次由
		// retryPendingRegistrationConfirm 承担），5 次即成环。
		applied, err := s.updateSlaveConfig(ctx, "cluster_token=?", envelope.Data.ClusterToken)
		if err != nil {
			Logf("error", "保存集群令牌失败（下周期重试状态轮询）: %v", err)
			return
		}
		if !applied {
			// 本节点已升主：令牌是从端专有状态，Promote 已清空该列，在途轮询
			// 不得把旧主凭据写回，也不得继续走 confirm。
			return
		}
		s.redeemRegistrationConfirm(ctx, masterURL, envelope.Data.ClusterToken)
	}
}

// redeemRegistrationConfirm 发起（或重试）冗余的注册确认：主节点 confirm 成功
// 即消费其侧 registration_secret，本地在成功后才清空同名副本。网络错误与
// 暂时性拒绝（403 目标降级/409 导入窗口/5xx）一律可重试且不清任何注册态——
// 令牌在审批时刻即有效（Pull 鉴权只查 cluster_token_hash），暂时性拒绝不应
// 具备摧毁注册态的能力。只有凭证类拒绝（401/404/410）推进 5 连败终止轨道。
// 返回 true 表示终止轨道已清空集群令牌，调用方本周期不得再按令牌拉取。
func (s *SyncService) redeemRegistrationConfirm(ctx context.Context, masterURL, clusterToken string) bool {
	// 小请求截止：confirm 是每同步周期重试一次的冗余确认，对端挂起时无截止
	// 会把整条同步循环（含 Pull 与上报）一起冻住。
	callCtx, cancel := newClusterSmallRequestContext(ctx)
	defer cancel()
	confirm, err := http.NewRequestWithContext(callCtx, http.MethodPost, strings.TrimRight(masterURL, "/")+"/api/v1/cluster/registration/confirm", nil)
	if err != nil {
		return false
	}
	confirm.Header.Set("X-Cluster-Token", clusterToken)
	confirmed, err := s.doSmall(confirm)
	if err != nil {
		s.combineOrReplaceSyncError(ctx, "集群注册确认暂时失败（网络错误），稍后自动重试: "+err.Error(), models.SyncErrorCodeTransportError)
		return false
	}
	defer confirmed.Body.Close()
	// 3xx 一律按失败处理（与 RegisterWithMaster / 状态轮询同口径）：此前只拦
	// >=400，302/307 落进成功分支——复位失败计数并清空 registration_secret，
	// 而重定向页根本不是「主节点已确认」的证据。按可重试失败上报可行动文案，
	// 不清任何注册态、不推进终止轨道：地址改为 https:// 后下一轮 confirm 正常完成。
	if isHTTPRedirect(confirmed.StatusCode) {
		message := fmt.Sprintf("集群注册确认被重定向（HTTP %d → %s）——主节点启用 HTTPS 后请将主节点地址改为 https:// 并重新注册；本地注册密钥保留，确认将自动重试",
			confirmed.StatusCode, confirmed.Header.Get("Location"))
		s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeTransportError)
		return false
	}
	// 历史 移除 404/405 fallback 兼容（v2.0.9+ 主节点均支持 confirm 端点）。
	if confirmed.StatusCode >= http.StatusBadRequest {
		// 与同族错误路径一致——200B 截断 + UTF-8 边界回退，确保 confirm 失败
		// 原因落入 last_sync_error 后不超过 512B 有界设计。
		body, _ := io.ReadAll(io.LimitReader(confirmed.Body, 200))
		body = truncateValidUTF8Tail(body)
		if !registrationConfirmTerminal(confirmed.StatusCode) {
			message := fmt.Sprintf("集群注册确认暂时受阻（HTTP %d）：%s。主节点可能正在导入配置或角色翻转，稍后自动重试",
				confirmed.StatusCode, strings.TrimSpace(string(body)))
			s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeTransportError)
			return false
		}
		reason := fmt.Sprintf("confirm 端点返回 %d（%s）。主节点可能版本过旧或 confirm 端点异常，请在集群管理页面重新注册或提升为主节点",
			confirmed.StatusCode, strings.TrimSpace(string(body)))
		// 先落可行动文案再累计——第 5 次时 bump 的终止文案覆盖本条。
		s.combineOrReplaceSyncError(ctx, "集群注册确认被主节点拒绝（HTTP "+strconv.Itoa(confirmed.StatusCode)+"），请重新注册或提升为主节点", models.SyncErrorCodeValidationFailed)
		s.bumpRegistrationConfirmFailure(ctx, reason)
		// 终止轨道清空了集群令牌：回读确认，避免调用方用已失效令牌继续拉取
		// 并以「尚未完成集群审批」覆盖终止文案。
		var remaining string
		if qerr := s.db.QueryRowContext(ctx, "SELECT COALESCE(cluster_token,'') FROM global_config WHERE id=1").Scan(&remaining); qerr != nil {
			return false
		}
		return remaining == ""
	}
	s.resetRegistrationConfirmFailure(ctx)
	// confirm 成功即离开注册循环：主节点已消费 secret，本地保留会让后续轮次
	// 持续命中 401 终止轨道。清空失败时留痕（下轮走 401 终止轨道，集群令牌
	// 仍有效，同步不受影响）。
	if _, err := s.updateSlaveConfig(ctx, "registration_secret=''"); err != nil {
		Logf("warn", "集群注册确认成功后清理本地注册密钥失败（下轮状态轮询将走 401 终止轨道）: %v", err)
	}
	return false
}

// retryPendingRegistrationConfirm 处理「集群令牌已落库、注册确认尚未成功」的
// 残留状态：run 循环只在 cluster_token 为空时轮询注册，confirm 失败后令牌已
// 落库 → 永不再进轮询分支，终止轨道不可达、「稍后自动重试」的文案落空、本地
// 明文 registration_secret 无限期滞留。此处补齐该轨道：secret 存在即重试
// confirm，确认完成（secret 被清）后返回 false，调用方本周期照常拉取。
func (s *SyncService) retryPendingRegistrationConfirm(ctx context.Context) bool {
	var masterURL, secret, token string
	if err := s.db.QueryRowContext(ctx, "SELECT COALESCE(master_url,''), COALESCE(registration_secret,''), COALESCE(cluster_token,'') FROM global_config WHERE id=1").Scan(&masterURL, &secret, &token); err != nil {
		Logf("error", "注册确认重试：读取 global_config 失败，本周期跳过: %v", err)
		return false
	}
	if masterURL == "" || secret == "" || token == "" {
		return false
	}
	return s.redeemRegistrationConfirm(ctx, masterURL, token)
}

// ForgetClusterPins 清空内存 TOFU pin 缓存。提升为主节点时
// cleanupClusterPin 已删除 pin 文件，内存 map 残留旧主节点指纹会使记录与
// 钉扎状态错位 回写后内存指纹不再自动落盘，此处清空保持
// 内存/磁盘两侧 TOFU 生命周期对齐，新拓扑重新 TOFU）。
func (s *SyncService) ForgetClusterPins() {
	s.pinMu.Lock()
	s.verifiedPins = make(map[string]string)
	s.pinMu.Unlock()
}

// ForgetNodePinCache 删除内存 TOFU pin 缓存中该地址的条目（若存在）
// 服务控制客户端自身不持有内存缓存（onVerified=nil、每次握手直读 pin 文件），
// 此处清理仅覆盖本节点曾作为从节点时代残留的内存态，保持内存/磁盘一致。
func (s *SyncService) ForgetNodePinCache(host string) {
	pinPath, err := s.clusterPinPath(host)
	if err != nil {
		return
	}
	s.pinMu.Lock()
	delete(s.verifiedPins, pinPath)
	s.pinMu.Unlock()
}

// ForgetPins 清空内存 TOFU pin 缓存并删除磁盘全部 pin 文件（forget-pins
// 端点）：主节点更换管理面板证书后从节点同步持续 PinMismatch，运维确认新证书
// 合法后调用本方法放弃全部旧指纹，下一同步 tick 按新证书重新 TOFU 钉扎。
// 返回删除的 pin 文件数。目录不存在视为已清空（无 pin 可忘）。
func (s *SyncService) ForgetPins() (int, error) {
	s.ForgetClusterPins()
	dataDir := ""
	if s.cfg != nil {
		dataDir = s.cfg.DataDir
	}
	directory, err := clusterPinDirectory(dataDir, s.db)
	if err != nil {
		return 0, err
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, fmt.Errorf("读取集群证书指纹目录: %w", err)
	}
	removed := 0
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(directory, entry.Name())); err != nil {
			return removed, fmt.Errorf("删除集群证书指纹文件 %s: %w", entry.Name(), err)
		}
		removed++
	}
	return removed, nil
}

// registrationConfirmMaxFailures 定义 confirm 端点连续失败上限。达到后停止注册循环。
const registrationConfirmMaxFailures = 5

// registrationConfirmTerminal 判定 confirm 失败是否属于「凭证类拒绝」——只有
// 这类拒绝才允许推进 5 连败终止轨道并清除注册态：
//   - 401：令牌无效/已撤销（主节点不认这份凭证）；
//   - 404：节点行不存在（已被移除）；
//   - 410：节点记录已消失（显式移除）。
//
// 403（目标降级 master_required）、409（导入窗口）与 5xx/网络错误都是暂时性
// 故障：主节点仍在、令牌仍有效，必须保持可重试且不清任何注册态。
func registrationConfirmTerminal(status int) bool {
	return status == http.StatusUnauthorized || status == http.StatusNotFound || status == http.StatusGone
}

// bumpRegistrationConfirmFailure 累计 confirm 失败次数。达到上限后清除 registration_secret，
// 让从节点脱离注册状态，并通过 persistSyncError 提示运维人工介入。
func (s *SyncService) bumpRegistrationConfirmFailure(ctx context.Context, reason string) {
	_, err := s.updateSlaveConfig(ctx, "registration_confirm_failures = COALESCE(registration_confirm_failures, 0) + 1")
	if err != nil {
		Logf("warn", "bumpRegistrationConfirmFailure: update failed: %v", err)
	}
	var failures int
	if qerr := s.db.QueryRowContext(ctx, "SELECT COALESCE(registration_confirm_failures, 0) FROM global_config WHERE id=1").Scan(&failures); qerr != nil {
		// 计数读失败是暂时性故障（SQLITE_BUSY/连接重建），不得据此推进终止
		// 轨道：按「已达上限」处理会清空 registration_secret/registration_id/
		// cluster_token，把一次瞬时 DB 错误升级为需要人工重新注册的数据破坏。
		// 本周期只留痕，下一周期（计数自增已落库）按真实值判定。
		Logf("warn", "bumpRegistrationConfirmFailure: 读取失败计数失败，本轮不推进终止轨道（下周期重试）: %v", qerr)
		return
	}
	if failures >= registrationConfirmMaxFailures {
		message := fmt.Sprintf("集群注册确认连续失败 %d 次（最后一次：%s）。已停止自动重试，请在“集群管理”页面重新注册，或使用“提升为主节点”脱离集群",
			failures, reason)
		// 经 combineOrReplaceSyncError 落库：ValidationFailed 属终止类，
		// helper 直接覆盖，与直写语义等价；闭合「所有写点经 helper」不变式。
		s.combineOrReplaceSyncError(ctx, message, models.SyncErrorCodeValidationFailed)
		RecordAuditLog("system", "注册失败", "集群节点", AuditRawDetail(message), "")
		// 终止清空必须一条语句：分步清空在中途瞬时写失败时留下半清空状态
		//（secret 已清、token 未清 → 下一轮的 401 以通用文案覆盖终止提示并把
		// 循环置 Halted，明文令牌生命周期也超出设计）。失败必须留痕——静默
		// 失败会让排障只剩通用 401。
		applied, derr := s.updateSlaveConfig(ctx, "registration_secret='', registration_id=NULL, registration_confirm_failures=0, cluster_token=''")
		if derr != nil {
			Logf("warn", "bumpRegistrationConfirmFailure: 清除注册态失败（终止文案可能被后续 401 覆盖，需人工重新注册）: %v", derr)
		} else if !applied {
			Logf("info", "bumpRegistrationConfirmFailure: 节点已升主，清除注册态按预期 no-op")
		}
		// 终止轨道与令牌撤销同口径置 Halted：只清注册态不置 Halted 时，
		// run 循环按未注册态 10s 空转，任务监控呈现 running 而节点状态已终止
		//（两观测面分叉）。Halted 后任务面经状态镜像投射 failed；恢复通道=
		// 重新注册（BecomeSlave 的 Resume）/提升为主节点，与终止文案指引一致。
		// 仅在清除真实生效（从端语境）时置位——升主 no-op 不得把主节点同步
		// 服务误置 Halted。
		if applied {
			s.state.Store(uint32(syncStateHalted))
		}
	} else {
		Logf("error", "集群注册确认失败 %d/%d：%s", failures, registrationConfirmMaxFailures, reason)
	}
}

// resetRegistrationConfirmFailure 在 confirm 成功后清零失败计数。
func (s *SyncService) resetRegistrationConfirmFailure(ctx context.Context) {
	if applied, err := s.updateSlaveConfig(ctx, "registration_confirm_failures=0"); err != nil {
		Logf("warn", "复位注册确认失败计数失败（陈旧计数可能提前推进终止轨道）: %v", err)
	} else if !applied {
		Logf("info", "复位注册确认失败计数：节点已升主，按预期 no-op")
	}
}

// clusterSyncFailureSummary 拼接同步轮失败的业务摘要行。
// 最常见的拉取类失败下 reportErr 为 nil——原格式字符串恒用「%v / %v」，
// 任务日志与任务监控页会出现字面量「/ <nil>」。按实际失败侧分别点名单侧。
func clusterSyncFailureSummary(pullErr, reportErr error) string {
	switch {
	case pullErr != nil && reportErr != nil:
		return fmt.Sprintf("同步轮失败：拉取 %v / 上报 %v（退避重试）", pullErr, reportErr)
	case pullErr != nil:
		return fmt.Sprintf("同步轮失败：拉取 %v（退避重试）", pullErr)
	default:
		return fmt.Sprintf("同步轮失败：上报 %v（退避重试）", reportErr)
	}
}
