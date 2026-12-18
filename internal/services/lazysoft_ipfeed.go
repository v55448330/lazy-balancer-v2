package services

// LazySoft 商业 IP 情报库：云端签名的清单 → 验签 → 归一 → 落成一级/二级两个
// 内置只读名单（与威胁情报库同一文件化机制：threat-<源名>.iplist + .fast，
// 策略按名单引用）。名单文件经既有 WAF 文件同步到达从节点；本任务只在主节点
// 运行，同步状态记在节点本地表。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/wafiplist"
)

// 两个分级的源名（文件名 threat-<源名>.iplist 的定位键，与商业名单注册表逐一对应）。
const (
	commercialTier1Source = "lazysoft_tier1"
	commercialTier2Source = "lazysoft_tier2"
	// managedDefensePrecheckRuleID 复用历史全局威胁情报归因段；每条 HTTP 规则
	// 的预检独立求值，信任与 allow 豁免仍只属于当前规则。
	managedDefensePrecheckRuleID = 14
)

// MigrateLazyIPFeedEnableDefault 在 WAF 目录就绪后、首次渲染前完成一次性
// 启用态迁移。主节点依据本地同步状态，从节点依据已同步且可读的名单文件；
// enabled 与 marker 在同一 UPDATE 内落位，后续启动不再覆盖用户显式关闭。
func MigrateLazyIPFeedEnableDefault() error {
	if err := retryLazyIPFeedResetIfPending(); err != nil {
		return fmt.Errorf("完成待重试的商业 IP 情报失权重置: %w", err)
	}
	database := db.GetDB()
	if database == nil {
		return errors.New("数据库未初始化")
	}
	var migrated bool
	if err := database.QueryRow(`SELECT COALESCE(lazy_ip_feed_enable_migrated,0) FROM global_config WHERE id=1`).Scan(&migrated); err != nil {
		return err
	}
	if migrated {
		return nil
	}
	var enabled bool
	if err := database.QueryRow(`SELECT EXISTS(SELECT 1 FROM lazysoft_ip_feed WHERE synced_at<>'' AND version<>'')`).Scan(&enabled); err != nil {
		return err
	}
	if !enabled {
		for _, list := range db.CommercialSystemLists() {
			entries, err := readThreatIplistEntries(list.Name)
			if err != nil {
				return fmt.Errorf("读取存量商业 IP 情报名单 %s: %w", list.Name, err)
			}
			if len(entries) > 0 {
				enabled = true
				break
			}
		}
	}
	_, err := database.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=?, lazy_ip_feed_enable_migrated=1 WHERE id=1 AND COALESCE(lazy_ip_feed_enable_migrated,0)=0`, enabled)
	return err
}

// lazyIPFeedResetPendingLocal 覆盖第一条持久化 UPDATE 本身失败的窗口：
// 失权意图先于任何 DB 写记录，只有 enabled=0 成功后才可清除。
var lazyIPFeedResetPendingLocal atomic.Bool
var lazyIPFeedResetGeneration atomic.Uint64
var lazyIPFeedResetWriteMu sync.Mutex

// IsLazyIPFeedResetPendingLocally 报告进程内尚未持久化的失权重置意图。
func IsLazyIPFeedResetPendingLocally() bool {
	return lazyIPFeedResetPendingLocal.Load()
}

// BeginLazyIPFeedExplicitWrite 让显式配置事务在自己的未提交视图中解析失权
// 重置。失败回滚时恢复旧本地态；若期间发生更新一代失权，则旧写不得覆盖它。
func BeginLazyIPFeedExplicitWrite() func(commit bool) {
	lazyIPFeedResetWriteMu.Lock()
	generation := lazyIPFeedResetGeneration.Load()
	previousPending := lazyIPFeedResetPendingLocal.Load()
	if lazyIPFeedResetGeneration.Load() == generation {
		lazyIPFeedResetPendingLocal.Store(false)
	}
	lazyIPFeedResetWriteMu.Unlock()
	return func(commit bool) {
		if commit {
			return
		}
		lazyIPFeedResetWriteMu.Lock()
		defer lazyIPFeedResetWriteMu.Unlock()
		if lazyIPFeedResetGeneration.Load() == generation {
			lazyIPFeedResetPendingLocal.Store(previousPending)
		}
	}
}

// resetLazyIPFeedAfterEntitlementLoss 先持久化重置意图，再关闭启用并完成
// 一次性迁移标记。第二步失败时 reset_pending=1 留库，供复权、安装或重启重试。
func resetLazyIPFeedAfterEntitlementLoss() error {
	lazyIPFeedResetWriteMu.Lock()
	generation := lazyIPFeedResetGeneration.Add(1)
	lazyIPFeedResetPendingLocal.Store(true)
	lazyIPFeedResetWriteMu.Unlock()
	database := db.GetDB()
	if database == nil {
		return errors.New("数据库未初始化")
	}
	if _, err := database.Exec(`UPDATE global_config SET lazy_ip_feed_reset_pending=1 WHERE id=1`); err != nil {
		return err
	}
	if _, err := database.Exec(`UPDATE global_config SET lazy_ip_feed_enabled=0, lazy_ip_feed_enable_migrated=1, lazy_ip_feed_reset_pending=0 WHERE id=1`); err != nil {
		return err
	}
	lazyIPFeedResetWriteMu.Lock()
	if lazyIPFeedResetGeneration.Load() == generation {
		lazyIPFeedResetPendingLocal.Store(false)
	}
	lazyIPFeedResetWriteMu.Unlock()
	return nil
}

// retryLazyIPFeedResetIfPending 在复权、内容安装和启动迁移前消费未完成重置。
// 本地原子标记覆盖第一步持久化失败；库内标记覆盖第二步失败及进程重启。
func retryLazyIPFeedResetIfPending() error {
	if lazyIPFeedResetPendingLocal.Load() {
		return resetLazyIPFeedAfterEntitlementLoss()
	}
	database := db.GetDB()
	if database == nil {
		return errors.New("数据库未初始化")
	}
	var pending bool
	if err := database.QueryRow(`SELECT COALESCE(lazy_ip_feed_reset_pending,0) FROM global_config WHERE id=1`).Scan(&pending); err != nil {
		return err
	}
	if pending {
		return resetLazyIPFeedAfterEntitlementLoss()
	}
	return nil
}

// completeLazyIPFeedEnableMigration 在新激活/新安装路径上只完成 marker，
// 绝不派生 enabled。安装前保守置位：后续文件或同步态写入失败也不会在下次
// 启动把本轮新内容误判为升级前存量内容而自动开启一级拦截。
func completeLazyIPFeedEnableMigration() error {
	database := db.GetDB()
	if database == nil {
		return errors.New("数据库未初始化")
	}
	_, err := database.Exec(`UPDATE global_config SET lazy_ip_feed_enable_migrated=1 WHERE id=1 AND COALESCE(lazy_ip_feed_enable_migrated,0)=0`)
	return err
}

// globalManagedIPFeedEntries 读取当前 last-known-good 托管 IP 情报。无需策略逐条
// 引用；失权或显式关闭均零发射，启用后非空同步文件丢失必须报错而不是静默放行。
// 批量渲染传入预载上下文以复用同一事务视角；无预载值时才读取全局 DB。
func globalManagedIPFeedEntries(securityCtxs ...*securityPolicyContext) ([]string, error) {
	if !entitlement.FeatureEnabled(entitlement.FeatureCommercialIP) || lazyIPFeedResetPendingLocal.Load() {
		return nil, nil
	}
	var enabled, resetPending bool
	if len(securityCtxs) > 0 && securityCtxs[0] != nil && securityCtxs[0].managedIPFeedEnabled != nil && securityCtxs[0].managedIPFeedResetPending != nil {
		enabled = *securityCtxs[0].managedIPFeedEnabled
		resetPending = *securityCtxs[0].managedIPFeedResetPending
	} else {
		database := db.GetDB()
		if database == nil {
			return nil, errors.New("数据库未初始化")
		}
		if err := database.QueryRow(`SELECT COALESCE(lazy_ip_feed_enabled,0), COALESCE(lazy_ip_feed_reset_pending,0) FROM global_config WHERE id=1`).Scan(&enabled, &resetPending); err != nil {
			return nil, err
		}
	}
	if !enabled || resetPending {
		return nil, nil
	}
	var entries []string
	for _, list := range db.CommercialSystemLists() {
		values, err := readThreatIplistEntries(list.Name)
		if err != nil {
			return nil, err
		}
		entries = append(entries, values...)
	}
	return wafiplist.AggregateIPEntries(entries), nil
}

var (
	// ErrLazySoftNotActivated 节点没有云端凭据（社区版构建或未激活）：情报类
	// 操作一律不可用，且不得向云端发起任何请求。
	ErrLazySoftNotActivated = errors.New("节点未激活专业版授权")
	// ErrLazySoftOfflineLicensed 节点由离线授权包激活：已激活但没有云端凭据（断网
	// 部署的常态），任何在线同步都做不了——原因要如实说，不能报成「未激活」。
	ErrLazySoftOfflineLicensed = errors.New("离线授权的节点没有云端凭据，无法在线同步；请导入新的离线授权包")
	// ErrLazySoftManifestKeyMissing 未配置云端清单签名公钥：下发物验不了签，
	// 不得下载、更不得落盘。
	ErrLazySoftManifestKeyMissing = errors.New("未配置云端签名公钥")
	// ErrLazySoftCloudNotConfigured 云端源未配置（装配期之前的窗口）。
	ErrLazySoftCloudNotConfigured = errors.New("未配置云端源")
	// ErrLazySoftContentFrozen 永久授权的内容更新服务已到期；功能保留，
	// 但任何任务、面板或云指令都不得再下载并安装新内容。
	ErrLazySoftContentFrozen = errors.New("永久授权的内容更新服务已到期")
)

// CommercialIPFeed 云端签名下发的商业 IP 情报库清单，字段与云端逐一对应。
// 白名单分级是云端众包防污染用的官方硬白名单，节点侧只校验形态、不落名单
// （节点有自己的信任名单机制）。
type CommercialIPFeed struct {
	Version        string   `json:"version"`
	GeneratedAt    string   `json:"generated_at"`
	Tier1CIDRs     []string `json:"tier1_cidrs"`
	Tier2CIDRs     []string `json:"tier2_cidrs"`
	WhitelistCIDRs []string `json:"whitelist_cidrs"`
	SHA256         string   `json:"sha256"`
	KeyID          string   `json:"key_id"`
	SignatureB64   string   `json:"signature_b64"`
}

// IPFeedState 最近一次成功同步的状态（节点本地，单行）。
type IPFeedState struct {
	Version     string `json:"version"`
	GeneratedAt string `json:"generated_at"`
	SHA256      string `json:"sha256"`
	Tier1Count  int    `json:"tier1_count"`
	Tier2Count  int    `json:"tier2_count"`
	Tier1Hash   string `json:"-"`
	Tier2Hash   string `json:"-"`
	SyncedAt    string `json:"synced_at"`
}

// IPFeedApplyResult 一次落盘的结果：两个分级是否发生内容变化，以及归一后的条数。
type IPFeedApplyResult struct {
	Tier1Changed bool
	Tier2Changed bool
	Tier1Count   int
	Tier2Count   int
}

// IPFeedSyncResult 一次同步的结果摘要（任务日志与手动同步接口共用）。
type IPFeedSyncResult struct {
	Version     string `json:"version"`
	GeneratedAt string `json:"generated_at"`
	Tier1Count  int    `json:"tier1_count"`
	Tier2Count  int    `json:"tier2_count"`
	Changed     bool   `json:"changed"`
}

// ---- 云端源与签名公钥（main 在配置载入后设置；测试指向假云端）----

type lazySoftCloudSettings struct {
	URL          string
	PublicKeyB64 string
}

var lazySoftCloud atomic.Pointer[lazySoftCloudSettings]

// ConfigureLazySoftCloud 设置云端源与清单签名公钥。
func ConfigureLazySoftCloud(cloudURL, publicKeyB64 string) {
	lazySoftCloud.Store(&lazySoftCloudSettings{
		URL:          strings.TrimRight(strings.TrimSpace(cloudURL), "/"),
		PublicKeyB64: strings.TrimSpace(publicKeyB64),
	})
}

// lazySoftNodeClient 带节点凭据的云端客户端：没有凭据（未激活或离线授权）
// 就不联网。需要验签的下发物由各自的同步函数先检查签名公钥。
func lazySoftNodeClient() (*LazySoftCloudClient, error) {
	token := strings.TrimSpace(entitlement.AgentToken())
	if token == "" {
		if entitlement.CurrentStatus().Active {
			return nil, ErrLazySoftOfflineLicensed
		}
		return nil, ErrLazySoftNotActivated
	}
	settings := lazySoftCloud.Load()
	if settings == nil || settings.URL == "" {
		return nil, ErrLazySoftCloudNotConfigured
	}
	return NewLazySoftCloudClient(settings.URL, entitlement.AgentToken), nil
}

func lazySoftManifestKey() string {
	if settings := lazySoftCloud.Load(); settings != nil {
		return settings.PublicKeyB64
	}
	return ""
}

// ParseAndVerifyIPFeed 解析并校验一份商业 IP 情报库。先验签再读内容：摘要
// 与清单自述一致、Ed25519 签名匹配配置的公钥、每个网段都能被名单引擎解析——
// 任何一步不过都返回错误且不出清单（调用方保留上次快照）。
func ParseAndVerifyIPFeed(raw []byte, publicKeyB64 string) (*CommercialIPFeed, error) {
	public, err := lazysoftsig.ParsePublicKey(publicKeyB64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrLazySoftManifestKeyMissing, err)
	}
	var feed CommercialIPFeed
	if err := json.Unmarshal(raw, &feed); err != nil {
		return nil, fmt.Errorf("商业 IP 情报库不是合法的 JSON: %w", err)
	}
	digest, err := lazysoftsig.IPFeedDigest(lazysoftsig.IPFeedManifest{
		Version:        feed.Version,
		GeneratedAt:    feed.GeneratedAt,
		Tier1CIDRs:     feed.Tier1CIDRs,
		Tier2CIDRs:     feed.Tier2CIDRs,
		WhitelistCIDRs: feed.WhitelistCIDRs,
	})
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(feed.SHA256), hex.EncodeToString(digest)) {
		return nil, errors.New("商业 IP 情报库摘要与内容不符")
	}
	if err := lazysoftsig.Verify(public, digest, feed.SignatureB64); err != nil {
		return nil, fmt.Errorf("商业 IP 情报库签名校验失败: %w", err)
	}
	for _, tier := range []struct {
		label string
		cidrs []string
	}{{"一级", feed.Tier1CIDRs}, {"二级", feed.Tier2CIDRs}, {"白名单", feed.WhitelistCIDRs}} {
		for _, cidr := range tier.cidrs {
			if _, err := wafiplist.ParseIPEntry(cidr); err != nil {
				return nil, fmt.Errorf("商业 IP 情报库%s名单含无法解析的网段 %q", tier.label, cidr)
			}
		}
	}
	return &feed, nil
}

// syncCommercialIPFeed 拉取、验签并落盘商业 IP 情报库。
func syncCommercialIPFeed(ctx context.Context) (IPFeedSyncResult, error) {
	var out IPFeedSyncResult
	// 写面前的角色门（与威胁库更新同口径）：从节点零写——名单由主节点同步。
	if err := updateRunWriteGate(ctx); err != nil {
		return out, err
	}
	client, err := lazySoftNodeClient()
	if err != nil {
		return out, err
	}
	// 验不了签的清单不下载（未配置签名公钥）。
	if strings.TrimSpace(lazySoftManifestKey()) == "" {
		return out, ErrLazySoftManifestKeyMissing
	}
	raw, err := client.DownloadIPFeed(ctx)
	if err != nil {
		return out, fmt.Errorf("下载商业 IP 情报库失败: %w", err)
	}
	feed, err := ParseAndVerifyIPFeed(raw, lazySoftManifestKey())
	if err != nil {
		return out, err
	}
	applied, err := applyCommercialIPFeed(feed)
	if err != nil {
		return out, err
	}
	if applied.Tier1Changed || applied.Tier2Changed {
		convergeCommercialLists("lazysoft_ip_feed")
	}
	return IPFeedSyncResult{
		Version: feed.Version, GeneratedAt: feed.GeneratedAt,
		Tier1Count: applied.Tier1Count, Tier2Count: applied.Tier2Count,
		Changed: applied.Tier1Changed || applied.Tier2Changed,
	}, nil
}

// commercialIPFeedMu 串行化商业名单的写/清理与离线快照恢复，防止第二级失败
// 回滚时并发更新又把另一级覆盖回去。
var commercialIPFeedMu sync.Mutex

// applyCommercialIPFeed 把验签后的清单落成两个内置只读名单并记录同步状态。
// 内容未变（哈希一致且名单文件可用）零写入。
func applyCommercialIPFeed(feed *CommercialIPFeed) (IPFeedApplyResult, error) {
	commercialIPFeedMu.Lock()
	defer commercialIPFeedMu.Unlock()
	return applyCommercialIPFeedLocked(feed)
}

func applyCommercialIPFeedLocked(feed *CommercialIPFeed) (IPFeedApplyResult, error) {
	var out IPFeedApplyResult
	// 下载到落盘之间的降级窗口复核（与威胁库成功写路径同一不变量）。
	if err := updateRunWriteGate(nil); err != nil {
		return out, err
	}
	if err := retryLazyIPFeedResetIfPending(); err != nil {
		return out, fmt.Errorf("完成待重试的商业 IP 情报失权重置: %w", err)
	}
	if err := completeLazyIPFeedEnableMigration(); err != nil {
		return out, fmt.Errorf("完成商业 IP 情报启用迁移标记: %w", err)
	}
	state, err := CommercialIPFeedState()
	if err != nil {
		return out, err
	}
	tier1 := wafiplist.AggregateIPEntries(feed.Tier1CIDRs)
	tier2 := wafiplist.AggregateIPEntries(feed.Tier2CIDRs)
	if out.Tier1Changed, err = writeCommercialTierList(commercialTier1Source, tier1, state.Tier1Hash); err != nil {
		return out, err
	}
	if out.Tier2Changed, err = writeCommercialTierList(commercialTier2Source, tier2, state.Tier2Hash); err != nil {
		return out, err
	}
	out.Tier1Count, out.Tier2Count = len(tier1), len(tier2)
	if db.DB == nil {
		return out, errors.New("数据库未初始化")
	}
	_, err = db.DB.Exec(`UPDATE lazysoft_ip_feed SET version=?, generated_at=?, sha256=?, tier1_count=?, tier2_count=?, tier1_hash=?, tier2_hash=?, synced_at=? WHERE id=1`,
		feed.Version, feed.GeneratedAt, strings.ToLower(feed.SHA256), len(tier1), len(tier2),
		commercialListHash(tier1), commercialListHash(tier2), time.Now().UTC().Format(crsTimeLayout))
	return out, err
}

// commercialIPFeedFileSnapshot 记录一个受影响文件是否存在及其原始字节/权限。
type commercialIPFeedFileSnapshot struct {
	path   string
	data   []byte
	mode   os.FileMode
	exists bool
}

type commercialIPListRowSnapshot struct {
	id          int64
	name        string
	description sql.NullString
	category    sql.NullString
	entries     sql.NullString
	createdBy   sql.NullInt64
	createdAt   sql.NullString
	updatedBy   sql.NullInt64
	updatedAt   sql.NullString
	system      sql.NullInt64
}

type commercialIPFeedSnapshot struct {
	state          IPFeedState
	files          []commercialIPFeedFileSnapshot
	listRows       []commercialIPListRowSnapshot
	clusterVersion int64
}

func captureCommercialIPFeed() (commercialIPFeedSnapshot, error) {
	state, err := CommercialIPFeedState()
	if err != nil {
		return commercialIPFeedSnapshot{}, err
	}
	snapshot := commercialIPFeedSnapshot{state: state}
	database := db.GetDB()
	if database == nil {
		return commercialIPFeedSnapshot{}, errors.New("快照商业 IP 情报库：数据库未初始化")
	}
	if err := database.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&snapshot.clusterVersion); err != nil {
		return commercialIPFeedSnapshot{}, err
	}
	// 快照完整保留同名用户行/系统行的原始 ID 与可空列，回滚不是简单删系统行。
	for _, sl := range db.CommercialSystemLists() {
		rows, queryErr := database.Query(`SELECT id,name,description,category,entries,created_by,created_at,updated_by,updated_at,system FROM security_ip_lists WHERE name=? ORDER BY id`, sl.Name)
		if queryErr != nil {
			return commercialIPFeedSnapshot{}, queryErr
		}
		for rows.Next() {
			var row commercialIPListRowSnapshot
			if err := rows.Scan(&row.id, &row.name, &row.description, &row.category, &row.entries, &row.createdBy, &row.createdAt, &row.updatedBy, &row.updatedAt, &row.system); err != nil {
				rows.Close()
				return commercialIPFeedSnapshot{}, err
			}
			snapshot.listRows = append(snapshot.listRows, row)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return commercialIPFeedSnapshot{}, err
		}
		rows.Close()
	}
	for _, sl := range db.CommercialSystemLists() {
		for _, suffix := range []string{".iplist", ".iplist.fast"} {
			path := filepath.Join(wafDir, "threat-"+sl.Source+suffix)
			entry := commercialIPFeedFileSnapshot{path: path}
			info, statErr := os.Stat(path)
			switch {
			case errors.Is(statErr, os.ErrNotExist):
				snapshot.files = append(snapshot.files, entry)
				continue
			case statErr != nil:
				return commercialIPFeedSnapshot{}, statErr
			case !info.Mode().IsRegular():
				return commercialIPFeedSnapshot{}, fmt.Errorf("商业名单快照 %s 不是普通文件", path)
			}
			entry.data, err = os.ReadFile(path)
			if err != nil {
				return commercialIPFeedSnapshot{}, err
			}
			entry.mode, entry.exists = info.Mode().Perm(), true
			snapshot.files = append(snapshot.files, entry)
		}
	}
	return snapshot, nil
}

func restoreCommercialIPFeed(snapshot commercialIPFeedSnapshot) error {
	var errs []error
	for _, entry := range snapshot.files {
		if entry.exists {
			if err := writeFileAtomicSynced(entry.path, entry.data, entry.mode); err != nil {
				errs = append(errs, err)
			}
		} else if err := os.Remove(entry.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	database := db.GetDB()
	if database == nil {
		errs = append(errs, errors.New("恢复商业 IP 情报库状态：数据库未初始化"))
		return errors.Join(errs...)
	}
	// 删除本轮可能新建的行，再按原 ID/原可空值恢复完整旧集合；策略 refs 因 ID
	// 逐字恢复而继续指向同一行。cluster_version 最后恢复，覆盖这些 DB 操作的触发器。
	for _, sl := range db.CommercialSystemLists() {
		if _, err := database.Exec(`DELETE FROM security_ip_lists WHERE name=?`, sl.Name); err != nil {
			errs = append(errs, err)
		}
	}
	for _, row := range snapshot.listRows {
		_, err := database.Exec(`INSERT INTO security_ip_lists (id,name,description,category,entries,created_by,created_at,updated_by,updated_at,system) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			row.id, row.name, row.description, row.category, row.entries, row.createdBy, row.createdAt, row.updatedBy, row.updatedAt, row.system)
		if err != nil {
			errs = append(errs, err)
		}
	}
	state := snapshot.state
	_, err := database.Exec(`UPDATE lazysoft_ip_feed SET version=?, generated_at=?, sha256=?, tier1_count=?, tier2_count=?, tier1_hash=?, tier2_hash=?, synced_at=? WHERE id=1`,
		state.Version, state.GeneratedAt, state.SHA256, state.Tier1Count, state.Tier2Count, state.Tier1Hash, state.Tier2Hash, state.SyncedAt)
	if err != nil {
		errs = append(errs, err)
	}
	if _, err := database.Exec(`UPDATE global_config SET cluster_version=? WHERE id=1`, snapshot.clusterVersion); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// applyOfflineIPFeedAtomic 在两个名单文件与同步态之间提供失败回滚。所有输入
// 已先经 ValidateOfflineIPFeed 校验；任一后续写失败都恢复进入本轮前的真实字节与行。
func applyOfflineIPFeedAtomic(feed *CommercialIPFeed) (IPFeedApplyResult, error) {
	commercialIPFeedMu.Lock()
	defer commercialIPFeedMu.Unlock()
	snapshot, err := captureCommercialIPFeed()
	if err != nil {
		return IPFeedApplyResult{}, fmt.Errorf("快照原商业 IP 情报库失败: %w", err)
	}
	out, applyErr := applyCommercialIPFeedLocked(feed)
	if applyErr == nil {
		return out, nil
	}
	if restoreErr := restoreCommercialIPFeed(snapshot); restoreErr != nil {
		return IPFeedApplyResult{}, errors.Join(applyErr, fmt.Errorf("恢复原商业 IP 情报库失败: %w", restoreErr))
	}
	return IPFeedApplyResult{}, applyErr
}

// commercialTierWriter 是名单编译写盘的测试缝；生产始终使用既有真实写入器。
var commercialTierWriter = writeThreatIplistCompiled

// writeCommercialTierList 写一个分级的名单。空分级清掉名单文件（云端合法地
// 下发空集时不得留下过期名单）；哈希一致且文件可用时零写入；名单行缺失时补建
// （首次同步或备份还原后）并递增集群版本，让从节点拿到新的名单行。
func writeCommercialTierList(source string, entries []string, storedHash string) (bool, error) {
	if len(entries) == 0 {
		return removeCommercialTierFiles(source)
	}
	newHash := commercialListHash(entries)
	if storedHash != "" && storedHash == newHash && !threatFilesUnusable(source) {
		return false, nil
	}
	name := db.ThreatListNameBySource(source)
	if name == "" {
		return false, fmt.Errorf("源 %s 未登记商业情报名单", source)
	}
	created, err := db.EnsureSystemIPList(db.DB, name, commercialListDescription(source), "恶意 IP")
	if err != nil {
		return false, fmt.Errorf("创建商业情报名单 %s 失败: %w", name, err)
	}
	if created {
		if err := BumpClusterVersion(context.Background(), db.DB); err != nil {
			return false, fmt.Errorf("商业情报名单 %s 已创建但集群版本未递增: %w", name, err)
		}
	}
	if err := commercialTierWriter(filepath.Join(wafDir, "threat-"+source+".iplist"), entries); err != nil {
		return false, fmt.Errorf("写入商业情报名单 %s 失败: %w", name, err)
	}
	return true, nil
}

// removeCommercialTierFiles 清掉一个分级的名单文件与编译产物；返回是否真的删了。
func removeCommercialTierFiles(source string) (bool, error) {
	wafFileMu.Lock()
	defer wafFileMu.Unlock()
	removed := false
	for _, path := range []string{filepath.Join(wafDir, "threat-"+source+".iplist.fast"), filepath.Join(wafDir, "threat-"+source+".iplist")} {
		if err := os.Remove(path); err == nil {
			removed = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return removed, fmt.Errorf("清除商业情报名单 %s 失败: %w", source, err)
		}
	}
	return removed, nil
}

// commercialListHash 名单内容哈希（归一后逐行拼接）。
func commercialListHash(entries []string) string {
	if len(entries) == 0 {
		return ""
	}
	sum := sha256.Sum256([]byte(strings.Join(entries, "\n")))
	return hex.EncodeToString(sum[:])
}

func commercialListDescription(source string) string {
	for _, sl := range db.CommercialSystemLists() {
		if sl.Source == source {
			return sl.Description
		}
	}
	return ""
}

// purgeCommercialIPFeed 清除付费情报的内容与同步态，但保留 system 名单行和策略
// 引用。loadIPListEntriesVia 的授权门会把这些引用渲染为空集，因此即使清理遇到
// I/O 错误，失权节点也不会继续消费旧文件；配置仍可正常生成与应用。
func purgeCommercialIPFeed() error {
	commercialIPFeedMu.Lock()
	defer commercialIPFeedMu.Unlock()
	var errs []error
	for _, sl := range db.CommercialSystemLists() {
		if _, err := removeCommercialTierFiles(sl.Source); err != nil {
			errs = append(errs, err)
		}
	}
	if db.GetDB() == nil {
		return errors.Join(errs...)
	}
	_, err := db.GetDB().Exec(`UPDATE lazysoft_ip_feed SET version='', generated_at='', sha256='', tier1_count=0, tier2_count=0, tier1_hash='', tier2_hash='', synced_at='' WHERE id=1`)
	if err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// convergeCommercialLists 名单内容变化后的引用面收敛：与威胁库同一套热路径
// （投影重写零重载），热路径未证实收敛时回退一次配置重载。
func convergeCommercialLists(reason string) {
	if threatProjectionRefresher != nil {
		if hot, err := threatProjectionRefresher(); err == nil && hot == ProjectionConverged {
			return
		}
	}
	if threatReloader != nil {
		err := threatReloader()
		recordSystemReloadAudit(reason, err)
	}
}

// CommercialIPFeedState 读取最近一次成功同步的状态；行不存在时返回零值。
func CommercialIPFeedState() (IPFeedState, error) {
	var state IPFeedState
	database := db.GetDB()
	if database == nil {
		return state, errors.New("数据库未初始化")
	}
	err := database.QueryRow(`SELECT version, generated_at, sha256, tier1_count, tier2_count, tier1_hash, tier2_hash, synced_at FROM lazysoft_ip_feed WHERE id=1`).
		Scan(&state.Version, &state.GeneratedAt, &state.SHA256, &state.Tier1Count, &state.Tier2Count, &state.Tier1Hash, &state.Tier2Hash, &state.SyncedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return IPFeedState{}, nil
	}
	return state, err
}

// commercialTierEmpty 报告一个商业分级在「名单文件不存在」时是否应按空集读取：
// 本节点从未同步过（从节点、新还原的节点——名单尚未到达）或最近一次同步的
// 就是空集。非空同步之后文件丢失仍是读取失败（fail-closed，引用策略走严格模式）。
func commercialTierEmpty(source string) bool {
	// 只对商业情报库的两个源生效：威胁库源的文件缺失仍是读取失败（引用策略
	// 走严格模式跳过渲染），不得被这里放宽成空集。
	if !db.IsCommercialThreatSource(source) {
		return false
	}
	state, err := CommercialIPFeedState()
	if err != nil {
		return false
	}
	if state.SyncedAt == "" {
		return true
	}
	switch source {
	case commercialTier1Source:
		return state.Tier1Count == 0
	case commercialTier2Source:
		return state.Tier2Count == 0
	}
	return false
}

// CommercialTierEntryCounts 两个分级当前的条数（名单名 → 条数），供名单页展示。
func CommercialTierEntryCounts() map[string]int {
	state, err := CommercialIPFeedState()
	if err != nil {
		return nil
	}
	return map[string]int{
		db.ThreatListNameBySource(commercialTier1Source): state.Tier1Count,
		db.ThreatListNameBySource(commercialTier2Source): state.Tier2Count,
	}
}

// StripCommercialThreatFiles 返回去掉商业情报名单文件的导出视图（不改写原
// bundle）。lbbak 导出专用：付费内容不随配置备份迁移——还原到别的节点既不该
// 带走商业情报库，也不该让没有授权的节点持有它。
func StripCommercialThreatFiles(bundle *WafFileBundle) *WafFileBundle {
	if bundle == nil {
		return nil
	}
	stripped := *bundle
	stripped.ThreatFiles = nil
	for _, entry := range bundle.ThreatFiles {
		if db.IsCommercialThreatSource(entry.Name) {
			continue
		}
		stripped.ThreatFiles = append(stripped.ThreatFiles, entry)
	}
	return &stripped
}
