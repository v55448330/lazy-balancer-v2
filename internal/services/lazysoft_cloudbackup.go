package services

// 云备份（专业版）：把配置备份在节点侧加密后上传到 LazySoft 云端；云端零知识——
// 只存密文，既不能解密也不能查看内容。数据密钥随机生成，分别用节点设备密钥与
// 租户恢复密钥各包装一份：上传节点凭设备密钥恢复，其他节点凭恢复密钥恢复。
// 密文按 8 MiB 分块、逐块独立认证加密，支持断点续传。

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"lazy-balancer-v2/internal/atomicfile"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// CloudBackupTaskID 云备份任务。
const CloudBackupTaskID = "cloud-backup"

// cloudBackupChunkSize 单个分块的明文上限。
const cloudBackupChunkSize = 8 << 20

// cloudBackupMaxPlaintext 明文大小的硬上限，与下载侧的读取上限一致（超过该值的
// 备份体在下载时就会被截断，解密层不可能完整收到）。
const cloudBackupMaxPlaintext = int64(4) << 30

// 云端备份失败的稳定键（面板按界面语言展示）。
const (
	CloudBackupErrorQuota               = "cloudbackup.quotaExceeded"
	CloudBackupErrorCloud               = "cloudbackup.cloudFailed"
	CloudBackupErrorExport              = "cloudbackup.exportFailed"
	CloudBackupErrorKey                 = "cloudbackup.keyFailed"
	CloudBackupErrorIntegrity           = "cloudbackup.integrityFailed"
	CloudBackupErrorRecoveryKeyRequired = "cloudbackup.recoveryKeyRequired"
	CloudBackupErrorNotFound            = "cloudbackup.notFound"
)

var (
	ErrCloudBackupQuotaExceeded       = errors.New("云端备份配额已满")
	ErrCloudBackupIntegrity           = errors.New("云端备份校验失败")
	ErrCloudBackupKeys                = errors.New("云端备份密钥不可用")
	ErrCloudBackupRecoveryKeyRequired = errors.New("cloud backup recovery key required")
	// ErrCloudBackupNotFound 云端没有这份备份，或它不属于本节点所在的租户。
	ErrCloudBackupNotFound = errors.New("云端备份不存在")
)

// CloudBackupChunkError 某个分块解密或校验失败。
type CloudBackupChunkError struct {
	Index int
	Err   error
}

func (e *CloudBackupChunkError) Error() string {
	return fmt.Sprintf("备份分块 %d 校验失败: %v", e.Index, e.Err)
}
func (e *CloudBackupChunkError) Unwrap() error { return e.Err }

// CloudBackupHeader 备份头（明文，随密文一起上传；同时作为每个分块的附加认证数据）。
type CloudBackupHeader struct {
	Format          string   `json:"format"`
	Version         int      `json:"version"`
	NodeID          string   `json:"node_id,omitempty"`
	TenantID        string   `json:"tenant_id,omitempty"`
	LBVersion       string   `json:"lb_version"`
	CreatedAt       string   `json:"created_at"`
	Sections        []string `json:"sections"`
	PlaintextSHA256 string   `json:"plaintext_sha256"`
	PlaintextSize   int64    `json:"plaintext_size"`
	ChunkSize       int      `json:"chunk_size"`
	ChunkCount      int      `json:"chunk_count"`
	WrapDevice      string   `json:"wrap_device"`           // 设备密钥包装的数据密钥
	WrapTenant      string   `json:"wrap_tenant,omitempty"` // 租户恢复密钥包装的数据密钥
}

// CloudBackupMeta 一次备份的来源信息。
type CloudBackupMeta struct {
	NodeID    string
	TenantID  string
	LBVersion string
	Sections  []string
}

// CloudBackupState 节点本地的云备份运行态。
type CloudBackupState struct {
	LastRunAt    string `json:"last_run_at"`
	LastResult   string `json:"last_result"` // success | failed
	LastErrorKey string `json:"last_error_key,omitempty"`
}

var (
	cloudBackupDataDir  string
	cloudBackupExporter func(ctx context.Context, sectionsRaw string) ([]byte, []string, error)
)

// SetCloudBackupDataDir 云备份密钥文件的存放根目录（装配时由 main 注入；空 = 不可用）。
func SetCloudBackupDataDir(dir string) { cloudBackupDataDir = strings.TrimSpace(dir) }

// SetCloudBackupExporter 注入「导出配置备份」的入口（复用面板现有的 lbbak 导出）；
// sectionsRaw 是云备份计划里备份范围的存储原文（JSON 数组；空 = 全部分区）。
func SetCloudBackupExporter(fn func(ctx context.Context, sectionsRaw string) ([]byte, []string, error)) {
	cloudBackupExporter = fn
}

// ---- 设置 ----

// CloudBackupPlan 云备份计划：与本地自动备份同一组字段——频率（daily / weekly /
// monthly）、备份时间（HH:MM）、日期（每周 1–7 / 每月 1–28）、云端保留份数与备份范围
// （JSON 数组原文；空 = 全部分区）。面板的两个页签用同一份表单，云端只多上传与下载。
type CloudBackupPlan struct {
	Frequency string
	Time      string
	Day       int
	Keep      int
	Sections  string
}

// 云端保留份数区间 1–90：90 是云端与用户端共同的硬上限，超出后按最旧优先滚动覆盖
// （2026-12-22 约定）。默认值见 db.DefaultCloudBackupKeep。
const (
	cloudBackupKeepMin = 1
	cloudBackupKeepMax = 90
)

// DefaultCloudBackupPlan 云备份计划的治理默认（与自动备份同源）。
func DefaultCloudBackupPlan() CloudBackupPlan {
	return CloudBackupPlan{
		Frequency: db.DefaultAutoBackupFrequency,
		Time:      db.DefaultAutoBackupTime,
		Day:       db.DefaultAutoBackupDay,
		Keep:      db.DefaultCloudBackupKeep,
		Sections:  db.DefaultAutoBackupSections,
	}
}

// CloudBackupSettings 读取云备份设置（开关与计划）。
func CloudBackupSettings() (enabled bool, plan CloudBackupPlan, err error) {
	def := DefaultCloudBackupPlan()
	database := db.GetDB()
	if database == nil {
		return false, def, errors.New("数据库未初始化")
	}
	err = database.QueryRow(`SELECT COALESCE(cloud_backup_enabled,?), COALESCE(cloud_backup_frequency,?), COALESCE(cloud_backup_time,?), COALESCE(cloud_backup_day,?), COALESCE(cloud_backup_keep,?), COALESCE(cloud_backup_sections,?) FROM global_config WHERE id=1`,
		db.DefaultCloudBackupEnabled, def.Frequency, def.Time, def.Day, db.DefaultCloudBackupKeep, def.Sections).
		Scan(&enabled, &plan.Frequency, &plan.Time, &plan.Day, &plan.Keep, &plan.Sections)
	if err != nil {
		return false, def, err
	}
	// 读侧收敛日期（与自动备份同口径）：集群同步等带外写入的越界值不得让调度静默停摆。
	plan.Day = normalizeAutoBackupDay(plan.Frequency, plan.Day)
	return enabled, plan, nil
}

// SetCloudBackupSettings 写入云备份设置并立即对齐任务调度。计划按自动备份同一口径校验。
func SetCloudBackupSettings(enabled bool, plan CloudBackupPlan) error {
	if err := validateCloudBackupPlan(plan); err != nil {
		return err
	}
	// 云服务关闭期间不允许打开云备份：界面置灰之外的服务层纵深门。
	if enabled && !cloudOutboundAllowed() {
		return ErrCloudServicesDisabled
	}
	database := db.GetDB()
	if database == nil {
		return errors.New("数据库未初始化")
	}
	if _, err := database.Exec(`UPDATE global_config SET cloud_backup_enabled=?, cloud_backup_frequency=?, cloud_backup_time=?, cloud_backup_day=?, cloud_backup_keep=?, cloud_backup_sections=? WHERE id=1`,
		enabled, plan.Frequency, plan.Time, plan.Day, plan.Keep, plan.Sections); err != nil {
		return err
	}
	on, _ := CloudBackupEnabledState()
	applyBusinessTaskLoop(CloudBackupTaskID, on)
	return nil
}

// validateCloudBackupPlan 全形状校验：频率三档、两位补零的 HH:MM、日期区间、保留份数
// 1–90、备份范围是非空字符串数组（分类键是否可用由导出侧的同一名单把关）。
func validateCloudBackupPlan(plan CloudBackupPlan) error {
	switch plan.Frequency {
	case "daily", "weekly", "monthly":
	default:
		return fmt.Errorf("云备份频率 %q 不合法", plan.Frequency)
	}
	if !ValidScheduleHHMM(plan.Time) {
		return fmt.Errorf("云备份时间 %q 不合法", plan.Time)
	}
	if plan.Day < 1 || plan.Day > autoBackupDayHigh(plan.Frequency) {
		return fmt.Errorf("云备份日期 %d 超出 %s 的区间", plan.Day, plan.Frequency)
	}
	if plan.Keep < cloudBackupKeepMin || plan.Keep > cloudBackupKeepMax {
		return fmt.Errorf("云端保留份数 %d 不合法", plan.Keep)
	}
	var sections []string
	if err := json.Unmarshal([]byte(plan.Sections), &sections); err != nil || len(sections) == 0 {
		return errors.New("云备份备份范围为空或不是字符串数组")
	}
	return nil
}

// CloudBackupEnabledState 任务调度门：设置开启且授权含云端能力并有节点凭据。
func CloudBackupEnabledState() (enabled, known bool) {
	on, _, err := CloudBackupSettings()
	if err != nil {
		return false, false
	}
	return on && cloudBackupLicensed(), true
}

func cloudBackupLicensed() bool {
	return CloudOptIn() && entitlement.FeatureEnabled(entitlement.FeatureCloudMgmt) && strings.TrimSpace(entitlement.AgentToken()) != ""
}

// CloudBackupLicensed 当前节点能否使用云备份（云服务已开启、授权含云端能力且有节点凭据）。
func CloudBackupLicensed() bool { return cloudBackupLicensed() }

// ListCloudBackups 列出本租户在云端的备份（只有元数据，云端不持有明文）。
func ListCloudBackups(ctx context.Context) ([]LazySoftCloudBackup, error) {
	client, err := lazySoftNodeClient()
	if err != nil {
		return nil, err
	}
	list, err := client.CloudBackupList(ctx)
	if err != nil {
		return nil, err
	}
	if list == nil {
		list = []LazySoftCloudBackup{}
	}
	return list, nil
}

// FetchCloudBackupPlaintext 下载并解开一份云端备份：本节点上传的凭设备密钥，
// 其他节点上传的凭恢复密钥（配合云控制台签发的恢复票）。
func FetchCloudBackupPlaintext(ctx context.Context, backupID, ticket, recoveryKey string) ([]byte, error) {
	if cloudBackupDataDir == "" {
		return nil, ErrCloudBackupKeys
	}
	client, err := lazySoftNodeClient()
	if err != nil {
		return nil, err
	}
	raw, err := client.CloudBackupDownload(ctx, backupID, ticket)
	if err != nil {
		return nil, err
	}
	header, chunks, err := DecodeCloudBackup(raw)
	if err != nil {
		return nil, err
	}
	var devicePriv *ecdh.PrivateKey
	if priv, err := loadOrCreateDeviceKey(cloudBackupDataDir); err == nil {
		devicePriv = priv
	}
	return OpenCloudBackup(header, chunks, devicePriv, strings.TrimSpace(recoveryKey))
}

// CloudBackupErrorKeyFor 把一次云备份失败折成稳定键（面板按界面语言展示）。
func CloudBackupErrorKeyFor(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrCloudBackupQuotaExceeded):
		return CloudBackupErrorQuota
	case errors.Is(err, ErrCloudBackupIntegrity):
		return CloudBackupErrorIntegrity
	case errors.Is(err, ErrCloudBackupRecoveryKeyRequired):
		return CloudBackupErrorRecoveryKeyRequired
	case errors.Is(err, ErrCloudBackupKeys):
		return CloudBackupErrorKey
	case errors.Is(err, ErrCloudBackupNotFound):
		return CloudBackupErrorNotFound
	default:
		return CloudBackupErrorCloud
	}
}

// nextCloudBackupSlot 云备份的下一执行槽：与自动备份同一套推算（到点执行、漏跑补跑、
// 运行后从已执行的槽步进）；last_run 取云备份运行态的上次备份时间（UTC 秒级）。
func nextCloudBackupSlot(now time.Time) (time.Time, bool) {
	if db.GetDB() == nil {
		return time.Time{}, false
	}
	enabled, plan, err := CloudBackupSettings()
	if err != nil {
		logScheduleReadFailure("schedule-read-cloud-backup", err)
		return time.Time{}, false
	}
	logScheduleReadRecovered("schedule-read-cloud-backup")
	var lastRun *time.Time
	if state, err := CloudBackupRunState(); err == nil && state.LastRunAt != "" {
		if at, perr := time.ParseInLocation(crsTimeLayout, state.LastRunAt, time.UTC); perr == nil {
			lastRun = &at
		}
	}
	return nextBackupPlanSlot(now, backupPlanRow{enabled: enabled, freq: plan.Frequency, hhmm: plan.Time, day: plan.Day, lastRun: lastRun},
		"schedule-cloud-backup-invalid")
}

// CloudBackupRunState 读取最近一次备份的运行态。
func CloudBackupRunState() (CloudBackupState, error) {
	var state CloudBackupState
	database := db.GetDB()
	if database == nil {
		return state, errors.New("数据库未初始化")
	}
	err := database.QueryRow(`SELECT COALESCE(last_run_at,''), COALESCE(last_result,''), COALESCE(last_error_key,'') FROM lazysoft_cloud_backup_state WHERE id=1`).
		Scan(&state.LastRunAt, &state.LastResult, &state.LastErrorKey)
	return state, err
}

func setCloudBackupState(result, errKey string) {
	if database := db.GetDB(); database != nil {
		_, _ = database.Exec(`UPDATE lazysoft_cloud_backup_state SET last_run_at=?, last_result=?, last_error_key=? WHERE id=1`,
			time.Now().UTC().Format(crsTimeLayout), result, errKey)
	}
}

// cloudBackupLastRunAt 心跳携带的最近一次云备份时间。
func cloudBackupLastRunAt() string {
	state, err := CloudBackupRunState()
	if err != nil {
		return ""
	}
	return state.LastRunAt
}

// ---- 密钥 ----

// loadOrCreateDeviceKey 节点设备密钥（X25519）：落 <data>/license/device_key，0600。
func loadOrCreateDeviceKey(dataDir string) (*ecdh.PrivateKey, error) {
	if dataDir == "" {
		return nil, ErrCloudBackupKeys
	}
	path := filepath.Join(dataDir, "license", "device_key")
	if raw, err := os.ReadFile(path); err == nil {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			return nil, fmt.Errorf("%w: 设备密钥文件损坏", ErrCloudBackupKeys)
		}
		return ecdh.X25519().NewPrivateKey(seed)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	seed := priv.Bytes()
	if len(seed) == 64 {
		seed = seed[:32]
	}
	if err := writeSecretFile(path, []byte(base64.StdEncoding.EncodeToString(seed)+"\n")); err != nil {
		return nil, err
	}
	return priv, nil
}

// tenantPublicKey 本节点记录的租户恢复密钥公钥。
func tenantPublicKey(dataDir string) (*ecdh.PublicKey, error) {
	if dataDir == "" {
		return nil, ErrCloudBackupKeys
	}
	raw, err := os.ReadFile(filepath.Join(dataDir, "license", "tenant_pub"))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCloudBackupKeys, err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil, fmt.Errorf("%w: 租户公钥文件损坏", ErrCloudBackupKeys)
	}
	return ecdh.X25519().NewPublicKey(seed)
}

func writeSecretFile(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	// 密钥文件经原子写落盘（0600）：不留下半写的密钥，也不绕过落盘守卫。
	return atomicfile.WriteAtomic(path, content, 0o600)
}

// syncTenantPublicKey reads and caches an existing tenant public key. It never
// creates one: only the explicit recovery-key UI flow may call the PUT endpoint.
func syncTenantPublicKey(ctx context.Context, client *LazySoftCloudClient) (bool, error) {
	if cloudBackupDataDir == "" {
		return false, ErrCloudBackupKeys
	}
	existing, found, err := client.CloudBackupTenantKey(ctx)
	if err != nil || !found {
		return found, err
	}
	pub, err := base64.StdEncoding.DecodeString(existing)
	if err != nil {
		return false, fmt.Errorf("%w: 云端公钥不可解析", ErrCloudBackupKeys)
	}
	if _, err := ecdh.X25519().NewPublicKey(pub); err != nil {
		return false, fmt.Errorf("%w: 云端公钥无效", ErrCloudBackupKeys)
	}
	pubPath := filepath.Join(cloudBackupDataDir, "license", "tenant_pub")
	if err := writeSecretFile(pubPath, []byte(existing+"\n")); err != nil {
		return false, fmt.Errorf("%w: 保存租户公钥失败: %v", ErrCloudBackupKeys, err)
	}
	return true, nil
}

var tenantKeyEnsureMu sync.Mutex

func tenantPendingPrivPath(dataDir string) string {
	return filepath.Join(dataDir, "license", "tenant_key_pending")
}

func loadPendingTenantPriv(dataDir string) *ecdh.PrivateKey {
	raw, err := os.ReadFile(tenantPendingPrivPath(dataDir))
	if err != nil {
		return nil
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return nil
	}
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil
	}
	return priv
}

func clearPendingTenantPriv(dataDir string) {
	_ = os.Remove(tenantPendingPrivPath(dataDir))
}

// EnsureTenantKey 保证云端有本租户的恢复密钥公钥。云端没有时由本节点生成密钥对、
// 上传公钥并把恢复密钥（私钥）返回给用户——只此一次；云端确认前私钥暂存本机 0600
// pending 文件，若上传响应丢失（502/超时）但云端已落库同一把公钥，重试仍能交付配对私钥。
func EnsureTenantKey(ctx context.Context) (recoveryKey string, created bool, err error) {
	if cloudBackupDataDir == "" {
		return "", false, ErrCloudBackupKeys
	}
	tenantKeyEnsureMu.Lock()
	defer tenantKeyEnsureMu.Unlock()
	dataDir := cloudBackupDataDir
	client, err := lazySoftNodeClient()
	if err != nil {
		return "", false, err
	}
	found, err := syncTenantPublicKey(ctx, client)
	if err != nil {
		return "", false, err
	}
	if found {
		if localRaw, readErr := os.ReadFile(filepath.Join(dataDir, "license", "tenant_pub")); readErr == nil {
			if pending := loadPendingTenantPriv(dataDir); pending != nil {
				if base64.StdEncoding.EncodeToString(pending.PublicKey().Bytes()) == strings.TrimSpace(string(localRaw)) {
					clearPendingTenantPriv(dataDir)
					return FormatRecoveryKey(pending), true, nil
				}
				// 云端公钥属于另一把密钥：本机 pending 已失效，绝不交付不配对私钥。
				clearPendingTenantPriv(dataDir)
			}
		}
		return "", false, nil
	}
	priv := loadPendingTenantPriv(dataDir)
	if priv == nil {
		priv, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", false, err
		}
	}
	seed := priv.Bytes()
	if len(seed) == 64 {
		seed = seed[:32]
	}
	// 私钥先落 0600 pending、公钥先落本地再上传：任何一步失败都不会产生云端有公钥而本机丢私钥的孤儿。
	if err := writeSecretFile(tenantPendingPrivPath(dataDir), []byte(base64.StdEncoding.EncodeToString(seed)+"\n")); err != nil {
		return "", false, err
	}
	pubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	pubPath := filepath.Join(dataDir, "license", "tenant_pub")
	if err := writeSecretFile(pubPath, []byte(pubB64+"\n")); err != nil {
		clearPendingTenantPriv(dataDir)
		return "", false, err
	}
	deliver := func() (string, bool, error) {
		clearPendingTenantPriv(dataDir)
		return FormatRecoveryKey(priv), true, nil
	}
	putErr := client.CloudBackupPutTenantKey(ctx, pubB64)
	if putErr == nil {
		return deliver()
	}
	var cloudErr *LazySoftCloudError
	isConflict := errors.As(putErr, &cloudErr) && (cloudErr.Status == http.StatusConflict || cloudErr.Code == "backup_key_exists")
	// 502/超时/409 都可能是云端已提交：回读云端公钥，同一把则确认交付，另一把则以云端为准。
	if ctx.Err() == nil {
		if remoteFound, syncErr := syncTenantPublicKey(ctx, client); syncErr == nil && remoteFound {
			localRaw, _ := os.ReadFile(pubPath)
			if strings.TrimSpace(string(localRaw)) == pubB64 {
				return deliver()
			}
			clearPendingTenantPriv(dataDir)
			if isConflict {
				return "", false, nil
			}
			return "", false, putErr
		}
	}
	// 未能确认云端是否落库：保留 0600 pending 私钥，待后续重试按云端公钥配对找回或收敛。
	return "", false, putErr
}

// RotateTenantRecoveryKey 轮换云备份恢复密钥（云端已有公钥时替换为新密钥对）。
// 与 EnsureTenantKey 同一安全契约：
//  1. 新私钥先落 0600 tenant_key_pending，再写本地新公钥并请求云端轮换；
//  2. rotate 返回错误时用脱离请求取消的上下文回读云端公钥对账：云端已是本次
//     新公钥 → 云端已提交，清理 pending 并按成功交付恢复密钥；回读确认云端
//     仍为旧公钥（或未初始化且原本就无）→ 回滚本地公钥并清理 pending（回滚
//     自身失败则保留 pending 绝不丢私钥）；回读也失败 → 结果未知，保留 pending
//     供后续 EnsureTenantKey 按云端公钥配对找回交付。
func RotateTenantRecoveryKey(ctx context.Context) (string, bool, error) {
	if cloudBackupDataDir == "" {
		return "", false, ErrCloudBackupKeys
	}
	tenantKeyEnsureMu.Lock()
	defer tenantKeyEnsureMu.Unlock()
	dataDir := cloudBackupDataDir
	client, err := lazySoftNodeClient()
	if err != nil {
		return "", false, err
	}
	pubPath := filepath.Join(dataDir, "license", "tenant_pub")
	oldRaw, oldErr := os.ReadFile(pubPath)
	oldExists := oldErr == nil
	oldPubB64 := strings.TrimSpace(string(oldRaw))

	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", false, err
	}
	seed := priv.Bytes()
	if len(seed) == 64 {
		seed = seed[:32]
	}
	pubB64 := base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
	if err := writeSecretFile(tenantPendingPrivPath(dataDir), []byte(base64.StdEncoding.EncodeToString(seed)+"\n")); err != nil {
		return "", false, err
	}
	if err := writeSecretFile(pubPath, []byte(pubB64+"\n")); err != nil {
		clearPendingTenantPriv(dataDir)
		return "", false, err
	}
	deliver := func() (string, bool, error) {
		// 防并发心跳同步在轮换途中把本地公钥写回旧值：交付前确保本地公钥与云端一致。
		if err := writeSecretFile(pubPath, []byte(pubB64+"\n")); err != nil {
			Logf("error", "重置云备份恢复密钥：刷新本地租户公钥失败（保留 pending 私钥供找回）: %v", err)
			return "", true, err
		}
		clearPendingTenantPriv(dataDir)
		return FormatRecoveryKey(priv), false, nil
	}

	putErr := client.CloudBackupRotateTenantKey(ctx, pubB64)
	if putErr == nil {
		return deliver()
	}
	reconcileCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 8*time.Second)
	defer cancel()
	remotePub, found, syncErr := client.CloudBackupTenantKey(reconcileCtx)
	switch {
	case syncErr == nil && found && strings.TrimSpace(remotePub) == pubB64:
		Logf("warn", "重置云备份恢复密钥：云端轮换响应异常但回读确认新公钥已生效，按成功交付恢复密钥")
		return deliver()
	case syncErr == nil && ((!found && oldPubB64 == "") || (found && oldPubB64 != "" && strings.TrimSpace(remotePub) == oldPubB64)):
		var rbErr error
		if oldExists {
			rbErr = writeSecretFile(pubPath, oldRaw)
		} else if rmErr := os.Remove(pubPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			rbErr = rmErr
		}
		if rbErr == nil {
			clearPendingTenantPriv(dataDir)
			Logf("warn", "重置云备份恢复密钥：回读确认云端未提交新公钥，已回滚本地公钥: %v", putErr)
			return "", false, putErr
		}
		Logf("error", "重置云备份恢复密钥：云端未提交且本地公钥回滚失败（保留 pending 私钥，rollbackErr=%v）: %v", rbErr, putErr)
		return "", true, putErr
	case syncErr == nil && found:
		// 云端公钥属于并发他端轮换的第三把密钥：本地公钥对齐云端，本次 pending 不再匹配云端。
		if syncLocalErr := writeSecretFile(pubPath, []byte(strings.TrimSpace(remotePub)+"\n")); syncLocalErr != nil {
			Logf("error", "重置云备份恢复密钥：对齐云端并发轮换公钥失败（保留 pending 待对账）: %v", syncLocalErr)
			return "", true, putErr
		}
		clearPendingTenantPriv(dataDir)
		Logf("warn", "重置云备份恢复密钥：回读发现云端公钥已被并发变更，本次轮换未生效: %v", putErr)
		return "", false, putErr
	default:
		Logf("error", "重置云备份恢复密钥：云端轮换结果未确认（保留 0600 pending 私钥，回读错误=%v）: %v", syncErr, putErr)
		return "", true, putErr
	}
}

// FormatRecoveryKey 恢复密钥的呈现形式：32 字节种子 base32，13 组、组间连字符。
func FormatRecoveryKey(priv *ecdh.PrivateKey) string {
	seed := priv.Bytes()
	if len(seed) == 64 {
		seed = seed[:32]
	}
	encoded := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed)
	var out strings.Builder
	for i := 0; i < len(encoded); i += 4 {
		if i > 0 {
			out.WriteByte('-')
		}
		out.WriteString(encoded[i:min(i+4, len(encoded))])
	}
	return out.String()
}

// ParseRecoveryKey 解析用户输入的恢复密钥（大小写不敏感，忽略空格与连字符）。
func ParseRecoveryKey(formatted string) (*ecdh.PrivateKey, error) {
	cleaned := strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\n", "", "\t", "").Replace(formatted))
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(cleaned)
	if err != nil || len(seed) != 32 {
		return nil, errors.New("恢复密钥格式无效")
	}
	return ecdh.X25519().NewPrivateKey(seed)
}

// ---- 加密 ----

type wrappedKey struct {
	Eph string `json:"eph"` // 临时公钥
	Ct  string `json:"ct"`  // nonce + 密文
}

// hkdfWrapKey 由协商密钥派生包装密钥；wrapName 绑定用途（设备 / 租户），两者不可互换。
func hkdfWrapKey(shared []byte, wrapName string) []byte {
	h := sha256.New()
	h.Write([]byte("lazysoft-backup-wrap-v1"))
	h.Write([]byte{0})
	h.Write(shared)
	h.Write([]byte(wrapName))
	return h.Sum(nil)
}

func sealWith(key, aad, plaintext []byte) ([]byte, error) {
	gcm, err := cipher.NewGCM(mustAES(key))
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func openWith(key, aad, sealed []byte) ([]byte, error) {
	gcm, err := cipher.NewGCM(mustAES(key))
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, ErrCloudBackupIntegrity
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], aad)
}

// cloudBackupChunkNonce derives a unique nonce from the chunk index. The data
// key is random per backup, so index nonces are never reused under the same key.
func cloudBackupChunkNonce(index int) [12]byte {
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], uint64(index))
	return nonce
}

// sealChunk emits C4 wire data: ciphertext+tag only; the index nonce is not sent.
func sealChunk(key, aad, plaintext []byte, index int) ([]byte, error) {
	gcm, err := cipher.NewGCM(mustAES(key))
	if err != nil {
		return nil, err
	}
	nonce := cloudBackupChunkNonce(index)
	return gcm.Seal(nil, nonce[:], plaintext, aad), nil
}

func openChunk(key, aad, sealed []byte, index int) ([]byte, error) {
	gcm, err := cipher.NewGCM(mustAES(key))
	if err != nil {
		return nil, err
	}
	nonce := cloudBackupChunkNonce(index)
	plain, err := gcm.Open(nil, nonce[:], sealed, aad)
	if err != nil {
		// 分块认证失败按完整性错误收敛：密钥不正确与备份被改写都不该伪装成
		// 「云端备份不可用」。
		return nil, fmt.Errorf("%w: %v", ErrCloudBackupIntegrity, err)
	}
	return plain, nil
}

func mustAES(key []byte) cipher.Block {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err) // 密钥长度由本文件恒定为 32 字节
	}
	return block
}

// sealDataKey 用一次性临时密钥对与对端公钥协商，包装数据密钥。
func sealDataKey(peer *ecdh.PublicKey, dataKey []byte, wrapName string) (string, error) {
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	shared, err := eph.ECDH(peer)
	if err != nil {
		return "", err
	}
	sealed, err := sealWith(hkdfWrapKey(shared, wrapName), []byte("lazysoft-backup-dk-v1:"+wrapName), dataKey)
	if err != nil {
		return "", err
	}
	raw, _ := json.Marshal(wrappedKey{Eph: base64.StdEncoding.EncodeToString(eph.PublicKey().Bytes()), Ct: base64.StdEncoding.EncodeToString(sealed)})
	return string(raw), nil
}

func openDataKey(priv *ecdh.PrivateKey, wrapped, wrapName string) ([]byte, error) {
	var record wrappedKey
	if err := json.Unmarshal([]byte(wrapped), &record); err != nil {
		return nil, fmt.Errorf("%w: 包装记录不可解析", ErrCloudBackupIntegrity)
	}
	ephRaw, err := base64.StdEncoding.DecodeString(record.Eph)
	if err != nil {
		return nil, fmt.Errorf("%w: 临时公钥不可解析", ErrCloudBackupIntegrity)
	}
	sealed, err := base64.StdEncoding.DecodeString(record.Ct)
	if err != nil {
		return nil, fmt.Errorf("%w: 包装密文不可解析", ErrCloudBackupIntegrity)
	}
	eph, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: 临时公钥无效", ErrCloudBackupIntegrity)
	}
	shared, err := priv.ECDH(eph)
	if err != nil {
		return nil, fmt.Errorf("%w: 密钥不匹配", ErrCloudBackupIntegrity)
	}
	dataKey, err := openWith(hkdfWrapKey(shared, wrapName), []byte("lazysoft-backup-dk-v1:"+wrapName), sealed)
	if err != nil {
		// 包装记录能解析、协商也成功，但数据密钥解不开 = 密钥不匹配或记录被改写，
		// 统一归入完整性错误。
		return nil, fmt.Errorf("%w: 数据密钥解包失败", ErrCloudBackupIntegrity)
	}
	return dataKey, nil
}

// cloudBackupHeaderHash 头的规范化散列：作为每个分块的附加认证数据，头被改写即解不开。
func cloudBackupHeaderHash(header CloudBackupHeader) []byte {
	raw, _ := json.Marshal(header)
	sum := sha256.Sum256(raw)
	return sum[:]
}

func chunkAAD(headerHash []byte, index int) []byte {
	aad := append([]byte{}, headerHash...)
	var indexBytes [4]byte
	binary.BigEndian.PutUint32(indexBytes[:], uint32(index))
	return append(aad, indexBytes[:]...)
}

// SealCloudBackup 加密一份导出：生成数据密钥 → 逐块认证加密 → 用设备与租户公钥各包装一次。
func SealCloudBackup(plaintext []byte, meta CloudBackupMeta, devicePriv *ecdh.PrivateKey, tenantPub *ecdh.PublicKey) (CloudBackupHeader, [][]byte, error) {
	if devicePriv == nil || tenantPub == nil {
		return CloudBackupHeader{}, nil, ErrCloudBackupKeys
	}
	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return CloudBackupHeader{}, nil, err
	}
	sum := sha256.Sum256(plaintext)
	header := CloudBackupHeader{
		Format: "lbcbackup", Version: 1, NodeID: meta.NodeID, TenantID: meta.TenantID, LBVersion: meta.LBVersion,
		CreatedAt: time.Now().UTC().Format(time.RFC3339), Sections: meta.Sections,
		PlaintextSHA256: hex.EncodeToString(sum[:]), PlaintextSize: int64(len(plaintext)),
		ChunkSize: cloudBackupChunkSize, ChunkCount: (len(plaintext) + cloudBackupChunkSize - 1) / cloudBackupChunkSize,
	}
	var err error
	if header.WrapDevice, err = sealDataKey(devicePriv.PublicKey(), dataKey, "device"); err != nil {
		return CloudBackupHeader{}, nil, err
	}
	if header.WrapTenant, err = sealDataKey(tenantPub, dataKey, "tenant"); err != nil {
		return CloudBackupHeader{}, nil, err
	}
	headerHash := cloudBackupHeaderHash(header)
	chunks := make([][]byte, 0, header.ChunkCount)
	for index := range header.ChunkCount {
		start := index * cloudBackupChunkSize
		end := min(start+cloudBackupChunkSize, len(plaintext))
		sealed, err := sealChunk(dataKey, chunkAAD(headerHash, index), plaintext[start:end], index)
		if err != nil {
			return CloudBackupHeader{}, nil, err
		}
		chunks = append(chunks, sealed)
	}
	return header, chunks, nil
}

// validateCloudBackupHeader 头的容量声明校验：格式、版本与分块大小必须是支持值，
// 分块数与明文大小必须非负、不超硬上限且互相一致（分块数 = ceil(明文/分块)）。
// 必须在任何按头整数分配内存之前调用——被改写或损坏的备份在此按完整性错误拒绝，
// 而不是触发 makeslice panic 或先按头整数预分配巨量内存。明文硬上限与下载侧的
// 读取上限一致：更大的备份在传输层就不可能完整到达。
func validateCloudBackupHeader(header CloudBackupHeader) error {
	if header.Format != "lbcbackup" || header.Version != 1 {
		return ErrCloudBackupIntegrity
	}
	if header.ChunkSize != cloudBackupChunkSize {
		return ErrCloudBackupIntegrity
	}
	if header.ChunkCount < 0 || header.PlaintextSize < 0 {
		return ErrCloudBackupIntegrity
	}
	if header.PlaintextSize > cloudBackupMaxPlaintext {
		return ErrCloudBackupIntegrity
	}
	if expected := (header.PlaintextSize + cloudBackupChunkSize - 1) / cloudBackupChunkSize; header.ChunkCount != int(expected) {
		return ErrCloudBackupIntegrity
	}
	return nil
}

// cloudBackupChunkTagSize 每个密文分块的 GCM 认证标签长度；块明文 = 块长 − 标签。
const cloudBackupChunkTagSize = 16

// cloudBackupDerivedPlaintextSize 按分块密文实际帧长推算明文总长（每块明文 = 块长 −
// 认证标签）：推算总长必须与头声明一致，否则这份备份的容量声明不可信，按完整性
// 错误拒绝。逐块只做加法与帧长下限核对，不按块序强校验块长——分块错序的检测仍由
// 分块认证（AAD 绑定索引）承担，这里只负责让头的容量声明有实际帧长背书。
func cloudBackupDerivedPlaintextSize(header CloudBackupHeader, chunks [][]byte) (int64, error) {
	derived := int64(0)
	for _, chunk := range chunks {
		if len(chunk) < cloudBackupChunkTagSize {
			return 0, ErrCloudBackupIntegrity
		}
		derived += int64(len(chunk) - cloudBackupChunkTagSize)
	}
	if derived != header.PlaintextSize {
		return 0, ErrCloudBackupIntegrity
	}
	return derived, nil
}

// OpenCloudBackup 解密一份备份：优先用设备密钥，其次用用户输入的恢复密钥。
func OpenCloudBackup(header CloudBackupHeader, chunks [][]byte, devicePriv *ecdh.PrivateKey, recoveryKey string) ([]byte, error) {
	if err := validateCloudBackupHeader(header); err != nil {
		return nil, err
	}
	if len(chunks) != header.ChunkCount {
		return nil, ErrCloudBackupIntegrity
	}
	// 头校验只保证「声明自洽」；这里再按各密文分块的实际帧长推算明文总长并与声明
	// 核对——「凑块数 + 巨量声明」的伪造形态在分配前即被拒绝，一致才按推算值分配。
	derived, err := cloudBackupDerivedPlaintextSize(header, chunks)
	if err != nil {
		return nil, err
	}
	dataKey, err := cloudBackupUnwrapDataKey(header, devicePriv, recoveryKey)
	if err != nil {
		return nil, err
	}
	headerHash := cloudBackupHeaderHash(header)
	out := make([]byte, 0, derived)
	for index, chunk := range chunks {
		plain, err := openChunk(dataKey, chunkAAD(headerHash, index), chunk, index)
		if err != nil {
			return nil, &CloudBackupChunkError{Index: index, Err: err}
		}
		out = append(out, plain...)
	}
	if int64(len(out)) != header.PlaintextSize {
		return nil, ErrCloudBackupIntegrity
	}
	sum := sha256.Sum256(out)
	if hex.EncodeToString(sum[:]) != header.PlaintextSHA256 {
		return nil, ErrCloudBackupIntegrity
	}
	return out, nil
}

func cloudBackupUnwrapDataKey(header CloudBackupHeader, devicePriv *ecdh.PrivateKey, recoveryKey string) ([]byte, error) {
	if devicePriv != nil && header.WrapDevice != "" {
		if key, err := openDataKey(devicePriv, header.WrapDevice, "device"); err == nil {
			return key, nil
		}
	}
	if recoveryKey != "" && header.WrapTenant != "" {
		priv, err := ParseRecoveryKey(recoveryKey)
		if err != nil {
			// 格式错误的密钥也是完整性语义：HTTP 层与面板把它归入「密钥不正确或
			// 备份被改写」，而不是云端不可用。
			return nil, fmt.Errorf("%w: %v", ErrCloudBackupIntegrity, err)
		}
		return openDataKey(priv, header.WrapTenant, "tenant")
	}
	return nil, ErrCloudBackupIntegrity
}

// ---- 帧格式（下载体：头长度 + 头 JSON + 逐块「长度 + 密文」） ----

// EncodeCloudBackup 序列化一份密文备份。
func EncodeCloudBackup(header CloudBackupHeader, chunks [][]byte) []byte {
	headerRaw, _ := json.Marshal(header)
	var out bytes.Buffer
	writeFrameLength(&out, len(headerRaw))
	out.Write(headerRaw)
	for _, chunk := range chunks {
		writeFrameLength(&out, len(chunk))
		out.Write(chunk)
	}
	return out.Bytes()
}

// DecodeCloudBackup 解析下载体；任何截断或长度不符都报校验失败。
func DecodeCloudBackup(raw []byte) (CloudBackupHeader, [][]byte, error) {
	var header CloudBackupHeader
	if len(raw) < 4 {
		return header, nil, ErrCloudBackupIntegrity
	}
	headerLen := int(binary.BigEndian.Uint32(raw[:4]))
	if headerLen <= 0 || headerLen > 64<<10 || len(raw) < 4+headerLen {
		return header, nil, ErrCloudBackupIntegrity
	}
	if err := json.Unmarshal(raw[4:4+headerLen], &header); err != nil {
		return header, nil, ErrCloudBackupIntegrity
	}
	// 容量声明先于任何分配：畸形头的整数不得驱动 make。
	if err := validateCloudBackupHeader(header); err != nil {
		return header, nil, err
	}
	chunks := make([][]byte, 0, header.ChunkCount)
	for offset := 4 + headerLen; offset < len(raw); {
		if len(raw)-offset < 4 {
			return CloudBackupHeader{}, nil, ErrCloudBackupIntegrity
		}
		chunkLen := int(binary.BigEndian.Uint32(raw[offset : offset+4]))
		if chunkLen < 0 || len(raw)-offset-4 < chunkLen {
			return CloudBackupHeader{}, nil, ErrCloudBackupIntegrity
		}
		chunks = append(chunks, append([]byte(nil), raw[offset+4:offset+4+chunkLen]...))
		offset += 4 + chunkLen
	}
	if len(chunks) != header.ChunkCount {
		return CloudBackupHeader{}, nil, ErrCloudBackupIntegrity
	}
	return header, chunks, nil
}

func writeFrameLength(out *bytes.Buffer, n int) {
	var lenBytes [4]byte
	binary.BigEndian.PutUint32(lenBytes[:], uint32(n))
	out.Write(lenBytes[:])
}

// ---- 任务 ----

func runCloudBackupTask(rc taskengine.RunContext) error {
	// 未获授权一律跳过；计划开关只约束定时触发——「立即备份」与本地页签同口径，
	// 按已保存的计划手动备份一次（开关关闭时任务被跳过会不留任何运行态，面板只能等到超时）。
	on, known := CloudBackupEnabledState()
	if !cloudBackupLicensed() || (rc.Trigger != "manual" && (!known || !on)) {
		return taskengine.ErrTaskSkipped
	}
	if rc.Trigger == "manual" && known && !on {
		TaskLogfContext(rc.Ctx, CloudBackupTaskID, "export", "计划开关未开启：按已保存的设置手动备份一次")
	}
	if cloudBackupExporter == nil || cloudBackupDataDir == "" {
		setCloudBackupState("failed", CloudBackupErrorExport)
		err := errors.New("云备份未装配导出器或数据目录")
		TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "export", "云备份不可用: %v", err)
		return err
	}
	if err := updateRunWriteGate(rc.Ctx); err != nil {
		return err
	}
	client, err := lazySoftNodeClient()
	if err == nil {
		var found bool
		found, err = syncTenantPublicKey(rc.Ctx, client)
		if err == nil && !found {
			err = ErrCloudBackupRecoveryKeyRequired
		}
	}
	if err != nil {
		// 原因按共享映射折成稳定键：云端连不上是「与云端通信失败」，密钥材料有问题才是「密钥不可用」。
		// 运行被取消（关停、手动停止）没有结论，不改写运行态。
		if rc.Ctx.Err() == nil {
			setCloudBackupState("failed", CloudBackupErrorKeyFor(err))
		}
		TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "keys", "准备云备份密钥失败: %v", err)
		return err
	}
	devicePriv, err := loadOrCreateDeviceKey(cloudBackupDataDir)
	if err != nil {
		setCloudBackupState("failed", CloudBackupErrorKey)
		TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "keys", "读取设备密钥失败: %v", err)
		return err
	}
	tenantPub, err := tenantPublicKey(cloudBackupDataDir)
	if err != nil {
		setCloudBackupState("failed", CloudBackupErrorKey)
		TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "keys", "读取租户恢复密钥公钥失败: %v", err)
		return err
	}
	_, plan, err := CloudBackupSettings()
	if err != nil {
		setCloudBackupState("failed", CloudBackupErrorExport)
		TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "export", "读取云备份计划失败: %v", err)
		return err
	}
	payload, sections, err := cloudBackupExporter(rc.Ctx, plan.Sections)
	if err != nil {
		// 导出被取消（手动停止、关停或导入排空）没有备份结论：不改写运行态、不推进 last_run_at。
		if errors.Is(err, context.Canceled) || errors.Is(err, taskengine.ErrRunCancelled) || errors.Is(rc.Ctx.Err(), context.Canceled) {
			TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "export", "导出配置备份已取消: %v", err)
			return err
		}
		setCloudBackupState("failed", CloudBackupErrorExport)
		TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "export", "导出配置备份失败: %v", err)
		return err
	}
	id := CurrentCloudAgentIdentity()
	header, chunks, err := SealCloudBackup(payload, CloudBackupMeta{NodeID: id.NodeName, LBVersion: id.LBVersion, Sections: sections}, devicePriv, tenantPub)
	if err != nil {
		setCloudBackupState("failed", CloudBackupErrorKey)
		TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "seal", "加密备份失败: %v", err)
		return err
	}
	if err := uploadCloudBackup(rc.Ctx, header, chunks, plan.Keep); err != nil {
		key := CloudBackupErrorCloud
		if errors.Is(err, ErrCloudBackupQuotaExceeded) {
			key = CloudBackupErrorQuota
		}
		// 运行被取消（关停、手动停止）没有结论，不改写运行态。
		if rc.Ctx.Err() == nil {
			setCloudBackupState("failed", key)
		}
		TaskLogfWarnContext(rc.Ctx, CloudBackupTaskID, "upload", "上传云端备份失败: %v", err)
		return err
	}
	setCloudBackupState("success", "")
	TaskLogfContext(rc.Ctx, CloudBackupTaskID, "upload", "已上传云端备份：%d 个分块，明文 %d 字节", len(chunks), len(payload))
	return nil
}

// uploadCloudBackup 按契约走 init → 逐块 → complete；整体散列与大小按密文计算。
func uploadCloudBackup(ctx context.Context, header CloudBackupHeader, chunks [][]byte, keep int) error {
	client, err := lazySoftNodeClient()
	if err != nil {
		return err
	}
	var size int64
	digest := sha256.New()
	for _, chunk := range chunks {
		size += int64(len(chunk))
		digest.Write(chunk)
	}
	sum := hex.EncodeToString(digest.Sum(nil))
	ack, err := client.CloudBackupInit(ctx, LazySoftCloudBackupInit{Size: size, SHA256: sum, LBVersion: header.LBVersion, Sections: header.Sections, NodeID: header.NodeID, Header: header, Keep: keep})
	if err != nil {
		return mapCloudBackupError(err)
	}
	for index, chunk := range chunks {
		if err := client.CloudBackupPutChunk(ctx, ack.UploadID, index, chunk); err != nil {
			return mapCloudBackupError(err)
		}
	}
	if _, err := client.CloudBackupComplete(ctx, ack.UploadID, sum); err != nil {
		return mapCloudBackupError(err)
	}
	return nil
}

func mapCloudBackupError(err error) error {
	var cloudErr *LazySoftCloudError
	if errors.As(err, &cloudErr) && (cloudErr.Status == http.StatusRequestEntityTooLarge || cloudErr.Code == "backup_quota_exceeded") {
		return fmt.Errorf("%w: %s", ErrCloudBackupQuotaExceeded, cloudErr.Message)
	}
	return err
}

// ---- 云端接口 ----

// LazySoftCloudBackupInit 发起一次上传（大小与散列均按密文计）。
type LazySoftCloudBackupInit struct {
	Size      int64             `json:"size"`
	SHA256    string            `json:"sha256"`
	LBVersion string            `json:"lb_version"`
	Sections  []string          `json:"sections"`
	NodeID    string            `json:"node_id,omitempty"`
	Header    CloudBackupHeader `json:"header"` // 备份头（含两个包装后的数据密钥）
	// Keep 用户设置的保留份数，云端据此执行滚动清理（与运营配额、硬上限取较小者）。
	Keep int `json:"keep,omitempty"`
}

type LazySoftCloudBackupInitAck struct {
	UploadID  string `json:"upload_id"`
	ChunkSize int    `json:"chunk_size"`
}

type LazySoftCloudBackupCompleteAck struct {
	BackupID  string `json:"backup_id"`
	CreatedAt string `json:"created_at"`
}

// LazySoftCloudBackup 云端一份备份的元数据（云端只知道这些与密文）。
type LazySoftCloudBackup struct {
	ID        string   `json:"backup_id"`
	NodeID    string   `json:"node_id"`
	NodeName  string   `json:"node_name"`
	Size      int64    `json:"size"`
	SHA256    string   `json:"sha256"`
	Sections  []string `json:"sections"`
	LBVersion string   `json:"lb_version"`
	CreatedAt string   `json:"created_at"`
	ExpiresAt string   `json:"expires_at"`
}

// CloudBackupTenantKey 读取租户恢复密钥公钥；云端没有时 found=false。
func (c *LazySoftCloudClient) CloudBackupTenantKey(ctx context.Context) (publicKeyB64 string, found bool, err error) {
	raw, err := c.do(ctx, http.MethodGet, "/api/v1/edge/backups/tenant-key", nil, true)
	var cloudErr *LazySoftCloudError
	if errors.As(err, &cloudErr) && cloudErr.Status == http.StatusNotFound {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	var out struct {
		PublicKeyB64 string `json:"public_key_b64"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", false, err
	}
	return out.PublicKeyB64, true, nil
}

// CloudBackupPutTenantKey 上传租户恢复密钥公钥。
func (c *LazySoftCloudClient) CloudBackupPutTenantKey(ctx context.Context, publicKeyB64 string) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/edge/backups/tenant-key", map[string]string{"public_key_b64": publicKeyB64}, true)
	return err
}

// CloudBackupRotateTenantKey 请求云端轮换本租户恢复密钥公钥（云端先落库提交再写响应）。
func (c *LazySoftCloudClient) CloudBackupRotateTenantKey(ctx context.Context, publicKeyB64 string) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/edge/backups/tenant-key/rotate", map[string]string{"public_key_b64": publicKeyB64}, true)
	return err
}

// CloudBackupInit 发起上传。
func (c *LazySoftCloudClient) CloudBackupInit(ctx context.Context, init LazySoftCloudBackupInit) (LazySoftCloudBackupInitAck, error) {
	var out LazySoftCloudBackupInitAck
	raw, err := c.do(ctx, http.MethodPost, "/api/v1/edge/backups/init", init, true)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(raw, &out)
}

// CloudBackupPutChunk 上传一个密文分块（原始字节）。
func (c *LazySoftCloudClient) CloudBackupPutChunk(ctx context.Context, uploadID string, index int, chunk []byte) error {
	resp, err := c.sendTyped(ctx, http.MethodPut, "/api/v1/edge/backups/"+url.PathEscape(uploadID)+"/chunks/"+fmt.Sprint(index), chunk, "application/octet-stream", true)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// CloudBackupComplete 结束上传并校验整体散列。
func (c *LazySoftCloudClient) CloudBackupComplete(ctx context.Context, uploadID, sha256 string) (LazySoftCloudBackupCompleteAck, error) {
	var out LazySoftCloudBackupCompleteAck
	raw, err := c.do(ctx, http.MethodPost, "/api/v1/edge/backups/"+url.PathEscape(uploadID)+"/complete", map[string]string{"sha256": sha256}, true)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(raw, &out)
}

// CloudBackupList 列出本租户的云端备份。
func (c *LazySoftCloudClient) CloudBackupList(ctx context.Context) ([]LazySoftCloudBackup, error) {
	raw, err := c.do(ctx, http.MethodGet, "/api/v1/edge/backups", nil, true)
	if err != nil {
		return nil, err
	}
	var listing struct {
		Items []LazySoftCloudBackup `json:"items"`
	}
	if err := json.Unmarshal(raw, &listing); err != nil {
		return nil, err
	}
	return listing.Items, nil
}

// CloudBackupDelete 删除本租户的一份云端备份；云端没有这份备份（或它不属于本租户）
// 时返回 ErrCloudBackupNotFound。
func (c *LazySoftCloudClient) CloudBackupDelete(ctx context.Context, backupID string) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/v1/edge/backups/"+url.PathEscape(backupID), nil, true)
	var cloudErr *LazySoftCloudError
	if errors.As(err, &cloudErr) && cloudErr.Status == http.StatusNotFound {
		return ErrCloudBackupNotFound
	}
	return err
}

// DeleteCloudBackup 面板删除入口：经节点凭据删除本租户的一份云端备份。
func DeleteCloudBackup(ctx context.Context, backupID string) error {
	client, err := lazySoftNodeClient()
	if err != nil {
		return err
	}
	return client.CloudBackupDelete(ctx, backupID)
}

// CloudBackupDownload 下载一份密文备份（非本节点上传的备份需要恢复票）。
func (c *LazySoftCloudClient) CloudBackupDownload(ctx context.Context, backupID, ticket string) ([]byte, error) {
	path := "/api/v1/edge/backups/" + url.PathEscape(backupID) + "/download"
	if ticket != "" {
		path += "?ticket=" + url.QueryEscape(ticket)
	}
	resp, err := c.sendTyped(ctx, http.MethodGet, path, nil, "application/json", true)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, 4<<30))
}
