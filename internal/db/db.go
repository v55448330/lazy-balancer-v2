package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"lazy-balancer-v2/internal/accesslog"
	"lazy-balancer-v2/internal/i18n"
	"lazy-balancer-v2/internal/models"

	_ "github.com/glebarez/sqlite"
	"golang.org/x/net/idna"
)

var (
	DB            *sql.DB
	currentDB     atomic.Value
	MetricsDB     *sql.DB
	AuditDB       *sql.DB
	dataDirPath   string // Initialize 记录的数据目录（供密钥文件等定位，DataDir() 读取）
	openDatabase  = sql.Open
	domainProfile = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true))
)

// sqliteWALDSNParams 三库共用的 DSN 参数串单源——此前主库/metrics/审计
// 三份字面量复制，参数漂移只能靠 sqlite_pragmas.go 运行期守卫兜底；
// 单源后漂移在编译期即不可能。
// glebarez 仅识别 _pragma/_txlock/_time_format 三类 DSN 参数；_pragma 会在
// 每条新建连接上执行（applyQueryParams），正适合 busy_timeout 这类连接级参数。
// journal_mode 是文件级（一次设置持久生效），放这里仅为幂等兜底。
const sqliteWALDSNParams = "?_txlock=immediate&_pragma=journal_mode(WAL)&_pragma=busy_timeout(30000)&_pragma=synchronous(NORMAL)"

// sqlitePoolConfig 连接池三参数显式命名组——池尺寸差异常驻（metrics
// MaxIdle==MaxOpen 防 last-close checkpoint 风暴，见 openAndPingMetricsDB），
// 单源只收敛 DSN 与设置通道，不收敛池尺寸。
type sqlitePoolConfig struct {
	maxOpen         int
	maxIdle         int
	connMaxLifetime time.Duration
}

// applySQLitePool 按命名池参数配置句柄（三库共用设置通道）。
func applySQLitePool(database *sql.DB, pool sqlitePoolConfig) {
	database.SetMaxOpenConns(pool.maxOpen)
	database.SetMaxIdleConns(pool.maxIdle)
	database.SetConnMaxLifetime(pool.connMaxLifetime)
}

// openSQLiteDB 以共享 DSN 打开库并按命名池参数配置——metrics/audit 两库
// 打开路径单源。主库不走本函数：其打开必须经 openDatabase 测试缝
// （初始化失败清理断言依赖捕获主库句柄）。
func openSQLiteDB(path string, pool sqlitePoolConfig) (*sql.DB, error) {
	database, err := sql.Open("sqlite", path+sqliteWALDSNParams)
	if err != nil {
		return nil, err
	}
	applySQLitePool(database, pool)
	return database, nil
}

// 库值唯一真相（批 1+2，2026-10-14 约定）类型①值型列默认值——渲染层
// 写死兜底废除后，默认值的唯一入口：fresh DDL DEFAULT、启动迁移回填
// （defaultUpdates，幂等 UPDATE WHERE IS NULL OR <=0）、导入/快照/传输归一
// 门。语义约定：这些列 0 无效（库恒有效），渲染直读，无效即显性报错。
// 反向钉测：db_truth_defaults_test.go 断言 DDL DEFAULT 与本组常量逐项一致；
// 渲染侧 fail-visible 见 render_db_truth_test.go。
const (
	DefaultRequestBodyMaxSizeMB = 128
	DefaultHTTPReadTimeout      = 60
	DefaultHTTPWriteTimeout     = 60
	DefaultHTTPIdleTimeout      = 120
	DefaultCaddyLogSizeMB       = 100
	// DefaultCaddyLogLevel 是 global_config.caddy_log_level（Caddy 运行日志
	// 级别，区别于面板应用日志级别 DefaultLogLevel）的治理默认：fresh DDL
	// DEFAULT 与集群快照装载读侧 COALESCE 绑定参数同源。
	DefaultCaddyLogLevel                 = "info"
	DefaultHealthCheckInterval           = 10
	DefaultHealthCheckTimeout            = 2
	DefaultHealthCheckHealthyThreshold   = 2
	DefaultHealthCheckUnhealthyThreshold = 3
	DefaultTCPTryInterval                = 250
	// 认证网关（forward_auth）uri/copy_headers 的确定默认——空值回填单源：
	// 启动回填迁移、写侧归一（handlers）、UI 预填三处共用；upstream 无默认
	// （网关地址必由用户提供）。与 DefaultTCPTryInterval 同格。
	DefaultForwardAuthURI         = "/api/authz/forward-auth"
	DefaultForwardAuthCopyHeaders = "Remote-User,Remote-Groups,Remote-Email,Remote-Name"
	DefaultCertExpiryDays         = 30
	// cert_renewal_days/cert_renewal_attempts 与
	// cert_expiry_days 同族——DDL DEFAULT + 启动回填 + 读侧直读零兜底三件套。
	DefaultCertRenewalDays     = 30
	DefaultCertRenewalAttempts = 5
	// DefaultAnomalyThreshold：security_policies.anomaly_threshold
	// 类型①值列默认值——fresh CREATE 的 security_policies.anomaly_threshold
	// DDL DEFAULT + 启动归一（security_normalize.go legacySecurityEnumBackfills）
	// + DB 侧钉测三处单源。
	DefaultAnomalyThreshold = 5
	// DefaultBlockStatusCode 是 security_policies.block_status_code 的拦截
	// 回退默认值（0=未设置也跟随本值）。它不是 DDL DEFAULT（列为 0 省略型）：
	// 枚举外/缺失值的归一三处消费点——启动归一 SQL
	// （security_normalize.go）、v2 备份导入门（config_backup.go）与集群 apply
	// 归一（cluster_apply.go）——必须绑定本常量，否则调整默认拦截状态码时
	// 三者静默分叉。
	DefaultBlockStatusCode = 403
	// 阶段 3 人机验证与挑战页 CC 触发的默认值（2026-11-12）：DDL DEFAULT
	// （newColumns 的 security_policies.* / global_config.*）、db.go 内迁移消费面
	// （security_policies 重建的 CREATE DEFAULT/COALESCE 回填、阶段合并读侧
	// COALESCE）、v2 备份导入归一（config_backup.go）与集群 apply 快照归一
	// （cluster_apply.go）全部单源——与 DefaultAnomalyThreshold 同族，调整
	// 默认值只改这里（db_truth_defaults_test 双向钉死字面量不得回流）。
	DefaultHumanVerifyType      = "slider"
	DefaultHumanVerifyTTL       = 15
	DefaultCCRPSLimit           = 40
	DefaultCCRPSWindow          = 10
	DefaultCC4xxRatio           = 80
	DefaultCCMinRequests        = 20
	DefaultCC4xxCount           = 0
	DefaultCCSessionUAThreshold = 5
	// 安全事件保留 / 威胁大屏口径默认值
	// 此前 90 天 / 100 万行 / 采样 -1 / 模式 'map' 在 DDL（newColumns）、启动
	// 迁移、读侧 COALESCE、导入归一四处各写一份字面量，改默认值需同步 4+ 处
	// （request_body 多年漏检同族）。现以本组常量为唯一事实源：DDL/回填/
	// 读侧绑定参数/导入归一全部引用，db_truth_defaults_test 双向钉死。
	DefaultSecurityEventsRetentionDays = 90
	DefaultSecurityEventsRowCap        = 1000000
	// 保留边界的上限同样单源：写侧校验（caddy.go）、导入钳制
	// （config_backup.go）、从端 apply 归一（cluster_apply.go）与 MCP schema
	// 四处引用，调整边界只改这里。
	MaxSecurityEventsRetentionDays = 3650
	MaxSecurityEventsRowCap        = 100000000
	// 通知投递记录保留（约定：滚动清理，基础设置可配）：默认 30 天，
	// 上限同安全事件 3650 天；0/负=非法（写侧钳制），清理任务按此裁剪
	// notification_deliveries + notification_delivery_channels。
	DefaultNotificationDeliveryRetentionDays = 30
	MaxNotificationDeliveryRetentionDays     = 3650
	DefaultThreatTrafficSampleN              = -1 // -1=自适应/0=关闭（全量与固定档已废除）
	DefaultThreatScreenMode                  = "map"
	// DefaultJWTExpireMinutes 是 jwt_expire_minutes 的治理默认：schema
	// DEFAULT/迁移回填/从端 apply 归一（cluster_apply.go）共用此常量。
	DefaultJWTExpireMinutes = 20
	// DefaultSyncInterval 是 global_config.sync_interval 的治理默认：fresh
	// DDL DEFAULT 与集群快照装载读侧 COALESCE 绑定参数同源。运行期脏值由
	// MinSyncIntervalSeconds/MaxSyncIntervalSeconds 定界的 normalizeSyncInterval
	// 归一，不属本常量语义。
	DefaultSyncInterval = 60
	// MinSyncIntervalSeconds/MaxSyncIntervalSeconds 是 sync_interval 的运行
	// 区间边界（低于下限归 DefaultSyncInterval、高于上限钳顶）：services
	// normalizeSyncInterval 与 handlers GetConfig 展示钳位共用，边界数字
	// 不得在展示侧与运行期各持一份。
	MinSyncIntervalSeconds = 10
	MaxSyncIntervalSeconds = 86400
	// DefaultGitHubProxyURL 是 global_config.github_proxy_url 的治理默认：
	// fresh DDL DEFAULT、db 真值表、面板读侧（handlers caddy.go/
	// config_changes.go）、集群快照装载（cluster_snapshot.go）、GitHub 下载
	// 代理读侧兜底与白名单首项（services crshttp.go）、MCP update_config
	// schema enum 首项（mcpserver/server.go）同源；白名单另两项是非默认
	// 枚举选项，保留字面量。调整默认值前必须先 grep 全部读点一并收敛。
	DefaultGitHubProxyURL = "https://v4.gh-proxy.org/"
	// DefaultTimezone 是 global_config.timezone 的治理默认（fresh DDL DEFAULT
	// 与启动归一单源）。空串不是合法库值：time.LoadLocation("") 是 Go 的
	// 特殊值（返回 UTC），读侧 COALESCE 只兜 NULL——空串落库会让全站展示/
	// 审计窗口静默切 UTC，故写侧拒绝、启动归一、DDL DEFAULT 三处同口径。
	DefaultTimezone = "Asia/Shanghai"
	// DefaultLogLevel 是 global_config.log_level 的治理默认：fresh DDL
	// DEFAULT、面板读侧（tz.go / config_changes.go / cluster_snapshot.go）
	// 的 COALESCE 绑定参数三处同源。应用日志级别枚举校验归 services 持有，
	// db 不反向依赖；此常量只固定「未设置时落到哪一档」。
	DefaultLogLevel = "info"
	// DefaultScheduleDays/Time 是任务级排程（CRS/IP2Region 版本表、威胁/爬虫
	// 源表）的治理默认：fresh DDL DEFAULT、迁移补列与 services 读失败兜底同源，
	// db_truth_defaults_test 双向钉死字面量。
	DefaultScheduleDays = "1,2,3,4,5,6,7"
	DefaultScheduleTime = "04:00"
	// 日志体量/保留期治理默认：fresh DDL DEFAULT、迁移补列与读侧 COALESCE
	// 绑定参数同源。消费侧绑定状态以 db_truth_defaults_test 的
	// TestGovernedDefaultLiteralsBoundInConsumers 登记表为准（登记即看守；
	// 未登记既不等于已绑定，也不等于可写死字面量）——调整默认值前必须先
	// grep 全部读点（handlers 的 caddy/logstats/config_backup、services 的
	// logrotate/auditlog/auditlog_rotation/cluster_snapshot）并一并收敛，不得
	// 据本注释假设某读点已与常量同步。
	DefaultTaskLogSizeMB        = 10
	DefaultAuditLogSizeMB       = 10
	DefaultRuntimeLogSizeMB     = 100
	DefaultAuditRetentionMonths = 3
	// CA 提供商并发/间隔的治理默认：fresh DDL DEFAULT、读侧 COALESCE
	// （caproviders.go 列清单 / cluster_snapshot）、写侧归一
	// （NormalizeCAProvider*）、导入回填与导入行归一五处同源。
	// 语义上 0/负数即「未设置」——归一后恒为下列默认值，不得出现第二套数字。
	DefaultCAProviderMaxConcurrent = 1
	DefaultCAProviderMinIntervalMS = 2000
	// DefaultAutoBackupSections 是自动备份分类范围的治理默认（四分类，含
	// cluster 节点拓扑）：fresh DDL DEFAULT、迁移补列与集群快照装载的
	// COALESCE 参数三处同源。用户未设置（NULL/空串）时读侧语义是「全部」，
	// 该默认只覆盖「带外 NULL 行」的下发形态。
	DefaultAutoBackupSections = `["users","rules","security","cluster"]`
	// 自动备份五列治理默认：fresh DDL DEFAULT、newColumns 补列、调度/设置
	// 读侧 COALESCE 与备份导入回退共用。auto_backup_keep 的 handlers 侧
	// 1-30 边界与读失败语义另属独立契约，不并入本组。
	DefaultAutoBackupEnabled   = 0
	DefaultAutoBackupFrequency = "daily"
	DefaultAutoBackupTime      = "03:00"
	DefaultAutoBackupDay       = 1
	DefaultAutoBackupKeep      = 7
	// 云备份默认值：关闭、云端保留 14 份；计划（频率 / 备份时间 / 日期 / 范围）
	// 与自动备份共用同一组治理默认。
	DefaultCloudBackupEnabled = 0
	DefaultCloudBackupKeep    = 7
	// 自动封禁十列治理默认：DDL、启动回填、services 读侧 COALESCE 与
	// 无库默认结构体共用。枚举/边界仍由 services 校验持有，db 不反向依赖。
	DefaultAutobanEnabled       = 0
	DefaultAutobanThreshold     = 150
	DefaultAutobanWindowMinutes = 10
	DefaultAutobanDuration      = "1h"
	DefaultAutobanScope         = "blocked,logged,challenge_issued,challenge_failed"
	DefaultAutobanDryRun        = 1
	DefaultAutobanEscalation    = "off"
	// 证据分层计数（classic=四口径等权历史行为；evidence=确证/嫌疑双累加器）。
	// 默认 classic 冻结存量语义；倍率/打底域由 services 校验持有。
	DefaultAutobanCountingMode        = "classic"
	DefaultAutobanSuspicionMultiplier = 4
	DefaultAutobanConfirmFloorRatio   = "0.4"
)

// defaultAutoBackupSectionList 返回 DefaultAutoBackupSections 的切片形态，供
// 迁移按值复用同一常量（此前迁移手抄四分类字面量：改常量后新库/带外 NULL 行
// 与存量升级行会落到两套口径）。常量是编译期固定的合法 JSON，解析失败属编码
// 错误，直接上抛而不是静默退回空范围。
func defaultAutoBackupSectionList() ([]string, error) {
	var sections []string
	if err := json.Unmarshal([]byte(DefaultAutoBackupSections), &sections); err != nil {
		return nil, fmt.Errorf("自动备份分类默认值不是合法 JSON 数组: %w", err)
	}
	if len(sections) == 0 {
		return nil, errors.New("自动备份分类默认值为空数组")
	}
	return sections, nil
}

// certJobStatuses 是 cert_jobs.status 的规范枚举。
// 唯一声明点在此：fresh CREATE 的 CHECK 枚举、迁移重建 DDL、迁移拷贝的
// CASE WHEN 白名单全部由 strings.Join 生成；services 侧的任务状态机
// （jobstate.go 的 allJobStatuses/withoutJobStatuses）经 CertJobStatuses()
// 派生——services 依赖 db 而 db 不能反向 import services（import 环），故
// 真源落在 db，对外 API 仍由 services.AllJobStatuses() 提供。
var certJobStatuses = []string{
	"queued", "pending", "processing", "creating_account", "creating_order", "order_created",
	"cleanup_dns", "cleanup_warning", "presenting_dns", "waiting_propagation", "dns_propagated",
	"accepting_challenge", "validating", "validated", "finalizing", "finalized", "downloading",
	"downloaded", "issued", "failed", "waiting_ca", "disabled", "waiting_order_ready", "order_ready",
	"waiting_order_valid", "order_valid",
}

// CertJobStatuses 返回 cert_jobs.status 规范枚举的副本（防调用方篡改全局）。
func CertJobStatuses() []string {
	return slices.Clone(certJobStatuses)
}

// certJobStatusListSQL 返回单引号包裹、逗号连接的枚举，制式与既有 DDL 一致
// （无空格）——hasExactStatusConstraint 的存量形态判定依赖该制式。
func certJobStatusListSQL() string {
	quoted := make([]string, len(certJobStatuses))
	for i, status := range certJobStatuses {
		quoted[i] = "'" + status + "'"
	}
	return strings.Join(quoted, ",")
}

// certJobStatusCheckSQL 是 fresh/重建 DDL 共用的 CHECK 子句。
func certJobStatusCheckSQL() string {
	return "CHECK (status IN (" + certJobStatusListSQL() + "))"
}

// TaskRunsLatestPerTaskQuery 是「每任务最新运行」查询的唯一事实源：生产消费方
// = taskengine.Engine.RunOverview（services 层任务视图），索引服务对象 =
// idx_task_runs_task_latest(task_id, id)。常量落在 db 包是因为索引 DDL 与
// EXPLAIN 查询计划钉测同包（db 不可 import taskengine：反向会成环），
// 以此消除测试「按反引号切片生产源码文本」的脆性——
// 查询重构不再假红，查询与索引列序漂移仍由计划钉测拦截。
const TaskRunsLatestPerTaskQuery = `SELECT id, task_id, family, trigger, COALESCE(operator,''), status, started_at,
			COALESCE(finished_at,''), COALESCE(duration_ms,0), COALESCE(message,'')
			FROM task_runs WHERE id IN (SELECT MAX(id) FROM task_runs GROUP BY task_id)`

// CertJobsMonitorRowsQuery 是任务监控「证书任务动态行」查询的唯一事实源：
// 生产消费方 = services.collectCertJobRows（任务列表 5s 轮询）。常量落在 db
// 包是因为排序键的服务对象 idx_cert_jobs_updated_fallback 索引 DDL 与 EXPLAIN
// 计划钉测同包（db 不可 import services：反向会成环），与
// TaskRunsLatestPerTaskQuery 同形——查询重构不再假红，表达式漂移仍由计划
// 钉测拦截。排序键必须与索引表达式逐字一致（COALESCE(updated_at,created_at)
// DESC）：updated_at 为 NULL 的行走 created_at 回落，改口径即改变展示顺序。
// 末列 ca_available_after 供任务监控行计算 retry_cooldown_seconds（与证书任务
// 列表同口径：failed/waiting_ca 行取 CA 退避剩余秒），消费方不得另写一份查询。
const CertJobsMonitorRowsQuery = `SELECT id, rule_id, domain, status, COALESCE(message,''), COALESCE(message_key,''), COALESCE(message_params,''), COALESCE(created_at,''), COALESCE(updated_at,created_at), COALESCE(ca_available_after,'')
		FROM cert_jobs
		WHERE ?=1 OR COALESCE(message,'') NOT LIKE '从主节点同步%'
		ORDER BY COALESCE(updated_at,created_at) DESC LIMIT ?`

func CanonicalDomains(value string) (string, error) {
	seen := make(map[string]struct{})
	domains := make([]string, 0)
	for _, rawDomain := range strings.Split(value, ",") {
		domain := strings.TrimSpace(strings.ToLower(rawDomain))
		domain = strings.TrimSuffix(domain, ".")
		if domain == "" {
			continue
		}
		ascii, err := domainProfile.ToASCII(domain)
		if err != nil {
			return "", fmt.Errorf("invalid domain %q: %w", rawDomain, err)
		}
		ascii = strings.TrimSuffix(strings.ToLower(ascii), ".")
		if ascii == "" || net.ParseIP(ascii) != nil {
			return "", fmt.Errorf("invalid domain %q", rawDomain)
		}
		if _, exists := seen[ascii]; exists {
			continue
		}
		seen[ascii] = struct{}{}
		domains = append(domains, ascii)
	}
	if len(domains) == 0 {
		return "", fmt.Errorf("domain is empty")
	}
	return strings.Join(domains, ","), nil
}

// SetDB registers the handle background goroutines should use; tests that
// swap DB directly should call this too so refresh loops follow.
func SetDB(d *sql.DB) {
	if current := GetDB(); current != nil && current != d {
		if err := FlushAPIKeyLastUsed(); err != nil {
			logDBError("flush API key usage before database swap", err)
		}
	}
	currentDB.Store(d)
}

func logDBError(operation string, err error) {
	log.Printf("ERROR: %s: %v", operation, err)
}

// GetDB returns the handle registered via Initialize/SetDB, safe for
// concurrent background readers.
func GetDB() *sql.DB {
	if v, ok := currentDB.Load().(*sql.DB); ok {
		return v
	}
	return nil
}

// DataDir 返回 Initialize 记录的数据目录（未初始化返回空串）。供需在该目录
// 落盘辅助文件（如通知凭据加密主密钥）的子系统定位，避免各自硬编码路径。
func DataDir() string { return dataDirPath }

func Initialize(dataDir string) (err error) {
	// lb_trunc_utf8 等驱动级 UDF 只对注册后新建的连接生效——必须在任何
	// sql.Open 之前注册（连接池会复用先于注册打开的连接，迁移 SQL 将报
	// no such function）。幂等（sync.Once），重复 Initialize 安全。
	ensureTruncUTF8UDF()
	if err := secureDataDirectory(dataDir); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	dbPath := filepath.Join(dataDir, "lazy-balancer.db")
	if err := prepareSQLiteDatabase(dbPath); err != nil {
		return fmt.Errorf("failed to secure database file: %w", err)
	}

	// 主库打开必须经 openDatabase 测试缝（初始化失败清理断言依赖捕获
	// 主库句柄）；DSN 与池设置走三库共享单源。
	database, err := openDatabase("sqlite", dbPath+sqliteWALDSNParams)
	if err != nil {
		return fmt.Errorf("failed to open database: %w", err)
	}
	oldDB, oldMetricsDB, oldAuditDB := DB, MetricsDB, AuditDB
	var metricsDB, auditDB *sql.DB
	defer func() {
		if err == nil {
			return
		}
		if auditDB != nil && auditDB != oldAuditDB {
			err = errors.Join(err, auditDB.Close())
		}
		if metricsDB != nil && metricsDB != oldMetricsDB {
			err = errors.Join(err, metricsDB.Close())
		}
		err = errors.Join(err, database.Close())
		DB, MetricsDB, AuditDB = oldDB, oldMetricsDB, oldAuditDB
	}()

	// 连接最长存活 30 分钟：Begin/Commit 歧义（客户端超时取消）可能在池中留下
	// SQLite 层事务未关闭的「中毒连接」（表现为 cannot start a transaction within
	// a transaction / 持锁不放）；定期换血把最坏影响面限制在半个生命周期内。
	applySQLitePool(database, sqlitePoolConfig{maxOpen: MainPoolMaxOpen, maxIdle: 5, connMaxLifetime: 30 * time.Minute})

	if err := database.Ping(); err != nil {
		return fmt.Errorf("failed to ping database: %w", err)
	}
	if err := applySQLiteRuntimePragmas(database); err != nil {
		return fmt.Errorf("failed to apply database pragmas: %w", err)
	}

	DB = database
	dataDirPath = dataDir

	// Initialize metrics database
	if err := InitializeMetricsDB(dataDir); err != nil {
		return fmt.Errorf("failed to initialize metrics database: %w", err)
	}
	metricsDB = MetricsDB

	// Create tables
	if err := createTables(); err != nil {
		return fmt.Errorf("failed to create tables: %w", err)
	}

	// Ensure default config row exists
	var configCount int
	if err := DB.QueryRow("SELECT COUNT(*) FROM global_config").Scan(&configCount); err != nil {
		return fmt.Errorf("failed to count global config rows: %w", err)
	}
	if configCount == 0 {
		if _, err := DB.Exec("INSERT INTO global_config (id, caddy_config) VALUES (1, '{}')"); err != nil {
			return fmt.Errorf("failed to insert global config singleton: %w", err)
		}
	}

	// Run migrations
	if err := runMigrations(); err != nil {
		return fmt.Errorf("failed to run migrations: %w", err)
	}
	// 删除迁移先行：human_pass（挑战成功=放行结果）行先清理，再回填人机
	// 事件归属——反序会让回填扫描/改写随后即被删除的行（纯白写，且把
	// 待删行计入回填 marker）。
	if err := cleanupHumanPassEvents(); err != nil {
		return fmt.Errorf("failed to cleanup human pass events: %w", err)
	}
	if err := backfillHumanEventPolicyAttribution(); err != nil {
		return fmt.Errorf("failed to backfill human event policy attribution: %w", err)
	}
	if err := migrateSyncSwitches(); err != nil {
		return fmt.Errorf("failed to migrate sync switches: %w", err)
	}
	if err := migrateNodesDropMasterID(); err != nil {
		return fmt.Errorf("failed to migrate nodes master_id removal: %w", err)
	}
	// 存量从节点库修复——历史 apply 把空白名单落为
	// 字面量 "null"(中间件守卫据非空串判为已配置白名单→全来源 403);幂等
	// 归一为 ''。主端库不受影响(encodeMCPIPWhitelist 本就落 '')。
	if _, err := execMigrationWriteIfNeeded(updateWhere("api_keys", "mcp_ip_whitelist=''", "mcp_ip_whitelist='null'")); err != nil {
		return fmt.Errorf("failed to normalize null mcp_ip_whitelist: %w", err)
	}
	// 回收存量库冗余索引——UNIQUE(token_hash) 的
	// 隐式唯一索引已覆盖查询,显式索引为纯维护噪音;历史仅删了 CREATE
	// 行,存量库索引持久于库文件。幂等 DROP。
	if _, err := DB.Exec("DROP INDEX IF EXISTS idx_cluster_register_tokens_hash"); err != nil {
		return fmt.Errorf("failed to drop legacy register-token hash index: %w", err)
	}
	if err := ensureClusterAppliedSections(); err != nil {
		return fmt.Errorf("failed to ensure cluster_applied_sections: %w", err)
	}
	// cookie 签名密钥启动播种：渲染链在写事务内只读密钥——此前惰性生成在
	// 渲染事务外自写 global_config，与自身事务的写锁冲突（WAL 单写者 +
	// busy_timeout 硬等），失败被吞后密钥仅存进程内存（重启 cookie 全失效、
	// 主从分叉）。迁移期播种（仅空值写，幂等；非空值=集群/导入携带，不覆盖），
	// 写失败响亮阻断启动，不留空密钥静默放行。
	if err := seedHumanSecretAtStartup(); err != nil {
		return fmt.Errorf("failed to seed human_secret: %w", err)
	}

	if initErr := InitializeAuditDB(dataDir); initErr != nil {
		auditDB = AuditDB
		return fmt.Errorf("failed to initialize audit database: %w", initErr)
	}
	auditDB = AuditDB
	if err := secureSQLiteArtifacts(dbPath); err != nil {
		return fmt.Errorf("failed to secure database artifacts: %w", err)
	}
	SetDB(database)
	// api_keys.last_used 批量落库循环已归口 surface-sweep daemon
	// （taskengine）——Initialize 不再自建后台循环。

	log.Println("Database initialized successfully")
	return nil
}

// seedHumanSecretAtStartup 播种 cookie 签名密钥（32 字节 hex）。只读探测门：
// 仅空值写（幂等；非空值=集群 apply/备份导入携带，跨重启保留），收敛库二次
// 启动零写。写失败上抛阻断启动——空密钥静默放行会退化回「渲染事务内惰性
// 自写」形态（与自身事务写锁冲突 + 密钥仅存进程内存）。
func seedHumanSecretAtStartup() error {
	var secret string
	if err := DB.QueryRow(`SELECT COALESCE(human_secret,'') FROM global_config WHERE id=1`).Scan(&secret); err != nil {
		return fmt.Errorf("read human_secret: %w", err)
	}
	if secret != "" {
		return nil
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("generate human_secret: %w", err)
	}
	if _, err := DB.Exec(`UPDATE global_config SET human_secret=? WHERE id=1 AND COALESCE(human_secret,'')=''`, hex.EncodeToString(raw)); err != nil {
		return fmt.Errorf("persist human_secret: %w", err)
	}
	return nil
}

func createTables() error {
	schema := `
	-- Users table
	CREATE TABLE IF NOT EXISTS users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username VARCHAR(50) UNIQUE NOT NULL,
		password_hash VARCHAR(255) NOT NULL,
		role VARCHAR(20) NOT NULL DEFAULT 'user',
		display_name VARCHAR(100),
		is_enabled BOOLEAN NOT NULL DEFAULT 1,
		-- is_setup_admin 标记 break-glass 管理入口（初始化创建的首个管理员）。
		-- 恒为单行标记：不可删/禁/降级由 handlers 读本列判定，常量仅作缺省。
		is_setup_admin INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		last_login DATETIME
	);

	-- users/api_keys/lb_rules 等表的存量库补列统一由 runMigrations 的
	-- newColumns 通道承担。

	-- API Keys table
	CREATE TABLE IF NOT EXISTS api_keys (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name VARCHAR(100) NOT NULL,
		key_hash VARCHAR(255) NOT NULL,
		key_prefix VARCHAR(20) NOT NULL,
		created_by INTEGER NOT NULL,
		last_used DATETIME,
		expires_at DATETIME,
		is_enabled BOOLEAN DEFAULT TRUE,
		mcp_enabled INTEGER DEFAULT 0,
		api_enabled INTEGER DEFAULT 1,
		read_only INTEGER DEFAULT 0,
		api_read_only INTEGER DEFAULT 0,
		mcp_read_only INTEGER DEFAULT 0,
		mcp_ip_whitelist TEXT DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_by INTEGER DEFAULT 0,
		FOREIGN KEY (created_by) REFERENCES users(id)
	);
	CREATE INDEX IF NOT EXISTS idx_api_keys_prefix_hash ON api_keys(key_prefix, key_hash);

	-- 通知中心（通道/订阅/投递留痕/MCP 会话）
	CREATE TABLE IF NOT EXISTS notification_channels (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		type TEXT NOT NULL,
		name TEXT NOT NULL,
		target TEXT NOT NULL,
		enabled INTEGER NOT NULL DEFAULT 1,
		last_test_at DATETIME,
		last_test_ok INTEGER,
		style_config TEXT NOT NULL DEFAULT '{}',
		created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(user_id, type, target)
	);
	CREATE INDEX IF NOT EXISTS idx_notification_channels_user ON notification_channels(user_id, enabled);

	CREATE TABLE IF NOT EXISTS notification_subscriptions (
		user_id INTEGER NOT NULL,
		event_type TEXT NOT NULL,
		min_level TEXT NOT NULL DEFAULT 'info',
		body_template TEXT NOT NULL DEFAULT '',
		channel_ids TEXT NOT NULL DEFAULT '',
		channel_templates TEXT NOT NULL DEFAULT '',
		enabled INTEGER NOT NULL DEFAULT 1,
		updated_at DATETIME DEFAULT (datetime('now')),
		updated_by INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (user_id, event_type)
	);

	CREATE TABLE IF NOT EXISTS notification_deliveries (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		event_type TEXT NOT NULL,
		level TEXT NOT NULL DEFAULT 'info',
		title TEXT NOT NULL,
		body TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'pending',
		attempts INTEGER NOT NULL DEFAULT 0,
		error TEXT DEFAULT '',
		error_key TEXT,
		error_params TEXT,
		created_at TEXT NOT NULL,
		sent_at DATETIME,
		is_test INTEGER NOT NULL DEFAULT 0,
		retry_channel_ids TEXT NOT NULL DEFAULT '',
		node TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS idx_notification_deliveries_status ON notification_deliveries(status, id);
	CREATE INDEX IF NOT EXISTS idx_notification_deliveries_user ON notification_deliveries(user_id, id);

	-- 每通道投递结果（概览分布统计事实源）：deliverOne 逐通道发送后落行；
	-- 主表 notification_deliveries 仍为每用户每事件一行（状态=任一通道成功）。
	CREATE TABLE IF NOT EXISTS notification_delivery_channels (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		delivery_id INTEGER NOT NULL,
		user_id INTEGER NOT NULL,
		channel_id INTEGER NOT NULL,
		channel_name TEXT NOT NULL DEFAULT '',
		channel_type TEXT NOT NULL,
		event_type TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'sent',
		error TEXT DEFAULT '',
		duration_ms INTEGER NOT NULL DEFAULT 0,
		created_at TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_ndc_delivery ON notification_delivery_channels(delivery_id);
	CREATE INDEX IF NOT EXISTS idx_ndc_user_created ON notification_delivery_channels(user_id, created_at);

	-- 通知中心管理设置（KV，key/value）。键命名约束（前缀划分语义域，新增须遵守）：
	--   notify.smtp_*        SMTP 发信配置（host/port/user/from/pass/tls/insecure）
	--   notify.mcp_enabled / notify.api_enabled  对外接入开关（'1'/'0'）
	--   notify.attack_info_at / notify.attack_warn_at / notify.attack_critical_at  聚合升级阈值（缺省 10/50/200）
	-- 敏感键（smtp_pass）经 notify.secretbox AES-GCM
	-- 静态加密落库（enc:v1: 前缀）；REST 响应只回「已配置」布尔，不回明文。
	-- 主密钥文件 <data>/.notify_secret_key（0600）须随数据卷一同备份。
	CREATE TABLE IF NOT EXISTS notify_settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS notification_daily (
		user_id INTEGER PRIMARY KEY,
		config TEXT NOT NULL DEFAULT '{}',
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
	);

	-- 集群从节点日报统计（2026-11-22 主节点集中汇聚）：从节点每日 00:05
	-- 上报本节点昨日统计块，主节点日报「各节点摘要」按此渲染；主节点本地
	-- 表、不同步（nodes.name 为键，与事件上报同认证口径）。
	CREATE TABLE IF NOT EXISTS cluster_node_daily_stats (
		date TEXT NOT NULL,
		node TEXT NOT NULL,
		stats_json TEXT NOT NULL DEFAULT '{}',
		updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (date, node)
	);

	CREATE TABLE IF NOT EXISTS mcp_sessions (
		session_id TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		api_key_id INTEGER NOT NULL,
		ip TEXT NOT NULL DEFAULT '',
		user_agent TEXT DEFAULT '',
		first_seen TEXT NOT NULL,
		last_seen TEXT NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_mcp_sessions_user ON mcp_sessions(user_id, last_seen);

	-- MCP 工具调用统计（按日×工具×Key upsert）：calls/errors 恒增，MCP 会话
	-- 可见性页与通知中心统计端点聚合读取（今日调用/错误率/TOP 工具/7 天趋势）。
	CREATE TABLE IF NOT EXISTS mcp_tool_stats (
		date TEXT NOT NULL,
		tool TEXT NOT NULL,
		key_id INTEGER NOT NULL DEFAULT 0,
		calls INTEGER NOT NULL DEFAULT 0,
		errors INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (date, tool, key_id)
	);

	-- LB Rules table (caddy_id is now the primary key)
	CREATE TABLE IF NOT EXISTS lb_rules (
		-- id 是主键迁移（id→caddy_id）前的历史列：新行恒 NULL，唯一残存消费是
		-- 一处兼容排序（NULL 列 ORDER BY 退化为 rowid 序，行为等价）。长期保留
		-- 以兼容旧备份/旧快照的按列名回放，禁止新消费。
		id INTEGER,
		name VARCHAR(100) NOT NULL,
		description VARCHAR(300),
		protocol VARCHAR(10) NOT NULL,
		domain VARCHAR(255),
		listen_port INTEGER NOT NULL,
		strategy VARCHAR(20) DEFAULT 'weighted_round_robin',
		dynamic_dns BOOLEAN DEFAULT FALSE,
		enable_dns_server BOOLEAN DEFAULT FALSE,
		dns_server VARCHAR(255) DEFAULT '',
		dns_family VARCHAR(20) DEFAULT 'ipv4',
		health_check_path VARCHAR(255),
		-- 库值唯一真相（批 1+2）：健康检查族值型列 NOT NULL+DEFAULT，渲染直读
		-- 无兜底（0 无效→启动回填/写侧 400 拦截）。存量库 ALTER 无法补 NOT NULL
		--（SQLite 限制），由每启动回填 defaultUpdates 收敛 NULL/<=0。
		health_check_interval INTEGER NOT NULL DEFAULT 10,
		-- schema 默认仅新库/重建生效（SQLite 不支持 ALTER COLUMN DEFAULT）；
		-- 存量行 health_check_timeout 值不变；全部生产 INSERT 显式带值，DEFAULT 惰性。
		-- 批 1+2：DEFAULT 5→2——与写侧（CreateRule 校验边界）/读取/渲染三方统一
		-- 5 为从未生效的陈旧默认。
		health_check_timeout INTEGER NOT NULL DEFAULT 2,
		health_check_unhealthy_threshold INTEGER NOT NULL DEFAULT 3,
		health_check_healthy_threshold INTEGER NOT NULL DEFAULT 2,
		enable_active_health_check BOOLEAN DEFAULT FALSE,
		tcp_health_check_port INTEGER DEFAULT 0,
		tcp_proxy_protocol BOOLEAN DEFAULT 0,
		tcp_try_duration INTEGER DEFAULT 0,
		tcp_try_interval INTEGER NOT NULL DEFAULT 250,
		request_body_max_size_mb INTEGER DEFAULT 0,
		upstream_keepalive_timeout INTEGER DEFAULT 0,
		server_tokens_hidden INTEGER DEFAULT 0,
		-- 规则级 NTLM 兼容开关（2026-10-12）：仅 HTTP 语义，1=按 NTLM 兼容形态
		-- 渲染（保存门强制 strategy=cookie）；TCP 规则携带即 400。
		ntlm_compatible INTEGER NOT NULL DEFAULT 0,
		-- 上游强制 HTTP/1.1（通用列）：1=对 https 上游禁 ALPN h2（transport.versions）。
		upstream_force_http1 INTEGER NOT NULL DEFAULT 0,
		-- 认证网关四件套（仅 HTTP）：enabled=1 时全部请求先经网关校验；
		-- upstream=http(s)://host:port，uri=校验路径，copy_headers=身份头清单
		-- （逗号分隔）。uri/copy_headers 由启动回填确定默认，upstream 为空的
		-- enabled 行由启动迁移归零。
		forward_auth_enabled INTEGER NOT NULL DEFAULT 0,
		forward_auth_upstream TEXT NOT NULL DEFAULT '',
		forward_auth_uri TEXT NOT NULL DEFAULT '',
		forward_auth_copy_headers TEXT NOT NULL DEFAULT '',
		custom_routes_enabled BOOLEAN NOT NULL DEFAULT 0,
		proxy_dial_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_response_header_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_read_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_write_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_stream_timeout INTEGER NOT NULL DEFAULT 0,
		proxy_flush_interval INTEGER NOT NULL DEFAULT 0,
		proxy_stream_close_delay INTEGER NOT NULL DEFAULT 0,
	host_header VARCHAR(255),
	-- 逐上游回源域名特性（2026-10-10）：健康检查域名（probe Host 头），空=依次取规则后端域名、规则首个非通配域名。
	health_check_host TEXT NOT NULL DEFAULT '',
		enable_tls BOOLEAN DEFAULT FALSE,
		tls_cert TEXT,
		tls_key TEXT,
		tls_http_redirect BOOLEAN DEFAULT FALSE,
		tls_source VARCHAR(20) DEFAULT 'manual',
		acme_config_id INTEGER DEFAULT 0,
		ca_provider_id INTEGER DEFAULT 0,
		enable_compress BOOLEAN DEFAULT FALSE,
		compress_types VARCHAR(100) DEFAULT 'gzip',
		enabled BOOLEAN NOT NULL DEFAULT 1,
		log_enabled BOOLEAN DEFAULT 0,
		-- 阶段拦截页四列——此前仅靠 newColumns 启动补列，
		-- fresh DDL 滞后于存量库 ALTER 通道。
		block_page_stage1_id INTEGER NOT NULL DEFAULT 0,
		block_page_stage1_status INTEGER NOT NULL DEFAULT 0,
		block_page_stage3_id INTEGER NOT NULL DEFAULT 0,
		block_page_stage3_status INTEGER NOT NULL DEFAULT 0,
		created_by INTEGER,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME,
		updated_by INTEGER,
		caddy_id VARCHAR(20) PRIMARY KEY
	);

	-- CA Providers table for ACME certificate issuance
	CREATE TABLE IF NOT EXISTS ca_providers (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name VARCHAR(100) NOT NULL,
		provider VARCHAR(50) NOT NULL,
		directory_url VARCHAR(255) NOT NULL,
		credentials TEXT,
		max_concurrent INTEGER DEFAULT 1,
		min_interval_ms INTEGER DEFAULT 2000,
		enabled BOOLEAN DEFAULT 1,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_by INTEGER NOT NULL DEFAULT 0
	);

	-- Upstreams table (rule_id now references caddy_id)
	CREATE TABLE IF NOT EXISTS upstreams (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		rule_id VARCHAR(20) NOT NULL,
		host VARCHAR(255) NOT NULL,
		port INTEGER NOT NULL,
		weight INTEGER DEFAULT 1,
		dynamic_dns BOOLEAN DEFAULT FALSE,
		enabled BOOLEAN NOT NULL DEFAULT 1,
		protocol VARCHAR(10) DEFAULT 'http',
		max_connections INTEGER DEFAULT 0,
		-- 逐上游回源域名（2026-10-10）：驱动该上游回源 Host 头与 HTTPS SNI，空=跟随规则后端域名。
		origin_domain TEXT NOT NULL DEFAULT '',
		FOREIGN KEY (rule_id) REFERENCES lb_rules(caddy_id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_upstreams_rule_enabled_id ON upstreams(rule_id, enabled, id);

	CREATE TABLE IF NOT EXISTS path_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		rule_id VARCHAR(20) NOT NULL,
		sort_order INTEGER NOT NULL DEFAULT 0,
		match_type TEXT NOT NULL DEFAULT 'prefix',
		path TEXT NOT NULL,
		upstream_path TEXT NOT NULL DEFAULT '',
		upstreams_json TEXT,
		-- 自定义路由静态响应/301 跳转（2026-10-10 用户裁定）：response_mode ''=转发
		-- 上游（现状）/static=静态响应/redirect=301 跳转；后四列按模式消费。
		response_mode TEXT NOT NULL DEFAULT '',
		response_status INTEGER NOT NULL DEFAULT 200,
		response_body TEXT NOT NULL DEFAULT '',
		response_content_type TEXT NOT NULL DEFAULT '',
		redirect_to TEXT NOT NULL DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME,
		FOREIGN KEY (rule_id) REFERENCES lb_rules(caddy_id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_path_rules_rule_order ON path_rules(rule_id, sort_order, id);

	-- Certificate Configs table for ACME DNS providers
	CREATE TABLE IF NOT EXISTS certificate_configs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name VARCHAR(100) NOT NULL,
		dns_provider VARCHAR(50) DEFAULT 'dnspod',
		dns_credentials TEXT,
		enabled BOOLEAN DEFAULT TRUE,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME,
		updated_by INTEGER NOT NULL DEFAULT 0
	);

	-- Certificate Jobs table for ACME issuance tracking
	CREATE TABLE IF NOT EXISTS cert_jobs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		rule_id VARCHAR(20) NOT NULL,
		domain VARCHAR(255) NOT NULL,
		status VARCHAR(20) NOT NULL DEFAULT 'queued' ` + certJobStatusCheckSQL() + `,
		message TEXT,
		message_key TEXT,
		message_params TEXT,
		expires_at DATETIME,
		cert_pem TEXT,
		key_pem TEXT,
		ca_provider_id INTEGER DEFAULT 0,
		renewal_attempts INTEGER DEFAULT 0,
		ca_available_after DATETIME,
		last_error_code VARCHAR(20),
		deployment_attempts INTEGER DEFAULT 0,
		deployment_available_after DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME
	);

	-- Global Config table
	CREATE TABLE IF NOT EXISTS global_config (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		caddy_config TEXT DEFAULT '{}',
		acme_email VARCHAR(255),
		log_level VARCHAR(10) DEFAULT 'info',
		is_master BOOLEAN DEFAULT TRUE,
		master_url VARCHAR(255),
		sync_interval INTEGER DEFAULT 60,
		caddy_log_level VARCHAR(10) DEFAULT 'info',
		caddy_log_size_mb INTEGER NOT NULL DEFAULT 100,
		-- 默认 128(与 coraza 默认 RequestBodyLimit 统一)。批 1+2
		-- NOT NULL+渲染直读,存量库 0 行由启动回填报 128,渲染层写死 128 兜底废除。
		request_body_max_size_mb INTEGER NOT NULL DEFAULT 128,
		http_read_timeout INTEGER NOT NULL DEFAULT 60,
		http_write_timeout INTEGER NOT NULL DEFAULT 60,
		http_idle_timeout INTEGER NOT NULL DEFAULT 120,
		upstream_keepalive_timeout INTEGER DEFAULT 0,
		proxy_dial_timeout INTEGER DEFAULT 0,
		proxy_response_header_timeout INTEGER DEFAULT 0,
		proxy_read_timeout INTEGER DEFAULT 0,
		proxy_write_timeout INTEGER DEFAULT 0,
		proxy_stream_timeout INTEGER DEFAULT 0,
		proxy_flush_interval INTEGER DEFAULT 0,
		proxy_stream_close_delay INTEGER DEFAULT 0,
		server_tokens_hidden BOOLEAN DEFAULT FALSE,
		cert_expiry_days INTEGER DEFAULT 30,
		cert_renewal_days INTEGER DEFAULT 30,
		-- 续期次数与天数同族——fresh DDL 与 ensureNewColumns
		-- （存量库）双锚，缺此列会让 DDL DEFAULT 钉测在 fresh 库上查无此列。
		cert_renewal_attempts INTEGER DEFAULT 5,
		task_log_size_mb INTEGER DEFAULT 10,
		audit_log_size_mb INTEGER DEFAULT 10,
		caddy_apply_error TEXT DEFAULT '',
	runtime_log_size_mb INTEGER DEFAULT 100,
		access_log_json BOOLEAN DEFAULT FALSE,
		access_log_format TEXT DEFAULT '',
		audit_retention_months INTEGER DEFAULT 3,
		jwt_expire_minutes INTEGER DEFAULT ` + fmt.Sprint(DefaultJWTExpireMinutes) + `,
		timezone VARCHAR(50) DEFAULT 'Asia/Shanghai',
		github_proxy_url TEXT NOT NULL DEFAULT '` + DefaultGitHubProxyURL + `',
		-- 可选 GITHUB_TOKEN（2026-09-25 用户裁定）：未认证 GitHub API 限流
		-- 60/h/IP（共享出口易打满），令牌提升 5000/h；仅发 api.github.com 直连。
		github_token TEXT NOT NULL DEFAULT '',
		last_sync DATETIME,
		last_sync_error TEXT DEFAULT '',
		applied_version INTEGER DEFAULT 0,
		cluster_version INTEGER DEFAULT 0,
		cluster_token TEXT DEFAULT '',
		registration_id INTEGER DEFAULT 0,
		registration_secret TEXT DEFAULT '',
		sync_fingerprint TEXT DEFAULT '',
	-- 自动备份设置(v2.3.x):调度器仅主节点运行;六设置列随 users 节同步到
	-- 从节点（提升为主节点后直接生效,从端本地只读态不消费);
	-- last_run 为节点本地运行态——不同步、不入 cluster_version 触发器 OF 列表。
		auto_backup_enabled INTEGER DEFAULT ` + fmt.Sprint(DefaultAutoBackupEnabled) + `,
		auto_backup_frequency TEXT DEFAULT '` + DefaultAutoBackupFrequency + `',
		auto_backup_time TEXT DEFAULT '` + DefaultAutoBackupTime + `',
		auto_backup_day INTEGER DEFAULT ` + fmt.Sprint(DefaultAutoBackupDay) + `,
		auto_backup_keep INTEGER DEFAULT ` + fmt.Sprint(DefaultAutoBackupKeep) + `,
		auto_backup_sections TEXT DEFAULT '` + DefaultAutoBackupSections + `',
		auto_backup_sections_version INTEGER NOT NULL DEFAULT 0,
		auto_backup_last_run DATETIME,
		cloud_backup_enabled INTEGER DEFAULT ` + fmt.Sprint(DefaultCloudBackupEnabled) + `,
		cloud_backup_keep INTEGER DEFAULT ` + fmt.Sprint(DefaultCloudBackupKeep) + `,
		cloud_backup_frequency TEXT DEFAULT '` + DefaultAutoBackupFrequency + `',
		cloud_backup_time TEXT DEFAULT '` + DefaultAutoBackupTime + `',
		cloud_backup_day INTEGER DEFAULT ` + fmt.Sprint(DefaultAutoBackupDay) + `,
		cloud_backup_sections TEXT DEFAULT '` + DefaultAutoBackupSections + `',
	-- 威胁大屏本站坐标(v3,node-local):面板设置里的公网坐标,0,0=未设置(前端
	-- 回退地图视觉中心);节点属性不入集群同步(先例 auto_backup_last_run)。
	server_map_lat REAL NOT NULL DEFAULT 0,
	server_map_lon REAL NOT NULL DEFAULT 0,
		updated_at DATETIME
	);

	-- Nodes table
	-- 三列是历史状态机残留，语义如下，禁止新消费
	--   status VARCHAR(20)         仅注册/审批/上报时写（pending/online），从不回写
	--                              'offline'；在线判定唯一口径=nodes.is_approved +
	--                              last_seen + nodeOfflineThreshold（ComputeNodeStatus）。
	--                              唯一判定性读点是审批 SQL 的 status='pending'
	--                              （若未来重建表，可改 is_approved=0 且
	--                              registration_secret 非空）。
	--   cluster_token_delivered    注册/审批置 0、令牌下发置 1；业务读侧零消费，
	--                              但备份恢复链路会写入本列且参与导入类型门
	--                              （handlers/config_backup.go 节点拓扑段）。
	--   sync_interval              运行期写侧从不写（schema 默认 60），阈值口径
	--                              统一读 global_config.sync_interval；备份恢复
	--                              会按备份载荷写入本列。
	-- 三列长期保留：旧备份/旧快照回放按列名对齐写入，删除会让历史备份还原
	-- 缺列报错——「下次重建删除」承诺作废（保留即兼容契约）。
	CREATE TABLE IF NOT EXISTS nodes (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name VARCHAR(100) NOT NULL,
		mode VARCHAR(10) NOT NULL DEFAULT 'slave',
		ip_address VARCHAR(45) NOT NULL,
		port INTEGER DEFAULT 8000,
		protocol VARCHAR(10) DEFAULT 'http',
		is_approved BOOLEAN DEFAULT FALSE,
		sync_interval INTEGER DEFAULT 60,
		status VARCHAR(20) DEFAULT 'offline',
		cluster_token_hash VARCHAR(64),
		registration_secret VARCHAR(64),
		registration_secret_expires_at DATETIME,
		cluster_token_delivered BOOLEAN DEFAULT FALSE,
		reported_version INTEGER DEFAULT 0,
		health_json TEXT,
		last_sync_at DATETIME,
		last_sync_error TEXT,
		last_seen DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		server_map_lat REAL NOT NULL DEFAULT 0,
		server_map_lon REAL NOT NULL DEFAULT 0,
		UNIQUE(ip_address, port)
	);

	-- Create indexes
	-- idx_nodes_status 零查询消费（status 唯一读点是审批
	-- 点查 + is_approved 过滤，走 id 主键/无索引需求）——DDL 与两处表重建迁移
	-- 均不再创建，存量库由下方 DROP INDEX 迁移回收（省每次写入的索引维护）。

	CREATE TABLE IF NOT EXISTS cluster_register_tokens (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		token_hash VARCHAR(64) UNIQUE NOT NULL,
		expires_at DATETIME NOT NULL,
		used_at DATETIME,
		created_by INTEGER,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS used_login_tickets (
		jti_hash TEXT PRIMARY KEY,
		expires_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_used_login_tickets_expires_at ON used_login_tickets(expires_at);

	-- MFA 登录二步挑战（v2.1.8）：节点本地临时态，不参与集群同步/配置备份
	--（同 used_login_tickets 先例）；过期行（含未消费）由每次签发挑战时的
	-- 惰性 DELETE 清除（修正：原注释所述 loginRateLimit 桶扫描不存在）。
	-- password_version：绑定签发时的密码版本——改密/重置
	-- 后旧挑战校验必败（验证端要求与 users.password_version 相等），
	-- 杜绝「旧密码取得挑战→重置后仍能完成 MFA」。
	CREATE TABLE IF NOT EXISTS mfa_challenges (
		token TEXT PRIMARY KEY,
		user_id INTEGER NOT NULL,
		expires_at DATETIME NOT NULL,
		consumed BOOLEAN DEFAULT 0,
		attempts INTEGER DEFAULT 0,
		password_version INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_mfa_challenges_expires_at ON mfa_challenges(expires_at);

	-- 登录令牌吊销表（logout 写入 jti_hash，jwtAuth 逐请求查）。
	-- 边界：不参与配置备份/还原与集群同步（备份节注册表
	-- config_backup.go:50-59 不含本表）——恢复后未过期的已吊销令牌在本节点复活。
	-- 判定有意设计-可接受：吊销项短时（expires_at 随令牌 exp，下方清理），且改密
	-- bump users.password_version 是持久吊销通道（pwd_ver 不匹配即拒）。
	CREATE TABLE IF NOT EXISTS revoked_jti (
		jti_hash TEXT PRIMARY KEY,
		expires_at DATETIME NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_revoked_jti_expires_at ON revoked_jti(expires_at);

	CREATE TABLE IF NOT EXISTS security_custom_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		description TEXT DEFAULT '',
		conditions TEXT DEFAULT '[]',
		condition_logic TEXT NOT NULL DEFAULT 'and',
		action TEXT DEFAULT 'block',
		score INTEGER DEFAULT 5,
		enabled BOOLEAN DEFAULT TRUE,
		updated_by INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT (datetime('now')),
		updated_at DATETIME DEFAULT (datetime('now'))
	);

	CREATE TABLE IF NOT EXISTS security_block_pages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		description TEXT DEFAULT '',
		content TEXT DEFAULT '',
		-- 拦截响应 （2026-09-25 用户裁定可配置，白名单见 models）；
		-- 存量行由 ensureNewColumns 补列，默认即内置三页的形态。
		content_type TEXT DEFAULT 'text/html; charset=utf-8',
		is_default BOOLEAN DEFAULT FALSE,
		is_builtin BOOLEAN DEFAULT FALSE,
		created_by INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT (datetime('now')),
		updated_by INTEGER DEFAULT 0,
		updated_at DATETIME DEFAULT (datetime('now'))
	);

	INSERT OR IGNORE INTO security_block_pages (id, name, description, content, is_default, created_at, updated_at)
		VALUES (1, '默认拦截页面', '系统默认 403 拦截页面',
			'<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Access Denied</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(165deg,#f8fafc 0%,#f1f5f9 45%,#eef2f7 100%);position:relative;overflow:hidden}.blob{position:absolute;border-radius:50%;filter:blur(70px)}.blob-a{width:380px;height:380px;background:rgba(59,130,246,.10);top:-120px;right:-80px}.blob-b{width:320px;height:320px;background:rgba(244,63,94,.08);bottom:-110px;left:-70px}.card{position:relative;background:#fff;border-radius:0;padding:52px 48px 34px;text-align:center;width:min(560px,calc(100vw - 40px));box-shadow:0 1px 2px rgba(16,24,40,.05),0 12px 32px -8px rgba(16,24,40,.12),0 32px 64px -16px rgba(16,24,40,.10)}.card::before{content:"";position:absolute;top:0;left:24px;right:24px;height:3px;border-radius:0;background:linear-gradient(90deg,transparent,#f87171 18%,#ef4444 50%,#f87171 82%,transparent)}.badge{position:relative;width:84px;height:84px;margin:0 auto 20px}.badge-ring{position:absolute;inset:0;border-radius:0;background:linear-gradient(145deg,#fef2f2,#fee2e2);border:1px solid #fecaca;box-shadow:0 4px 12px -2px rgba(239,68,68,.18)}.badge-halo{position:absolute;inset:-12px;border-radius:0;border:1px dashed #fecdd3}.badge svg{position:absolute;inset:0;margin:auto;width:38px;height:38px}.chip{display:inline-flex;align-items:center;gap:7px;font-size:12px;font-weight:600;letter-spacing:.6px;color:#b91c1c;background:#fef2f2;border:1px solid #fecaca;border-radius:0;padding:5px 14px;margin-bottom:16px}.chip::before{content:"";width:6px;height:6px;border-radius:50%;background:#ef4444}h1{font-size:28px;font-weight:700;color:#0f172a;letter-spacing:.2px;margin-bottom:14px}p{font-size:14px;color:#64748b;line-height:1.75;margin-bottom:6px}p strong{color:#334155;font-weight:600}.divider{margin:26px auto 0;padding-top:18px;width:75%;border-top:1px solid #f1f5f9;font-size:12px;color:#94a3b8}.divider .name{font-weight:600;color:#475569}</style></head><body><div class="blob blob-a"></div><div class="blob blob-b"></div><div class="card"><div class="badge"><div class="badge-halo"></div><div class="badge-ring"></div><svg viewBox="0 0 24 24" fill="none" stroke="#dc2626" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.4-3 8.4-7 10-4-1.6-7-5.6-7-10V6l7-3z"/><line x1="9.5" y1="9.5" x2="14.5" y2="14.5"/><line x1="14.5" y1="9.5" x2="9.5" y2="14.5"/></svg></div><div class="chip">403 Forbidden</div><h1>Access Denied</h1><p>Your request has been blocked by the <strong>security policy</strong>.</p><p>If you believe this is an error, please contact the administrator.</p><div class="divider">Powered by <span class="name">Lazy Balancer</span></div></div></body></html>',
			TRUE, datetime('now'), datetime('now')); 

	-- 可复用 IP 地址列表（v2.3.0）：条目为 {value, remark} 对象数组；策略经
	-- ip_acl_list_refs / ip_whitelist_refs 以 ID 数组引用，生成期展开为
	-- inline ∪ 引用条目（去重、inline 优先）。时间戳列与 security_policies
	-- 同款 TEXT 形态（不用 block_pages 的 DATETIME 默认值，保持 NULL/'' 容忍）。
	CREATE TABLE IF NOT EXISTS security_ip_lists (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		description TEXT DEFAULT '',
		category TEXT DEFAULT '',
		entries TEXT DEFAULT '[]',
		created_by INTEGER DEFAULT 0,
		created_at TEXT DEFAULT '',
		updated_by INTEGER DEFAULT 0,
		updated_at TEXT DEFAULT '',
		system INTEGER NOT NULL DEFAULT 0
	);

	-- 预置「自动封禁名单」行在 runMigrations 播种（威胁名单种子同位）
	-- ——schema 段引用 system 列会在「无 system 列的存量旧表」上炸掉整份建表
	-- 脚本（TestIPListsSystemColumn_legacyMigration 同款场景）。

	CREATE TABLE IF NOT EXISTS security_policies (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		description TEXT DEFAULT '',
		mode TEXT DEFAULT 'off',
		anomaly_threshold INTEGER DEFAULT ` + fmt.Sprint(DefaultAnomalyThreshold) + `,
		ip_acl_mode TEXT DEFAULT '',
		ip_acl_list TEXT DEFAULT '[]',
		ip_acl_enabled BOOLEAN DEFAULT FALSE,
		ip_whitelist TEXT DEFAULT '[]',
		ip_whitelist_enabled INTEGER DEFAULT 1,
		ip_blacklist TEXT DEFAULT '[]',
		crs_rule_groups TEXT DEFAULT '[]',
		crs_excluded_rules TEXT DEFAULT '[]',
	custom_rules TEXT DEFAULT '[]',
	block_page_id INTEGER DEFAULT 0,
	block_status_code INTEGER DEFAULT 0,
	block_response_mode TEXT DEFAULT 'auto',
	enabled BOOLEAN DEFAULT TRUE,
		updated_by INTEGER DEFAULT 0,
		created_at DATETIME DEFAULT (datetime('now')),
		updated_at DATETIME DEFAULT (datetime('now')),
	geoip_countries TEXT DEFAULT '[]',
	geoip_mode TEXT DEFAULT 'deny',
	waf_check_response INTEGER DEFAULT 0,
	log_request_body INTEGER DEFAULT 0,
	ip_acl_list_refs TEXT DEFAULT '[]',
	ip_whitelist_refs TEXT DEFAULT '[]',
	-- 实体单职化/阶段 0 两列与 newColumns 对齐
	-- （TEXT NOT NULL DEFAULT '' / BOOLEAN NOT NULL DEFAULT 0），fresh 建库
	-- 不再依赖启动补列。
	policy_type TEXT NOT NULL DEFAULT '',
	trust_detection BOOLEAN NOT NULL DEFAULT 0,
	geoip_crawler_exempt INTEGER NOT NULL DEFAULT 0,
	geoip_crawler_engines TEXT NOT NULL DEFAULT '[]',
	response_headers_x_content_type_options TEXT NOT NULL DEFAULT 'off',
	response_headers_referrer_policy TEXT NOT NULL DEFAULT 'off',
	response_headers_x_frame_options TEXT NOT NULL DEFAULT 'off',
	response_headers_hsts_enabled BOOLEAN NOT NULL DEFAULT 0,
	response_headers_hsts_max_age INTEGER NOT NULL DEFAULT 0,
	response_headers_hsts_include_subdomains BOOLEAN NOT NULL DEFAULT 0,
	response_headers_csp_mode TEXT NOT NULL DEFAULT 'off',
	response_headers_csp_value TEXT NOT NULL DEFAULT '',
	response_headers_csp_template TEXT NOT NULL DEFAULT 'custom',
	response_headers_csp_config TEXT NOT NULL DEFAULT '{}',
	cc_path_rules TEXT NOT NULL DEFAULT '[]',
	queue_config TEXT NOT NULL DEFAULT '{}',
	crs_direction TEXT NOT NULL DEFAULT 'both'
	);
	CREATE TABLE IF NOT EXISTS security_policy_bindings (
		rule_caddy_id TEXT NOT NULL,
		policy_id INTEGER NOT NULL,
		rank INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY (rule_caddy_id, policy_id)
	);
	CREATE INDEX IF NOT EXISTS idx_lb_rules_enabled ON lb_rules(enabled);
	CREATE TABLE IF NOT EXISTS security_crs_version (
		id INTEGER PRIMARY KEY,
		version TEXT NOT NULL,
		updated_at DATETIME DEFAULT (datetime('now')),
		auto_update BOOLEAN DEFAULT TRUE,
		schedule_days TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7',
		schedule_time TEXT NOT NULL DEFAULT '04:00'
	);
	CREATE TABLE IF NOT EXISTS security_ip2region_version (
		id INTEGER PRIMARY KEY,
		version TEXT NOT NULL,
		updated_at DATETIME DEFAULT (datetime('now')),
		auto_update BOOLEAN DEFAULT TRUE,
		update_status TEXT DEFAULT 'idle',
		message TEXT DEFAULT '',
		last_checked DATETIME,
		next_update DATETIME,
		trigger TEXT DEFAULT '',
		started_at DATETIME,
		finished_at DATETIME,
		schedule_days TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7',
		schedule_time TEXT NOT NULL DEFAULT '04:00',
		v6_enabled BOOLEAN NOT NULL DEFAULT 0,
		v6_version TEXT NOT NULL DEFAULT '',
		v6_updated_at DATETIME,
		v6_update_status TEXT DEFAULT 'idle',
		v6_message TEXT DEFAULT ''
	);
	CREATE TABLE IF NOT EXISTS auto_backups (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		filename TEXT NOT NULL UNIQUE,
		created_at DATETIME NOT NULL DEFAULT (datetime('now')),
		status TEXT NOT NULL DEFAULT 'success' CHECK (status IN ('success','failed')),
		size_bytes INTEGER DEFAULT 0,
		sections TEXT DEFAULT '[]',
		trigger_type TEXT NOT NULL DEFAULT 'schedule' CHECK (trigger_type IN ('schedule','manual')),
		message TEXT DEFAULT '',
		app_version TEXT NOT NULL DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS idx_auto_backups_created_at ON auto_backups(created_at);
	-- 统一任务引擎（v2.3.4 lazy-task-engine）：全部任务族的运行历史。
	-- 304 空轮/纯镜像不落库；仅真实执行与终态。保留随安全事件保留清理族。
	-- stage/entry_count 零写入方死列已删（存量库经
	-- deadColumnDrops 幂等移除）。
	CREATE TABLE IF NOT EXISTS task_runs (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		task_id TEXT NOT NULL,
		family TEXT NOT NULL,
		trigger TEXT NOT NULL DEFAULT '',
		operator TEXT NOT NULL DEFAULT '',
		status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running','success','failed','cancelled','skipped','interrupted')),
		started_at TEXT NOT NULL DEFAULT (datetime('now')),
		finished_at TEXT DEFAULT '',
		duration_ms INTEGER DEFAULT 0,
		message TEXT DEFAULT ''
	);
	CREATE INDEX IF NOT EXISTS idx_task_runs_task_time ON task_runs(task_id, started_at DESC);
	CREATE INDEX IF NOT EXISTS idx_task_runs_time ON task_runs(started_at DESC);
	-- RunOverview 的「每任务最新行」（id IN (SELECT MAX(id)
	-- ... GROUP BY task_id)）此前每 10s 全表扫描 task_runs；(task_id, id) 复合
	-- 索引让 GROUP BY task_id 走索引有序扫描（免回表），代价降到索引面。
	CREATE INDEX IF NOT EXISTS idx_task_runs_task_latest ON task_runs(task_id, id);
	-- 任务调度偏好：节点本地持久化用户显式启停，
	-- 进程重启/角色翻转后据此覆盖默认启动清单；业务驱动任务以业务字段为
	-- 唯一事实源，不写本表。节点本地表：不进入集群快照/备份导出。
	CREATE TABLE IF NOT EXISTS task_loop_prefs (
		task_id TEXT PRIMARY KEY,
		enabled INTEGER NOT NULL,
		updated_at TEXT NOT NULL DEFAULT (datetime('now'))
	);
	-- LazySoft 云端（专业版）节点本地状态，单行 id=1：
	-- lazysoft_ip_feed 记录商业 IP 情报库最近一次成功同步的版本/摘要/条数与
	-- 两个分级的名单内容哈希（内容未变即零写入）；lazysoft_crowd_state 记录
	-- 众包上报的自愿开关与已上报水位。节点本地表：不进集群快照、不随配置
	-- 备份（名单文件本身经 WAF 文件同步到达从节点，任务只在主节点运行）。
	CREATE TABLE IF NOT EXISTS lazysoft_ip_feed (
		id INTEGER PRIMARY KEY,
		version TEXT NOT NULL DEFAULT '',
		generated_at TEXT NOT NULL DEFAULT '',
		sha256 TEXT NOT NULL DEFAULT '',
		tier1_count INTEGER NOT NULL DEFAULT 0,
		tier2_count INTEGER NOT NULL DEFAULT 0,
		tier1_hash TEXT NOT NULL DEFAULT '',
		tier2_hash TEXT NOT NULL DEFAULT '',
		synced_at TEXT NOT NULL DEFAULT ''
	);
	INSERT OR IGNORE INTO lazysoft_ip_feed (id) VALUES (1);
	CREATE TABLE IF NOT EXISTS lazysoft_crowd_state (
		id INTEGER PRIMARY KEY,
		opt_in INTEGER NOT NULL DEFAULT 0,
		watermark INTEGER NOT NULL DEFAULT 0,
		last_report_at TEXT NOT NULL DEFAULT '',
		last_accepted INTEGER NOT NULL DEFAULT 0,
		last_skipped INTEGER NOT NULL DEFAULT 0,
		consent_version TEXT NOT NULL DEFAULT '',
		consented_at TEXT NOT NULL DEFAULT '',
		consent_locale TEXT NOT NULL DEFAULT '',
		region TEXT NOT NULL DEFAULT '',
		cloud_opt_in INTEGER NOT NULL DEFAULT 0,
		cloud_consent_version TEXT NOT NULL DEFAULT '',
		cloud_consented_at TEXT NOT NULL DEFAULT '',
		cloud_consent_locale TEXT NOT NULL DEFAULT ''
	);
	INSERT OR IGNORE INTO lazysoft_crowd_state (id) VALUES (1);
	-- 云备份运行态（节点本地）：最近一次备份的时间、结果与稳定错误键。
	CREATE TABLE IF NOT EXISTS lazysoft_cloud_backup_state (
		id INTEGER PRIMARY KEY,
		last_run_at TEXT NOT NULL DEFAULT '',
		last_result TEXT NOT NULL DEFAULT '',
		last_error_key TEXT NOT NULL DEFAULT ''
	);
	INSERT OR IGNORE INTO lazysoft_cloud_backup_state (id) VALUES (1);
	-- 爬虫地址库（v2.3.8）：四个官方爬虫 IP 源，update_enabled 默认开；
	-- 版本=成功更新日期（YYYY.MM.DD），独立源表/排程/状态机，不并入威胁情报库。
	CREATE TABLE IF NOT EXISTS security_crawler_sources (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		display_name TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		format TEXT NOT NULL DEFAULT 'plain',
		update_enabled INTEGER NOT NULL DEFAULT 1,
		entry_count INTEGER NOT NULL DEFAULT 0,
		version TEXT NOT NULL DEFAULT '',
		update_status TEXT NOT NULL DEFAULT 'idle',
		message TEXT NOT NULL DEFAULT '',
		last_checked DATETIME,
		next_update DATETIME,
		trigger TEXT NOT NULL DEFAULT '',
		started_at DATETIME,
		finished_at DATETIME,
		consecutive_failures INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT (datetime('now')),
		updated_at DATETIME DEFAULT (datetime('now'))
	);

CREATE TABLE IF NOT EXISTS security_threat_sources (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		display_name TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		format TEXT NOT NULL DEFAULT 'plain',
		update_enabled INTEGER NOT NULL DEFAULT 1,
		-- 弃用保留：v2.3.2 名单化后零消费（「引用即应用」），保留仅为旧备份还原/旧快照兼容。
		apply_enabled INTEGER NOT NULL DEFAULT 1,
		entry_count INTEGER NOT NULL DEFAULT 0,
		version TEXT NOT NULL DEFAULT '',
		update_status TEXT NOT NULL DEFAULT 'idle',
		message TEXT NOT NULL DEFAULT '',
		last_checked DATETIME,
		next_update DATETIME,
		trigger TEXT NOT NULL DEFAULT '',
		started_at DATETIME,
		finished_at DATETIME,
		consecutive_failures INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT (datetime('now')),
		updated_at DATETIME DEFAULT (datetime('now'))
	);
	INSERT OR IGNORE INTO security_ip2region_version (id, version, auto_update) VALUES (1, 'unknown', 1);
	`

	if _, err := DB.Exec(schema); err != nil {
		return err
	}
	// 威胁库三源种子（v2.3.x）——USTC URL 含「?」必须走参数化（原始 SQL 中
	// 会被当作占位符）。INSERT OR IGNORE 幂等，存量库重启重复执行安全。
	//
	// 探测门：三源都在位且 display_name 已对齐（收敛库常态）时整段零写——
	// 此前每启动 6 条写语句（3 INSERT + 3 UPDATE）各取一次主库写锁。
	if err := seedThreatSourcesIfNeeded(); err != nil {
		return err
	}
	return nil
}

// seedThreatSourcesIfNeeded 按需播种/跟进威胁源三源（判定全部为只读）。
//
// 收敛判据覆盖播种语句投影的全部列（display_name/url/format）：只判
// display_name 时，内置下载端 URL 或解析格式的修订永远到不了存量库，而
// 面板展示与更新任务读的正是库里这两列。用户可改列（update_enabled/
// apply_enabled/状态/排程）不参与判据也不参与写。
func seedThreatSourcesIfNeeded() error {
	type storedSource struct{ displayName, url, format string }
	existing := map[string]storedSource{}
	rows, err := DB.Query(`SELECT name, COALESCE(display_name,''), COALESCE(url,''), COALESCE(format,'') FROM security_threat_sources`)
	if err != nil {
		return fmt.Errorf("failed to inspect threat sources: %w", err)
	}
	for rows.Next() {
		var name string
		var current storedSource
		if err := rows.Scan(&name, &current.displayName, &current.url, &current.format); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan threat source: %w", err)
		}
		existing[name] = current
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("failed to iterate threat sources: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("failed to close threat source rows: %w", err)
	}
	converged := true
	for _, seed := range threatSourceSeeds {
		current, ok := existing[seed.Name]
		if !ok || current.displayName != seed.DisplayName || current.url != seed.URL || current.format != seed.Format {
			converged = false
			break
		}
	}
	if converged {
		return nil
	}
	for _, seed := range threatSourceSeeds {
		if _, err := DB.Exec(`INSERT OR IGNORE INTO security_threat_sources (name, display_name, url, format) VALUES (?, ?, ?, ?)`, seed.Name, seed.DisplayName, seed.URL, seed.Format); err != nil {
			return fmt.Errorf("failed to seed threat source %s: %w", seed.Name, err)
		}
		// 存量行下载端定义跟进（name 为定位键不变）：三列守卫，仅真正漂移的
		// 行写——收敛库每次启动不再产生无条件写。
		if _, err := DB.Exec(`UPDATE security_threat_sources SET display_name=?, url=?, format=? WHERE name=? AND (COALESCE(display_name,'')<>? OR COALESCE(url,'')<>? OR COALESCE(format,'')<>?)`,
			seed.DisplayName, seed.URL, seed.Format, seed.Name, seed.DisplayName, seed.URL, seed.Format); err != nil {
			return fmt.Errorf("failed to refresh threat source %s: %w", seed.Name, err)
		}
	}
	return nil
}

// builtinBlockPageSeed 是一条内置备选拦截页的播种形态（与 systemIPListSeed
// 同构：清单即事实源，播种循环生成 SQL——新增条目不改语句）。
// 生产清单的名称/描述由 models.BuiltinBlockPageIdentities（内置页身份单源）
// 回填，本文件不再各写一份展示文案；测试可显式构造自定义条目。
type builtinBlockPageSeed struct {
	ID          int
	Name        string
	Description string
	Content     string
	IsBuiltin   bool
}

// builtinBlockPageSeeds 是启动期播种的内置备选拦截页单源清单（限流/维护两页，
// 仅作模板手动选用，无自动绑定；is_default 恒 FALSE）。播种前按 id 只读探测：
// 全部在位（收敛库常态）时零写——INSERT OR IGNORE 虽幂等，但在
// _txlock=immediate 下每条语句仍要取一次主库写锁。
var builtinBlockPageSeeds = buildBuiltinBlockPageSeeds()

// buildBuiltinBlockPageSeeds 组装生产播种清单：库存内容在本文件，中文库存名/
// 描述从 models 内置页身份单源回填（名字分叉会在启动播种时写入不同文案）。
func buildBuiltinBlockPageSeeds() []builtinBlockPageSeed {
	seeds := []builtinBlockPageSeed{
		{ID: 9001, Content: "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Too Many Requests</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\",\"PingFang SC\",\"Microsoft YaHei\",sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(165deg,#f8fafc 0%,#f1f5f9 45%,#eef2f7 100%);position:relative;overflow:hidden}.blob{position:absolute;border-radius:50%;filter:blur(70px)}.blob-a{width:380px;height:380px;background:rgba(59,130,246,.10);top:-120px;right:-80px}.blob-b{width:320px;height:320px;background:rgba(244,63,94,.08);bottom:-110px;left:-70px}.card{position:relative;background:#fff;border-radius:0;padding:52px 48px 34px;text-align:center;width:min(560px,calc(100vw - 40px));box-shadow:0 1px 2px rgba(16,24,40,.05),0 12px 32px -8px rgba(16,24,40,.12),0 32px 64px -16px rgba(16,24,40,.10)}.card::before{content:\"\";position:absolute;top:0;left:24px;right:24px;height:3px;border-radius:0;background:linear-gradient(90deg,transparent,#fbbf24 18%,#f59e0b 50%,#fbbf24 82%,transparent)}.badge{position:relative;width:84px;height:84px;margin:0 auto 20px}.badge-ring{position:absolute;inset:0;border-radius:0;background:linear-gradient(145deg,#fffbeb,#fef3c7);border:1px solid #fde68a;box-shadow:0 4px 12px -2px rgba(16,24,40,.12)}.badge-halo{position:absolute;inset:-12px;border-radius:0;border:1px dashed #fcd34d}.badge svg{position:absolute;inset:0;margin:auto;width:38px;height:38px}.chip{display:inline-flex;align-items:center;gap:7px;font-size:12px;font-weight:600;letter-spacing:.6px;color:#b45309;background:#fffbeb;border:1px solid #fde68a;border-radius:0;padding:5px 14px;margin-bottom:16px}.chip::before{content:\"\";width:6px;height:6px;border-radius:50%;background:#f59e0b}h1{font-size:28px;font-weight:700;color:#0f172a;letter-spacing:.2px;margin-bottom:14px}p{font-size:14px;color:#64748b;line-height:1.75;margin-bottom:6px}p strong{color:#334155;font-weight:600}.divider{margin:26px auto 0;padding-top:18px;width:75%;border-top:1px solid #f1f5f9;font-size:12px;color:#94a3b8}.divider .name{font-weight:600;color:#475569}</style></head><body><div class=\"blob blob-a\"></div><div class=\"blob blob-b\"></div><div class=\"card\"><div class=\"badge\"><div class=\"badge-halo\"></div><div class=\"badge-ring\"></div><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#d97706\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M4 15a8 8 0 1 1 16 0\"/><path d=\"M12 15l4.5-4.5\"/><circle cx=\"12\" cy=\"15\" r=\"1.4\" fill=\"#d97706\" stroke=\"none\"/></svg></div><div class=\"chip\">429 Too Many Requests</div><h1>Too Many Requests</h1><p>You have sent too many requests in a short time.</p><p>Please wait a moment and try again.</p><div class=\"divider\">Powered by <span class=\"name\">Lazy Balancer</span></div></div></body></html>", IsBuiltin: true},
		{ID: 9002, Content: "<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Under Maintenance</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,\"Segoe UI\",\"PingFang SC\",\"Microsoft YaHei\",sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient(165deg,#f8fafc 0%,#f1f5f9 45%,#eef2f7 100%);position:relative;overflow:hidden}.blob{position:absolute;border-radius:50%;filter:blur(70px)}.blob-a{width:380px;height:380px;background:rgba(59,130,246,.10);top:-120px;right:-80px}.blob-b{width:320px;height:320px;background:rgba(244,63,94,.08);bottom:-110px;left:-70px}.card{position:relative;background:#fff;border-radius:0;padding:52px 48px 34px;text-align:center;width:min(560px,calc(100vw - 40px));box-shadow:0 1px 2px rgba(16,24,40,.05),0 12px 32px -8px rgba(16,24,40,.12),0 32px 64px -16px rgba(16,24,40,.10)}.card::before{content:\"\";position:absolute;top:0;left:24px;right:24px;height:3px;border-radius:0;background:linear-gradient(90deg,transparent,#60a5fa 18%,#3b82f6 50%,#60a5fa 82%,transparent)}.badge{position:relative;width:84px;height:84px;margin:0 auto 20px}.badge-ring{position:absolute;inset:0;border-radius:0;background:linear-gradient(145deg,#eff6ff,#dbeafe);border:1px solid #bfdbfe;box-shadow:0 4px 12px -2px rgba(16,24,40,.12)}.badge-halo{position:absolute;inset:-12px;border-radius:0;border:1px dashed #93c5fd}.badge svg{position:absolute;inset:0;margin:auto;width:38px;height:38px}.chip{display:inline-flex;align-items:center;gap:7px;font-size:12px;font-weight:600;letter-spacing:.6px;color:#1d4ed8;background:#eff6ff;border:1px solid #bfdbfe;border-radius:0;padding:5px 14px;margin-bottom:16px}.chip::before{content:\"\";width:6px;height:6px;border-radius:50%;background:#3b82f6}h1{font-size:28px;font-weight:700;color:#0f172a;letter-spacing:.2px;margin-bottom:14px}p{font-size:14px;color:#64748b;line-height:1.75;margin-bottom:6px}p strong{color:#334155;font-weight:600}.divider{margin:26px auto 0;padding-top:18px;width:75%;border-top:1px solid #f1f5f9;font-size:12px;color:#94a3b8}.divider .name{font-weight:600;color:#475569}</style></head><body><div class=\"blob blob-a\"></div><div class=\"blob blob-b\"></div><div class=\"card\"><div class=\"badge\"><div class=\"badge-halo\"></div><div class=\"badge-ring\"></div><svg viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#2563eb\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M14.7 6.3a4.2 4.2 0 0 0-5.8 5.8L4.6 16.4a1.5 1.5 0 0 0 0 2.1l.9.9a1.5 1.5 0 0 0 2.1 0l4.3-4.3a4.2 4.2 0 0 0 5.8-5.8l-2.6 2.6-2.1-2.1 2.6-2.6z\"/></svg></div><div class=\"chip\">System Maintenance</div><h1>Under Maintenance</h1><p>The service is temporarily unavailable while we perform maintenance.</p><p>Please check back soon.</p><div class=\"divider\">Powered by <span class=\"name\">Lazy Balancer</span></div></div></body></html>", IsBuiltin: true},
	}
	for i := range seeds {
		identity, ok := models.BuiltinBlockPageIdentityByID(seeds[i].ID)
		if !ok {
			continue // 非内置 id 的条目（测试夹具）自行持有名称/描述
		}
		seeds[i].Name = identity.Name
		seeds[i].Description = identity.Description
	}
	return seeds
}

// builtinBlockPageCount 返回内置备选拦截页在位行数（只读）。
func builtinBlockPageCount() (int, error) {
	if len(builtinBlockPageSeeds) == 0 {
		return 0, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(builtinBlockPageSeeds)), ",")
	args := make([]any, len(builtinBlockPageSeeds))
	for i, seed := range builtinBlockPageSeeds {
		args[i] = seed.ID
	}
	var present int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM security_block_pages WHERE id IN (`+placeholders+`)`, args...).Scan(&present); err != nil {
		return 0, fmt.Errorf("failed to inspect builtin block pages: %w", err)
	}
	return present, nil
}

var newColumnsRegistry = map[string]string{
	// 迁入登记：原 runMigrations 头部的逐列硬编码检查与
	// apiKeyColumns/newLbColumns 局部 map 循环——DDL 与默认值逐字沿用原登记。
	"notification_channels.style_config":           "TEXT NOT NULL DEFAULT " + "'" + "{}" + "'",
	"notification_subscriptions.body_template":     "TEXT NOT NULL DEFAULT ''",
	"notification_subscriptions.channel_ids":       "TEXT NOT NULL DEFAULT ''",
	"notification_subscriptions.channel_templates": "TEXT NOT NULL DEFAULT ''",
	"notification_subscriptions.enabled":           "INTEGER NOT NULL DEFAULT 1",
	"notification_subscriptions.updated_at":        "DATETIME",
	"notification_subscriptions.updated_by":        "INTEGER NOT NULL DEFAULT 0",
	"ca_providers.updated_by":                      "INTEGER NOT NULL DEFAULT 0",
	"certificate_configs.updated_by":               "INTEGER NOT NULL DEFAULT 0",
	"notification_delivery_channels.channel_name":  "TEXT NOT NULL DEFAULT ''",
	"notification_delivery_channels.duration_ms":   "INTEGER NOT NULL DEFAULT 0",
	// 通知投递语义两列（2026-11-19 通知重构）：is_test=测试发送标记
	// （规则测试/单用户日报测试=1，定时日报与真实事件=0）；retry_channel_ids=
	// failed_only 重发的失败通道过滤（JSON 数组，派发消费后清空，''=全量）。
	"notification_deliveries.is_test":           "INTEGER NOT NULL DEFAULT 0",
	"notification_deliveries.retry_channel_ids": "TEXT NOT NULL DEFAULT ''",
	// 集群事件来源节点（2026-11-22 集中汇聚）：从节点上报事件以 nodes.name
	// 落行，投递模板 {{node}} 可见；主节点本地事件为空（=本机）。
	"notification_deliveries.node": "TEXT NOT NULL DEFAULT ''",
	// 投递行原因键化两列（多语言约定：后端存「键 + 参数」，中文母本仍在 error）：
	// error_key=发送前终止原因的稳定键；error_params=槽位参数（JSON 字符串数组）。
	// 可空无默认：NULL=无键（发送器错误原文/键化前的历史行），前端回落 error 原文。
	"notification_deliveries.error_key":    "TEXT",
	"notification_deliveries.error_params": "TEXT",
	"users.display_name":                   "VARCHAR(100)",
	"users.is_enabled":                     "BOOLEAN NOT NULL DEFAULT 1",
	"users.is_setup_admin":                 "INTEGER NOT NULL DEFAULT 0",
	"api_keys.is_enabled":                  "BOOLEAN DEFAULT TRUE",
	"api_keys.mcp_enabled":                 "INTEGER DEFAULT 0",
	"api_keys.read_only":                   "INTEGER DEFAULT 0",
	"api_keys.mcp_ip_whitelist":            "TEXT DEFAULT ''",
	"api_keys.api_enabled":                 "INTEGER DEFAULT 1",
	"api_keys.api_read_only":               "INTEGER DEFAULT 0",
	"api_keys.mcp_read_only":               "INTEGER DEFAULT 0",
	// ALTER ADD COLUMN 禁非常量默认（SQLite 限制）：updated_at 补列无默认，
	// 存量行由 newColumnBackfills 回填 created_at；fresh DDL 仍有 DEFAULT。
	"api_keys.updated_at":                 "DATETIME",
	"api_keys.updated_by":                 "INTEGER DEFAULT 0",
	"lb_rules.domain":                     "VARCHAR(255)",
	"lb_rules.tls_cert":                   "TEXT",
	"lb_rules.tls_key":                    "TEXT",
	"lb_rules.tls_http_redirect":          "BOOLEAN DEFAULT FALSE",
	"lb_rules.dynamic_dns":                "BOOLEAN DEFAULT FALSE",
	"lb_rules.enable_active_health_check": "BOOLEAN DEFAULT FALSE",
	"lb_rules.tls_source":                 "VARCHAR(20) DEFAULT 'manual'",
	"lb_rules.acme_config_id":             "INTEGER DEFAULT 0",
	"lb_rules.ca_provider_id":             "INTEGER DEFAULT 0",
	"lb_rules.caddy_id":                   "VARCHAR(20)",
	"lb_rules.dns_family":                 "VARCHAR(20) DEFAULT 'ipv4'",
	"lb_rules.updated_by":                 "INTEGER",
	"lb_rules.tcp_health_check_port":      "INTEGER DEFAULT 0",
	"lb_rules.tcp_proxy_protocol":         "BOOLEAN DEFAULT 0",
	"lb_rules.tcp_try_duration":           "INTEGER DEFAULT 0",
	"lb_rules.tcp_try_interval":           "INTEGER NOT NULL DEFAULT 250",
	"lb_rules.request_body_max_size_mb":   "INTEGER DEFAULT 0",
	"lb_rules.upstream_keepalive_timeout": "INTEGER DEFAULT 0",
	"lb_rules.server_tokens_hidden":       "INTEGER DEFAULT 0",
	"lb_rules.ntlm_compatible":            "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.upstream_force_http1":       "INTEGER NOT NULL DEFAULT 0",
	// 认证网关四件套（存量库幂等补列 ensureNewColumns；uri/copy_headers 由
	// 启动回填确定默认）。
	"lb_rules.forward_auth_enabled":      "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.forward_auth_upstream":     "TEXT NOT NULL DEFAULT ''",
	"lb_rules.forward_auth_uri":          "TEXT NOT NULL DEFAULT ''",
	"lb_rules.forward_auth_copy_headers": "TEXT NOT NULL DEFAULT ''",
	"lb_rules.block_page_stage1_id":      "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.block_page_stage1_status":  "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.block_page_stage3_id":      "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.block_page_stage3_status":  "INTEGER NOT NULL DEFAULT 0",
	"auto_backups.app_version":           "TEXT NOT NULL DEFAULT ''",
	// 统一任务引擎：手动触发操作者归因列——runNow/Trigger 落
	// 操作者，auto/startup/legacy 落空串。存量库幂等补列（ensureNewColumns）。
	"task_runs.operator":                    "TEXT NOT NULL DEFAULT ''",
	"security_block_pages.json_content":     "TEXT NOT NULL DEFAULT ''",
	"security_custom_rules.updated_by":      "INTEGER DEFAULT 0",
	"security_custom_rules.condition_logic": "TEXT NOT NULL DEFAULT 'and'",
	"security_policies.policy_type":         "TEXT NOT NULL DEFAULT ''",
	// 绑定顺序列（2026-11 约定）：每规则内执行序，1..N；0=未排序遗留行
	// （读路径 (rank ASC, policy_id ASC) 兜底为旧 policy_id 序）。
	"security_policy_bindings.rank":                              "INTEGER NOT NULL DEFAULT 0",
	"security_policies.trust_detection":                          "BOOLEAN NOT NULL DEFAULT 0",
	"security_policies.response_headers_x_content_type_options":  "TEXT NOT NULL DEFAULT 'off'",
	"security_policies.response_headers_referrer_policy":         "TEXT NOT NULL DEFAULT 'off'",
	"security_policies.response_headers_x_frame_options":         "TEXT NOT NULL DEFAULT 'off'",
	"security_policies.response_headers_hsts_enabled":            "BOOLEAN NOT NULL DEFAULT 0",
	"security_policies.response_headers_hsts_max_age":            "INTEGER NOT NULL DEFAULT 0",
	"security_policies.response_headers_hsts_include_subdomains": "BOOLEAN NOT NULL DEFAULT 0",
	"security_policies.response_headers_csp_mode":                "TEXT NOT NULL DEFAULT 'off'",
	"security_policies.response_headers_csp_value":               "TEXT NOT NULL DEFAULT ''",
	"security_policies.response_headers_csp_template":            "TEXT NOT NULL DEFAULT 'custom'",
	"security_policies.response_headers_csp_config":              "TEXT NOT NULL DEFAULT '{}'",
	"security_policies.human_verify_mode":                        "TEXT NOT NULL DEFAULT 'off'",
	"security_policies.human_verify_type":                        fmt.Sprintf("TEXT NOT NULL DEFAULT '%s'", DefaultHumanVerifyType),
	"security_policies.human_verify_ttl":                         fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultHumanVerifyTTL),
	"security_policies.human_exempt_paths":                       "TEXT NOT NULL DEFAULT '[]'",
	"security_policies.cc_detect_enabled":                        "INTEGER NOT NULL DEFAULT 0",
	"security_policies.cc_rps_limit":                             fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultCCRPSLimit),
	"security_policies.cc_rps_window":                            fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultCCRPSWindow),
	"security_policies.cc_4xx_ratio":                             fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultCC4xxRatio),
	"security_policies.cc_min_requests":                          fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultCCMinRequests),
	"security_policies.cc_4xx_count":                             fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultCC4xxCount),
	"security_policies.cc_session_anomaly":                       "INTEGER NOT NULL DEFAULT 0",
	"security_policies.cc_session_ua_threshold":                  fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultCCSessionUAThreshold),
	// CC 触发动作三态（challenge=人机验证默认/queue=排队等待页/reject=429 拒绝页）
	// + 排队等待秒数（0=自动取 CC 窗口；域 [0,300] 写侧钳位）。
	"security_policies.cc_trigger_action": "TEXT NOT NULL DEFAULT 'challenge'",
	"security_policies.cc_queue_wait_sec": "INTEGER NOT NULL DEFAULT 0",
	// 场景防护三列（批次 A）：CC 路径规则 / 等待室配置（阶段 2 CC 防护族）与
	// CRS 渲染方向（阶段 3 CRS 族）；读侧 COALESCE 与发射默认同值。
	"security_policies.cc_path_rules": "TEXT NOT NULL DEFAULT '[]'",
	"security_policies.queue_config":  "TEXT NOT NULL DEFAULT '{}'",
	"security_policies.crs_direction": "TEXT NOT NULL DEFAULT 'both'",
	// 默认策略身份列（2026-11-21）：1=面板「默认策略」
	// 创建/重建的行。apply/catalog/reset 按「名 + 本列」匹配——用户自建同名
	// 策略不再被复用/删除/冒充 exists；reset 只删本列=1 行。存量行由
	// BackfillDefaultPolicyMarkers 按「种子名 + [默认规则] 描述前缀 +
	// policy_type 与种子一致」回填。
	"security_policies.is_default_policy": "INTEGER NOT NULL DEFAULT 0",
	// global_config.cc_* 五列为零消费退役列（CC 阈值/开关已迁策略级
	// security_policies.cc_*）：见 deadColumnDrops 同批登记。

	"global_config.human_secret":                      "TEXT NOT NULL DEFAULT ''",
	"security_crs_version.update_status":              "TEXT DEFAULT 'idle'",
	"security_crs_version.message":                    "TEXT DEFAULT ''",
	"security_crs_version.last_checked":               "DATETIME",
	"security_crs_version.next_update":                "DATETIME",
	"security_crs_version.trigger":                    "TEXT DEFAULT ''",
	"security_crs_version.started_at":                 "DATETIME",
	"security_crs_version.finished_at":                "DATETIME",
	"security_crs_version.consecutive_failures":       "INTEGER DEFAULT 0",
	"security_ip2region_version.update_status":        "TEXT DEFAULT 'idle'",
	"security_ip2region_version.message":              "TEXT DEFAULT ''",
	"security_ip2region_version.last_checked":         "DATETIME",
	"security_ip2region_version.next_update":          "DATETIME",
	"security_ip2region_version.trigger":              "TEXT DEFAULT ''",
	"security_ip2region_version.started_at":           "DATETIME",
	"security_ip2region_version.finished_at":          "DATETIME",
	"security_ip2region_version.consecutive_failures": "INTEGER DEFAULT 0",
	"upstreams.max_connections":                       "INTEGER DEFAULT 0",
	// 逐上游回源域名 + 健康检查域名（2026-10-10）：空串=不配置，
	// 回退规则级 host_header / 现状默认。
	"upstreams.origin_domain":          "TEXT NOT NULL DEFAULT ''",
	"lb_rules.health_check_host":       "TEXT NOT NULL DEFAULT ''",
	"global_config.threat_auto_update": "INTEGER NOT NULL DEFAULT 1",
	// 一次性迁移旗标列：迁移函数只读/置位，列创建统一走本登记点
	// （幂等 ensureNewColumns），不再各自 pragma 探测 + ALTER。
	"global_config.waf_mode4_migrated": "BOOLEAN DEFAULT 0",
	// 阶段合并一次性门（2026-11-12 约定）：人机 stage3 → CC stage2，旧 WAF stage4 → stage3。
	"global_config.policy_stage_merge_v1": "BOOLEAN DEFAULT 0",
	// 阶段合并修复门（2026-11-13）：v1 旧判据把 v2.4.3 存量 WAF(stage3) 误改型
	// stage2，本门一次性把「stage2 ∧ 无 CC 特征 ∧ 有 WAF 特征」的行还原 stage3。
	"global_config.policy_stage_merge_v2":  "BOOLEAN DEFAULT 0",
	"global_config.sync_switches_migrated": "BOOLEAN DEFAULT 0",
	// 存量自定义规则清理的一次性指纹 marker（迁移定义版本；''=未跑）。
	// 该迁移的判据在 JSON 内容里，无法用索引探测，只能整表读+解析——marker
	// 置位后启动零读零写。
	"global_config.legacy_custom_rule_sanitize_fp": "TEXT NOT NULL DEFAULT ''",
	// 启动期「已知僵持态」的收敛指纹（''=未告警或冲突已解除）：内置威胁名单
	// 规范名被另一 system=1 行占用、users 存在重复 OIDC 身份——两者都需人工
	// 处置、无法自动收敛，缺指纹则每重启重写一条一模一样的审计（噪声随重启
	// 线性增长）。指纹变化（人工归并/新冲突）即自动重报。
	"global_config.threat_list_takeover_skip_fp": "TEXT NOT NULL DEFAULT ''",
	"global_config.oidc_dup_identity_fp":         "TEXT NOT NULL DEFAULT ''",
	"security_ip_lists.system":                   "INTEGER NOT NULL DEFAULT 0",
	// MFA 登录挑战绑定签发时密码版本。
	"mfa_challenges.password_version":      "INTEGER NOT NULL DEFAULT 0",
	"path_rules.upstream_path":             "TEXT NOT NULL DEFAULT ''",
	"security_threat_sources.content_hash": "TEXT DEFAULT ''",
	"security_threat_sources.raw_hash":     "TEXT DEFAULT ''",
	// 规则库定时调度（v2.3.x）：星期多选逗号串（1=周一…7=周日，默认全选=
	// 每天）+ HH:MM 时间（默认 04:00），槽位按基础设置时区本地日历计算、
	// UTC 落库。CRS/IP2Region 列落版本表；威胁库为任务级排程，列挂
	// global_config（与 threat_auto_update 同表先例）。
	"security_crs_version.schedule_days": "TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7'",
	"security_crs_version.schedule_time": "TEXT NOT NULL DEFAULT '04:00'",
	// 自定义路由静态响应/301 跳转（2026-10-10）：path_rules 五列，''=转发零漂移。
	"path_rules.response_mode":         "TEXT NOT NULL DEFAULT ''",
	"path_rules.response_status":       "INTEGER NOT NULL DEFAULT 200",
	"path_rules.response_body":         "TEXT NOT NULL DEFAULT ''",
	"path_rules.response_content_type": "TEXT NOT NULL DEFAULT ''",
	"path_rules.redirect_to":           "TEXT NOT NULL DEFAULT ''",
	// ip2region 侧同族两列（追加问题，用户上报）：fresh DDL 建表
	// 含两列（db.go ip2region_version CREATE），存量库补列迁移此前漏登记
	// ——升级安装更新定时排程必报 no such column: schedule_days。
	"security_ip2region_version.schedule_days": "TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7'",
	"security_ip2region_version.schedule_time": "TEXT NOT NULL DEFAULT '04:00'",
	// IPv6 地理库（单任务双源更新）五列：用户开关（默认关，最小惊讶——
	// 开启会收窄 HTTP「海外」fail-closed 兜底面，属阻断语义变化）、已安装
	// 版本行、更新时刻、v6 源独立终态与消息（v4 失败语义不变，v6 失败不
	// 拖垮 v4 安装，两源状态分列展示）。
	"security_ip2region_version.v6_enabled":       "BOOLEAN NOT NULL DEFAULT 0",
	"security_ip2region_version.v6_version":       "TEXT NOT NULL DEFAULT ''",
	"security_ip2region_version.v6_updated_at":    "DATETIME",
	"security_ip2region_version.v6_update_status": "TEXT DEFAULT 'idle'",
	"security_ip2region_version.v6_message":       "TEXT DEFAULT ''",
	// global_config 单行表恒经 newColumns 补列（threat_auto_update 起的既定
	// 口径——fresh DDL 不追平，对齐仅适用多行版本/策略表）。
	"global_config.threat_schedule_days": "TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7'",
	"global_config.threat_schedule_time": "TEXT NOT NULL DEFAULT '04:00'",
	// 爬虫地址库（v2.3.8 独立库）：任务级总闸与排程独立三列，
	// 不共享 threat_* 配置。
	"global_config.crawler_auto_update":   "INTEGER NOT NULL DEFAULT 1",
	"global_config.crawler_schedule_days": "TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7'",
	"global_config.crawler_schedule_time": "TEXT NOT NULL DEFAULT '04:00'",
	// Lazy 威胁库（规则包 + 地址库）更新任务排程：与威胁库/爬虫库同一
	// 「星期集 + HH:MM」形态，列前缀隔离配置；逐源自动更新开关同在
	// global_config（管理员持久化偏好，随集群快照 users 节与配置备份传播——
	// 此前存 lazysoft_ip_feed 节点本地运行态表，升主/迁移接管后恢复默认开启）。
	"global_config.lazysoft_schedule_days":          "TEXT NOT NULL DEFAULT '1,2,3,4,5,6,7'",
	"global_config.lazysoft_schedule_time":          "TEXT NOT NULL DEFAULT '04:00'",
	"global_config.lazysoft_rule_packs_auto_update": "BOOLEAN NOT NULL DEFAULT TRUE",
	"global_config.lazysoft_ip_feed_auto_update":    "BOOLEAN NOT NULL DEFAULT TRUE",
	"cert_jobs.ca_provider_id":                      "INTEGER DEFAULT 0",
	"cert_jobs.renewal_attempts":                    "INTEGER DEFAULT 0",
	"cert_jobs.ca_available_after":                  "DATETIME",
	"cert_jobs.last_error_code":                     "VARCHAR(20)",
	"cert_jobs.deployment_attempts":                 "INTEGER DEFAULT 0",
	"cert_jobs.deployment_available_after":          "DATETIME",
	// 任务消息键化（2026-11-25 约定）：message 继续写中文母本（历史行/日志/审计
	// 回落），message_key + message_params 供前端按界面语言渲染。可空无默认：
	// 存量行与未键化阶段细节保持 NULL，读侧按「无键回落原文」处理。
	"cert_jobs.message_key":    "TEXT",
	"cert_jobs.message_params": "TEXT",
	"users.mfa_enabled":        "BOOLEAN DEFAULT 0",
	"users.mfa_secret":         "TEXT DEFAULT ''",
	"users.mfa_pending_secret": "TEXT DEFAULT ''",
	"users.mfa_recovery_codes": "TEXT DEFAULT '[]'",
	"users.mfa_last_timestep":  "INTEGER DEFAULT 0",
	"users.mfa_pending_fails":  "INTEGER DEFAULT 0",
	// （契约）：账户级登录锁定列（auth.go Login 写读；与 MFA 写保护的
	// mfa_* 计数列独立，登录锁定与 MFA 冷却互不牵连）。计数列 NOT NULL——
	// 存量行取默认 0，不存在 NULL 语义。
	"users.login_failed_attempts": "INTEGER NOT NULL DEFAULT 0",
	"users.login_locked_until":    "TEXT",
	// OIDC 集成(2026-09-17 v2.3.0):用户来源标记与身份三元组——
	// auth_provider 'local'/'oidc';oidc 用户不绑定本地账号(独立行),
	// (issuer, subject) 唯一定位,重复登录按此命中。
	"users.auth_provider":               "TEXT NOT NULL DEFAULT 'local'",
	"users.oidc_subject":                "TEXT DEFAULT ''",
	"users.oidc_issuer":                 "TEXT DEFAULT ''",
	"global_config.oidc_config":         "TEXT",
	"mfa_challenges.attempts":           "INTEGER DEFAULT 0",
	"global_config.mfa_write_guard":     "BOOLEAN DEFAULT 0",
	"global_config.mfa_lockout_enabled": "BOOLEAN DEFAULT 0",
	// v2.3.x 真实 IP 支持：受信代理（CDN 回源）四列——启用开关、回源网段
	// （CIDR JSON 数组）、请求头名（有序 JSON 数组）、严格模式。渲染层
	// （servers.trusted_proxies）与 caddygeoip/CC 防护/阶段 0 取值共用。
	"global_config.trusted_proxy_enabled": "INTEGER NOT NULL DEFAULT 0",
	"global_config.trusted_proxy_ranges":  "TEXT NOT NULL DEFAULT '[]'",
	// 受信网段引用名单（2026-10-12）：JSON 数组文本，存 security_ip_lists 的
	// id 列表（镜像策略 ip_acl_list_refs 形态）；渲染与内联 CIDR 合并投影
	// （2026-10-15 热路径化：tp.txt/lb_file 文件源，内容变化零 /load）。
	"global_config.trusted_proxy_range_refs":               "TEXT NOT NULL DEFAULT '[]'",
	"global_config.trusted_proxy_headers":                  "TEXT NOT NULL DEFAULT '[]'",
	"global_config.trusted_proxy_strict":                   "INTEGER NOT NULL DEFAULT 1",
	"global_config.default_ca_provider_id":                 "INTEGER DEFAULT 0",
	"global_config.cert_renewal_days":                      "INTEGER DEFAULT 30",
	"global_config.cert_renewal_attempts":                  "INTEGER DEFAULT 5",
	"global_config.task_log_size_mb":                       "INTEGER DEFAULT 10",
	"global_config.audit_log_size_mb":                      "INTEGER DEFAULT 10",
	"global_config.caddy_apply_error":                      "TEXT DEFAULT ''",
	"global_config.runtime_log_size_mb":                    "INTEGER DEFAULT 100",
	"global_config.acme_email":                             "VARCHAR(255)",
	"global_config.cert_expiry_days":                       "INTEGER DEFAULT 30",
	"global_config.caddy_log_level":                        "VARCHAR(10) DEFAULT 'info'",
	"global_config.caddy_log_size_mb":                      "INTEGER NOT NULL DEFAULT 100",
	"global_config.request_body_max_size_mb":               "INTEGER NOT NULL DEFAULT 128",
	"global_config.http_read_timeout":                      "INTEGER NOT NULL DEFAULT 60",
	"global_config.http_write_timeout":                     "INTEGER NOT NULL DEFAULT 60",
	"global_config.http_idle_timeout":                      "INTEGER NOT NULL DEFAULT 120",
	"global_config.upstream_keepalive_timeout":             "INTEGER DEFAULT 0",
	"global_config.server_tokens_hidden":                   "BOOLEAN DEFAULT FALSE",
	"global_config.admin_tls_enabled":                      "BOOLEAN DEFAULT 0",
	"global_config.admin_tls_mode":                         "VARCHAR(20) DEFAULT 'selfsigned'",
	"global_config.admin_tls_cert":                         "TEXT DEFAULT ''",
	"global_config.admin_tls_key":                          "TEXT DEFAULT ''",
	"global_config.access_log_json":                        "BOOLEAN DEFAULT FALSE",
	"global_config.access_log_format":                      "TEXT DEFAULT ''",
	"global_config.audit_retention_months":                 "INTEGER DEFAULT 3",
	"global_config.jwt_expire_minutes":                     fmt.Sprintf("INTEGER DEFAULT %d", DefaultJWTExpireMinutes),
	"global_config.timezone":                               "VARCHAR(50) DEFAULT 'Asia/Shanghai'",
	"global_config.github_proxy_url":                       fmt.Sprintf("TEXT NOT NULL DEFAULT '%s'", DefaultGitHubProxyURL),
	"global_config.github_token":                           "TEXT NOT NULL DEFAULT ''",
	"global_config.server_map_lat":                         "REAL NOT NULL DEFAULT 0",
	"global_config.threat_screen_mode":                     fmt.Sprintf("TEXT NOT NULL DEFAULT '%s'", DefaultThreatScreenMode),
	"global_config.threat_traffic_sample_n":                fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultThreatTrafficSampleN), // -1=自适应/0=关闭（全量/固定档废除）
	"global_config.threat_traffic_sample_unified_migrated": "INTEGER NOT NULL DEFAULT 0",
	// 安全事件保留显式化：默认 90 天 / 100 万行由配置本身承载，
	// 不再用 0 隐式映射服务层写死默认值。默认值单源=Default* 常量。
	"global_config.security_events_retention_days":       fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultSecurityEventsRetentionDays),
	"global_config.security_events_row_cap":              fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultSecurityEventsRowCap),
	"global_config.security_events_retention_migrated":   "INTEGER NOT NULL DEFAULT 0",
	"global_config.notification_delivery_retention_days": fmt.Sprintf("INTEGER NOT NULL DEFAULT %d", DefaultNotificationDeliveryRetentionDays),
	// CA 提供商播种一次性 marker。此前「表空即
	// 播种」每次启动评估——导入/集群快照把 ca_providers 清空后重启会复活
	// ZeroSSL/LE 并覆盖 default_ca_provider_id，与「删除即不存在」相悖。
	// marker=1 表示本库已完成首播，此后表空保持空（节点本地语义：不参与
	// 集群快照/配置备份——见 runMigrations 播种块注释）。
	"global_config.ca_providers_seeded":           "INTEGER NOT NULL DEFAULT 0",
	"global_config.server_map_lon":                "REAL NOT NULL DEFAULT 0",
	"lb_rules.log_enabled":                        "BOOLEAN DEFAULT 0",
	"lb_rules.custom_routes_enabled":              "BOOLEAN NOT NULL DEFAULT 0",
	"lb_rules.proxy_dial_timeout":                 "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.proxy_response_header_timeout":      "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.proxy_read_timeout":                 "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.proxy_write_timeout":                "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.proxy_stream_timeout":               "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.proxy_flush_interval":               "INTEGER NOT NULL DEFAULT 0",
	"lb_rules.proxy_stream_close_delay":           "INTEGER NOT NULL DEFAULT 0",
	"global_config.proxy_dial_timeout":            "INTEGER DEFAULT 0",
	"global_config.proxy_response_header_timeout": "INTEGER DEFAULT 0",
	"global_config.proxy_read_timeout":            "INTEGER DEFAULT 0",
	"global_config.proxy_write_timeout":           "INTEGER DEFAULT 0",
	"global_config.proxy_stream_timeout":          "INTEGER DEFAULT 0",
	"global_config.proxy_flush_interval":          "INTEGER DEFAULT 0",
	"global_config.proxy_stream_close_delay":      "INTEGER DEFAULT 0",
	"users.password_changed_at":                   "DATETIME",
	"users.password_version":                      "INTEGER NOT NULL DEFAULT 0",
	"global_config.cluster_version":               "INTEGER DEFAULT 0",
	"global_config.sync_users":                    "BOOLEAN DEFAULT 1",
	// branding.json 原文镜像(2026-09-11):主节点经快照分发到从节点,
	// 入触发器 OF 列表——文件变化即 bump cluster_version。
	"global_config.branding_json":                 "TEXT DEFAULT ''",
	"global_config.sync_rules":                    "BOOLEAN DEFAULT 1",
	"global_config.sync_security":                 "BOOLEAN DEFAULT 1",
	"global_config.cluster_token":                 "TEXT DEFAULT ''",
	"global_config.registration_id":               "INTEGER DEFAULT 0",
	"global_config.registration_secret":           "TEXT DEFAULT ''",
	"global_config.registration_confirm_failures": "INTEGER DEFAULT 0",
	"global_config.applied_version":               "INTEGER DEFAULT 0",
	"global_config.last_sync_error":               "TEXT DEFAULT ''",
	"global_config.sync_fingerprint":              "TEXT DEFAULT ''",
	"nodes.cluster_token_hash":                    "VARCHAR(64)",
	"nodes.protocol":                              "VARCHAR(10) DEFAULT 'http'",
	"nodes.access_url":                            "VARCHAR(255) DEFAULT ''",
	"nodes.registration_secret":                   "VARCHAR(64)",
	"nodes.registration_secret_expires_at":        "DATETIME",
	"nodes.cluster_token_delivered":               "BOOLEAN DEFAULT FALSE",
	"nodes.reported_version":                      "INTEGER DEFAULT 0",
	"nodes.health_json":                           "TEXT",
	"nodes.last_sync_at":                          "DATETIME",
	"nodes.last_sync_error":                       "TEXT",
	"security_policies.crs_excluded_rules":        "TEXT DEFAULT '[]'",
	"security_policies.ip_acl_mode":               "TEXT DEFAULT ''",
	"security_policies.ip_acl_list":               "TEXT DEFAULT '[]'",
	"security_policies.ip_acl_enabled":            "BOOLEAN DEFAULT FALSE",
	"security_policies.block_page_id":             "INTEGER DEFAULT 0",
	"security_block_pages.created_by":             "INTEGER DEFAULT 0",
	"security_block_pages.updated_by":             "INTEGER DEFAULT 0",
	// 内置备选拦截页标志（2026-09-25 约定）：id 9001 限流/9002 维护，与
	// is_default 同门禁（不可编辑/删除），仅作模板手动选用，无自动绑定。
	"security_block_pages.is_builtin":   "BOOLEAN DEFAULT FALSE",
	"security_block_pages.content_type": "TEXT DEFAULT 'text/html; charset=utf-8'",
	"security_policies.updated_by":      "INTEGER DEFAULT 0",
	// 四列刻意可空（不加 NOT NULL）：restoreTable/快照/带外脏数据可携带 NULL，
	// 读路径 loadSecurityPolicyContext 以 COALESCE 归一化；加 NOT NULL 会拒绝 null 恢复。
	"security_policies.ip_whitelist_enabled":  "INTEGER DEFAULT 1",
	"security_policies.geoip_countries":       "TEXT DEFAULT '[]'",
	"security_policies.geoip_mode":            "TEXT DEFAULT 'deny'",
	"security_policies.geoip_crawler_exempt":  "INTEGER NOT NULL DEFAULT 0",
	"security_policies.geoip_crawler_engines": "TEXT NOT NULL DEFAULT '[]'",
	"security_policies.waf_check_response":    "INTEGER DEFAULT 0",
	"security_policies.block_status_code":     "INTEGER DEFAULT 0",
	"security_policies.block_response_mode":   "TEXT DEFAULT 'auto'",
	// 策略级「记录请求体」开关（v2.2.3）：开启后该策略 handler 的审计 parts
	// 加 C，事件落 request_body（64KB 截断）。同口径刻意可空，读路径
	// COALESCE(...,0) 归一。
	"security_policies.log_request_body": "INTEGER DEFAULT 0",
	// 可复用 IP 列表引用列（v2.3.0）：JSON 数组文本，存 security_ip_lists 的
	// id 列表；同样刻意可空——读路径一律 COALESCE(...,'[]') 归一（同上口径）。
	"security_policies.ip_acl_list_refs":  "TEXT DEFAULT '[]'",
	"security_policies.ip_whitelist_refs": "TEXT DEFAULT '[]'",
	// 商业规则包选择列（专业版）：JSON 数组文本，每项=一条策略对某个商业规则包的
	// 使用方式（包、版本、分组/规则选择、排除、仅检测）。刻意可空——读路径一律
	// COALESCE(...,'[]') 归一（同上口径）；社区版恒为空数组。
	"security_policies.rule_pack_refs": "TEXT DEFAULT '[]'",
	// （逐源自动更新开关已迁 global_config.lazysoft_rule_packs_auto_update /
	// lazysoft_ip_feed_auto_update——旧列由启动迁移删除，见 deadColumnDrops。）
	// 众包隐私授权记录（节点本地）：同意的授权文本版本、时间与界面语言，以及云端
	// 回报的上报区域。节点本地表：不进集群快照、不随配置备份。
	"lazysoft_crowd_state.consent_version": "TEXT NOT NULL DEFAULT ''",
	"lazysoft_crowd_state.consented_at":    "TEXT NOT NULL DEFAULT ''",
	"lazysoft_crowd_state.consent_locale":  "TEXT NOT NULL DEFAULT ''",
	"lazysoft_crowd_state.region":          "TEXT NOT NULL DEFAULT ''",
	// 云端连接是逐节点隐私选择；与众包开关一样留在节点本地，绝不随集群/备份覆盖。
	"lazysoft_crowd_state.cloud_opt_in": "INTEGER NOT NULL DEFAULT 0",
	// 云服务隐私确认与开关同为节点本地状态；撤回只关开关，保留历史确认记录。
	"lazysoft_crowd_state.cloud_consent_version": "TEXT NOT NULL DEFAULT ''",
	"lazysoft_crowd_state.cloud_consented_at":    "TEXT NOT NULL DEFAULT ''",
	"lazysoft_crowd_state.cloud_consent_locale":  "TEXT NOT NULL DEFAULT ''",
	// 云备份开关、保留份数与计划四列（随 users 节同步，升主后调度直接生效）；计划四列的
	// 一次性回填由 cloudBackupPlanBackfills 按本库实况在补列前拼出（要读旧的间隔小时列）。
	"global_config.cloud_backup_enabled":   "INTEGER DEFAULT " + fmt.Sprint(DefaultCloudBackupEnabled),
	"global_config.cloud_backup_keep":      "INTEGER DEFAULT " + fmt.Sprint(DefaultCloudBackupKeep),
	"global_config.cloud_backup_frequency": "TEXT DEFAULT '" + DefaultAutoBackupFrequency + "'",
	"global_config.cloud_backup_time":      "TEXT DEFAULT '" + DefaultAutoBackupTime + "'",
	"global_config.cloud_backup_day":       "INTEGER DEFAULT " + fmt.Sprint(DefaultAutoBackupDay),
	"global_config.cloud_backup_sections":  "TEXT DEFAULT '" + DefaultAutoBackupSections + "'",
	// 自动备份(v2.3.x):设置五列 + 节点本地运行态 last_run
	"global_config.auto_backup_enabled":          "INTEGER DEFAULT " + fmt.Sprint(DefaultAutoBackupEnabled),
	"global_config.auto_backup_frequency":        "TEXT DEFAULT '" + DefaultAutoBackupFrequency + "'",
	"global_config.auto_backup_time":             "TEXT DEFAULT '" + DefaultAutoBackupTime + "'",
	"global_config.auto_backup_day":              "INTEGER DEFAULT " + fmt.Sprint(DefaultAutoBackupDay),
	"global_config.auto_backup_keep":             "INTEGER DEFAULT " + fmt.Sprint(DefaultAutoBackupKeep),
	"global_config.auto_backup_sections":         "TEXT DEFAULT '" + DefaultAutoBackupSections + "'",
	"global_config.auto_backup_sections_version": "INTEGER NOT NULL DEFAULT 0",
	"global_config.auto_backup_last_run":         "DATETIME",
	// 三分类合并·方案A(2026-09-19):文件态记账专用列(wafFilesDrifted
	// 的 304 兜底与标签自愈依赖;哈希域=纯 ref 含版本标签)。
	"global_config.applied_waf_ref_hash":    "TEXT DEFAULT ''",
	"global_config.applied_waf_ref_version": "INTEGER DEFAULT 0",
	// 自动封禁十项配置列：启用/阈值/窗口分钟/封禁时长（枚举
	// '10m','30m','1h','6h','12h','24h','permanent'）/统计口径（四维多选集合
	// 'blocked,logged,challenge_issued,challenge_failed'，2026-11-13 约定）/
	// 观察模式（1=默认 dry-run，仅记录建议不落名单）/累犯渐进升级
	// （off/standard/aggressive，默认 off 保持固定时长现行行为）。
	// 全部 NOT NULL——语义零值即合法值（关/100/5/'1h'/四维全选/观察/off），无 NULL 分支。
	"global_config.autoban_enabled":        "INTEGER NOT NULL DEFAULT " + fmt.Sprint(DefaultAutobanEnabled),
	"global_config.autoban_threshold":      "INTEGER NOT NULL DEFAULT " + fmt.Sprint(DefaultAutobanThreshold),
	"global_config.autoban_window_minutes": "INTEGER NOT NULL DEFAULT " + fmt.Sprint(DefaultAutobanWindowMinutes),
	"global_config.autoban_duration":       "TEXT NOT NULL DEFAULT '" + DefaultAutobanDuration + "'",
	"global_config.autoban_scope":          "TEXT NOT NULL DEFAULT '" + DefaultAutobanScope + "'",
	"global_config.autoban_dry_run":        "INTEGER NOT NULL DEFAULT " + fmt.Sprint(DefaultAutobanDryRun),
	"global_config.autoban_escalation":     "TEXT NOT NULL DEFAULT '" + DefaultAutobanEscalation + "'",
	// 证据分层计数三列：模式/嫌疑倍率/确证打底比例（默认 classic 冻结存量行为）。
	"global_config.autoban_counting_mode":        "TEXT NOT NULL DEFAULT '" + DefaultAutobanCountingMode + "'",
	"global_config.autoban_suspicion_multiplier": "INTEGER NOT NULL DEFAULT " + fmt.Sprint(DefaultAutobanSuspicionMultiplier),
	"global_config.autoban_confirm_floor_ratio":  "TEXT NOT NULL DEFAULT '" + DefaultAutobanConfirmFloorRatio + "'",
	// 口径单选→多选一次性迁移门（旧 scope+count_human_failed → 四维集合）。
	"global_config.autoban_scope_multiselect_v1": "BOOLEAN DEFAULT 0",
	// 合并代际地板（节点本地运行态）：最后一次计数代际重置（ResetAutobanCounters）
	// 时的 cluster_version，主端合并据此跳过旧口径证据；重启后从库读回（services
	// 层惰性回灌+越界钳制）。非配置——经 configBackupProtectedConfigKeys 排除出
	// 备份，且不在集群同步触发器 OF 清单（仅写它的 UPDATE 不 bump 版本）。
	// 语义零值 0=无门，无回填需求。
	"global_config.autoban_merge_floor_version": "INTEGER NOT NULL DEFAULT 0",
	"nodes.server_map_lat":                      "REAL NOT NULL DEFAULT 0",
	"nodes.server_map_lon":                      "REAL NOT NULL DEFAULT 0",
}

func runMigrations() error {
	// users.display_name/is_enabled、api_keys.is_enabled/
	// mcp_enabled/read_only/mcp_ip_whitelist 与 lb_rules 八列（domain/tls_cert/
	// tls_key/tls_http_redirect/dynamic_dns/enable_active_health_check/tls_source/
	// acme_config_id）的「缺列即补」自此收敛入下方 newColumns 统一通道登记——
	// 三代并存惯用法（逐列硬编码/局部 map 循环/通用 ensureNewColumns）只留后者，
	// 下次加列只有一处登记点（schedule_days 单侧漏登记事故即登记点分裂的代价）。

	strategyResult, err := execMigrationWriteIfNeeded(updateWhere("lb_rules", "strategy='weighted_round_robin'", "strategy='round_robin'"))
	if err != nil {
		return fmt.Errorf("failed to normalize lb_rules strategy: %w", err)
	}
	if strategyResult != nil {
		if n, _ := strategyResult.RowsAffected(); n > 0 {
			// 用户规则配置被改写须留痕。
			detail, _ := i18n.Text("audit.migrateRuleStrategyNormalized", n)
			log.Print(detail)
			recordSystemAudit("启动迁移", "负载规则", "audit.migrateRuleStrategyNormalized", n)
		}
	}

	if _, err := DB.Exec("DROP TABLE IF EXISTS config_versions"); err != nil {
		return fmt.Errorf("failed to drop config_versions: %w", err)
	}
	// 配额限流下线（2026-11-12 约定）：阶段 2 仅保留 CC 人机挑战。
	// 物理删除 rate_limit_* 列；旧备份/快照字段由导入/同步侧裁剪。
	if err := retireRateLimitQuota(); err != nil {
		return err
	}
	// CC「封禁」响应退役（2026-11-13 约定）：物理删除 cc_response 列；
	// 旧备份/快照字段由导入/同步侧裁剪。
	if err := retireCCResponse(); err != nil {
		return err
	}
	_, _ = DB.Exec(`DELETE FROM security_block_pages WHERE id=4 AND is_builtin=1 AND name='Human Verification Page'`)
	// 内置人机页 9005/9006 是策略可选挑战页载体（2026-11-13 约定推翻
	// 11-12 退役约定）：迁移不再删除 9005——空占位/旧名/漂移行统一由
	// SeedDefaultBlockPage 播种自愈归位（身份守卫=is_builtin 或库存名）。
	if _, err := dropColumnIfExists("global_config", "access_log_enabled"); err != nil {
		return err
	}
	// （2026-09-05/06 约定）：metrics_public/metrics_origins 为零
	// 消费死列（历史上预留给「指标公开访问/CORS」设想，从未接线）；
	// metrics_retention_days 是旧可配置指标保留期列——现行保留期固定 7 天
	//（services cleanupHistory 写死，不读 audit_retention_months）——三列
	// 存量库逐列删除（逐列判定使单列残留形态也可收敛）；新库由建表语句
	// 与 newColumns 不再补建。
	for _, deadMetricsColumn := range []string{"metrics_public", "metrics_origins", "metrics_retention_days"} {
		if _, err := dropColumnIfExists("global_config", deadMetricsColumn); err != nil {
			return err
		}
	}

	// ca_providers columns are created by createTables; here we only add columns to existing tables.
	// fresh DDL 不追平 newColumns 为既定口径，
	// 适用表——global_config（单行表，原约定见下文 threat_schedule 段注释）、
	// security_threat_sources（content_hash/raw_hash）、security_crs_version
	//（update_status/message/last_checked/next_update/trigger/started_at/
	// finished_at/consecutive_failures 八列；姊妹表 security_ip2region_version
	// fresh DDL 全带属历史不对称，不追平）、nodes（access_url 等）、users
	//（mfa_*/oidc_*/password_* 等）。fresh 库与存量库恒经本通道补列收敛；
	// 例外：整表重建迁移（users/security_policies/nodes/lb_rules+upstreams/
	// cert_jobs 重建 DDL）必须同步携列——重建位于二次 ensureNewColumns 安全网
	// 之后，丢列无同启动自愈。
	newColumns := newColumnsRegistry
	// 四个全局超时列的 0→推荐默认回填原为「仅新增列时执行一次」——
	// 当时渲染层把 0 当作「省略=用 Caddy 默认」的有效值，每启动无条件回填会
	// 静默改写用户显式设置的 0。批 1+2（库值唯一真相，2026-10-14 约定）
	// 推翻该口径：http_read/write/idle_timeout 三列转为类型①值型（0 无效），
	// 回填改为每启动幂等 UPDATE（defaultUpdates，WHERE IS NULL OR <=0——0 已非
	// 合法用户选择，归一不是改写）；此处三列一次性回填随之退役。
	// upstream_keepalive_timeout 保持类型②省略型（0=省略= 约定，继承
	// Caddy/Go Transport 默认 2 分钟）——「新增列时代存量行为 0」的一次性形状
	// 防御保留，显式 60 是写侧合法值，任何迁移不得改写。
	newColumnBackfills := map[string]string{
		// 审计 /本列自引入起 DEFAULT 0，新增当刻存量行恒为 0——
		// 此回填仅覆盖理论上的「列带 DEFAULT 60 时代新增」路径，实际库零命中
		//（保留作形状防御）；真正的默认值收敛由 fresh CREATE DEFAULT 0 承担。
		// 用户显式设置的 60 是写侧合法值，任何启动期迁移不得改写。
		"global_config.upstream_keepalive_timeout": "UPDATE global_config SET upstream_keepalive_timeout=0 WHERE upstream_keepalive_timeout=60",
		// 历史 存量挑战按用户当前密码版本回填（列新增当刻这些
		// 挑战本就按「当前密码未变」语义有效，行为零漂移；一次性形状）。
		"mfa_challenges.password_version": "UPDATE mfa_challenges SET password_version=COALESCE((SELECT COALESCE(password_version,0) FROM users WHERE users.id=mfa_challenges.user_id),0)",
		// 存量库首次补列：把「最低 id 的启用管理员」标为 break-glass 管理入口
		// （判据单源 setupAdminColumnBackfill，与运行期 EnsureSetupAdminFlag 的
		// S3 补标逐字同源——setupAdminPredicateParity 启动期自检看守；
		// 已有标记则不覆盖）。
		"users.is_setup_admin": setupAdminColumnBackfill,
		// 绑定顺序（2026-11 约定：绑定链支持上移/下移，执行序由用户可控）：
		// 新增 rank 列当刻把存量绑定按「每条规则内 policy_id ASC」回填为
		// 1..N——与旧版唯一执行序（policy_id ASC）逐点等价，升级零行为漂移。
		// 回填是相关性计数（非窗口函数，SQLite 全版本可用）；rank=0 的遗留行
		// 仍由全部读路径的 (rank ASC, policy_id ASC) 次序键兜底为旧语义。
		"security_policy_bindings.rank": "UPDATE security_policy_bindings SET rank = (SELECT COUNT(*) FROM security_policy_bindings b2 WHERE b2.rule_caddy_id = security_policy_bindings.rule_caddy_id AND b2.policy_id <= security_policy_bindings.policy_id)",
		// 双协议只读拆分（2026-11-19）：存量 read_only 语义=两协议均只读，
		// 新增 api/mcp_read_only 当刻继承 read_only 现值——升级零行为漂移。
		// 同表列依赖：read_only 可能同趟补列（字母序 api_read_only 先于
		// read_only）——回填引用同表他列时以「列存在」为前置，缺列则跳过
		//（该列补上后值即 DEFAULT 0，与 read_only 缺列时的 COALESCE 语义一致）。
		"api_keys.api_read_only": "UPDATE api_keys SET api_read_only=COALESCE(read_only,0) WHERE EXISTS (SELECT 1 FROM pragma_table_info('api_keys') WHERE name='read_only')",
		"api_keys.mcp_read_only": "UPDATE api_keys SET mcp_read_only=COALESCE(read_only,0) WHERE EXISTS (SELECT 1 FROM pragma_table_info('api_keys') WHERE name='read_only')",
		// 存量 key 的 API 接入默认启用（与 is_enabled 同语义；此前无 Key 级
		// API 开关，全部 key 均可 REST 调用）。
		"api_keys.api_enabled": "UPDATE api_keys SET api_enabled=1",
		// 更新审计列回填：存量行以创建时间/创建者为更新基线。
		"api_keys.updated_at": "UPDATE api_keys SET updated_at=created_at",
		"api_keys.updated_by": "UPDATE api_keys SET updated_by=created_by",
		// 存量每通道结果行回填通道名快照（通道已删则留空，读侧回退「通道 #id」）。
		"notification_delivery_channels.channel_name": "UPDATE notification_delivery_channels SET channel_name=COALESCE((SELECT name FROM notification_channels WHERE notification_channels.id=notification_delivery_channels.channel_id),'')",
	}
	// 云备份计划四列的回填要读旧的「间隔小时」列，而该列只在部分存量库存在：SQLite 在
	// 解析期解析列名，登记表里的静态回填不能引用一个可能不存在的列，按本库实况在补列前拼出。
	cloudBackupBackfills, err := cloudBackupPlanBackfills()
	if err != nil {
		return err
	}
	for col, stmt := range cloudBackupBackfills {
		newColumnBackfills[col] = stmt
	}
	if err := ensureNewColumns(newColumns, newColumnBackfills); err != nil {
		return err
	}
	// 逐源自动更新偏好迁移须在「global_config 新列已补齐」之后、「旧列删除」
	// 之前执行（旧列值是迁移的唯一来源），见 migrateLazySoftAutoUpdatePrefs。
	if err := migrateLazySoftAutoUpdatePrefs(); err != nil {
		return err
	}
	if err := migrateCloudBackupPlanColumns(); err != nil {
		return err
	}
	// 阶段合并两迁移必须在统一 ensureNewColumns 之后：候选查询消费
	// policy_type 列，而 pre-2026-09-20 旧库直跳升级时该列尚未补齐——
	// 先于补列执行会「no such column: policy_type」阻断启动。局部补列
	//（human_verify_mode/cc_detect_enabled）不含 policy_type，兜不住。
	// 阶段合并（一次）：人机 stage3 并入 CC stage2；旧 WAF stage4 重编号为 stage3。
	if err := migratePolicyStagesV1(); err != nil {
		return err
	}
	// 阶段合并修复（一次）：还原被 v1 旧判据误改型为 stage2 的存量 WAF 策略。
	if err := repairPolicyStageMergeV2(); err != nil {
		return err
	}
	// 带外非 0/1 的 is_enabled 先归一，重建/读取链路只消费规范两态
	// （NOT NULL 列上 NULL 不可达，非两态整数是唯一残余入口）。
	if err := normalizeUsersIsEnabledDomain(); err != nil {
		return fmt.Errorf("failed to normalize users.is_enabled domain: %w", err)
	}
	if err := migrateUsersIsEnabledNotNull(); err != nil {
		return fmt.Errorf("failed to migrate users.is_enabled: %w", err)
	}
	if err := migrateSecurityPoliciesNullable(); err != nil {
		return fmt.Errorf("failed to migrate security_policies nullable columns: %w", err)
	}
	if err := migrateCrawlerSourcesID(); err != nil {
		return fmt.Errorf("failed to migrate security_crawler_sources id: %w", err)
	}
	if err := migrateCrawlerSourcesOutOfThreat(); err != nil {
		return fmt.Errorf("failed to separate crawler sources from threat sources: %w", err)
	}
	if err := migrateNodesDeadColumns(); err != nil {
		return fmt.Errorf("failed to migrate nodes legacy columns: %w", err)
	}
	if err := migrateNodesModeLegacy(); err != nil {
		return fmt.Errorf("failed to normalize legacy nodes.mode rows: %w", err)
	}
	// idx_nodes_status 死索引回收——零查询消费；DDL 与
	// 两处 nodes 表重建迁移已停止创建，存量库由此处一次性删除。
	if _, err := DB.Exec("DROP INDEX IF EXISTS idx_nodes_status"); err != nil {
		return fmt.Errorf("failed to drop dead nodes status index: %w", err)
	}
	// 结构性兜底：上方整表重建迁移若以陈旧 DDL 重建而丢列，这里幂等
	// 补齐收敛——重建迁移自身漏列不再造成列永久丢失（数据按列默认值回填）。
	if err := ensureNewColumns(newColumns, newColumnBackfills); err != nil {
		return err
	}
	// 保护目标自愈：users 重建/存量迁移可能留下「无标记」状态，按「最低 id
	// 的启用管理员」补标（空库/无启用管理员时零命中，不阻断启动）。
	// 经只读探测门 + 单一写事务（收敛库启动零写，见 ensureSetupAdminFlagAtStartup）。
	if err := ensureSetupAdminFlagAtStartup(); err != nil {
		return fmt.Errorf("failed to ensure setup admin flag: %w", err)
	}
	if err := migrateAutoBackupNodeTopologySection(); err != nil {
		return fmt.Errorf("failed to migrate auto backup node topology section: %w", err)
	}
	if err := normalizeUpstreamWeightsMigration(); err != nil {
		return fmt.Errorf("failed to normalize upstream weights: %w", err)
	}
	if err := normalizeNtlmTakeoverConsistencyMigration(); err != nil {
		return fmt.Errorf("failed to normalize ntlm takeover consistency: %w", err)
	}
	if err := normalizeForwardAuthConsistencyMigration(); err != nil {
		return fmt.Errorf("failed to normalize forward auth consistency: %w", err)
	}
	if err := migrateSecurityEventRetentionDefaults(); err != nil {
		return err
	}
	// ACME 失败语义统一（B2）：waiting_ca 停车状态退役——存量行转 failed，
	// 保留消息/重试次数/退避窗口（须在 ensureNewColumns 之后：cert_jobs 重建
	// DDL 已收敛，此处仅状态归一）。
	if err := migrateCertJobsWaitingCA(); err != nil {
		return fmt.Errorf("failed to migrate waiting_ca certificate jobs: %w", err)
	}
	if err := migrateThreatTrafficSampleUnified(); err != nil {
		return err
	}
	// 内置备选拦截页（2026-09-25 约定）：必须在 ensureNewColumns 之后执行——存量库
	// 的 security_block_pages 无 is_builtin 列，schema 阶段插入会直接失败阻断启动
	// （dev 实证）；限流/维护两页仅作模板手动选用，无自动绑定。
	builtinPages, err := builtinBlockPageCount()
	if err != nil {
		return err
	}
	if builtinPages != len(builtinBlockPageSeeds) {
		// 清单即事实源：逐条播种循环生成 SQL（新增/修订种子只改清单），
		// 不存在「ID 清单 vs 种子行」两张表的对账面。
		for _, seed := range builtinBlockPageSeeds {
			if _, err := DB.Exec(`INSERT OR IGNORE INTO security_block_pages (id, name, description, content, is_default, is_builtin, created_at, updated_at)
			VALUES (?, ?, ?, ?, FALSE, ?, datetime('now'), datetime('now'));`, seed.ID, seed.Name, seed.Description, seed.Content, seed.IsBuiltin); err != nil {
				return fmt.Errorf("failed to seed builtin block page %d: %w", seed.ID, err)
			}
		}
	}
	// 置于二次 ensureNewColumns 之后——users 的
	// auth_provider/oidc_subject/oidc_issuer 三列此刻在任意形态库上均已就位。
	if err := migrateOidcIdentityUniqueIndex(); err != nil {
		return fmt.Errorf("failed to migrate oidc identity unique index: %w", err)
	}
	if _, err := DB.Exec("DROP TABLE IF EXISTS tls_certificates"); err != nil {
		return fmt.Errorf("failed to drop tls_certificates: %w", err)
	}
	// 审计 FK OFF 时代 DeleteRule 缺 path_rules 显式删除所积累的孤儿行
	// 一次性清理（幂等，无孤儿零命中且探测门不取写锁）——孤儿随备份导出
	// 会使导入侧引用校验 400。谓词用 NOT EXISTS 而非 NOT IN：存量库此刻可能
	// 仍有 NULL caddy_id 行（回填在本函数稍后），`NOT IN` 子查询含 NULL 会让
	// 谓词恒为 NULL → 该次启动零删除且不落审计（清理被无声推迟/永不发生）。
	orphanPathResult, err := execMigrationWriteIfNeeded(deleteWhere("path_rules",
		"NOT EXISTS (SELECT 1 FROM lb_rules r WHERE r.caddy_id = path_rules.rule_id)"))
	if err != nil {
		return fmt.Errorf("failed to clean orphaned path_rules: %w", err)
	}
	if orphanPathResult != nil {
		if n, _ := orphanPathResult.RowsAffected(); n > 0 {
			// 删除用户数据须留痕（与孤儿 upstream 审计同口径）。
			detail, _ := i18n.Text("audit.migrateOrphanPathRulesCleaned", n)
			log.Print(detail)
			recordSystemAudit("启动迁移", "负载规则", "audit.migrateOrphanPathRulesCleaned", n)
		}
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_api_keys_prefix_hash ON api_keys(key_prefix,key_hash)"); err != nil {
		return fmt.Errorf("failed to index API key authentication: %w", err)
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_path_rules_rule_order ON path_rules(rule_id, sort_order, id)"); err != nil {
		return fmt.Errorf("failed to index path_rules: %w", err)
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_security_bindings_policy ON security_policy_bindings(policy_id)"); err != nil {
		return fmt.Errorf("failed to index security_policy_bindings: %w", err)
	}

	// Drop legacy cert_job_logs table — logs now stored in files under /app/logs/
	if _, err := DB.Exec("DROP TABLE IF EXISTS cert_job_logs"); err != nil {
		return fmt.Errorf("failed to drop cert_job_logs: %w", err)
	}

	// 口径单选→多选一次性映射必须先于 defaultUpdates 的 autoban_scope 收敛：
	// 旧单值（blocked/logged/all）不在四维枚举内，先收敛会把 'all' 复位成默认
	// 全选，映射读到的输入已被摧毁，count_human_failed 开关语义丢失。
	if err := migrateAutobanScopeMultiselect(); err != nil {
		return fmt.Errorf("failed to migrate autoban scope multiselect: %w", err)
	}
	// 累犯表（自动封禁渐进升级的持久记账）：identity=封禁身份键（常态
	// IPv6 /64 归一/IPv4 裸地址，与计数键同形），offense_count=衰减后的
	// 累计封禁次数，last_ban_at=最近封禁墙钟（UTC），escalated_duration=
	// 最近一次执法时长（留痕/排障）。启动幂等建表，不播种不回填——
	// 空表=全体身份首次档。
	if _, err := DB.Exec(`CREATE TABLE IF NOT EXISTS autoban_recidivism (
		identity TEXT PRIMARY KEY,
		offense_count INTEGER NOT NULL DEFAULT 0,
		last_ban_at TEXT NOT NULL DEFAULT '',
		escalated_duration TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		return fmt.Errorf("failed to create autoban_recidivism: %w", err)
	}
	// 主端合并簿记（节点本地运行态，自动封禁证据批次幂等登记）：已并入的
	// (节点, 批次号)——从节点「已合并但应答丢失」后重发同批只并一次，且主节点
	// 重启不得清零（services 层惰性回灌）。merged_at=定点 UTC 时间戳（固定 9 位
	// 小数，字典序=时间序），服务剪枝「保留每节点最近 N 行」。节点本地表：不进
	// 集群快照（clusterSyncedTables 固定枚举不含它）、不进配置备份
	// （configBackupTables 同），写入不 bump cluster_version。启动幂等建表，
	// 不播种不回填——空表=无历史登记（等同既有进程内清零语义，仅去重更弱）。
	if _, err := DB.Exec(`CREATE TABLE IF NOT EXISTS autoban_merged_batches (
		node_id INTEGER NOT NULL,
		batch_id TEXT NOT NULL,
		merged_at TEXT NOT NULL,
		PRIMARY KEY(node_id, batch_id)
	)`); err != nil {
		return fmt.Errorf("failed to create autoban_merged_batches: %w", err)
	}
	// Normalize legacy/global default values that are invalid regardless of version
	// 移除原第 3 条「追加 UA rename 行」的 UPDATE——该行每次启动都被下方
	// 清理循环无条件剔除（死代码），且引发每启动一次无谓写放大。
	defaultUpdates := []migrationWrite{
		updateWhere("global_config", fmt.Sprintf("jwt_expire_minutes=%d", DefaultJWTExpireMinutes), "jwt_expire_minutes IS NULL OR jwt_expire_minutes<=0 OR jwt_expire_minutes>1440"),
		updateWhere("global_config", "access_log_format=''", "access_log_format LIKE '{%'"),
		// 空串/空白 timezone 归一（带外直写或旧备份恢复的脏行在下次启动收敛；
		// 写侧已拒绝空串，读侧 COALESCE 只兜 NULL 不兜空串）。
		updateWhere("global_config", fmt.Sprintf("timezone='%s'", DefaultTimezone), "COALESCE(TRIM(timezone),'')=''"),
		// （用户反馈）：上游长连接空闲超时旧默认 60s 主动关闭空闲连接
		//（SSE/WebSocket/LLM 流场景 churn）——NULL 行归 0（继承 Caddy/Go
		// Transport 默认 2 分钟）。不得命中显式 60——60 是写侧
		// 校验的合法值，原 COALESCE 口径会在每次启动把用户显式设置的 60
		// 静默抹为 0（循环复现）。
		updateWhere("global_config", "upstream_keepalive_timeout=0", "upstream_keepalive_timeout IS NULL"),
		// 库值唯一真相（批 1+2，2026-10-14 约定）：类型①值型列每启动幂等
		// 回填——NULL/<=0 归默认（fresh DDL NOT NULL+DEFAULT、newColumns 补列、
		// 写侧 400、导入/快照/传输归一门之外的最后防线：带外直写/旧备份恢复的
		// 脏行在下次启动收敛）。用户已设有效值（>0）恒不触碰。渲染层对这批列
		// 直读零兜底，无效值在此之后只能显性报错。
		updateWhere("global_config", fmt.Sprintf("request_body_max_size_mb=%d", DefaultRequestBodyMaxSizeMB), "request_body_max_size_mb IS NULL OR request_body_max_size_mb<=0"),
		updateWhere("global_config", fmt.Sprintf("http_read_timeout=%d", DefaultHTTPReadTimeout), "http_read_timeout IS NULL OR http_read_timeout<=0"),
		updateWhere("global_config", fmt.Sprintf("http_write_timeout=%d", DefaultHTTPWriteTimeout), "http_write_timeout IS NULL OR http_write_timeout<=0"),
		updateWhere("global_config", fmt.Sprintf("http_idle_timeout=%d", DefaultHTTPIdleTimeout), "http_idle_timeout IS NULL OR http_idle_timeout<=0"),
		updateWhere("global_config", fmt.Sprintf("caddy_log_size_mb=%d", DefaultCaddyLogSizeMB), "caddy_log_size_mb IS NULL OR caddy_log_size_mb<=0"),
		updateWhere("lb_rules", fmt.Sprintf("health_check_interval=%d", DefaultHealthCheckInterval), "health_check_interval IS NULL OR health_check_interval<=0"),
		updateWhere("lb_rules", fmt.Sprintf("health_check_timeout=%d", DefaultHealthCheckTimeout), "health_check_timeout IS NULL OR health_check_timeout<=0"),
		updateWhere("lb_rules", fmt.Sprintf("health_check_unhealthy_threshold=%d", DefaultHealthCheckUnhealthyThreshold), "health_check_unhealthy_threshold IS NULL OR health_check_unhealthy_threshold<=0"),
		updateWhere("lb_rules", fmt.Sprintf("health_check_healthy_threshold=%d", DefaultHealthCheckHealthyThreshold), "health_check_healthy_threshold IS NULL OR health_check_healthy_threshold<=0"),
		updateWhere("lb_rules", fmt.Sprintf("tcp_try_interval=%d", DefaultTCPTryInterval), "tcp_try_interval IS NULL OR tcp_try_interval<=0"),
		updateWhere("lb_rules", "strategy='weighted_round_robin'", "strategy IS NULL"),
		// 库值唯一真相（批 3）：cert_expiry_days 类型①值型列（写侧 1-365 校验
		// + 导入钳制之外的最后防线）：NULL/<=0 归 30；用户已设
		// 有效值（>0）恒不触碰。消费侧 GetCertExpiryThreshold 直读零兜底。
		updateWhere("global_config", fmt.Sprintf("cert_expiry_days=%d", DefaultCertExpiryDays), "cert_expiry_days IS NULL OR cert_expiry_days<=0"),
		// cert_renewal_days/cert_renewal_attempts 纳入同一
		// 启动回填（此前只有 DDL DEFAULT，带外直写 NULL 后读侧字面量 COALESCE
		// 静默吞掉，无任何留痕）。读侧 GetCertRenewalDays/Attempts 直读零兜底。
		updateWhere("global_config", fmt.Sprintf("cert_renewal_days=%d", DefaultCertRenewalDays), "cert_renewal_days IS NULL OR cert_renewal_days<=0"),
		updateWhere("global_config", fmt.Sprintf("cert_renewal_attempts=%d", DefaultCertRenewalAttempts), "cert_renewal_attempts IS NULL OR cert_renewal_attempts<=0"),
		// 自动封禁十列每启动幂等回填（同上铁律的最后防线
		// 形态）——带外直写/畸形备份导入的脏行（0-1 外布尔、枚举外文本、写侧
		// 边界外数值）在下次启动收敛到治理默认；运行期窗口内的无效值由消费侧
		// 护栏（RunAutobanCycle 执行前校验，拒绝执行+显性报错）承担，不静默兜底。
		// 边界与枚举单源=services.ValidateAutobanConfig/ValidAutobanDuration/
		// ValidAutobanScope（db 包不可反向依赖，SQL 字面量与迁移 DDL DEFAULT
		// 同款双锚，db_autoban_migration_test/db_autoban_backfill_test 钉测对齐）。
		updateWhere("global_config", fmt.Sprintf("autoban_enabled=%d", DefaultAutobanEnabled), "autoban_enabled IS NULL OR autoban_enabled NOT IN (0,1)"),
		updateWhere("global_config", fmt.Sprintf("autoban_threshold=%d", DefaultAutobanThreshold), "autoban_threshold IS NULL OR autoban_threshold<1 OR autoban_threshold>10000"),
		updateWhere("global_config", fmt.Sprintf("autoban_window_minutes=%d", DefaultAutobanWindowMinutes), "autoban_window_minutes IS NULL OR autoban_window_minutes<1 OR autoban_window_minutes>60"),
		updateWhere("global_config", fmt.Sprintf("autoban_duration='%s'", DefaultAutobanDuration), "autoban_duration IS NULL OR autoban_duration NOT IN ('10m','30m','1h','6h','12h','24h','permanent')"),
		// 口径多选集合收敛（镜像 services.ValidAutobanScope：非空、逐成员属四维、
		// 无重复）：NULL/空串/含非法成员/重复成员的脏行复位默认全选。合法集合恒不触碰。
		// 引号/反斜杠脏值（带外直写/畸形备份）会拼出非法 JSON 让 json_each 报错、
		// 探测即炸启动——json_valid 门把畸形直接判脏复位（与 SecurityPolicyCustomOnlyModeNormalizationSQL/
		// tcpRuleUnsupportedBindingPredicate 同族同口径）。
		updateWhere("global_config", fmt.Sprintf("autoban_scope='%s'", DefaultAutobanScope),
			`autoban_scope IS NULL OR TRIM(autoban_scope)='' OR NOT json_valid('["' || REPLACE(autoban_scope, ',', '","') || '"]') OR EXISTS (
				SELECT 1 FROM json_each('["' || REPLACE(autoban_scope, ',', '","') || '"]')
				WHERE TRIM(value) NOT IN ('blocked','logged','challenge_issued','challenge_failed')
			) OR (
				SELECT COUNT(*) FROM json_each('["' || REPLACE(autoban_scope, ',', '","') || '"]')
			) <> (
				SELECT COUNT(DISTINCT TRIM(value)) FROM json_each('["' || REPLACE(autoban_scope, ',', '","') || '"]')
			)`),
		updateWhere("global_config", fmt.Sprintf("autoban_dry_run=%d", DefaultAutobanDryRun), "autoban_dry_run IS NULL OR autoban_dry_run NOT IN (0,1)"),
		updateWhere("global_config", fmt.Sprintf("autoban_escalation='%s'", DefaultAutobanEscalation), "autoban_escalation IS NULL OR autoban_escalation NOT IN ('off','standard','aggressive')"),
		// 证据分层三列：模式枚举外/NULL→classic；倍率越 [2,20]→默认；打底非
		// {0.2,0.4,0.6}→默认（镜像 services.ValidAutobanCounting* 域，SQL 字面量双锚）。
		updateWhere("global_config", fmt.Sprintf("autoban_counting_mode='%s'", DefaultAutobanCountingMode), "autoban_counting_mode IS NULL OR autoban_counting_mode NOT IN ('classic','evidence')"),
		updateWhere("global_config", fmt.Sprintf("autoban_suspicion_multiplier=%d", DefaultAutobanSuspicionMultiplier), fmt.Sprintf("autoban_suspicion_multiplier IS NULL OR autoban_suspicion_multiplier<2 OR autoban_suspicion_multiplier>%d", 20)),
		updateWhere("global_config", fmt.Sprintf("autoban_confirm_floor_ratio='%s'", DefaultAutobanConfirmFloorRatio), "autoban_confirm_floor_ratio IS NULL OR autoban_confirm_floor_ratio NOT IN ('0.2','0.4','0.6')"),
		// 安全事件保留两列的**上界**每启动收敛（与写入侧/导入钳制/从端 apply
		// 同一上界常量）。下界（<=0）由一次性 marker 迁移处理——marker 置位后
		// 运行期显式 0 不得被重启改写（既有约定），故此处只判越上界：带外直写
		// 或旧版本写入的超大值在下次启动归默认，避免保留窗口长期超出治理范围。
		updateWhere("global_config", fmt.Sprintf("security_events_retention_days=%d", DefaultSecurityEventsRetentionDays), fmt.Sprintf("security_events_retention_days IS NULL OR security_events_retention_days>%d", MaxSecurityEventsRetentionDays)),
		updateWhere("global_config", fmt.Sprintf("security_events_row_cap=%d", DefaultSecurityEventsRowCap), fmt.Sprintf("security_events_row_cap IS NULL OR security_events_row_cap>%d", MaxSecurityEventsRowCap)),
	}
	for _, entry := range defaultUpdates {
		// 先只读探测再写：收敛库上这批回填全部零命中，探测门让二次启动
		// 不取写锁（与「二次启动零写事务」口径一致）。
		if _, err := execMigrationWriteIfNeeded(entry); err != nil {
			return fmt.Errorf("failed to update global config defaults: %w", err)
		}
	}

	// Headers are kept in access logs so stats work; the filter
	// encoder cannot rename a field under a deleted parent.
	var lf string
	if err := DB.QueryRow("SELECT COALESCE(access_log_format,'') FROM global_config WHERE id=1").Scan(&lf); err != nil {
		return fmt.Errorf("failed to read global config access log format: %w", err)
	}
	if lf != "" {
		out := []string{}
		for _, l := range strings.Split(lf, "\n") {
			t := strings.TrimSpace(l)
			if t == "request>headers -> delete" || t == "request>headers>User-Agent -> user_agent" {
				continue
			}
			out = append(out, l)
		}
		// 内容未变化时跳过写回（避免每启动一次无谓 UPDATE）。
		if cleaned := strings.Join(out, "\n"); cleaned != lf {
			if _, err := DB.Exec("UPDATE global_config SET access_log_format=? WHERE id=1", cleaned); err != nil {
				return fmt.Errorf("failed to clean global config access log format: %w", err)
			}
		}
	}

	// Sensitive credential headers are dropped from access logs (Cookie and
	// Authorization are redacted by Caddy itself; API keys are not).
	// 归一为唯一规范行——既有的 API Key 映射行（任意大小写拼写）会被移除
	// （渲染层虽强制 delete 覆盖，落库值仍应与所见一致、且只出现一次）；
	// 空格式不写回（「不裁剪原生字段」的默认形态，渲染层恒注入脱敏行）。
	// 路径常量单源 internal/accesslog：引擎 filter 精确匹配 http.Header 的
	// 规范化键名（X-Api-Key），字面量拼写恒不命中。
	var lf2 string
	if err := DB.QueryRow("SELECT COALESCE(access_log_format,'') FROM global_config WHERE id=1").Scan(&lf2); err != nil {
		return fmt.Errorf("failed to reread global config access log format: %w", err)
	}
	apiKeyPath := accesslog.APIKeyHeaderPath()
	if lf2 != "" {
		kept := make([]string, 0, 8)
		for _, line := range strings.Split(lf2, "\n") {
			parts := strings.SplitN(strings.TrimSpace(line), "->", 2)
			if len(parts) == 2 && accesslog.IsAPIKeyPath(parts[0]) {
				continue
			}
			kept = append(kept, line)
		}
		normalized := strings.Join(append(kept, apiKeyPath+" -> delete"), "\n")
		if normalized != lf2 {
			if _, err := DB.Exec("UPDATE global_config SET access_log_format = ? WHERE id=1", normalized); err != nil {
				return fmt.Errorf("failed to redact API key access log header: %w", err)
			}
		}
	}

	// Migrate existing data: set caddy_id for rows that don't have it.
	// Must run before migrateCanonicalDomains, which keys lb_rules updates
	// by caddy_id and would match zero rows while it is still NULL.
	var count int
	if err := DB.QueryRow("SELECT COUNT(*) FROM lb_rules WHERE caddy_id IS NULL OR caddy_id = ''").Scan(&count); err != nil {
		return fmt.Errorf("failed to count lb_rules without caddy_id: %w", err)
	}
	if count > 0 {
		// Generate caddy_id for existing rules. Collect ids before writing: an
		// open SELECT cursor on one pooled connection blocks the UPDATE on
		// another under _txlock=immediate.
		rows, err := DB.Query("SELECT id FROM lb_rules WHERE caddy_id IS NULL OR caddy_id = ''")
		if err != nil {
			return fmt.Errorf("failed to query lb_rules without caddy_id: %w", err)
		}
		var ruleIDs []int
		for rows.Next() {
			var ruleID int
			if err := rows.Scan(&ruleID); err != nil {
				rows.Close()
				return fmt.Errorf("failed to scan lb_rule without caddy_id: %w", err)
			}
			ruleIDs = append(ruleIDs, ruleID)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("failed to iterate lb_rules without caddy_id: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("failed to close lb_rules migration rows: %w", err)
		}
		for _, ruleID := range ruleIDs {
			caddyID := generateCaddyIDForMigration()
			if _, err := DB.Exec("UPDATE lb_rules SET caddy_id = ? WHERE id = ?", caddyID, ruleID); err != nil {
				return fmt.Errorf("failed to set caddy_id for lb_rule %d: %w", ruleID, err)
			}
		}
	}

	if err := migrateCanonicalDomains(); err != nil {
		return fmt.Errorf("failed to normalize stored domains: %w", err)
	}

	// Enforce cert_jobs status CHECK constraint and queued default on existing DBs.
	if err := migrateCertJobsStatusConstraint(); err != nil {
		return fmt.Errorf("failed to migrate cert_jobs status constraint: %w", err)
	}
	// idx_cert_jobs_rule_domain 与 idx_cert_jobs_rule_domain_unique 左前缀重叠
	//（清理），删除冗余索引；IF EXISTS 幂等，存量库一次性回收。
	if _, err := DB.Exec("DROP INDEX IF EXISTS idx_cert_jobs_rule_domain"); err != nil {
		return fmt.Errorf("failed to drop redundant cert_jobs rule-domain index: %w", err)
	}
	if _, err := DB.Exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_cert_jobs_rule_domain_unique ON cert_jobs(rule_id, domain)"); err != nil {
		return fmt.Errorf("failed to create cert_jobs unique index: %w", err)
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_cert_jobs_status_ca_available ON cert_jobs(status, ca_available_after)"); err != nil {
		return fmt.Errorf("failed to index cert_jobs CA availability: %w", err)
	}
	// 证书任务列表分页索引从只读 handler 内懒建（首个
	// GET 拿 schema 写锁、并发首请求可能 SQLITE_BUSY）移入迁移期——读路径只查询。
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_cert_jobs_created_at_desc ON cert_jobs(created_at DESC)"); err != nil {
		return fmt.Errorf("failed to index cert_jobs created_at: %w", err)
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_cert_jobs_status_expires ON cert_jobs(status, expires_at)"); err != nil {
		return fmt.Errorf("failed to index cert_jobs expiration: %w", err)
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_cert_jobs_rule_updated_id_expires ON cert_jobs(rule_id, updated_at DESC, id DESC, expires_at)"); err != nil {
		return fmt.Errorf("failed to index cluster certificate selection: %w", err)
	}
	// 任务监控的证书任务动态行按 COALESCE(updated_at,created_at) DESC 取前
	// 101 行（5s 轮询）：表达式排序键无法命中任一列索引，cert_jobs 行数随着
	// 规则×域名增长后每轮都要物化 + 全排序。表达式索引让该查询直接按序扫描
	// （查询单源 db.CertJobsMonitorRowsQuery，计划钉测看守表达式一致）。
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_cert_jobs_updated_fallback ON cert_jobs(COALESCE(updated_at,created_at) DESC)"); err != nil {
		return fmt.Errorf("failed to index cert_jobs updated_at fallback ordering: %w", err)
	}

	// Normalize ca_available_after to SQLite canonical UTC datetime format.
	// Older rows may contain Go time.Time strings like
	// "2026-07-02 11:56:03.432055881+00:00" which don't compare correctly
	// against datetime('now'). datetime() of an already-canonical string
	// returns the same value, so this is safe to run repeatedly.
	// datetime() 对无法解析的值返回 NULL：若无条件覆盖，存量垃圾值会被静默清成
	// NULL，丢失「该行数据异常」的信号。仅规范化可解析的值。
	if _, err := normalizeCertJobsCAAvailableAfter(); err != nil {
		return fmt.Errorf("failed to normalize cert_jobs.ca_available_after: %w", err)
	}

	if err := migrateLegacyDNSCredentials(); err != nil {
		return err
	}

	// Drop legacy columns from lb_rules if they still exist (no longer used).
	legacyLbColumns := []string{"tls_auto_cert", "tls_email"}
	for _, col := range legacyLbColumns {
		dropped, err := dropColumnIfExists("lb_rules", col)
		if err != nil {
			return err
		}
		if dropped {
			log.Printf("Dropped legacy column %s from lb_rules", col)
		}
	}

	// Migration: Check if we need to rebuild lb_rules with caddy_id as primary key
	// SQLite doesn't support changing primary key directly, so we need to rebuild the table
	if err := migrateLbRulesPrimaryKey(); err != nil {
		return fmt.Errorf("failed to migrate lb_rules primary key: %w", err)
	}

	// lb_rules/upstreams 三张高频索引必须在 PK 重建之后创建——
	// 重建会 DROP 两张旧表，随表级联删除的索引若在重建前创建，则本次启动内一直
	// 缺失（端口冲突检查/配置生成/指标采集退化为全表扫描），要到下次启动才被
	// IF NOT EXISTS 自愈。fresh 库路径 PK 已是 caddy_id，此处 IF NOT EXISTS 为幂等
	// no-op（schema 侧已建的同名索引不冲突）。
	// listen_port 用于创建/更新规则的端口冲突检查；
	// enabled 用于 Caddy 配置生成与每 5s 指标采集。
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_upstreams_rule_enabled_id ON upstreams(rule_id,enabled,id)"); err != nil {
		return fmt.Errorf("failed to index upstream rule loading: %w", err)
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_lb_rules_listen_port ON lb_rules(listen_port)"); err != nil {
		return fmt.Errorf("failed to index lb_rules listen_port: %w", err)
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_lb_rules_enabled ON lb_rules(enabled)"); err != nil {
		return fmt.Errorf("failed to index lb_rules enabled: %w", err)
	}
	// 规则级阶段页两列：拦截页列表的引用计数子查询（block_page_stage1_id OR
	// block_page_stage3_id）与删除门的引用检查按这两列过滤，无索引时每次全表扫描。
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_lb_rules_block_page_stage1 ON lb_rules(block_page_stage1_id)"); err != nil {
		return fmt.Errorf("failed to index lb_rules block_page_stage1_id: %w", err)
	}
	if _, err := DB.Exec("CREATE INDEX IF NOT EXISTS idx_lb_rules_block_page_stage3 ON lb_rules(block_page_stage3_id)"); err != nil {
		return fmt.Errorf("failed to index lb_rules block_page_stage3_id: %w", err)
	}

	// 须在 lb_rules 重建之后——重建前的遗留表可能没有 enable_tls 列。
	if err := migrateLegacyHTTPSProtocol(); err != nil {
		return fmt.Errorf("failed to migrate legacy https protocol: %w", err)
	}

	// TCP DNS 死配置清理由 deadFields 同族收口；
	// TLS-only 旧形态由 runMigrations 尾部的 migrateTCPRuleDeadFields 覆盖并负责版本 bump。
	if err := migrateTCPRuleStaleDNSServer(); err != nil {
		return fmt.Errorf("failed to migrate tcp rule stale dns server: %w", err)
	}

	// Drop legacy columns from upstreams if they still exist (no longer used).
	// host_header/domain/proxy_protocol+dns_server 三个
	// 逐字相同的独立循环合并为单一登记清单。
	legacyUpstreamDeadColumns := []string{"host_header", "domain", "proxy_protocol", "dns_server"}
	for _, col := range legacyUpstreamDeadColumns {
		dropped, err := dropColumnIfExists("upstreams", col)
		if err != nil {
			return err
		}
		if dropped {
			log.Printf("Dropped legacy column %s from upstreams", col)
		}
	}

	// 一次性迁移——存量 upstreams.enabled 为 NULL 的遗留行归一化为 0
	// （NULL 视禁用，与渲染/CRUD/度量侧 IIF 口径一致；幂等，重跑无副作用）。
	if _, err := execMigrationWriteIfNeeded(updateWhere("upstreams", "enabled=0", "enabled IS NULL")); err != nil {
		return fmt.Errorf("failed to normalize NULL upstreams.enabled: %w", err)
	}

	// 一次性迁移——存量 lb_rules.enabled 为 NULL 的遗留行归一化为 0
	// （NULL 视禁用，与渲染侧 WHERE enabled=1 口径一致；幂等，重跑无副作用）。
	// migrateLbRulesPrimaryKey 的重建拷贝已用 COALESCE(enabled,0) 兜底，顺序无关。
	if _, err := execMigrationWriteIfNeeded(updateWhere("lb_rules", "enabled=0", "enabled IS NULL")); err != nil {
		return fmt.Errorf("failed to normalize NULL lb_rules.enabled: %w", err)
	}

	// 备份恢复通道的 epoch 归一（config_backup.go
	// backupTableNullDefaults）只守住「新恢复」的行——修复前已恢复的存量行仍带
	// NULL 时间戳，集群 dump 侧 snapshotRules/snapshotACME 裸列直扫 time.Time
	// 对 NULL 失败会中断整集群同步。启动幂等回填 epoch（与恢复通道、dump 侧
	// COALESCE 同值）；须在 PK 重建之后（重建拷贝对 created_at 原样保留 NULL）。
	if _, err := execMigrationWriteIfNeeded(updateWhere("lb_rules", "created_at='1970-01-01 00:00:00'", "created_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL lb_rules.created_at: %w", err)
	}
	if _, err := execMigrationWriteIfNeeded(updateWhere("ca_providers", "created_at='1970-01-01 00:00:00'", "created_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL ca_providers.created_at: %w", err)
	}
	if _, err := execMigrationWriteIfNeeded(updateWhere("ca_providers", "updated_at='1970-01-01 00:00:00'", "updated_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL ca_providers.updated_at: %w", err)
	}
	if _, err := execMigrationWriteIfNeeded(updateWhere("certificate_configs", "created_at='1970-01-01 00:00:00'", "created_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL certificate_configs.created_at: %w", err)
	}

	// 策略实体单职化（2026-09-20 约定「实体拆分」）：policy_type 列经
	// newColumns 加入后存量行为 ''——按内容推断一次性回填（models.InferPolicyType
	// 单一事实源；幂等：仅 '' 行参与，显式值不被覆盖，重跑无副作用）。
	{
		rows, err := DB.Query(`SELECT id, COALESCE(mode,'off'), COALESCE(ip_acl_enabled,0), COALESCE(ip_acl_list,'[]'), COALESCE(ip_acl_list_refs,'[]'),
			COALESCE(ip_blacklist,'[]'), COALESCE(ip_whitelist_enabled,1), COALESCE(ip_whitelist,'[]'), COALESCE(ip_whitelist_refs,'[]'),
			COALESCE(human_verify_mode,'off'), COALESCE(cc_detect_enabled,0), COALESCE(custom_rules,'[]'), COALESCE(geoip_mode,'off'), COALESCE(geoip_countries,'[]'),
			COALESCE(response_headers_x_content_type_options,'off'), COALESCE(response_headers_referrer_policy,'off'), COALESCE(response_headers_x_frame_options,'off'),
			COALESCE(response_headers_hsts_enabled,0), COALESCE(response_headers_hsts_max_age,0), COALESCE(response_headers_hsts_include_subdomains,0),
			COALESCE(response_headers_csp_mode,'off'), COALESCE(response_headers_csp_value,''), COALESCE(response_headers_csp_template,'custom'), COALESCE(response_headers_csp_config,'{}')
			FROM security_policies WHERE policy_type=''`)
		if err != nil {
			return fmt.Errorf("failed to list untyped security policies: %w", err)
		}
		type typedPolicy struct {
			id    int
			type_ string
		}
		var pending []typedPolicy
		for rows.Next() {
			var id int
			var mode, aclList, aclRefs, blacklist, whitelist, wlRefs, humanMode, customRules, geoipMode, geoipCountries string
			var responseXCTO, responseReferrer, responseXFO, responseCSPMode, responseCSPValue, responseCSPTemplate, responseCSPConfig string
			var responseHSTSMaxAge int
			var aclEnabled, ccDetect, wlEnabled, responseHSTSEnabled, responseHSTSInclude bool
			if err := rows.Scan(&id, &mode, &aclEnabled, &aclList, &aclRefs, &blacklist, &wlEnabled, &whitelist, &wlRefs, &humanMode, &ccDetect, &customRules, &geoipMode, &geoipCountries,
				&responseXCTO, &responseReferrer, &responseXFO, &responseHSTSEnabled, &responseHSTSMaxAge, &responseHSTSInclude,
				&responseCSPMode, &responseCSPValue, &responseCSPTemplate, &responseCSPConfig); err != nil {
				rows.Close()
				return fmt.Errorf("failed to scan untyped security policy: %w", err)
			}
			pending = append(pending, typedPolicy{id, models.InferPolicyType(&models.SecurityPolicy{
				Mode: mode, IPACLEnabled: aclEnabled, IPACLList: aclList, IPACLListRefs: aclRefs,
				IPBlacklist: json.RawMessage(blacklist), IPWhitelistEnabled: wlEnabled, IPWhitelist: json.RawMessage(whitelist), IPWhitelistRefs: wlRefs,
				HumanVerifyMode: humanMode, CCDetectEnabled: ccDetect, CustomRules: json.RawMessage(customRules),
				GeoIPMode: geoipMode, GeoIPCountries: json.RawMessage(geoipCountries),
				ResponseHeadersXContentTypeOptions: responseXCTO, ResponseHeadersReferrerPolicy: responseReferrer, ResponseHeadersXFrameOptions: responseXFO,
				ResponseHeadersHSTSEnabled: responseHSTSEnabled, ResponseHeadersHSTSMaxAge: responseHSTSMaxAge, ResponseHeadersHSTSIncludeSubdomains: responseHSTSInclude,
				ResponseHeadersCSPMode: responseCSPMode, ResponseHeadersCSPValue: responseCSPValue, ResponseHeadersCSPTemplate: responseCSPTemplate, ResponseHeadersCSPConfig: responseCSPConfig,
			})})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("failed to iterate untyped security policies: %w", err)
		}
		rows.Close()
		for _, tp := range pending {
			if _, err := DB.Exec("UPDATE security_policies SET policy_type=? WHERE id=? AND policy_type=''", tp.type_, tp.id); err != nil {
				return fmt.Errorf("failed to backfill security_policies.policy_type: %w", err)
			}
		}
	}

	// 默认策略身份标记自愈（2026-11-21）：is_default_policy 列引入前
	// 创建/备份恢复的默认策略行为 0——按「种子名 + [默认规则] 描述前缀 +
	// policy_type 与种子一致」幂等补标，否则 apply/catalog 会把真默认当用户行、
	// 重复创建同名策略。必须晚于上方 policy_type 回填（收紧谓词
	// 消费阶段型；旧库行在补型前 ptype=''，先跑会漏标到下次启动）。
	// 只读探测门 + 命中才写（收敛库启动零写，同 ensureSetupAdminFlagAtStartup）。
	if err := BackfillDefaultPolicyMarkers(); err != nil {
		return fmt.Errorf("failed to backfill default policy markers: %w", err)
	}

	// 同一恢复通道对 users/api_keys/path_rules/cert_jobs 的
	// created_at 也做 epoch 归一，回填未跟上——修复前已恢复的存量 NULL
	// 行持续毒化裸 time.Time 消费端（users→登录 Scan 失败 500 永久锁死/用户
	// 列表/集群快照、api_keys 列表与快照、path_rules 快照、cert_jobs 列表/
	// 详情/重试）。同块补齐同值 epoch 回填；users_not_null 重建
	// （migrateUsersIsEnabledNotNull，上方先行执行）的 INSERT 拷贝对
	// created_at 原样保留 NULL，此处位于重建之后，顺序安全；幂等。
	if _, err := execMigrationWriteIfNeeded(updateWhere("users", "created_at='1970-01-01 00:00:00'", "created_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL users.created_at: %w", err)
	}
	if _, err := execMigrationWriteIfNeeded(updateWhere("api_keys", "created_at='1970-01-01 00:00:00'", "created_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL api_keys.created_at: %w", err)
	}
	if _, err := execMigrationWriteIfNeeded(updateWhere("path_rules", "created_at='1970-01-01 00:00:00'", "created_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL path_rules.created_at: %w", err)
	}
	if _, err := execMigrationWriteIfNeeded(updateWhere("cert_jobs", "created_at='1970-01-01 00:00:00'", "created_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL cert_jobs.created_at: %w", err)
	}

	// 版本表 consecutive_failures 一次性 NULL 回填（读取端
	// crsupdate.go/crsscheduler.go readConsecutiveFailures 对 NULL 优雅回退 0，
	// 此处消灭理论 NULL 使落库形态与备份归一口径一致；幂等）。
	if _, err := execMigrationWriteIfNeeded(updateWhere("security_crs_version", "consecutive_failures=0", "consecutive_failures IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL security_crs_version.consecutive_failures: %w", err)
	}
	if _, err := execMigrationWriteIfNeeded(updateWhere("security_ip2region_version", "consecutive_failures=0", "consecutive_failures IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill NULL security_ip2region_version.consecutive_failures: %w", err)
	}

	// global_config.is_master NULL 回填——NULL 时 readonly 判定与
	// cluster_version 触发器均走 COALESCE(is_master,1)（视为主库）；归一为 1
	// 与两者一致（fresh 行的 schema 默认即 TRUE；幂等）。is_master 无 ADD COLUMN 迁移，遗留库可能
	// 整列缺失，此时跳过（列缺失是既有形态，不属于本次回填范围）。
	var isMasterColumn int
	if err := DB.QueryRow("SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name='is_master'").Scan(&isMasterColumn); err != nil {
		return fmt.Errorf("failed to check global_config.is_master: %w", err)
	}
	if isMasterColumn > 0 {
		if _, err := execMigrationWriteIfNeeded(updateWhere("global_config", "is_master=1", "id=1 AND is_master IS NULL")); err != nil {
			return fmt.Errorf("failed to backfill NULL global_config.is_master: %w", err)
		}
	}

	// Drop legacy global_config.sync_caddy_config if it still exists. 旧开关仅覆盖
	// Caddy 全局配置，已被系统数据节(三分类合并,恒同步)取代，且不再被快照构建或同步开关读取，
	// 切换它只会触发无意义的全量重拉。
	legacyGlobalConfigDeadColumns := []string{"sync_caddy_config"}
	for _, col := range legacyGlobalConfigDeadColumns {
		dropped, err := dropColumnIfExists("global_config", col)
		if err != nil {
			return err
		}
		if dropped {
			log.Printf("Dropped legacy column %s from global_config", col)
		}
	}

	// Drop dead columns that are no longer read or written anywhere:
	// - security_block_pages.status_code / security_custom_rules.status_code
	//   已由 security_policies.block_status_code 统一承载拦截状态码，页面与自定义
	//   规则的状态码列不再写入也不被读取（Caddy 配置渲染统一走策略的 block_status_code）。
	// - global_config.admin_tls_acme_rule_id / admin_tls_port：历史遗留死列——
	//   写点与读点均已移除（核实全仓零写零读），存量库启动时删除。
	// - lb_rules.ip_acl_mode / ip_acl_list 为规则级 IP 访问控制的遗留列，规则级 IP ACL 早已
	//   迁入 security_policies（策略级 ip_acl_* 仍在使用），这两列不再被读取或写入。
	// - global_config.dns_provider/dns_credentials：全局 DNS 配置退役列——签发链
	//   唯一来源是 certificate_configs；读写、备份、集群快照与版本触发器均摘除，
	//   存量值随列一并删除。
	deadColumnDrops := []struct{ table, column string }{
		{"task_runs", "stage"},              // 零写入方死列
		{"task_runs", "entry_count"},        // 零写入方死列
		{"global_config", "caddy_log_path"}, // 读取但从未使用，日志文件名由渲染层硬编码
		{"security_block_pages", "status_code"},
		{"security_custom_rules", "status_code"},
		{"global_config", "admin_tls_acme_rule_id"},
		{"global_config", "admin_tls_port"},
		{"global_config", "dns_provider"},
		{"global_config", "dns_credentials"}, // 全局 DNS 凭证退役列（凭证源=certificate_configs）
		// Lazy 地址库改为逐策略 ip_acl_list_refs 引用后，未发布的全局启停/迁移/
		// 重置运行时不再存在；存量开发库启动幂等删除，旧备份另由保护键隔离。
		{"global_config", "lazy_ip_feed_enabled"},
		{"global_config", "lazy_ip_feed_enable_migrated"},
		{"global_config", "lazy_ip_feed_reset_pending"},
		{"lb_rules", "ip_acl_mode"},
		{"lb_rules", "ip_acl_list"},
		// 规则级响应安全头八列退役（response_headers 策略是唯一行为源，
		// security_policies.response_headers_*）：中间构建（a8ff43fc）创建过
		// 这批列，存量库启动幂等删除；旧备份携带的键由 restoreTable 按列
		// 存在性过滤自动跳过。
		{"lb_rules", "security_headers_x_content_type_options"},
		{"lb_rules", "security_headers_referrer_policy"},
		{"lb_rules", "security_headers_x_frame_options"},
		{"lb_rules", "security_headers_hsts_enabled"},
		{"lb_rules", "security_headers_hsts_max_age"},
		{"lb_rules", "security_headers_hsts_include_subdomains"},
		{"lb_rules", "security_headers_csp_mode"},
		{"lb_rules", "security_headers_csp_value"},
		// 人机验证豁免 IP 退役（2026-11-12 约定）：IP 级放行唯一入口=阶段 0
		// 信任名单（命中跳过整条安全链），单列一种"只跳挑战"的放行面只会制造歧义。
		{"security_policies", "human_exempt_ips"},
		// 自定义挑战页退役（同上）：挑战页由 lb_human 插件内置渲染，拦截页已覆盖
		// 页面定制场景；challenge_page_id 无消费方。
		{"security_policies", "human_challenge_page_id"},
		// NAT 会话精修退役（约定：系统设计最终以封禁 IP 为主）：
		// nat_detection/nat_fingerprint_threshold 两列读写、备份、集群快照
		// 与版本触发器均已摘除，存量值随列一并删除。
		{"global_config", "autoban_nat_detection"},
		{"global_config", "autoban_nat_fingerprint_threshold"},
		// CC 全局阈值五列退役（2026-11-21）：CC 检测
		// 开关/阈值已迁策略级 security_policies.cc_*（loadCCConfig 按启用策略
		// 读取），global_config 同名列全仓零读零写（备份导出/导入按列存在性
		// 过滤，旧备份携带的键自动跳过）。同 metrics_* 先例：fresh 库不建、
		// 存量库启动删除。
		{"global_config", "cc_detect_enabled"},
		{"global_config", "cc_rps_limit"},
		{"global_config", "cc_rps_window"},
		{"global_config", "cc_4xx_ratio"},
		{"global_config", "cc_session_anomaly"},
		// 逐源自动更新开关退役列（值已迁 global_config.lazysoft_*_auto_update，
		// 迁移见 migrateLazySoftAutoUpdatePrefs）：该表其余列仍是节点本地
		// 运行态，仅这两列升格为随快照/备份传播的用户偏好，随列删除。
		{"lazysoft_ip_feed", "rule_packs_auto_update"},
		{"lazysoft_ip_feed", "ip_feed_auto_update"},
	}
	for _, drop := range deadColumnDrops {
		dropped, err := dropColumnIfExists(drop.table, drop.column)
		if err != nil {
			return err
		}
		if dropped {
			log.Printf("Dropped dead column %s from %s", drop.column, drop.table)
		}
	}

	// 一次性迁移：清理校验落地之前写入的存量自定义规则（尾部反斜杠/空条件），
	// 避免它们在每次配置重生成时产出畸形 SecRule 行而被 coraza 整体拒绝。
	if err := sanitizeLegacyCustomRulePatterns(); err != nil {
		return fmt.Errorf("failed to sanitize legacy custom rule patterns: %w", err)
	}

	// Seed default CA providers once per database。
	// 此前「表空即播种」每次启动评估：导入/集群快照把 ca_providers 清空后重
	// 启会复活 ZeroSSL+LE 并覆盖 default_ca_provider_id，与「删除即不存在」的
	// 用户预期相悖。marker=1 后表空保持空（cert 签发会显式失败，用户可经导入
	// 恢复；UI 无新增入口，这是删除路径的唯一来源）。marker 为节点本地语义：
	// 不进入集群快照（snapshotACME 显式列）与配置备份（显式设置键清单）。
	if err := ensureDefaultCAProviders(); err != nil {
		return err
	}

	// Backfill any existing CA providers that were seeded before updated_at had a default.
	// 探测门：收敛库（无 NULL 行）零命中则不开写事务——每启动无条件 UPDATE
	// 曾让这条一次性回填永久占一次主库写锁。
	if _, err := execMigrationWriteIfNeeded(updateWhere("ca_providers", "updated_at = CURRENT_TIMESTAMP", "updated_at IS NULL")); err != nil {
		return fmt.Errorf("failed to backfill CA provider timestamps: %w", err)
	}

	if err := migrateSecurityPolicyCustomOnlyMode(); err != nil {
		return err
	}
	if err := migrateDropDeadMFALockColumns(); err != nil {
		return err
	}
	if err := migrateDropMergedSyncSwitchColumns(); err != nil {
		return err
	}

	// 存量内置名单专业化改名（2026-09-24 约定，保 id）——须在种子前执行，
	// 否则按新名查重落空会插入第二组名单行。
	if err := migrateThreatSystemListNames(); err != nil {
		return err
	}
	// system=1 名单的名称唯一性由部分唯一索引兜底（迁移前先去重）。
	// 此前 EnsureSystemIPList 是纯，无 schema 约束；当前调用面
	// 虽串行（启动播种/导入提交），未来并行自愈或导入即可插入重复 system 行，
	// 更新任务按 name 定位、策略选择器按名称展示会出现写入歧义。
	if err := migrateSystemIPListUniqueIndex(); err != nil {
		return err
	}
	// 威胁情报库/自动封禁内置只读名单种子（单源：SeedSystemIPLists，
	// 导入提交后由 handlers 以同一函数重播）。name 稳定（更新任务定位键），
	// 条目空，由更新任务独占写；system=1 行面板/API 拒改拒删。
	// 存在性判定按 name+system=1——同名用户列表（旧备份
	// 可携带 system=0 行）不阻止内置行创建，也不被合并/删除，仅留痕。
	if err := SeedSystemIPLists(DB); err != nil {
		return err
	}
	// 预置行描述文案归一由 SeedSystemIPLists（EnsureSystemIPList 的已存在行
	// 分支）统一承担（种子即文案真相，幂等 UPDATE）——此处不再保留
	// 针对单一文案的一次性补丁。

	// 规则三面同构迁移（2026-10-11 约定「如果没有就都应该没有/时间戳格式
	// 统一」）：TCP 死值清零（bump cluster_version 触发从端下轮收敛）+ 时间戳
	// 格式归一（RFC3339/+00:00/平面 三态并存 → SQLite 平面 UTC）。
	if err := migrateTCPRuleDeadFields(); err != nil {
		return err
	}
	// HTTP 规则跨模式 TLS 残留（升级前遗留行；与保存族/导入/传输归一同一
	// 不变量，bump cluster_version 触发从端下轮收敛）。
	if err := migrateRuleTLSModeResidue(); err != nil {
		return err
	}
	// 旧版本 HTTP→TCP 切换前遗留的惰性策略绑定。
	if err := migrateTCPRuleSecurityPolicyBindings(); err != nil {
		return err
	}
	if err := normalizeRuleTimestampsMigration(); err != nil {
		return err
	}
	return nil
}

// cloudBackupPlanBackfills 云备份计划四列的一次性回填（ensureNewColumns 只对本次真正
// 新增的列执行）：备份时间与范围取本地计划；旧的「间隔 168 小时」= 每周并沿用本地
// 周计划的日期，其余间隔归一为每天。旧列只在部分存量库存在，而 SQLite 在解析期
// 解析列名——静态回填不能引用一个可能不存在的列，所以按本库实况拼语句：没有旧列
// 就不引用它（DDL 默认即每天 / 1 日）。
// migrateLazySoftAutoUpdatePrefs 存量库一次性迁移：逐源自动更新偏好自
// lazysoft_ip_feed 运行态表迁入 global_config（随集群快照 users 节与配置备份
// 传播，升主/迁移接管后保持用户选择）。旧列仍在（迁移前的存量库）时把存量值
// 原样迁入；有真实变化时递增 cluster_version——此刻版本触发器尚未安装（安装点
// 在 main 的 middleware 初始化），不显式 bump 会让已关闭的源等到下一次无关语义
// 变更才传播，升主窗口内自动轮仍按默认开启重同步。fresh 库与已迁移库旧列不在，
// 零迁移（幂等：重跑时值已一致，零 bump）。
func migrateLazySoftAutoUpdatePrefs() error {
	var legacyColumns int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('lazysoft_ip_feed')
		WHERE name IN ('rule_packs_auto_update','ip_feed_auto_update')`).Scan(&legacyColumns); err != nil {
		return fmt.Errorf("failed to inspect lazysoft_ip_feed legacy columns: %w", err)
	}
	if legacyColumns < 2 {
		return nil
	}
	var migratedColumns int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config')
		WHERE name IN ('lazysoft_rule_packs_auto_update','lazysoft_ip_feed_auto_update')`).Scan(&migratedColumns); err != nil {
		return fmt.Errorf("failed to inspect global_config migrated columns: %w", err)
	}
	if migratedColumns < 2 {
		return nil
	}
	result, err := DB.Exec(`UPDATE global_config SET
		lazysoft_rule_packs_auto_update=(SELECT rule_packs_auto_update FROM lazysoft_ip_feed WHERE id=1),
		lazysoft_ip_feed_auto_update=(SELECT ip_feed_auto_update FROM lazysoft_ip_feed WHERE id=1)
		WHERE id=1 AND (lazysoft_rule_packs_auto_update IS NOT (SELECT rule_packs_auto_update FROM lazysoft_ip_feed WHERE id=1)
			OR lazysoft_ip_feed_auto_update IS NOT (SELECT ip_feed_auto_update FROM lazysoft_ip_feed WHERE id=1))`)
	if err != nil {
		return fmt.Errorf("failed to migrate lazysoft auto-update preferences: %w", err)
	}
	if affected, _ := result.RowsAffected(); affected > 0 {
		if _, err := DB.Exec(`UPDATE global_config SET cluster_version=COALESCE(cluster_version,0)+1 WHERE id=1`); err != nil {
			return fmt.Errorf("failed to bump cluster version after lazysoft preference migration: %w", err)
		}
	}
	return nil
}

func cloudBackupPlanBackfills() (map[string]string, error) {
	var legacy int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name='cloud_backup_interval_hours'`).Scan(&legacy); err != nil {
		return nil, fmt.Errorf("failed to probe legacy cloud backup interval column: %w", err)
	}
	backfills := map[string]string{
		"global_config.cloud_backup_time":     "UPDATE global_config SET cloud_backup_time=COALESCE(NULLIF(auto_backup_time,''),'" + DefaultAutoBackupTime + "') WHERE id=1",
		"global_config.cloud_backup_sections": "UPDATE global_config SET cloud_backup_sections=COALESCE(NULLIF(auto_backup_sections,''),'" + DefaultAutoBackupSections + "') WHERE id=1",
	}
	if legacy > 0 {
		backfills["global_config.cloud_backup_frequency"] = "UPDATE global_config SET cloud_backup_frequency=CASE WHEN COALESCE(cloud_backup_interval_hours,24)=168 THEN 'weekly' ELSE 'daily' END WHERE id=1"
		backfills["global_config.cloud_backup_day"] = "UPDATE global_config SET cloud_backup_day=CASE WHEN COALESCE(cloud_backup_interval_hours,24)=168 AND COALESCE(auto_backup_frequency,'daily')='weekly' THEN MAX(1, MIN(7, COALESCE(auto_backup_day,1))) ELSE 1 END WHERE id=1"
	}
	return backfills, nil
}

// migrateCloudBackupPlanColumns 云备份计划换形的收尾：保留份数收敛到 1–90（90 是云端与
// 用户端共同的硬上限），随后删除旧的间隔小时列（调度与读侧都已不再消费它）。
// 幂等：份数已收敛、旧列已删时零写（二次启动零写口径）。
func migrateCloudBackupPlanColumns() error {
	var overRange int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM global_config WHERE cloud_backup_keep > 90`).Scan(&overRange); err != nil {
		return fmt.Errorf("failed to probe cloud backup keep: %w", err)
	}
	if overRange > 0 {
		startupMigrationWriteStatements.Add(1)
		if _, err := DB.Exec(`UPDATE global_config SET cloud_backup_keep=90 WHERE cloud_backup_keep > 90`); err != nil {
			return fmt.Errorf("failed to clamp cloud backup keep: %w", err)
		}
	}
	dropped, err := dropColumnIfExists("global_config", "cloud_backup_interval_hours")
	if err != nil {
		return err
	}
	if dropped {
		log.Printf("已删除 global_config.cloud_backup_interval_hours（云备份改为日历计划，旧值已映射）")
	}
	return nil
}

// migrateDropDeadMFALockColumns:users.mfa_failed_attempts/
// mfa_locked_until 是残留死列——现行锁定走 login_failed_attempts/
// login_locked_until(auth.go),该二列零消费(仅残留清零写与快照搬运)。删除
// 列+全部搬运/清零写点;集群同步不做向下兼容(2026-09-09 约定),新旧快照
// 字段集不一致由同版本升级前提保证。幂等:列存在才 DROP。
func migrateDropDeadMFALockColumns() error {
	for _, col := range []string{"mfa_failed_attempts", "mfa_locked_until"} {
		dropped, err := dropColumnIfExists("users", col)
		if err != nil {
			return err
		}
		if !dropped {
			continue
		}
		log.Printf("已删除 users.%s(M7 残留死列,现行锁定走 login_* 列)", col)
	}
	return nil
}

// migrateDropMergedSyncSwitchColumns(2026-09-19 三分类合并,约定):
// sync_global_config(全局配置并入系统数据节,恒同步)与 sync_waf_files
// (规则库并入安全防护开关)两列随开关删除——readSyncSwitches/UpdateSettings/
// 快照触发器 OF 列表均已不再引用。同步删除 cluster_applied_sections 的
// global_config 陈旧行清除;waf_files 记账行数据(哈希域=纯 ref 含版本
// 标签)搬入 global_config 专用列后一并删除——表严格 3 行与 syncSections
// 同构(方案A,2026-09-19 约定)。幂等:列存在才 DROP;搬运仅目标列空时
// 执行,重启不回灌;行删除恒幂等。
func migrateDropMergedSyncSwitchColumns() error {
	for _, col := range []string{"sync_global_config", "sync_waf_files"} {
		dropped, err := dropColumnIfExists("global_config", col)
		if err != nil {
			return err
		}
		if !dropped {
			continue
		}
		log.Printf("已删除 global_config.%s(三分类合并:开关随分类并入收敛)", col)
	}
	// 表由集群 schema 建表步骤创建,迁移可能先于其执行(全新库)——表不
	// 存在时跳过清理与搬运。
	var tableCount int
	if err := DB.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='cluster_applied_sections'").Scan(&tableCount); err != nil {
		return err
	}
	if tableCount > 0 {
		// 只读探测：仅当遗留记账行仍存在时才搬移/删除。此前搬运语句的谓词
		// 只看「目标列是否为空」——目标列为空的库（主端/单机）在**每次启动**
		// 都执行一条值不变的 UPDATE（SQLite 对等值 UPDATE 也写页，见同文件
		// normalizeCertJobsCAAvailableAfter 注释），收敛库每启动固定取写锁。
		var legacySections int
		if err := DB.QueryRow(`SELECT COUNT(*) FROM cluster_applied_sections WHERE section IN ('global_config','waf_files')`).Scan(&legacySections); err != nil {
			return fmt.Errorf("failed to probe legacy applied sections: %w", err)
		}
		if legacySections > 0 {
			startupMigrationWriteStatements.Add(1)
			if _, err := DB.Exec(`UPDATE global_config SET
				applied_waf_ref_hash=COALESCE((SELECT hash FROM cluster_applied_sections WHERE section='waf_files'),''),
				applied_waf_ref_version=COALESCE((SELECT applied_version FROM cluster_applied_sections WHERE section='waf_files'),0)
				WHERE id=1 AND COALESCE(applied_waf_ref_hash,'')=''`); err != nil {
				return fmt.Errorf("failed to move waf bookkeeping into global_config columns: %w", err)
			}
			// 删除前探测「目标列已非空、遗留行却携带不同记账」形态：搬移 UPDATE
			// 带 WHERE applied_waf_ref_hash='' 谓词，此形态会整体丢弃遗留哈希/
			// 版本且无任何痕迹。一次性记账丢弃不可恢复，必须留痕（否则事后
			// 无法解释该版本为何从未触发过从端补偿重拉）。
			if discarded, args, err := discardedLegacyAppliedBookkeeping(); err != nil {
				return err
			} else if discarded {
				detail, _ := i18n.Text("audit.migrateLegacyBookkeepingDiscarded", args...)
				log.Print(detail)
				recordSystemAudit("启动迁移", "系统配置", "audit.migrateLegacyBookkeepingDiscarded", args...)
			}
			startupMigrationWriteStatements.Add(1)
			if _, err := DB.Exec(`DELETE FROM cluster_applied_sections WHERE section IN ('global_config','waf_files')`); err != nil {
				return fmt.Errorf("failed to clear legacy applied sections: %w", err)
			}
		}
	}
	return nil
}

// discardedLegacyAppliedBookkeeping 在删除 cluster_applied_sections 中的
// waf_files/global_config 记账行之前，探测是否真有值被丢弃：搬移 UPDATE 只在
// 目标列（applied_waf_ref_hash）为空时生效，目标列已非空且遗留行携带不同记账
// 时，删除等于静默丢弃一次性迁移数据。返回 false 表示无丢弃。
// discardedLegacyAppliedBookkeeping 探测「目标列已非空、遗留行却携带不同记账」的
// 丢弃形态，返回是否丢弃与词条槽位（段键由调用点以字面量给出，守卫据此对账）。
func discardedLegacyAppliedBookkeeping() (bool, []any, error) {
	var targetHash string
	var targetVersion int
	if err := DB.QueryRow(`SELECT COALESCE(applied_waf_ref_hash,''), COALESCE(applied_waf_ref_version,0) FROM global_config WHERE id=1`).Scan(&targetHash, &targetVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("failed to probe target applied waf bookkeeping: %w", err)
	}
	if targetHash == "" {
		return false, nil, nil
	}
	var legacyHash string
	var legacyVersion int
	if err := DB.QueryRow(`SELECT COALESCE(hash,''), COALESCE(applied_version,0) FROM cluster_applied_sections WHERE section='waf_files'`).Scan(&legacyHash, &legacyVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil, nil
		}
		return false, nil, fmt.Errorf("failed to probe legacy applied waf bookkeeping: %w", err)
	}
	if legacyHash == "" && legacyVersion == 0 {
		return false, nil, nil
	}
	if legacyHash == targetHash && legacyVersion == targetVersion {
		// 空目标经上方 UPDATE 成功搬移，或新旧本就相同：旧行删除不丢失
		// 任何记账值，不得把它误记成异值丢弃。
		return false, nil, nil
	}
	return true, []any{legacyHash, legacyVersion, targetHash, targetVersion}, nil
}

// migrateSecurityPolicyCustomOnlyMode(2026-09-09 约定):WAF 模式四态化后
// off 收敛为「CRS 与自定义规则均不生效」。存量 mode=off 且挂启用中自定义规则
// 的策略自动迁移 custom_only,保持原有防护行为零突变。两种存储形状都识别:
// 早期内嵌对象(元素含 $.enabled)与 v2.1.0 起的规则 ID 数组(元素为整数,
// 需连 security_custom_rules 查 enabled)。一次性门(global_config 旗标列,
// 同 sync_switches_migrated 先例):迁移后用户主动保存的 off+自定义规则
// 属新语义合法状态,不得在下次重启被再次改写。json_each/json_extract 为
// modernc sqlite 内建 JSON1。
// SecurityPolicyCustomOnlyModeNormalizationSQL 是旧世界 off+启用自定义规则
// 归一为 custom_only 的唯一 SQL 事实源：启动一次性迁移与配置导入共用，
// 测试直接引用本常量（不得文本复刻）。json_type 双门保证顶层字符串/畸形
// JSON 不触发 json_each 报错。
const SecurityPolicyCustomOnlyModeNormalizationSQL = `UPDATE security_policies SET mode='custom_only'
WHERE mode='off' AND json_valid(COALESCE(custom_rules,'[]')) AND json_type(COALESCE(custom_rules,'[]')) IN ('array','object') AND EXISTS (
  SELECT 1 FROM json_each(COALESCE(custom_rules,'[]')) je
  WHERE json_extract(je.value,'$.enabled')=1
     OR (json_type(je.value)='integer' AND EXISTS (
          SELECT 1 FROM security_custom_rules r
          WHERE r.id=je.value AND COALESCE(r.enabled,1)=1)))`

func migrateSecurityPolicyCustomOnlyMode() error {
	// 直调兼容：marker 列的 canonical 登记点是 newColumns（见 migrateSyncSwitches 同款说明）。
	if err := ensureNewColumns(map[string]string{"global_config.waf_mode4_migrated": "BOOLEAN DEFAULT 0"}, nil); err != nil {
		return err
	}
	var done bool
	if err := DB.QueryRow("SELECT COALESCE(waf_mode4_migrated,0) FROM global_config WHERE id=1").Scan(&done); err != nil && err != sql.ErrNoRows {
		return err
	}
	if done {
		return nil
	}
	// 归一与一次性门同事务：门写失败不得留下「已改写但未置位」的半态
	// （旧实现两条语句各自提交，门失败后下次启动重跑虽幂等，但库内已改而
	// 无留痕）。审计在提交后按事务内实际变更计数写一行——零变更不写。
	var changed int64
	if err := withWriteTx("WAF mode custom_only normalization", func(tx *sql.Tx) error {
		res, err := tx.Exec(SecurityPolicyCustomOnlyModeNormalizationSQL)
		if err != nil {
			return fmt.Errorf("failed to migrate off-mode policies with custom rules: %w", err)
		}
		changed, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to read migrated WAF policy count: %w", err)
		}
		if _, err := tx.Exec("UPDATE global_config SET waf_mode4_migrated=1 WHERE id=1"); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return err
	}
	if changed == 0 {
		return nil
	}
	// 用户策略数据被改写须留痕（与 TCP 死字段/跨模式 TLS 残留等姊妹迁移同
	// 口径：聚合一行 + 实际变更计数）。
	detail, _ := i18n.Text("audit.migrateWafCustomOnlyNormalized", changed)
	log.Print(detail)
	recordSystemAudit("启动迁移", "安全策略", "audit.migrateWafCustomOnlyNormalized", changed)
	return nil
}

// normalizeCertJobsCAAvailableAfter 将 cert_jobs.ca_available_after 规范化为
// SQLite 规范 UTC 格式（详见 runMigrations 调用点注释）。返回执行结果供
// 调用方/测试断言受影响行数；探测门零命中时返回 (nil, nil)（连写语句都不
// 执行，等价 0 行改写）。WHERE 追加 ca_available_after != datetime(...)
// 排除已规范化的行：SQLite 对值未变的 UPDATE 也写页（页脏 + WAL 增长），
// 该守卫让迁移成为真正的一次性回填。
func normalizeCertJobsCAAvailableAfter() (sql.Result, error) {
	return execMigrationWriteIfNeeded(updateWhere("cert_jobs",
		"ca_available_after = datetime(ca_available_after)",
		`ca_available_after IS NOT NULL
		AND datetime(ca_available_after) IS NOT NULL
		AND ca_available_after != datetime(ca_available_after)`))
}

// legacyHTTPSHasCertPredicate 是 migrateLegacyHTTPSProtocol 的「有证」判定
// （SELECT 预判与 UPDATE 归一必须同谓词，否则审计详情与实际分支发散）。
const legacyHTTPSHasCertPredicate = `(
	(COALESCE(tls_cert,'') != '' AND COALESCE(tls_key,'') != '')
	OR (tls_source = 'acme_dns' AND EXISTS (
		SELECT 1 FROM cert_jobs
		WHERE cert_jobs.rule_id = lb_rules.caddy_id
		  AND COALESCE(cert_jobs.cert_pem,'') != ''
		  AND COALESCE(cert_jobs.key_pem,'') != ''
		  AND cert_jobs.status != 'disabled'
	))
)`

// migrateLegacyHTTPSProtocol 一次性迁移：a1ecbe3a 期写入路径曾接受 protocol='https'
// （语义即 http+TLS），b6e2b624 起写侧白名单收敛为 http/tcp，存量 https 行编辑/复制
// 全部 400、启用后按「非 http 即 TCP」渲染（域名匹配静默丢失）。归一规则
//   - 有证行 → protocol='http' + enable_tls=1，保持原意图（含 enable_tls 已为 0 的
//     行——https 协议本身隐含 TLS）；
//   - 无证行 → protocol='http' + enable_tls=0 且清 tls_http_redirect：渲染为普通
//     HTTP，保持可编辑，避免 TLS 端口明文与指向非 TLS 端口的幻影跳转（形态的
//     迁移再制造）。
//
// 「有证」判定：内联 tls_cert/tls_key 均非空，或 tls_source='acme_dns'
// 且 cert_jobs 中存有该规则已签发的证书（cert_pem/key_pem 非空、任务未禁用）——
// 签发门控（caqueue）不筛 protocol，历史 https 行可能经 ACME 签出证书，仅查内联
// 列会把此类行当无证处理，导致已签发证书静默不再加载且永不续期。
//
// 幂等，重跑零命中。受影响规则记入操作日志（迁移跑在审计库初始化之前，
// 先缓冲、InitializeAuditDB 就绪后落库）。
//
// 不 bump cluster_version（与 TCP 三族「同事务 bump」口径不同）的依据：本迁移
// 在**每节点本地启动**时执行（升级部署后各节点首次启动即收敛），同版本前提下
// 各节点终态一致，不存在需经版本门拉取的跨节点差异；bump 只会让所有从端白拉
// 一轮未变化快照。混版本滚动升级期间由快照内容哈希兜底（rule 节一致即不推送）。
func migrateLegacyHTTPSProtocol() error {
	// 先探测（只读、零行物化）：无 protocol='https' 行时直接返回——此前每次
	// 启动都物化全部命中行（含 caddy_id/name/证书判定），已迁移库白付扫描。
	var stale int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM lb_rules WHERE protocol='https'`).Scan(&stale); err != nil {
		return fmt.Errorf("failed to inspect legacy https lb_rules: %w", err)
	}
	if stale == 0 {
		return nil
	}
	rows, err := DB.Query(`SELECT caddy_id, name,
		CASE WHEN ` + legacyHTTPSHasCertPredicate + ` THEN 1 ELSE 0 END
		FROM lb_rules WHERE protocol='https'`)
	if err != nil {
		return fmt.Errorf("failed to query legacy https lb_rules: %w", err)
	}
	type legacyHTTPSRule struct {
		caddyID string
		name    string
		hasCert bool
	}
	var legacy []legacyHTTPSRule
	for rows.Next() {
		var rule legacyHTTPSRule
		if err := rows.Scan(&rule.caddyID, &rule.name, &rule.hasCert); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan legacy https lb_rules: %w", err)
		}
		legacy = append(legacy, rule)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("failed to iterate legacy https lb_rules: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("failed to close legacy https lb_rules rows: %w", err)
	}
	if len(legacy) == 0 {
		return nil
	}
	if err := withWriteTx("legacy https lb_rules migration", func(tx *sql.Tx) error {
		if _, err := tx.Exec(`UPDATE lb_rules SET protocol='http', enable_tls=1
			WHERE protocol='https' AND ` + legacyHTTPSHasCertPredicate); err != nil {
			return fmt.Errorf("failed to normalize cert-bearing legacy https lb_rules: %w", err)
		}
		if _, err := tx.Exec(`UPDATE lb_rules SET protocol='http', enable_tls=0, tls_http_redirect=0
			WHERE protocol='https'`); err != nil {
			return fmt.Errorf("failed to normalize certless legacy https lb_rules: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	// 系统审计走内存缓冲而非 SQL 事务：只在数据库提交成功后入缓冲；
	// 任一 UPDATE 失败会整体回滚且不留半迁移审计。
	// 一行聚合 + 计数（caddy_id 清单上限见 formatMigrationRuleIDs）：逐规则
	// 一条在存量 N 条时写 N 条，受系统审计缓冲上限截断且噪音大。
	ids := make([]string, 0, len(legacy))
	certCount := 0
	for _, rule := range legacy {
		if rule.hasCert {
			certCount++
		}
		ids = append(ids, rule.caddyID)
	}
	detail, _ := i18n.Text("audit.migrateHttpsRulesMigrated", len(legacy), certCount, len(legacy)-certCount, formatMigrationRuleIDs(ids))
	log.Print(detail)
	recordSystemAudit("启动迁移", "系统配置", "audit.migrateHttpsRulesMigrated", len(legacy), certCount, len(legacy)-certCount, formatMigrationRuleIDs(ids))
	return nil
}

// formatMigrationRuleIDs 把一次性迁移命中的 caddy_id 收敛为审计详情片段：
// 最多 20 条（与 queryDuplicateLbRulesCaddyIDs 的上限同源），超出点名总条数，
// 避免单条审计详情失控。调用方必须已按稳定顺序收集。
func formatMigrationRuleIDs(ids []string) string {
	const maxListed = 20
	if len(ids) == 0 {
		return "（无）"
	}
	if len(ids) <= maxListed {
		return strings.Join(ids, ", ")
	}
	return fmt.Sprintf("%s 等 %d 条", strings.Join(ids[:maxListed], ", "), len(ids))
}

// tcpStaleDNSServerPredicate 是「TCP 行携带 HTTP 侧 DNS 服务发现配置」的统一
// 谓词：探测（SELECT）与复位（UPDATE）共用，避免两份手写字面量漂移。
// enable_dns_server 可空：用 COALESCE(col,-1)<>0 让 NULL 视为「携带了该项」
// ——裸 =1/IN 在三值逻辑下对 NULL 恒为 NULL，NULL 形态会永久逃过清理（零值
// 孪生行已归一，两者终态不一致）。
const tcpStaleDNSServerPredicate = `protocol='tcp' AND (COALESCE(enable_dns_server,-1)<>0 OR TRIM(COALESCE(dns_server,''))<>'')`

// migrateTCPRuleStaleDNSServer 一次性迁移：存量
// protocol='tcp' 行可携带 enable_dns_server=1 / dns_server 非空——两字段是
// HTTP 侧 DNS 服务发现语义，TCP 渲染路径（caddy.go L4 分支）永不消费且无
// 告警，落库即死配置并随快照/导出/复制放大（保存侧已补 400 拒绝，本迁移清理
// 存量）。归一为 enable_dns_server=0 + dns_server=”（与 UpdateRule 切换到
// TCP 的零值化分支同语义）；HTTP 行同名字段是合法配置不受影响。幂等，重跑
// 零命中。
func migrateTCPRuleStaleDNSServer() error {
	rows, err := DB.Query(`SELECT caddy_id, name FROM lb_rules
		WHERE ` + tcpStaleDNSServerPredicate)
	if err != nil {
		return fmt.Errorf("failed to query tcp rules with stale dns server: %w", err)
	}
	type staleDNSRule struct {
		caddyID string
		name    string
	}
	var stale []staleDNSRule
	for rows.Next() {
		var rule staleDNSRule
		if err := rows.Scan(&rule.caddyID, &rule.name); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan tcp rules with stale dns server: %w", err)
		}
		stale = append(stale, rule)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("failed to iterate tcp rules with stale dns server: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("failed to close tcp rules with stale dns server: %w", err)
	}
	if len(stale) == 0 {
		return nil
	}
	// 清理与 cluster_version bump 同事务——与姊妹
	// 迁移 migrateTCPRuleSecurityPolicyBindings 同口径。此前清字段但不 bump，
	// 从端快照版本门永不失效（主从 canonical 分叉）。
	if err := withWriteTx("tcp stale dns server cleanup", func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE lb_rules SET enable_dns_server=0, dns_server=''
			WHERE ` + tcpStaleDNSServerPredicate)
		if err != nil {
			return fmt.Errorf("failed to normalize tcp rules with stale dns server: %w", err)
		}
		cleared, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to read normalized tcp rule count: %w", err)
		}
		if cleared > 0 {
			if _, err := tx.Exec(`UPDATE global_config SET cluster_version=COALESCE(cluster_version,0)+1 WHERE id=1`); err != nil {
				return fmt.Errorf("failed to bump cluster_version after tcp stale dns cleanup: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	// 一行聚合 + 计数（与 legacy https 迁移同口径）。
	ids := make([]string, 0, len(stale))
	for _, rule := range stale {
		ids = append(ids, rule.caddyID)
	}
	detail, _ := i18n.Text("audit.migrateTcpStaleDnsCleared", len(stale), formatMigrationRuleIDs(ids))
	log.Print(detail)
	recordSystemAudit("启动迁移", "系统配置", "audit.migrateTcpStaleDnsCleared", len(stale), formatMigrationRuleIDs(ids))
	return nil
}

type canonicalDomainMigrationRow struct {
	table  string
	key    any
	value  string
	column string
}

// sanitizeLegacyCustomRulePatterns 一次性迁移：清理校验落地之前写入的存量自定义
// 规则。尾部反斜杠或空条件的规则在发射时会被跳过（见 services.emitCustomRules 的发射
// 侧防御），这里改为「保留数据、禁用即可」，避免它们在配置重生成时产出畸形 SecRule。
//
//  1. security_custom_rules 表：conditions JSON 为空或任一 pattern 以 `\` 结尾 → enabled=0。
//  2. security_policies.custom_rules 内嵌 JSON：条目 conditions 含尾部反斜杠 pattern 或
//     为占位形状（无条件且无 target/operator）→ 将条目 enabled 置 false（内嵌形状的
//     CustomRule 带 enabled 字段，无需整条删除）。
//
// 幂等：已禁用的行/条目保持禁用，重复执行无副作用；不可解析的 JSON 保持原样不动，
// 绝不 brick 一条策略或一条规则。
//
// 一次性门（指纹 marker）：判据在 JSON 内容里，无法用索引探测——此前每次启动
// 都整表读 security_custom_rules + security_policies 并逐条解析。marker 存
// global_config 列（newColumns 登记），值为迁移定义指纹：条目判定规则变化时
// 改指纹即自动重跑，不会因「已迁移」布尔旗标永久跳过新规则。
var startupLegacySanitizeMigrations atomic.Int64 // 真正执行整表扫描的次数（测试观测）

// startupMigrationWriteTx 启动迁移开启写事务的次数（测试观测二次启动零写事务）。
var startupMigrationWriteTx atomic.Int64

// startupMigrationWriteStatements 探测门后真实执行的写语句数（测试观测
// 二次启动收敛库零写语句）。
//
// 计数口径边界（「二次启动零写」口号的适用范围）：
//   - 覆盖：经 execMigrationWriteIfNeeded（探测门）登记的全部 DML——默认值
//     回填、时间戳归一、孤儿行清理、权重/NTLM 归一、空名单归一、同步开关、
//     CA 时间戳、内置拦截页种子、威胁源种子/display_name 跟进；以及
//     withWriteTx（写事务计数）打开的全部迁移事务（整表重建/去重回填等）；
//     以及 ensureNewColumns 第二趟的同表依赖回填（withWriteTx 单事务内，补列当刻一次）。
//   - 不覆盖（有意）：createTables 的 DDL 整包（CREATE TABLE/INDEX IF NOT
//     EXISTS + 两处无条件种子 DML：1 号默认拦截页 INSERT OR IGNORE 与
//     security_ip2region_version (1,'unknown',1) 版本行 INSERT OR IGNORE）
//     与 runMigrations 内散落的 DROP ... IF EXISTS /
//     CREATE INDEX IF NOT EXISTS——schema 收敛 DDL 无法用索引探测判定是否存在
//     （SQLite 无 IF 条件 DDL），每启动仍各取一次主库写锁（WAL 下不写帧、不
//     阻塞读）。种子两条随 createTables 走（createTables-only 消费方——
//     测试/快照句柄建库后不经 runMigrations——依赖行在位），该族属既定口径，
//     不在零写口号的覆盖范围内。
var startupMigrationWriteStatements atomic.Int64

// migrationExecer 是迁移语句执行面：*sql.DB 与 *sql.Tx 同时满足——同一段
// 迁移逻辑（探测/读改写）既能跑在自动提交的 DB 上，也能整体包进 withWriteTx
// 的单一事务里。
type migrationExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// withWriteTx 是启动迁移的统一写事务骨架（与 withTableRebuild 同族，但不碰
// PRAGMA foreign_keys——整表重建才需要关 FK）。fn 返回错误或提交失败时整体
// 回滚，崩溃不会留下半迁移；启动写事务计数在此统一递增，新增迁移不会漏记
// （测试口径：收敛库二次启动零写事务）。label 只用于错误上下文。
func withWriteTx(label string, fn func(tx *sql.Tx) error) error {
	startupMigrationWriteTx.Add(1)
	tx, err := DB.Begin()
	if err != nil {
		return fmt.Errorf("failed to begin %s: %w", label, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit %s: %w", label, err)
	}
	committed = true
	return nil
}

// migrationWrite 成对登记一条启动迁移写语句与其只读探测谓词。
// 探测谓词必须是写语句 WHERE 段的逐字同源副本——updateWhere/deleteWhere 用
// 同一谓词拼出两条 SQL，天然零漂移；此前探测 SQL 由字符串启发式从写语句反解
// （`strings.Index(rest, " WHERE ")` 取第一处并整段拼到 SELECT 尾巴），SET 子句
// 含字面 " WHERE "、语句带尾随 ORDER BY/LIMIT 或 WHERE 含占位符时会产出错误/
// 无效探测 SQL。
type migrationWrite struct {
	table string // 写语句作用的表（探测 SQL 的 FROM 目标）
	where string // 写语句的 WHERE 谓词段（与 write 中的谓词逐字一致）
	write string // 待执行的写语句
}

// updateWhere 登记「UPDATE <table> SET <set> WHERE <where>」及其同谓词探测。
func updateWhere(table, set, where string) migrationWrite {
	return migrationWrite{table: table, where: where, write: "UPDATE " + table + " SET " + set + " WHERE " + where}
}

// deleteWhere 登记「DELETE FROM <table> WHERE <where>」及其同谓词探测。
func deleteWhere(table, where string) migrationWrite {
	return migrationWrite{table: table, where: where, write: "DELETE FROM " + table + " WHERE " + where}
}

// execMigrationWriteIfNeeded 先只读探测（不取写锁）再决定是否执行写语句。
// _txlock=immediate 下每条 DB.Exec 的 UPDATE/DELETE 都是立即取写锁的事务，
// 收敛库上数十条零命中写语句是每启动的固定写锁成本；有命中行才执行写。
// 返回 (nil, nil) 表示探测零命中、语句被跳过。
func execMigrationWriteIfNeeded(w migrationWrite) (sql.Result, error) {
	// 登记漂移防线：探测谓词必须真的作为写语句的 WHERE 段出现，否则探测与写
	// 在问不同的问题（漏迁移或空转写）。启动期响亮失败，不静默跳过。
	if !strings.Contains(w.write, "WHERE "+w.where) {
		return nil, fmt.Errorf("migration write %q 的探测谓词 %q 与写语句 WHERE 段不一致", w.write, w.where)
	}
	var hit int
	err := DB.QueryRow("SELECT 1 FROM " + w.table + " WHERE " + w.where + " LIMIT 1").Scan(&hit)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("probe before write %q: %w", w.write, err)
	}
	startupMigrationWriteStatements.Add(1)
	return DB.Exec(w.write)
}

func sanitizeLegacyCustomRulePatterns() error {
	return sanitizeLegacyCustomRulePatternsAt(legacyCustomRuleSanitizeFingerprint)
}

const legacyCustomRuleSanitizeFingerprint = "sanitize-v1"

func sanitizeLegacyCustomRulePatternsAt(fingerprint string) error {
	if legacyCustomRuleSanitizeApplied(fingerprint) {
		return nil
	}
	startupLegacySanitizeMigrations.Add(1)
	hasTrailingBackslash := func(conditions []models.CustomRuleCondition, legacyPattern string) bool {
		for _, cond := range conditions {
			if strings.HasSuffix(cond.Pattern, `\`) {
				return true
			}
		}
		return strings.HasSuffix(legacyPattern, `\`)
	}

	disabled := 0

	// 1. 独立自定义规则表
	rows, err := DB.Query("SELECT id, COALESCE(conditions,'') FROM security_custom_rules")
	if err != nil {
		return fmt.Errorf("failed to query security_custom_rules: %w", err)
	}
	type customRuleRow struct {
		id         int
		conditions string
	}
	var ruleRows []customRuleRow
	for rows.Next() {
		var row customRuleRow
		if err := rows.Scan(&row.id, &row.conditions); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan security_custom_rules: %w", err)
		}
		ruleRows = append(ruleRows, row)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("failed to iterate security_custom_rules: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("failed to close security_custom_rules rows: %w", err)
	}
	for _, row := range ruleRows {
		var conditions []models.CustomRuleCondition
		// 不可解析的 conditions 一并禁用：发射阶段同样无法判定其合法性。
		if err := json.Unmarshal([]byte(row.conditions), &conditions); err != nil || len(conditions) == 0 || hasTrailingBackslash(conditions, "") {
			res, err := DB.Exec("UPDATE security_custom_rules SET enabled=0 WHERE id=? AND enabled=1", row.id)
			if err != nil {
				return fmt.Errorf("failed to disable security_custom_rule %d: %w", row.id, err)
			}
			if affected, _ := res.RowsAffected(); affected > 0 {
				disabled++
			}
		}
	}

	// 2. 策略内嵌自定义规则
	policyRows, err := DB.Query("SELECT id, COALESCE(custom_rules,'') FROM security_policies")
	if err != nil {
		return fmt.Errorf("failed to query security_policies: %w", err)
	}
	type policyRow struct {
		id          int
		customRules string
	}
	var policies []policyRow
	for policyRows.Next() {
		var row policyRow
		if err := policyRows.Scan(&row.id, &row.customRules); err != nil {
			policyRows.Close()
			return fmt.Errorf("failed to scan security_policies: %w", err)
		}
		policies = append(policies, row)
	}
	if err := policyRows.Err(); err != nil {
		policyRows.Close()
		return fmt.Errorf("failed to iterate security_policies: %w", err)
	}
	if err := policyRows.Close(); err != nil {
		return fmt.Errorf("failed to close security_policies rows: %w", err)
	}
	for _, policy := range policies {
		var embedded []models.CustomRule
		// 规则 ID 数组或不可解析的 JSON 保持原样（ID 数组对应的独立规则已在上一步处理）。
		if err := json.Unmarshal([]byte(policy.customRules), &embedded); err != nil {
			continue
		}
		changed := false
		for i := range embedded {
			rule := &embedded[i]
			isPlaceholder := len(rule.Conditions) == 0 && rule.Target == "" && rule.Operator == ""
			if !isPlaceholder && !hasTrailingBackslash(rule.Conditions, rule.Pattern) {
				continue
			}
			if rule.Enabled {
				rule.Enabled = false
				changed = true
				disabled++
			}
		}
		if !changed {
			continue
		}
		encoded, err := json.Marshal(embedded)
		if err != nil {
			continue
		}
		if _, err := DB.Exec("UPDATE security_policies SET custom_rules=? WHERE id=?", string(encoded), policy.id); err != nil {
			return fmt.Errorf("failed to update security_policy %d custom_rules: %w", policy.id, err)
		}
	}

	if disabled > 0 {
		// 禁用用户规则属于用户可见数据改写，须留痕
		//（此前只有进程 stdout）。
		detail, _ := i18n.Text("audit.migrateCustomRulePatternsDisabled", disabled)
		log.Print(detail)
		recordSystemAudit("启动迁移", "自定义规则", "audit.migrateCustomRulePatternsDisabled", disabled)
	}
	// 收敛完成才置 marker：执行中报错返回时不置位，下次启动重试（与 audit
	// 侧归一 marker 同口径）。
	if _, err := DB.Exec(`UPDATE global_config SET legacy_custom_rule_sanitize_fp=? WHERE id=1`, fingerprint); err != nil {
		// marker 写失败不阻断启动：下次启动重跑（幂等，零副作用）。
		log.Printf("启动迁移：自定义规则清理 marker 写入失败（下次启动将重跑）: %v", err)
	}
	return nil
}

// legacyCustomRuleSanitizeApplied 报告 marker 是否已按当前指纹置位。
// 读失败（列缺失/无 global_config 行）按未迁移处理——迁移自身会重试。
func legacyCustomRuleSanitizeApplied(fingerprint string) bool {
	var stored string
	err := DB.QueryRow(`SELECT COALESCE(legacy_custom_rule_sanitize_fp,'') FROM global_config WHERE id=1`).Scan(&stored)
	return err == nil && stored == fingerprint
}

// canonicalDomainMigrationSources 归一扫描的数据源，判定门与迁移本体共用同一份
// 定义，防止两处口径漂移。
var canonicalDomainMigrationSources = []struct {
	table  string
	column string
	query  string
}{
	{table: "lb_rules", column: "domain", query: "SELECT caddy_id, domain FROM lb_rules WHERE domain IS NOT NULL AND trim(domain) != ''"},
	{table: "cert_jobs", column: "domain", query: "SELECT id, domain FROM cert_jobs WHERE trim(domain) != ''"},
	{table: "upstreams", column: "host", query: "SELECT id, host FROM upstreams WHERE trim(host) != ''"},
}

// certJobsDedupeSQL 是 cert_jobs (rule_id,domain) 去重的单趟窗口函数语句
// （与 nodesDedupeSQL 同形态）：保留「有证书材料优先，同列 id 大者」。
// 此前用逐行相关子查询（每行对全表做一次匹配子扫，O(n²)）——DROP 唯一
// 索引后执行，证书任务量上行时成本线性放大。
// 判据与原相关子查询逐行等价：ORDER BY 材料有無 DESC, id DESC 的 rn=1 行
// 即原 ORDER BY ... LIMIT 1 的选中行。
const certJobsDedupeSQL = `DELETE FROM cert_jobs WHERE id IN (
	SELECT id FROM (
		SELECT id, ROW_NUMBER() OVER (
			PARTITION BY rule_id, domain
			ORDER BY (CASE WHEN COALESCE(cert_pem,'')='' OR COALESCE(key_pem,'')='' THEN 0 ELSE 1 END) DESC, id DESC
		) AS rn
		FROM cert_jobs
	) WHERE rn > 1
)`

// canonicalDomainMigrationNeeded 以与迁移本体相同的口径判定是否有事可做：任一存量
// 值与规范形不同，或 cert_jobs 仍存在 (rule_id, domain) 重复组。无事可做时调用方
// 整段跳过——否则每次启动都白跑一次 DROP/CREATE 唯一索引（立即写事务）加三次全表
// 扫描。迁移在服务器接受流量前单线程执行，判定与迁移间无并发写入。
func canonicalDomainMigrationNeeded() (bool, error) {
	for _, source := range canonicalDomainMigrationSources {
		rows, err := DB.Query(source.query)
		if err != nil {
			return false, fmt.Errorf("query %s.%s: %w", source.table, source.column, err)
		}
		needed := false
		for rows.Next() {
			var key any
			var value string
			if err := rows.Scan(&key, &value); err != nil {
				rows.Close()
				return false, fmt.Errorf("scan %s.%s: %w", source.table, source.column, err)
			}
			if source.table == "upstreams" && net.ParseIP(strings.TrimSpace(value)) != nil {
				continue
			}
			canonical, err := CanonicalDomains(value)
			if err != nil || canonical == value {
				continue
			}
			needed = true
			break
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return false, fmt.Errorf("iterate %s.%s: %w", source.table, source.column, err)
		}
		if err := rows.Close(); err != nil {
			return false, fmt.Errorf("close %s.%s rows: %w", source.table, source.column, err)
		}
		if needed {
			return true, nil
		}
	}
	var hasDupes bool
	if err := DB.QueryRow("SELECT EXISTS(SELECT 1 FROM cert_jobs GROUP BY rule_id, domain HAVING COUNT(*) > 1)").Scan(&hasDupes); err != nil {
		return false, fmt.Errorf("check cert_jobs duplicate groups: %w", err)
	}
	return hasDupes, nil
}

// migrateCanonicalDomains 把存量域名归一为规范形（大小写/IDN/尾点）并去重
// cert_jobs 同规则同域重复行。
//
// 不 bump cluster_version（与 TCP 三族同事务 bump 的口径差异）：本迁移在每节点
// 本地启动时执行，同版本升级前提下令牌终态一致，从端无需经版本门重拉；混版本
// 窗口中从端按自身启动迁移收敛，快照节哈希兜底。若未来出现「仅主端可达」的
// 归一形态，必须改为同事务 bump。
func migrateCanonicalDomains() error {
	needed, err := canonicalDomainMigrationNeeded()
	if err != nil {
		return err
	}
	if !needed {
		return nil
	}
	var renamedDomains int
	var dedupedJobs int64
	if err := withWriteTx("canonical domain normalization", func(tx *sql.Tx) error {
		if _, err := tx.Exec("DROP INDEX IF EXISTS idx_cert_jobs_rule_domain_unique"); err != nil {
			return fmt.Errorf("drop cert_jobs domain index: %w", err)
		}

		rowsToNormalize := make([]canonicalDomainMigrationRow, 0)
		for _, source := range canonicalDomainMigrationSources {
			rows, err := tx.Query(source.query)
			if err != nil {
				return fmt.Errorf("query %s.%s: %w", source.table, source.column, err)
			}
			for rows.Next() {
				var key any
				var value string
				if err := rows.Scan(&key, &value); err != nil {
					rows.Close()
					return fmt.Errorf("scan %s.%s: %w", source.table, source.column, err)
				}
				rowsToNormalize = append(rowsToNormalize, canonicalDomainMigrationRow{table: source.table, key: key, value: value, column: source.column})
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return fmt.Errorf("iterate %s.%s: %w", source.table, source.column, err)
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("close %s.%s rows: %w", source.table, source.column, err)
			}
		}

		renamedDomains = 0
		for _, row := range rowsToNormalize {
			if row.table == "upstreams" && net.ParseIP(strings.TrimSpace(row.value)) != nil {
				continue
			}
			canonical, err := CanonicalDomains(row.value)
			if err != nil {
				log.Printf("Skipping invalid domain during migration: table=%s column=%s row=%v value=%q: %v", row.table, row.column, row.key, row.value, err)
				continue
			}
			if canonical == row.value {
				continue
			}
			keyColumn := "id"
			if row.table == "lb_rules" {
				keyColumn = "caddy_id"
			}
			if _, err := tx.Exec("UPDATE "+row.table+" SET "+row.column+"=? WHERE "+keyColumn+"=?", canonical, row.key); err != nil {
				return fmt.Errorf("update %s.%s row %v: %w", row.table, row.column, row.key, err)
			}
			renamedDomains++
		}
		// 去重保留判据改为「优先有证书材料的行，同列再比 id」——原 MAX(id)
		// 在规范域碰撞时（legacy 大小写/IDN 变体行）可能删掉带已签发证书的旧行、
		// 保留其后创建的无证书行，规则丢失现网证书需重签。一次性迁移窗口内生效。
		// 单趟窗口函数（certJobsDedupeSQL），替代逐行相关子查询的 O(n²) 形态。
		dedupeResult, err := tx.Exec(certJobsDedupeSQL)
		if err != nil {
			return fmt.Errorf("deduplicate cert_jobs: %w", err)
		}
		dedupedJobs, _ = dedupeResult.RowsAffected()
		if _, err := tx.Exec("CREATE UNIQUE INDEX idx_cert_jobs_rule_domain_unique ON cert_jobs(rule_id, domain)"); err != nil {
			return fmt.Errorf("create cert_jobs domain index: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	// 域名归一/证书任务去重都是用户可见数据改写，
	// 提交成功后聚合留痕。
	if renamedDomains > 0 {
		detail, _ := i18n.Text("audit.migrateDomainCanonicalized", renamedDomains)
		log.Print(detail)
		recordSystemAudit("启动迁移", "证书配置", "audit.migrateDomainCanonicalized", renamedDomains)
	}
	if dedupedJobs > 0 {
		detail, _ := i18n.Text("audit.migrateCertJobsDeduped", dedupedJobs)
		log.Print(detail)
		recordSystemAudit("启动迁移", "证书任务", "audit.migrateCertJobsDeduped", dedupedJobs)
	}
	return nil
}

// migrateThreatTrafficSampleUnified 把大屏采样列收敛到 -1/0 两值契约
// （全量档已退役；自适应从 1/1 起步，低流量等价全量）。
// 一次性迁移：1、固定 2..64 与畸形越界值统一归自适应；{-1,0} 原样保留。
// marker 置 1 后不再触碰运行期写值（写侧门 -1/0 已单点约束）。
func migrateThreatTrafficSampleUnified() error {
	var done int
	if err := DB.QueryRow(`SELECT COALESCE(threat_traffic_sample_unified_migrated,0) FROM global_config WHERE id=1`).Scan(&done); err != nil && err != sql.ErrNoRows {
		return err
	}
	if done != 0 {
		// marker 已置位的旧库仍可能残留全量 1（旧契约允许）；全量已退役，
		// 每次启动做一次幂等收敛（仅命中 1，未命中零写入）。
		var legacyFull int
		if err := DB.QueryRow(`SELECT COUNT(*) FROM global_config WHERE id=1 AND threat_traffic_sample_n=1`).Scan(&legacyFull); err != nil {
			return err
		}
		if legacyFull > 0 {
			if _, err := DB.Exec(`UPDATE global_config SET threat_traffic_sample_n=? WHERE id=1 AND threat_traffic_sample_n=1`, DefaultThreatTrafficSampleN); err != nil {
				return err
			}
			detail, _ := i18n.Text("audit.migrateThreatTrafficSampleFullRetired", DefaultThreatTrafficSampleN)
			log.Print(detail)
			recordSystemAudit("启动迁移", "系统配置", "audit.migrateThreatTrafficSampleFullRetired", DefaultThreatTrafficSampleN)
		}
		return nil
	}
	// 列 NOT NULL，但历史库存在带外直写 NULL 的可能：NULL 一并归一 -1；
	// 1/2..64/畸形越界值全部归自适应。
	var invalidRows int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM global_config
		WHERE id=1 AND (threat_traffic_sample_n IS NULL OR threat_traffic_sample_n NOT IN (-1,0))`).Scan(&invalidRows); err != nil {
		return err
	}
	if _, err := DB.Exec(`UPDATE global_config
		SET threat_traffic_sample_n = CASE
		        WHEN threat_traffic_sample_n IS NULL OR threat_traffic_sample_n NOT IN (-1,0) THEN ?
		        ELSE threat_traffic_sample_n
		    END,
		    threat_traffic_sample_unified_migrated = 1
		WHERE id = 1`, DefaultThreatTrafficSampleN); err != nil {
		return err
	}
	if invalidRows > 0 {
		// 配置值被改写须留痕（与 retention 回填同口径）。
		detail, _ := i18n.Text("audit.migrateThreatTrafficSampleNormalized", DefaultThreatTrafficSampleN, invalidRows)
		log.Print(detail)
		recordSystemAudit("启动迁移", "系统配置", "audit.migrateThreatTrafficSampleNormalized", DefaultThreatTrafficSampleN, invalidRows)
	}
	return nil
}

// previousAutoBackupDefaultSections 是引入节点拓扑分类之前的三分类默认范围：
// 存量行等于这份值即「用户从未自定义过范围」，迁移整体升级为当前默认
// （DefaultAutoBackupSections）。仅用于识别旧默认，不是可配置默认值。
var previousAutoBackupDefaultSections = []string{"users", "rules", "security"}

// migrateAutoBackupNodeTopologySection 一次性把旧默认备份范围（三分类
// users/rules/security）升级为当前默认（DefaultAutoBackupSections，含节点
// 拓扑），version marker 置 1 后不再触碰用户后续显式保存的形态。默认范围只
// 从单源常量取（迁移此前另抄四分类字面量，改常量后两套口径并存）。
// 畸形存量值与空数组不猜测修复：两者都是设置读侧的显式错误形态（空数组会让
// 调度/设置页 fail-visible），迁移只推进 marker，不把损坏值伪装成「全量」。
func migrateAutoBackupNodeTopologySection() error {
	var version int
	var raw sql.NullString
	if err := DB.QueryRow(`SELECT COALESCE(auto_backup_sections_version,0), auto_backup_sections FROM global_config WHERE id=1`).Scan(&version, &raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	}
	if version >= 1 {
		return nil
	}
	markerOnly := func() error {
		_, err := DB.Exec(`UPDATE global_config SET auto_backup_sections_version=1 WHERE id=1`)
		return err
	}
	sections := []string{}
	hasStoredScope := raw.Valid && strings.TrimSpace(raw.String) != ""
	if hasStoredScope {
		if err := json.Unmarshal([]byte(raw.String), &sections); err != nil {
			// 畸形存量值不在迁移中猜测修复；交由设置读侧 fail-visible。
			return markerOnly()
		}
		if len(sections) == 0 {
			// 空数组=读侧显式报错的损坏形态（未设置是 NULL/空串）。迁移若
			// 在此写入默认范围，管理员会以为备份范围正常而实际配置已损坏。
			return markerOnly()
		}
	}
	defaultSections, err := defaultAutoBackupSectionList()
	if err != nil {
		return err
	}
	scopeUpgraded := false
	switch {
	case !hasStoredScope:
		// 未设置（NULL/空串）= 读侧「全部」语义：落当前默认范围，让存储值
		// 与 fresh DDL 默认同形。
		sections = defaultSections
	case slices.Equal(sections, previousAutoBackupDefaultSections):
		// 旧默认全选（三分类）整体升级为当前默认；用户此后取消勾选会保存
		// 自定义键并把 version 置 1，不会在下次启动被重新加回。
		sections = defaultSections
		scopeUpgraded = true
	}
	encoded, err := json.Marshal(sections)
	if err != nil {
		return err
	}
	if _, err = DB.Exec(`UPDATE global_config SET auto_backup_sections=?, auto_backup_sections_version=1 WHERE id=1`, string(encoded)); err != nil {
		return err
	}
	if scopeUpgraded {
		detail, _ := i18n.Text("audit.migrateAutoBackupScopeUpgraded")
		log.Print(detail)
		recordSystemAudit("启动迁移", "系统配置", "audit.migrateAutoBackupScopeUpgraded")
	}
	return nil
}

func normalizeUpstreamWeightsMigration() error {
	res, err := execMigrationWriteIfNeeded(updateWhere("upstreams", "weight=1", `weight IS NULL OR weight < 1`))
	if err != nil {
		return err
	}
	if res != nil {
		if n, _ := res.RowsAffected(); n > 0 {
			// 上游权重被改写须留痕。
			detail, _ := i18n.Text("audit.migrateUpstreamWeightNormalized", n)
			log.Print(detail)
			recordSystemAudit("启动迁移", "负载规则", "audit.migrateUpstreamWeightNormalized", n)
		}
	}
	return nil
}

// normalizeNtlmTakeoverConsistencyMigration：ntlm_compatible
// 是展示/声明列——渲染对其零感知，真实 NTLM 行为由四列接管形态决定
// （tcp_try_duration=-1/upstream_force_http1=1/proxy_flush_interval=-1/
// upstream_keepalive_timeout=300，UI 修改器落下的唯一合法形态）。写侧/导入/
// 启用三族门收紧前，API 直构/旧备份/集群快照可落「ntlm=1 但四列不齐」的
// 不一致行——面板宣称 NTLM、运行行为非 NTLM。启动期归一 ntlm_compatible=0：
// 纯展示修正（该列渲染零消费），四列运行值原样保留、渲染行为零漂移；用户
// 经向导重新开启开关即恢复完整接管形态。幂等：一致行与 ntlm=0 行零命中。
// 集群同步侧不需单独处理——主端归一后经快照收敛从端。
func normalizeNtlmTakeoverConsistencyMigration() error {
	res, err := execMigrationWriteIfNeeded(updateWhere("lb_rules", "ntlm_compatible=0", `ntlm_compatible=1 AND (
		COALESCE(tcp_try_duration,0)<>-1 OR COALESCE(upstream_force_http1,0)<>1
		OR COALESCE(proxy_flush_interval,0)<>-1 OR COALESCE(upstream_keepalive_timeout,0)<>300)`))
	if err != nil {
		return err
	}
	if res != nil {
		if n, _ := res.RowsAffected(); n > 0 {
			// 与孤儿 path_rules/上游权重归一同口径：归一用户数据须留痕。
			detail, _ := i18n.Text("audit.migrateNtlmTakeoverNormalized", n)
			log.Print(detail)
			recordSystemAudit("启动迁移", "负载规则", "audit.migrateNtlmTakeoverNormalized", n)
		}
	}
	return nil
}

// normalizeForwardAuthConsistencyMigration：认证网关（forward_auth）存量归一，
// 与 ntlm 接管归一同族——渲染消费全部四列，enabled=1 而 upstream 缺失的带外
// 行（API 直构/旧版本备份/直改 DB）会在配置生成期渲染失败并拖垮整份配置；
// TCP 行残留 enabled=1 同属带外死态（仅 HTTP 语义）。启动期：
// ① uri/copy_headers 空值全表回填确定默认（db.DefaultForwardAuth* 单源）——
//
//	canonical 形态稳定（集群 rules 节哈希主从对齐的基础），开关关闭行同样
//	回填（渲染零消费，仅消除「同一终态两种存储形态」）；判定按 TRIM——
//	纯空白形态与空串同判（渲染对 uri/身份头清单都有非空语义校验，空白
//	穿透会在配置生成期显性失败，与治理目标相悖）；两列各自独立回填，
//	非空自定义列保持原值（一空一自定义行不得被双列覆盖）；
//
// ② enabled=1 且 upstream 为空/纯空白、或协议非 http → enabled=0（渲染安全
//
//	底线，网关地址无确定默认可回填；ValidateForwardAuthGatewayAddress 先
//	TrimSpace 后判空，空白串必须与空串同归零）。幂等：非空 uri/合法行零命中。
//
// 集群同步侧不需单独处理——主端归一后经快照收敛从端。
func normalizeForwardAuthConsistencyMigration() error {
	res, err := execMigrationWriteIfNeeded(updateWhere("lb_rules",
		"forward_auth_uri = '"+DefaultForwardAuthURI+"'",
		`TRIM(COALESCE(forward_auth_uri,''))=''`))
	if err != nil {
		return err
	}
	// 逐列独立回填：任一列为空只补该列，另一列的非空自定义值必须保留。
	// 曾把两列合并进一条 SET（谓词「任一列为空」）：一空一自定义的行会把
	// 自定义列一并覆盖成默认值。
	filled := 0
	if res != nil {
		if n, _ := res.RowsAffected(); n > 0 {
			filled += int(n)
		}
	}
	res, err = execMigrationWriteIfNeeded(updateWhere("lb_rules",
		"forward_auth_copy_headers = '"+DefaultForwardAuthCopyHeaders+"'",
		`TRIM(COALESCE(forward_auth_copy_headers,''))=''`))
	if err != nil {
		return err
	}
	if res != nil {
		if n, _ := res.RowsAffected(); n > 0 {
			filled += int(n)
		}
	}
	if filled > 0 {
		detail, _ := i18n.Text("audit.migrateForwardAuthDefaultsBackfilled", filled)
		log.Print(detail)
		recordSystemAudit("启动迁移", "负载规则", "audit.migrateForwardAuthDefaultsBackfilled", filled)
	}
	res, err = execMigrationWriteIfNeeded(updateWhere("lb_rules", "forward_auth_enabled=0", `forward_auth_enabled=1 AND (
		TRIM(COALESCE(forward_auth_upstream,''))='' OR protocol<>'http')`))
	if err != nil {
		return err
	}
	if res != nil {
		if n, _ := res.RowsAffected(); n > 0 {
			detail, _ := i18n.Text("audit.migrateForwardAuthInvalidDisabled", n)
			log.Print(detail)
			recordSystemAudit("启动迁移", "负载规则", "audit.migrateForwardAuthInvalidDisabled", n)
		}
	}
	return nil
}

// migrateSecurityEventRetentionDefaults 一次性把旧库的 0=自动 语义回填为显式
// 默认值（保留天数 90 天、行数上限 100 万），marker 置 1 后不再触碰运行期写值
// （原实现每启动无条件把 0 改写为 90——写侧拒绝 0 后的存量
// 0 只来自旧版本/旧导入，迁移一次即可；运行期显式值不得被重启静默改写）。
func migrateSecurityEventRetentionDefaults() error {
	var done int
	if err := DB.QueryRow(`SELECT COALESCE(security_events_retention_migrated,0) FROM global_config WHERE id=1`).Scan(&done); err != nil && err != sql.ErrNoRows {
		return err
	}
	if done != 0 {
		return nil
	}
	var invalidRows int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM global_config WHERE id=1
		AND (COALESCE(security_events_retention_days,0)<=0 OR COALESCE(security_events_row_cap,0)<=0)`).Scan(&invalidRows); err != nil {
		return err
	}
	_, err := DB.Exec(`UPDATE global_config
		SET security_events_retention_days = CASE WHEN COALESCE(security_events_retention_days,0) <= 0 THEN ? ELSE security_events_retention_days END,
		    security_events_row_cap = CASE WHEN COALESCE(security_events_row_cap,0) <= 0 THEN ? ELSE security_events_row_cap END,
		    security_events_retention_migrated = 1
		WHERE id = 1`, DefaultSecurityEventsRetentionDays, DefaultSecurityEventsRowCap)
	if err != nil {
		return err
	}
	if invalidRows > 0 {
		// 旧语义 0=自动 被改写为显式默认，须留痕。
		detail, _ := i18n.Text("audit.migrateSecurityEventsRetentionBackfilled", DefaultSecurityEventsRetentionDays, DefaultSecurityEventsRowCap)
		log.Print(detail)
		recordSystemAudit("启动迁移", "系统配置", "audit.migrateSecurityEventsRetentionBackfilled", DefaultSecurityEventsRetentionDays, DefaultSecurityEventsRowCap)
	}
	return nil
}

// systemIPListUniqueIndexDedupes / Skips 启动期索引探测门的观测计数：
// Dedupes=真正执行了重复行查重的次数，Skips=命中 sqlite_master 已在位的
// 唯一索引直接跳过的次数（每次重启 +1）。仅测试消费。
var (
	systemIPListUniqueIndexDedupes atomic.Int64
	systemIPListUniqueIndexSkips   atomic.Int64
	// systemIPListDanglingRefs 观测：去重路径里发现「引用指向不存在的名单 id」
	// 的行数（历史非原子去重窗口的残留形态）。只告警不改写——被引用行已删，
	// 迁移无法推断用户意图，自动删引用会掩盖问题。
	systemIPListDanglingRefs atomic.Int64
)

// indexDDLExecutor 让同一套索引形状校准既跑在独立语句（*sql.DB）也跑在迁移
// 事务（*sql.Tx）上。
type indexDDLExecutor interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

// normalizeIndexDDL 归一索引 DDL 文本以比对形状：SQLite 落库时会去掉
// IF NOT EXISTS，其余按书写原样保存；大小写与空白不参与比较。
func normalizeIndexDDL(statement string) string {
	upper := strings.ToUpper(statement)
	upper = strings.ReplaceAll(upper, "IF NOT EXISTS", "")
	return strings.Join(strings.Fields(upper), " ")
}

// uniqueIndexState 报告同名索引是否已存在、其形状是否与 createSQL 一致。
// 形状比对覆盖「是否 UNIQUE」与列/谓词：CREATE UNIQUE INDEX IF NOT EXISTS
// 只判名字不判形状——同名非唯一索引会让「唯一化」变成静默 no-op（重复行继续
// 可写而启动日志全绿）。该形态只能由带外 DDL 制造，但一旦存在必须可发现。
func uniqueIndexState(execer indexDDLExecutor, name, createSQL string) (present, matches bool, err error) {
	var existing sql.NullString
	if scanErr := execer.QueryRow(`SELECT sql FROM sqlite_master WHERE type='index' AND name=?`, name).Scan(&existing); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return false, false, nil
		}
		return false, false, fmt.Errorf("inspect index %s: %w", name, scanErr)
	}
	if !existing.Valid {
		return false, false, nil
	}
	return true, normalizeIndexDDL(existing.String) == normalizeIndexDDL(createSQL), nil
}

// ensureUniqueIndex 保证唯一索引按目标形状在位：形状一致零 DDL；同名索引形状
// 不符（非唯一/列或谓词不同）先 DROP 再重建，否则唯一约束静默失效。
func ensureUniqueIndex(execer indexDDLExecutor, name, createSQL string) error {
	present, matches, err := uniqueIndexState(execer, name, createSQL)
	if err != nil {
		return err
	}
	if matches {
		return nil
	}
	if present {
		if _, err := execer.Exec(`DROP INDEX IF EXISTS ` + name); err != nil {
			return fmt.Errorf("drop index %s: %w", name, err)
		}
	}
	if _, err := execer.Exec(createSQL); err != nil {
		return err
	}
	return nil
}

// systemIPListSystemNameIndexSQL 是 system 名单名唯一索引的 DDL 单源
// （探测形状与建立共用，避免「探测的谓词 ≠ 建索引的谓词」两处漂移）。
const systemIPListSystemNameIndexSQL = `CREATE UNIQUE INDEX u_security_ip_lists_system_name ON security_ip_lists(name) WHERE system=1`

// oidcIdentityIndexSQL 是 OIDC 身份唯一索引的 DDL 单源（同上）。
const oidcIdentityIndexSQL = `CREATE UNIQUE INDEX u_oidc_identity ON users(oidc_issuer, oidc_subject) WHERE auth_provider='oidc' AND oidc_subject<>''`

// migrateSystemIPListUniqueIndex 为 security_ip_lists 的 system=1 行建立
// (name) 部分唯一索引。存量重复行去重时「被引用优先」：同名组内有行被
// 策略 ip_acl_list_refs/ip_whitelist_refs 或全局 trusted_proxy_range_refs
// 引用时保留 MIN(被引用 id)（否则 MIN(id)），指向被删行的引用重写为
// 存活 id——此前按 MIN(id) 删行不修引用，策略引用被删 id 时渲染期该
// 名单条目整体消失（少拦/少放，安全面静默）。
// 同名 system=0 用户列表不受索引约束（部分索引仅覆盖 system=1）。
func migrateSystemIPListUniqueIndex() error {
	// 先探测索引是否已在位：唯一索引建立后重复 system=1 行在写入侧即被拒绝，
	// 重复行查重（security_ip_lists 全表 GROUP BY）与建索引 SQL 都没有可发现
	// 对象——直接跳过。存量库（索引缺失）才进入去重+建索引路径。
	_, matches, err := uniqueIndexState(DB, "u_security_ip_lists_system_name", systemIPListSystemNameIndexSQL)
	if err != nil {
		return fmt.Errorf("inspect system ip list unique index: %w", err)
	}
	if matches {
		systemIPListUniqueIndexSkips.Add(1)
		return nil
	}
	systemIPListUniqueIndexDedupes.Add(1)
	// 去重三步（DELETE + 全部引用重写 + CREATE INDEX）必须落在同一事务：此前
	// 三步各自自动提交，DELETE 提交后、重写前进程被杀——下次启动重算 remap 时
	// 重复行已不存在 → remap 为空 → 引用永不修复，策略永久指向已删 id（渲染期
	// 该名单条目整体消失：少拦/少放）。事务化后中途失败整体回滚，下次启动重算
	// remap 仍能修好引用。
	// 去重结果由事务闭包置位、闭包外消费：明细走「段键 + 槽位」，母本与进程
	// 日志同源于词条（审计行与 stdout 不再各自拼一份文案）。
	//   dedupePerformed  真正删过重复行并重写了引用
	//   unparseableIDs   条目不可解析、被整组保留的行 id（有序）
	// deferUniqueIndex 延期态（只能人工处置，唯一索引被刻意不建）。
	var dedupePerformed bool
	var dedupeKept, dedupeMerged, dedupeSkipped int
	var unparseableIDs []string
	var deferUniqueIndex bool
	err = withWriteTx("system ip list unique index", func(tx *sql.Tx) error {
		remap, err := planSystemIPListDedupe(tx)
		if err != nil {
			return err
		}
		deferUniqueIndex = false
		if len(remap) > 0 {
			// 条目并入必须先于删行：重复行携带的已入库 IP（自动封禁名单尤其
			// 如此）会随整行删除而静默消失=静默解封。
			mergedEntries, skippedEntries, unparseableRows, err := mergeSystemIPListEntries(tx, remap)
			if err != nil {
				return err
			}
			deferUniqueIndex = len(unparseableRows) > 0
			safeRemap := remap
			if deferUniqueIndex {
				// 任一行 entries 不可解析都无法证明并集无损：整组保留原行，
				// 唯一索引延期到下次启动；其它可证明无损的组仍可收敛。
				deferredKeeps := make(map[int]bool)
				for _, id := range unparseableRows {
					if keep, ok := remap[id]; ok {
						deferredKeeps[keep] = true
					} else {
						deferredKeeps[id] = true
					}
				}
				safeRemap = make(map[int]int)
				for drop, keep := range remap {
					if !deferredKeeps[keep] {
						safeRemap[drop] = keep
					}
				}
			}
			if len(safeRemap) > 0 {
				deleted := make([]string, 0, len(safeRemap))
				for id := range safeRemap {
					deleted = append(deleted, strconv.Itoa(id))
				}
				sort.Strings(deleted) // 仅稳定语句文本（日志/取证可复现）
				if _, err := tx.Exec(`DELETE FROM security_ip_lists WHERE system=1 AND id IN (` + strings.Join(deleted, ",") + `)`); err != nil {
					return fmt.Errorf("dedupe system ip lists: %w", err)
				}
				if err := rewriteSystemIPListRefs(tx, safeRemap); err != nil {
					return fmt.Errorf("rewrite system ip list references: %w", err)
				}
				dedupePerformed = true
				dedupeKept, dedupeMerged, dedupeSkipped = len(safeRemap), mergedEntries, skippedEntries
			}
			if len(unparseableRows) > 0 {
				sort.Ints(unparseableRows)
				ids := make([]string, 0, len(unparseableRows))
				for _, id := range unparseableRows {
					ids = append(ids, strconv.Itoa(id))
				}
				unparseableIDs = ids
				log.Printf("WARN: IP 名单去重时有 %d 行条目形态无法解析（行 id：%s），所属重复组已整组保留，唯一索引延期建立，请人工核对", len(unparseableRows), strings.Join(ids, ","))
			}
		}
		// 历史遗留的可视化兜底：早前「删重复行→重写引用→建索引」非原子执行时
		// 可能中途中断，引用永久指向已删 id（remap 重算为空，无法再修）。此处
		// 只统计并告警（渲染期该名单条目整体消失），不自动删引用。
		dangling, err := countDanglingSystemIPListRefs(tx)
		if err != nil {
			return err
		}
		if dangling > 0 {
			systemIPListDanglingRefs.Add(int64(dangling))
			log.Printf("WARN: 发现 %d 处策略引用指向不存在的 IP 名单 id；渲染期对应名单条目会整体消失，请在策略里重新选择名单（迁移不自动改引用）", dangling)
		}
		if !deferUniqueIndex {
			if err := ensureUniqueIndex(tx, "u_security_ip_lists_system_name", systemIPListSystemNameIndexSQL); err != nil {
				return fmt.Errorf("create unique system ip list index: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if dedupePerformed || deferUniqueIndex {
		// 删除整行属用户可见数据改写（重复行可能携带已入库 IP 条目）：与
		// cert_jobs 去重/域名归一同口径落「全操作审计」，不只留进程 stdout。
		// 只在事务提交后留痕——回滚的迁移不得留下「已去重」审计。
		// 延期态只能人工处置且每次启动都重新进入（唯一索引被刻意不建），
		// 同一条「延期+无法解析行 id」详情只落一条审计（once）；正常去重态是
		// 一次性数据改写，索引建好后启动即短路，保持原有逐次留痕。
		unparseable := strings.Join(unparseableIDs, ",")
		switch {
		case !dedupePerformed:
			if len(unparseableIDs) > 0 {
				detail, _ := i18n.Text("audit.migrateSystemIPListDedupeDeferredUnparseable", len(unparseableIDs), unparseable)
				log.Print(detail)
				recordSystemAuditOnce("启动迁移", "IP 名单", "audit.migrateSystemIPListDedupeDeferredUnparseable", len(unparseableIDs), unparseable)
			} else {
				detail, _ := i18n.Text("audit.migrateSystemIPListDedupeDeferred")
				log.Print(detail)
				recordSystemAuditOnce("启动迁移", "IP 名单", "audit.migrateSystemIPListDedupeDeferred")
			}
		case len(unparseableIDs) > 0:
			detail, _ := i18n.Text("audit.migrateSystemIPListDedupedUnparseable", dedupeKept, dedupeMerged, dedupeSkipped, len(unparseableIDs), unparseable)
			log.Print(detail)
			recordSystemAuditOnce("启动迁移", "IP 名单", "audit.migrateSystemIPListDedupedUnparseable", dedupeKept, dedupeMerged, dedupeSkipped, len(unparseableIDs), unparseable)
		default:
			detail, _ := i18n.Text("audit.migrateSystemIPListDeduped", dedupeKept, dedupeMerged, dedupeSkipped)
			log.Print(detail)
			recordSystemAudit("启动迁移", "IP 名单", "audit.migrateSystemIPListDeduped", dedupeKept, dedupeMerged, dedupeSkipped)
		}
	}
	return nil
}

// countDanglingSystemIPListRefs 统计引用面里指向不存在名单 id 的「行数」（同一
// 行多个悬空 id 只计一次）。只读、不修改引用：被引用行已被删除，迁移无法推断
// 用户意图（该换成哪个名单），自动摘除会静默掩盖配置错误。
func countDanglingSystemIPListRefs(q migrationExecer) (int, error) {
	var existingCount int
	if err := q.QueryRow(`SELECT COUNT(*) FROM security_ip_lists`).Scan(&existingCount); err != nil {
		return 0, fmt.Errorf("count security ip lists: %w", err)
	}
	rowsExist := map[int]struct{}{}
	if existingCount > 0 {
		rows, err := q.Query(`SELECT id FROM security_ip_lists`)
		if err != nil {
			return 0, fmt.Errorf("list security ip list ids: %w", err)
		}
		for rows.Next() {
			var id int
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return 0, fmt.Errorf("scan security ip list id: %w", err)
			}
			rowsExist[id] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return 0, fmt.Errorf("iterate security ip list ids: %w", err)
		}
		if err := rows.Close(); err != nil {
			return 0, fmt.Errorf("close security ip list ids: %w", err)
		}
	}
	dangling := 0
	for _, ref := range systemIPListRefColumns {
		err := iterSystemIPListRefs(q, ref, func(row systemIPListRefRow) error {
			parsed, err := decodeSystemIPListRefIDs(ref, row)
			if err != nil {
				return err
			}
			for _, id := range parsed {
				if _, ok := rowsExist[int(id)]; !ok {
					dangling++
					break
				}
			}
			return nil
		})
		if err != nil {
			return 0, err
		}
	}
	return dangling, nil
}

// systemIPListEntryIdentity 是名单条目的身份：value/remark/created_at/
// expires_at 四元组，与渲染生效集展开、更新判变化（handlers）同口径——同一
// value 但备注或有效期不同的两条是不同条目，不得合并成一条。
func systemIPListEntryIdentity(entry models.IPListEntry) string {
	return entry.Value + "\x00" + entry.Remark + "\x00" + entry.CreatedAt + "\x00" + entry.ExpiresAt
}

// parseIPListEntriesRaw 解析名单行 entries 文本：空白视为空列表（列默认 '[]',
// 带外 NULL/空串等价于「无条目」）；兼容旧版纯字符串数组，只有两种已知
// 形态都解析失败才视为不可用并触发整组保留。
func parseIPListEntriesRaw(raw string) ([]models.IPListEntry, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var entries []models.IPListEntry
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		var legacy []string
		if legacyErr := json.Unmarshal([]byte(raw), &legacy); legacyErr != nil {
			return nil, err
		}
		entries = make([]models.IPListEntry, len(legacy))
		for i, value := range legacy {
			entries[i].Value = value
		}
	}
	return entries, nil
}

// mergeSystemIPListEntries 把将被去重删除的名单行的条目并入存活行（并集）：
// 删的是整行，不并条目则被删行里已入库的 IP（自动封禁名单）永久消失=静默
// 解封。返回并入条目数、因身份重复而跳过的条目数、以及条目形态无法解析
// （带外写入/旧格式）而未并入的行 id——后者不猜测修复，由调用方留痕。
// 遍历顺序固定（保留行升序、被删行升序），结果与执行序无关。
func mergeSystemIPListEntries(tx *sql.Tx, remap map[int]int) (merged int, skipped int, unparseable []int, err error) {
	if len(remap) == 0 {
		return 0, 0, nil, nil
	}
	keepIDs := make([]int, 0, len(remap))
	seenKeep := make(map[int]struct{}, len(remap))
	droppedByKeep := make(map[int][]int, len(remap))
	allIDs := make([]string, 0, 2*len(remap))
	for drop, keep := range remap {
		allIDs = append(allIDs, strconv.Itoa(drop))
		if _, ok := seenKeep[keep]; !ok {
			seenKeep[keep] = struct{}{}
			keepIDs = append(keepIDs, keep)
			allIDs = append(allIDs, strconv.Itoa(keep))
		}
		droppedByKeep[keep] = append(droppedByKeep[keep], drop)
	}
	slices.Sort(keepIDs)
	for _, drops := range droppedByKeep {
		slices.Sort(drops)
	}

	rows, err := tx.Query(`SELECT id, COALESCE(entries,'') FROM security_ip_lists WHERE id IN (` + strings.Join(allIDs, ",") + `)`)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("read ip list entries before dedupe: %w", err)
	}
	rawByID := make(map[int]string, len(allIDs))
	for rows.Next() {
		var id int
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			rows.Close()
			return 0, 0, nil, fmt.Errorf("scan ip list entries: %w", err)
		}
		rawByID[id] = raw
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, nil, fmt.Errorf("iterate ip list entries: %w", err)
	}
	if err := rows.Close(); err != nil {
		return 0, 0, nil, fmt.Errorf("close ip list entries rows: %w", err)
	}

	for _, keep := range keepIDs {
		entries, err := parseIPListEntriesRaw(rawByID[keep])
		if err != nil {
			// 保留行本身形态无法解析：整组跳过并点名保留行。
			unparseable = append(unparseable, keep)
			continue
		}
		seen := make(map[string]struct{}, len(entries))
		for _, entry := range entries {
			seen[systemIPListEntryIdentity(entry)] = struct{}{}
		}
		changed := false
		groupUnparseable := false
		groupMerged, groupSkipped := 0, 0
		for _, drop := range droppedByKeep[keep] {
			dropped, err := parseIPListEntriesRaw(rawByID[drop])
			if err != nil {
				unparseable = append(unparseable, drop)
				groupUnparseable = true
				continue
			}
			for _, entry := range dropped {
				identity := systemIPListEntryIdentity(entry)
				if _, ok := seen[identity]; ok {
					groupSkipped++
					continue
				}
				seen[identity] = struct{}{}
				entries = append(entries, entry)
				groupMerged++
				changed = true
			}
		}
		if groupUnparseable {
			continue
		}
		merged += groupMerged
		skipped += groupSkipped
		if !changed {
			continue
		}
		encoded, err := json.Marshal(entries)
		if err != nil {
			return 0, 0, nil, fmt.Errorf("encode merged ip list entries for %d: %w", keep, err)
		}
		if _, err := tx.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`, string(encoded), keep); err != nil {
			return 0, 0, nil, fmt.Errorf("merge ip list entries into %d: %w", keep, err)
		}
	}
	return merged, skipped, unparseable, nil
}

// planSystemIPListDedupe 计算 system=1 同名组的去重映射（被删 id → 存活 id）。
// 读面与写面（DELETE/引用重写）共用同一事务句柄，保证判定与改写看到同一
// 快照。同名组内「被引用优先」：保留 MIN(被引用 id)，无被引用行时保留 MIN(id)。
func planSystemIPListDedupe(q migrationExecer) (map[int]int, error) {
	referenced, err := collectReferencedSystemIPListIDs(q)
	if err != nil {
		return nil, fmt.Errorf("collect system ip list references: %w", err)
	}
	rows, err := q.Query(`SELECT id, name FROM security_ip_lists WHERE system=1 ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("list system ip lists: %w", err)
	}
	groups := map[string][]int{}
	for rows.Next() {
		var id int
		var name string
		if err := rows.Scan(&id, &name); err != nil {
			rows.Close()
			return nil, fmt.Errorf("scan system ip list row: %w", err)
		}
		groups[name] = append(groups[name], id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("iterate system ip lists: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("close system ip lists rows: %w", err)
	}
	// ids 按 id 升序（ORDER BY name, id）——组内第一个被引用者即 MIN(被引用 id)。
	remap := map[int]int{}
	for _, ids := range groups {
		if len(ids) < 2 {
			continue
		}
		keep := ids[0]
		for _, id := range ids {
			if _, ok := referenced[id]; ok {
				keep = id
				break
			}
		}
		for _, id := range ids {
			if id != keep {
				remap[id] = keep
			}
		}
	}
	return remap, nil
}

// systemIPListRef 是一个引用面（表 + JSON id 数组列）。
type systemIPListRef struct {
	table  string
	column string
}

// systemIPListRefColumns 引用 security_ip_lists 行的 JSON id 数组列清单
// （策略 ACL/白名单引用 + 全局受信代理范围引用）——去重保留优先级与引用
// 重写共用同一引用面，新增引用列时必须同步登记。
var systemIPListRefColumns = []systemIPListRef{
	{"security_policies", "ip_acl_list_refs"},
	{"security_policies", "ip_whitelist_refs"},
	{"global_config", "trusted_proxy_range_refs"},
}

// systemIPListRefRow 是引用面的一行（未解码）：rowID 为该表主键 id，raw 为
// JSON id 数组原文。global_config 是全局单行表，其定位恒为 id=1。
type systemIPListRefRow struct {
	rowID int
	raw   string
}

// iterSystemIPListRefs 遍历一个引用面的全部行（存在性探测 + 整列读的单源
// 实现，悬空统计/引用集合/引用重写三个消费方共用）。库形态缺表或缺列时整面
// 跳过——列由 newColumns 后补、测试直调旧形态，不存在的列不可能持有引用。
// 回调只在游标存活期间调用，写操作必须由调用方在迭代结束后执行。
func iterSystemIPListRefs(q migrationExecer, ref systemIPListRef, fn func(row systemIPListRefRow) error) error {
	var hasTable, hasColumn int
	if err := q.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, ref.table).Scan(&hasTable); err != nil {
		return fmt.Errorf("inspect table %s: %w", ref.table, err)
	}
	if hasTable == 0 {
		return nil
	}
	if err := q.QueryRow(`SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?`, ref.table, ref.column).Scan(&hasColumn); err != nil {
		return fmt.Errorf("inspect column %s.%s: %w", ref.table, ref.column, err)
	}
	if hasColumn == 0 {
		return nil
	}
	rowQuery := `SELECT id, COALESCE(` + ref.column + `,'[]') FROM ` + ref.table
	if ref.table == "global_config" {
		rowQuery += ` WHERE id=1`
	}
	rows, err := q.Query(rowQuery)
	if err != nil {
		return fmt.Errorf("query %s.%s: %w", ref.table, ref.column, err)
	}
	defer rows.Close()
	for rows.Next() {
		var row systemIPListRefRow
		if err := rows.Scan(&row.rowID, &row.raw); err != nil {
			return fmt.Errorf("scan %s.%s: %w", ref.table, ref.column, err)
		}
		if err := fn(row); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate %s.%s: %w", ref.table, ref.column, err)
	}
	return nil
}

// decodeSystemIPListRefIDs 解析引用面一行的 JSON id 数组；畸形 JSON 响亮
// 失败——迁移不得猜测修复引用。
func decodeSystemIPListRefIDs(ref systemIPListRef, row systemIPListRefRow) ([]int64, error) {
	var parsed []int64
	if err := json.Unmarshal([]byte(row.raw), &parsed); err != nil {
		return nil, fmt.Errorf("parse %s.%s value %q: %w", ref.table, ref.column, row.raw, err)
	}
	return parsed, nil
}

// collectReferencedSystemIPListIDs 收集全部引用面出现的名单 id 集合。
// 仅在唯一索引缺失的一次性迁移路径执行（策略数规模），逐行 JSON 解析
// 成本可忽略；畸形 JSON 响亮报错（迁移不得猜测修复引用）。
// 引用列/表在该库形态下尚不存在（列由 newColumns 后补、测试直调旧形态）
// 时跳过该引用面——不存在的列不可能持有引用。
func collectReferencedSystemIPListIDs(q migrationExecer) (map[int]struct{}, error) {
	ids := map[int]struct{}{}
	for _, ref := range systemIPListRefColumns {
		err := iterSystemIPListRefs(q, ref, func(row systemIPListRefRow) error {
			parsed, err := decodeSystemIPListRefIDs(ref, row)
			if err != nil {
				return err
			}
			for _, id := range parsed {
				ids[int(id)] = struct{}{}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return ids, nil
}

// rewriteSystemIPListRefs 把引用面中指向被删行的 id 重写为存活 id；
// 指向存活行的引用原样保留。数组内 id 顺序与重复形态保持不变。
func rewriteSystemIPListRefs(q migrationExecer, remap map[int]int) error {
	type pendingUpdate struct {
		rowID int
		value string
	}
	for _, ref := range systemIPListRefColumns {
		var pending []pendingUpdate
		// 写操作收集到游标关闭之后统一执行（迭代期间不 Exec）。
		err := iterSystemIPListRefs(q, ref, func(row systemIPListRefRow) error {
			parsed, err := decodeSystemIPListRefIDs(ref, row)
			if err != nil {
				return err
			}
			changed := false
			for i, id := range parsed {
				if keep, ok := remap[int(id)]; ok {
					parsed[i] = int64(keep)
					changed = true
				}
			}
			if !changed {
				return nil
			}
			encoded, err := json.Marshal(parsed)
			if err != nil {
				return fmt.Errorf("encode %s.%s row %d: %w", ref.table, ref.column, row.rowID, err)
			}
			pending = append(pending, pendingUpdate{row.rowID, string(encoded)})
			return nil
		})
		if err != nil {
			return err
		}
		updateQuery := `UPDATE ` + ref.table + ` SET ` + ref.column + `=? WHERE id=?`
		for _, update := range pending {
			if _, err := q.Exec(updateQuery, update.value, update.rowID); err != nil {
				return fmt.Errorf("rewrite %s.%s row %d: %w", ref.table, ref.column, update.rowID, err)
			}
		}
	}
	return nil
}

// EnsureSystemIPList 幂等确保一条内置 system=1 名单行存在（name+system=1
// 判定，同名 system=0 用户列表保留并留痕）。返回是否新建。
// db 启动播种、autoban 运行期自愈与导入提交后重播共用本函数，
// 禁止再按裸 name 判定（旧实现会因同名用户列表永久跳过内置行）。
func EnsureSystemIPList(database *sql.DB, name, description, category string) (bool, error) {
	if database == nil {
		return false, errors.New("确保系统名单: 数据库未初始化")
	}
	// 唯一索引建立后，并发/重入播种不再依赖
	// 互斥假设——OR IGNORE 让「另一路径刚插入同名 system=1 行」退化为
	// RowsAffected=0（走已存在分支的描述归一），而不是约束错误。
	result, err := database.Exec(`INSERT OR IGNORE INTO security_ip_lists (name, description, category, entries, system, created_at, updated_at)
		SELECT ?, ?, ?, '[]', 1, datetime('now'), datetime('now')
		WHERE NOT EXISTS (SELECT 1 FROM security_ip_lists WHERE name=? AND system=1)`,
		name, description, category, name)
	if err != nil {
		return false, fmt.Errorf("failed to seed system list %s: %w", name, err)
	}
	n, _ := result.RowsAffected()
	if n > 0 {
		var userOwned int
		if err := database.QueryRow(`SELECT COUNT(*) FROM security_ip_lists WHERE name=? AND COALESCE(system,0)=0`, name).Scan(&userOwned); err == nil && userOwned > 0 {
			log.Printf("内置名单 %q 与用户自建列表同名：已创建独立 system=1 行（按 id 引用，互不影响）；建议重命名用户列表以消除选择器歧义", name)
		}
		return true, nil
	}
	// 已存在的 system=1 行描述随代码文案收敛（幂等）——
	// 此前只在缺失时 INSERT，任何文案修订都要再写一次性 UPDATE 补丁才生效，
	// 存量库与新库文案长期分叉（2026-10-15「删除条目即解封」即此复发路径）。
	// 预置行描述禁改由 UpdateIPList 400 守卫保证，不存在用户自定义描述形态；
	// 备份/快照恢复带入的旧文案在下一次启动/导入重播时归一。
	if _, err := database.Exec(`UPDATE security_ip_lists SET description=?, updated_at=datetime('now')
		WHERE name=? AND system=1 AND COALESCE(description,'')<>?`, description, name, description); err != nil {
		return false, fmt.Errorf("failed to normalize system list %s description: %w", name, err)
	}
	return false, nil
}

// systemIPListSeed 是一条内置 system=1 名单的播种形态。
type systemIPListSeed struct {
	Name        string
	Description string
	Category    string
}

// systemIPListSeeds 是内置 system=1 名单播种的单源清单（播种与只读收敛探测
// 共用）：威胁情报库三源 + 自动封禁名单。三列必须与 EnsureSystemIPList 的
// 调用参数逐字一致——探测门与播种分叉会让「文案修订」永不落库，或反之
// 让收敛库每次启动都判未收敛。
func systemIPListSeeds() []systemIPListSeed {
	threatLists := ThreatSystemLists()
	seeds := make([]systemIPListSeed, 0, len(threatLists)+1)
	for _, sl := range threatLists {
		seeds = append(seeds, systemIPListSeed{Name: sl.Name, Description: sl.Description, Category: "恶意 IP"})
	}
	seeds = append(seeds, systemIPListSeed{
		Name:        AutobanPresetListName,
		Description: "自动封禁命中 IP（自动封禁任务维护；可手动追加或删除条目）",
		Category:    "自动封禁",
	})
	return seeds
}

// systemIPListSeedsConverged 只读探测内置名单是否全部在位且描述已对齐。
// 名称+描述双判据：仅判名称存在于位会让描述文案修订到不了存量库
// （EnsureSystemIPList 对已存在行的描述归一是既有契约）。
//
// 命中即整段零写：此前的重播对每条名单至少执行一次 INSERT OR IGNORE
// （并在已存在分支做描述 UPDATE），收敛库每次启动都要取主库写锁；在只读
// 部署形态（如备份校验句柄）上更是直接以 readonly 失败。
func systemIPListSeedsConverged(database *sql.DB) (bool, error) {
	if database == nil {
		return false, errors.New("探测内置名单: 数据库未初始化")
	}
	for _, seed := range systemIPListSeeds() {
		var matched int
		if err := database.QueryRow(`SELECT COUNT(*) FROM security_ip_lists
			WHERE name=? AND system=1 AND COALESCE(description,'')=?`, seed.Name, seed.Description).Scan(&matched); err != nil {
			return false, fmt.Errorf("failed to inspect system list %s: %w", seed.Name, err)
		}
		if matched == 0 {
			return false, nil
		}
	}
	return true, nil
}

// SeedSystemIPLists 重播全部内置 system 名单（启动播种与导入提交后共用单源）。
// 收敛库（全部在位且文案已对齐）整段零写，直接返回。
func SeedSystemIPLists(database *sql.DB) error {
	if database == nil {
		return errors.New("播种内置名单: 数据库未初始化")
	}
	converged, err := systemIPListSeedsConverged(database)
	if err != nil {
		return err
	}
	if converged {
		return nil
	}
	for _, seed := range systemIPListSeeds() {
		if _, err := EnsureSystemIPList(database, seed.Name, seed.Description, seed.Category); err != nil {
			return err
		}
	}
	return nil
}

// orderNewColumnKeys 把 newColumns 登记键排成确定性执行顺序：
// ①键按字典序排序（map 迭代序随机，排序后每轮启动的补列顺序与失败诊断
// 位置稳定）；②回填 SQL 引用同批其他登记表的键（跨表回填，如
// mfa_challenges.password_version ← users.password_version）推迟到第二趟，
// 保证被引用列先完成 ADD COLUMN——乱序执行在旧 SQLite 上以
// no such column 启动失败，当前 SQLite 虽经外层作用域绑定静默吞掉
// 但回填语义错误。依赖链不允许成环（成环在第二趟执行期自然报错，
// 启动期响亮失败）。
func orderNewColumnKeys(columns, backfills map[string]string) ([]string, error) {
	// 未登记到 newColumns 的 backfill 键在下方按列遍历时不会被访问——其回填
	// SQL 永不执行且零错误（列没补、派生值没落，读侧按零值运行）。与畸形键
	// 同口径：启动期响亮失败，而非静默丢弃。
	for key := range backfills {
		if _, ok := columns[key]; !ok {
			return nil, fmt.Errorf("backfill key %q is not registered in newColumns", key)
		}
	}
	keys := make([]string, 0, len(columns))
	tables := map[string]struct{}{}
	for col := range columns {
		parts := strings.Split(col, ".")
		// 畸形登记 key 启动期响亮失败——此前静默跳过
		//（continue），登记笔误（漏点/多段）会让列静默不补、运行时才以
		// no such column 暴露，与「启动期响亮失败」基调不一致。
		if len(parts) != 2 {
			return nil, fmt.Errorf("malformed newColumns key %q: want table.column", col)
		}
		tables[parts[0]] = struct{}{}
		keys = append(keys, col)
	}
	sort.Strings(keys)
	ordered := make([]string, 0, len(keys))
	var deferred []string
	for _, key := range keys {
		backfill := backfills[key]
		ownTable := strings.SplitN(key, ".", 2)[0]
		crossTable := false
		if backfill != "" {
			for table := range tables {
				if table == ownTable {
					continue
				}
				if strings.Contains(backfill, table+".") ||
					strings.Contains(backfill, "FROM "+table) ||
					strings.Contains(backfill, "JOIN "+table) ||
					strings.Contains(backfill, "UPDATE "+table) {
					crossTable = true
					break
				}
			}
		}
		if crossTable {
			deferred = append(deferred, key)
		} else {
			ordered = append(ordered, key)
		}
	}
	return append(ordered, deferred...), nil
}

// ensureNewColumns 按清单逐列补齐（幂等：列已存在零命中）。提取自
// runMigrations 内联循环：三个整表重建迁移之后需再次调用，收敛重建以陈旧 DDL
// 重建时丢失的列（数据按列默认值回填，不再永久丢失）。
func ensureNewColumns(columns, backfills map[string]string) error {
	keys, err := orderNewColumnKeys(columns, backfills)
	if err != nil {
		return err
	}
	// 每表一次 pragma 读取列集合，而非逐列 COUNT 查询：登记约 150 列 × 两趟
	// ≈300 条单列 pragma 语句（各自准备+执行）纯属启动开销。新增列后同步更新
	// 内存集合，同趟内后续列判定不再重查；表的列集合在两趟之间不会因外部写
	// 变化（迁移期单进程持有主库句柄）。
	tableColumns := map[string]map[string]struct{}{}
	columnsOf := func(table string) (map[string]struct{}, error) {
		if set, ok := tableColumns[table]; ok {
			return set, nil
		}
		rows, err := DB.Query("SELECT name FROM pragma_table_info(?)", table)
		if err != nil {
			return nil, fmt.Errorf("failed to inspect columns of %s: %w", table, err)
		}
		set := map[string]struct{}{}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return nil, fmt.Errorf("failed to scan column of %s: %w", table, err)
			}
			set[name] = struct{}{}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, fmt.Errorf("failed to iterate columns of %s: %w", table, err)
		}
		if err := rows.Close(); err != nil {
			return nil, fmt.Errorf("failed to close columns of %s: %w", table, err)
		}
		tableColumns[table] = set
		return set, nil
	}
	// 两趟：先补齐全部列，再执行回填——回填可能引用同表他列（如
	// api_read_only 继承 read_only），字母序单趟会让回填先于被引用列补列。
	//
	// 回填是「补列当刻的一次性派生」，只对本次真正新增的列执行。列已存在
	// （升级后重启的常态）时不得重跑：回填 SQL 语义是「把运行期可编辑值压回
	// 派生默认」（如 api_read_only=read_only），重跑会把用户设置的非对称只读
	// 配置压平——即此路径（api_read_only=0/mcp_read_only=1 重启后
	// 恢复为 0/0）。
	// deferredColumn 是延后到第二趟的同表依赖列：ALTER 与回填都未执行，
	// 待全部非依赖列补齐后在单一事务里整列完成。
	type deferredColumn struct {
		col, table, name, dtype, backfill string
	}
	var deferred []deferredColumn
	for _, col := range keys {
		dtype := columns[col]
		parts := strings.Split(col, ".")
		table, name := parts[0], parts[1]
		existing, err := columnsOf(table)
		if err != nil {
			return err
		}
		if _, ok := existing[name]; ok {
			continue
		}
		// ALTER 与一次性回填必须落同一事务。此前两条
		// 语句各自自动提交——ALTER 成功、回填前崩溃会让「列已存在」成为下次
		// 启动的跳过判据，回填永久丢失（mfa_challenges.password_version 令存量
		// 挑战按 0 校验；upstream_keepalive_timeout 残留旧默认 60）。SQLite DDL
		// 可事务化：失败整体回滚→列不存在→下次启动重试 ALTER+回填。
		// 回填引用同表他列时整列（ALTER+回填）延后到第二趟：若本趟只提交
		// ALTER，第二趟回填失败/崩溃仍会留下「列已在位、回填永久跳过」的
		// 同一窗口。
		backfill := backfills[col]
		if backfill != "" && referencesSameTableColumn(backfill, table, name, columns) {
			deferred = append(deferred, deferredColumn{col, table, name, dtype, backfill})
			continue
		}
		if err := addColumnWithBackfill(table, name, dtype, backfill); err != nil {
			return err
		}
		existing[name] = struct{}{}
	}
	// 第二趟：被延后的同表依赖回填（此时全部登记列已补齐）。全部延后列的
	// ALTER 与回填落同一事务——任一语句失败整体回滚，列不存在，下次启动
	// 原样重试整列。只处理本次新增的列——列已存在时回填必须视为已完成
	//（一次性派生语义：重跑会把用户设置的非对称只读压平，见上方说明）。
	// 回填写语句仍逐条计入零写口径：否则重跑回填在「二次启动零写」测试里
	// 不可见，这类「每启动重写用户值」的回归会被静默放过。
	if len(deferred) > 0 {
		if err := withWriteTx("deferred columns backfill", func(tx *sql.Tx) error {
			for _, d := range deferred {
				if _, err := tx.Exec("ALTER TABLE " + d.table + " ADD COLUMN " + d.name + " " + d.dtype); err != nil {
					return fmt.Errorf("failed to add column %s.%s: %w", d.table, d.name, err)
				}
			}
			for _, d := range deferred {
				startupMigrationWriteStatements.Add(1)
				if _, err := tx.Exec(d.backfill); err != nil {
					return fmt.Errorf("failed to backfill column %s: %w", d.col, err)
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// referencesSameTableColumn 回填 SQL 是否引用同表其它登记列（粗判：含
// 「=列名」/「(列名」形态且该列在登记集内）。引用则回填延后到全部列补齐后。
func referencesSameTableColumn(backfill, table, self string, columns map[string]string) bool {
	for col := range columns {
		parts := strings.Split(col, ".")
		if parts[0] != table || parts[1] == self {
			continue
		}
		if strings.Contains(backfill, "="+parts[1]) || strings.Contains(backfill, "("+parts[1]) || strings.Contains(backfill, " "+parts[1]+",") {
			return true
		}
	}
	return false
}

// addColumnWithBackfill 在同一事务内完成 ADD COLUMN 与（可选）一次性回填，
// 保证二者原子。backfill 为空串表示无回填。
func addColumnWithBackfill(table, name, dtype, backfill string) error {
	return withWriteTx("column "+table+"."+name, func(tx *sql.Tx) error {
		if _, err := tx.Exec("ALTER TABLE " + table + " ADD COLUMN " + name + " " + dtype); err != nil {
			return fmt.Errorf("failed to add column %s.%s: %w", table, name, err)
		}
		if backfill != "" {
			if _, err := tx.Exec(backfill); err != nil {
				return fmt.Errorf("failed to backfill column %s.%s: %w", table, name, err)
			}
		}
		return nil
	})
}

// migrateCrawlerSourcesOutOfThreat：早期合并形态把四个爬虫地址库源写进
// security_threat_sources，导致威胁情报库弹框与更新任务混入爬虫。将源行及
// 用户开关/版本/状态/排程迁入独立表，再从威胁表删除；名单与快照文件不动。
func migrateCrawlerSourcesOutOfThreat() error {
	// 探测门：威胁表已无爬虫源行（收敛库）时不开写事务——二次启动零写口径。
	var pending int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM security_threat_sources WHERE name IN ('googlebot','gptbot','bingbot','so360spider')`).Scan(&pending); err != nil {
		return fmt.Errorf("探测威胁表爬虫源: %w", err)
	}
	if pending == 0 {
		return nil
	}
	if err := withWriteTx("crawler sources out of threat table", func(tx *sql.Tx) error {
		const columns = `name,display_name,url,format,update_enabled,entry_count,version,update_status,message,last_checked,next_update,"trigger",started_at,finished_at,consecutive_failures,created_at,updated_at`
		for _, name := range []string{"googlebot", "gptbot", "bingbot", "so360spider"} {
			query := `INSERT INTO security_crawler_sources (` + columns + `)
			SELECT ` + columns + ` FROM security_threat_sources WHERE name=?
			ON CONFLICT(name) DO UPDATE SET
				display_name=excluded.display_name, url=excluded.url, format=excluded.format,
				update_enabled=excluded.update_enabled, entry_count=excluded.entry_count,
				version=excluded.version, update_status=excluded.update_status, message=excluded.message,
				last_checked=excluded.last_checked, next_update=excluded.next_update, "trigger"=excluded."trigger",
				started_at=excluded.started_at, finished_at=excluded.finished_at,
				consecutive_failures=excluded.consecutive_failures, updated_at=excluded.updated_at`
			if _, err := tx.Exec(query, name); err != nil {
				return fmt.Errorf("迁移爬虫源 %s: %w", name, err)
			}
		}
		if _, err := tx.Exec(`DELETE FROM security_threat_sources WHERE name IN ('googlebot','gptbot','bingbot','so360spider')`); err != nil {
			return fmt.Errorf("清理威胁表爬虫源: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	// 两表都是用户可见表（威胁情报库 / 爬虫地址库）且在集群同步清单内：
	// 源行「从威胁库消失、在爬虫库出现」必须可追溯，否则管理员无法区分
	// 「按设计归位」与「配置被吞」。与同族结构搬迁迁移同口径，事务提交后留痕。
	detail, _ := i18n.Text("audit.migrateCrawlerSourcesMoved", pending)
	log.Print(detail)
	recordSystemAudit("启动迁移", "威胁源", "audit.migrateCrawlerSourcesMoved", pending)
	return nil
}

// withTableRebuild 是整表重建迁移的统一事务骨架：独立
// 连接（PRAGMA foreign_keys 是会话级设置，必须与事务同连接）→ 读取并关闭 FK →
// 事务内执行 fn → 提交 → 还原 FK。fn 返回错误或提交失败时整体回滚，崩溃不会
// 留下半建表（DROP 与 RENAME 之间失败曾可致表丢失/残留 _new 表阻断重跑）。
// label 只用于日志与错误上下文。
//
// 事务生命周期归骨架所有：闭包只返回错误，**不得**自行 Commit/Rollback——
// 自行回滚会被 defer 再回滚一次（ErrTxDone 静默吞掉），自行提交则被
// committed=false 再回滚后报「提交失败」，两种误读都表现为难以定位的迁移
// 失败。闭包内一律 `return fmt.Errorf(...)`。
func withTableRebuild(ctx context.Context, label string, fn func(tx *sql.Tx) error) error {
	conn, err := DB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("failed to acquire %s migration connection: %w", label, err)
	}
	defer conn.Close()
	fkPrev, err := readForeignKeysSetting(ctx, conn)
	if err != nil {
		return fmt.Errorf("failed to read foreign_keys setting: %w", err)
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return fmt.Errorf("failed to disable foreign keys: %w", err)
	}
	defer func() {
		if err := restoreForeignKeysSetting(ctx, conn, fkPrev); err != nil {
			log.Printf("failed to restore foreign_keys=%d after %s migration: %v", fkPrev, label, err)
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin %s migration transaction: %w", label, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit %s migration: %w", label, err)
	}
	committed = true
	return nil
}

// dropRebuildResidue 在整表重建事务开头清理**升级前旧构建**崩溃留下的临时表。
// 事务化只保证「本次 DDL 半失败整体回滚」：旧构建（裸 DB.Exec 逐语句自动提交）
// 崩溃后残留的同名临时表会让本轮 CREATE TABLE 报 already exists —— 之后每次
// 启动同样失败（启动死循环，只能人工 DROP）。幂等：正常库恒零命中。表名仅来自
// 代码常量（拼接安全），且必须在事务内（回滚不改变残留状态，重跑仍清理）。
//
// 安全边界：旧构建的崩溃窗口是「DROP 旧主表之后、RENAME 新表之前」——此时残留
// 表是**唯一**数据副本，而下次启动的 CREATE TABLE IF NOT EXISTS 会先建出空主表。
// 无条件 DROP 会把唯一副本静默删除（cert_jobs 为证书任务历史，lb_rules 连带
// upstreams）。因此残留表有行而主表为空/缺失时中止迁移并响亮报错，交人工恢复。
func dropRebuildResidue(tx *sql.Tx, mainTable string, residues ...string) error {
	for _, name := range residues {
		exists, err := tableExistsTx(tx, name)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		residueRows, err := tableRowCountTx(tx, name)
		if err != nil {
			return err
		}
		mainRows, err := tableRowCountTx(tx, mainTable)
		if err != nil {
			return err
		}
		if residueRows > 0 && mainRows == 0 {
			return fmt.Errorf("检测到旧构建崩溃残留表 %s（%d 行）而主表 %s 为空或缺失：该残留可能是唯一数据副本，已中止迁移以免静默丢失数据；请核对后将 %s 改名为 %s 再重启", name, residueRows, mainTable, name, mainTable)
		}
		if _, err := tx.Exec("DROP TABLE IF EXISTS " + name); err != nil {
			return fmt.Errorf("清理重建残留表 %s: %w", name, err)
		}
	}
	return nil
}

// tableExistsTx 报告事务视图内是否存在该表。
func tableExistsTx(tx *sql.Tx, table string) (bool, error) {
	var count int
	if err := tx.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&count); err != nil {
		return false, fmt.Errorf("检查表 %s 是否存在: %w", table, err)
	}
	return count > 0, nil
}

// tableRowCountTx 返回事务视图内表的行数；表不存在返回 0。
func tableRowCountTx(tx *sql.Tx, table string) (int64, error) {
	exists, err := tableExistsTx(tx, table)
	if err != nil || !exists {
		return 0, err
	}
	var rows int64
	if err := tx.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&rows); err != nil {
		return 0, fmt.Errorf("统计表 %s 行数: %w", table, err)
	}
	return rows, nil
}

// dropColumnIfExists 幂等删除表列：列存在才 DROP，返回
// 是否实际删除（调用方按需记日志）。table/column 仅来自代码常量，拼接安全。
//
// DROP COLUMN 后 SQLite 重解析该表全部触发器，WHEN/正文引用被删列时整句
// 失败（升级中的存量库会因此启动失败）。删列前先按引用关系处置触发器：
//   - cluster_version_* 前缀触发器归中间件所有（internal/middleware/
//     cluster_version.go 启动期按注册清单 DROP+CREATE 全量重装）——引用被删
//     列时先摘除，重装即回到新列清单；
//   - 其他触发器引用被删列时：既不删触发器也不删列，告警点名（表/列/触发
//     器）后继续启动。退役列不得 brick 启动。
func dropColumnIfExists(table, column string) (bool, error) {
	var count int
	if err := DB.QueryRow("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name=?", table, column).Scan(&count); err != nil {
		return false, fmt.Errorf("failed to check %s.%s: %w", table, column, err)
	}
	if count == 0 {
		return false, nil
	}
	rows, err := DB.Query("SELECT name, COALESCE(sql,'') FROM sqlite_master WHERE type='trigger' AND tbl_name=?", table)
	if err != nil {
		return false, fmt.Errorf("failed to inspect triggers on %s: %w", table, err)
	}
	type tableTrigger struct{ name, sql string }
	triggers := make([]tableTrigger, 0)
	for rows.Next() {
		var trigger tableTrigger
		if err := rows.Scan(&trigger.name, &trigger.sql); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("failed to scan trigger on %s: %w", table, err)
		}
		triggers = append(triggers, trigger)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return false, fmt.Errorf("failed to iterate triggers on %s: %w", table, err)
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("failed to close trigger cursor on %s: %w", table, err)
	}
	for _, trigger := range triggers {
		if !triggerSQLReferencesColumn(trigger.sql, column) {
			continue
		}
		if strings.HasPrefix(trigger.name, "cluster_version_") {
			if _, err := DB.Exec(`DROP TRIGGER IF EXISTS "` + trigger.name + `"`); err != nil {
				return false, fmt.Errorf("failed to drop cluster trigger %s before dropping %s.%s: %w", trigger.name, table, column, err)
			}
			log.Printf("Dropped middleware-owned trigger %s (reinstalled from the registered column list at boot) before dropping %s.%s", trigger.name, table, column)
			continue
		}
		log.Printf("WARNING: keeping column %s.%s: trigger %s still references it; remove or rewrite that trigger, then restart to drop the column", table, column, trigger.name)
		return false, nil
	}
	if _, err := DB.Exec("ALTER TABLE " + table + " DROP COLUMN " + column); err != nil {
		return false, fmt.Errorf("failed to drop %s.%s: %w", table, column, err)
	}
	return true, nil
}

// triggerSQLReferencesColumn 以标识符边界判定触发器定义文本是否引用列
// （UPDATE OF 列单与 WHEN/正文同判）。子串匹配会把 status 误配进
// status_code 一类前缀共享名；大小写折叠与 SQLite 标识符不区分大小写一致。
func triggerSQLReferencesColumn(triggerSQL, column string) bool {
	haystack := strings.ToLower(triggerSQL)
	needle := strings.ToLower(column)
	for offset := 0; ; {
		idx := strings.Index(haystack[offset:], needle)
		if idx < 0 {
			return false
		}
		start, end := offset+idx, offset+idx+len(needle)
		before, after := byte(' '), byte(' ')
		if start > 0 {
			before = haystack[start-1]
		}
		if end < len(haystack) {
			after = haystack[end]
		}
		if !isIdentifierRune(before) && !isIdentifierRune(after) {
			return true
		}
		offset = end
	}
}

func isIdentifierRune(value byte) bool {
	return value == '_' || (value >= '0' && value <= '9') || (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
}

// migrateCrawlerSourcesID：初版 security_crawler_sources 建表漏了 id 主键
// （管理面 :id/flags 与 ORDER BY id 均依赖）。新库 CREATE 已含 id 直接跳过；
// 存量无 id 库整表重建并保留全部源行（无 FK 引用，单事务即可）。
func migrateCrawlerSourcesID() error {
	var hasID int
	if err := DB.QueryRow("SELECT COUNT(*) FROM pragma_table_info('security_crawler_sources') WHERE name='id'").Scan(&hasID); err != nil {
		return fmt.Errorf("inspect security_crawler_sources.id: %w", err)
	}
	if hasID > 0 {
		return nil
	}
	return withTableRebuild(context.Background(), "security_crawler_sources", func(tx *sql.Tx) error {
		if err := dropRebuildResidue(tx, "security_crawler_sources", "security_crawler_sources_with_id"); err != nil {
			return err
		}
		if _, err := tx.Exec(`CREATE TABLE security_crawler_sources_with_id (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL UNIQUE,
		display_name TEXT NOT NULL DEFAULT '',
		url TEXT NOT NULL DEFAULT '',
		format TEXT NOT NULL DEFAULT 'plain',
		update_enabled INTEGER NOT NULL DEFAULT 1,
		entry_count INTEGER NOT NULL DEFAULT 0,
		version TEXT NOT NULL DEFAULT '',
		update_status TEXT NOT NULL DEFAULT 'idle',
		message TEXT NOT NULL DEFAULT '',
		last_checked DATETIME,
		next_update DATETIME,
		trigger TEXT NOT NULL DEFAULT '',
		started_at DATETIME,
		finished_at DATETIME,
		consecutive_failures INTEGER NOT NULL DEFAULT 0,
		created_at DATETIME DEFAULT (datetime('now')),
		updated_at DATETIME DEFAULT (datetime('now'))
	);
	INSERT INTO security_crawler_sources_with_id (name,display_name,url,format,update_enabled,entry_count,version,update_status,message,last_checked,next_update,"trigger",started_at,finished_at,consecutive_failures,created_at,updated_at)
	SELECT name,display_name,url,format,update_enabled,entry_count,version,update_status,message,last_checked,next_update,"trigger",started_at,finished_at,consecutive_failures,created_at,updated_at FROM security_crawler_sources;
	DROP TABLE security_crawler_sources;
	ALTER TABLE security_crawler_sources_with_id RENAME TO security_crawler_sources;`); err != nil {
			return fmt.Errorf("rebuild security_crawler_sources: %w", err)
		}
		return nil
	})
}

// normalizeUsersIsEnabledDomain 把 users.is_enabled 的带外非两态值归一为 0/1：
// 用户读路径（ScanUserRow）以 bool 目标扫描该列，database/sql 的 driver.Bool
// 只接受 0/1——带外写入的其他整数值（2/-1）会让所有用户读取端点 500。
// 探测门 + 幂等（收敛库零命中跳过写）；纯域归一不 bump cluster_version。
func normalizeUsersIsEnabledDomain() error {
	if _, err := execMigrationWriteIfNeeded(updateWhere("users",
		"is_enabled=CASE WHEN is_enabled IN (0,1) THEN is_enabled ELSE (is_enabled<>0) END",
		"is_enabled NOT IN (0,1)")); err != nil {
		return fmt.Errorf("normalize users.is_enabled: %w", err)
	}
	return nil
}

func migrateUsersIsEnabledNotNull() error {
	var notNull int
	if err := DB.QueryRow("SELECT \"notnull\" FROM pragma_table_info('users') WHERE name='is_enabled'").Scan(&notNull); err != nil {
		return fmt.Errorf("inspect users.is_enabled: %w", err)
	}
	if notNull == 1 {
		return nil
	}
	return withTableRebuild(context.Background(), "users", func(tx *sql.Tx) error {
		if err := dropRebuildResidue(tx, "users", "users_not_null"); err != nil {
			return err
		}
		// 本迁移可被直接调用（测试/历史路径）而未经 newColumns 补列：先确认
		// is_setup_admin 在位，重建搬运语句才不会引用缺列。
		var hasFlag int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('users') WHERE name='is_setup_admin'`).Scan(&hasFlag); err != nil {
			return fmt.Errorf("inspect users.is_setup_admin: %w", err)
		}
		if hasFlag == 0 {
			if _, err := tx.Exec(`ALTER TABLE users ADD COLUMN is_setup_admin INTEGER NOT NULL DEFAULT 0`); err != nil {
				return fmt.Errorf("add users.is_setup_admin before rebuild: %w", err)
			}
		}
		if _, err := tx.Exec(`UPDATE users SET is_enabled=1 WHERE is_enabled IS NULL;
		CREATE TABLE users_not_null (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username VARCHAR(50) UNIQUE NOT NULL,
			password_hash VARCHAR(255) NOT NULL,
			role VARCHAR(20) NOT NULL DEFAULT 'user',
			display_name VARCHAR(100),
			is_enabled BOOLEAN NOT NULL DEFAULT 1,
			is_setup_admin INTEGER NOT NULL DEFAULT 0,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			last_login DATETIME,
			password_changed_at DATETIME,
			password_version INTEGER NOT NULL DEFAULT 0,
			mfa_enabled BOOLEAN DEFAULT 0,
			mfa_secret TEXT DEFAULT '',
			mfa_pending_secret TEXT DEFAULT '',
			mfa_recovery_codes TEXT DEFAULT '[]',
			mfa_last_timestep INTEGER DEFAULT 0,
			mfa_pending_fails INTEGER DEFAULT 0,
			login_failed_attempts INTEGER NOT NULL DEFAULT 0,
			login_locked_until TEXT,
			auth_provider TEXT NOT NULL DEFAULT 'local',
			oidc_subject TEXT DEFAULT '',
			oidc_issuer TEXT DEFAULT ''
		);
		INSERT INTO users_not_null (id,username,password_hash,role,display_name,is_enabled,is_setup_admin,created_at,last_login,password_changed_at,password_version,mfa_enabled,mfa_secret,mfa_pending_secret,mfa_recovery_codes,mfa_last_timestep,mfa_pending_fails,login_failed_attempts,login_locked_until,auth_provider,oidc_subject,oidc_issuer)
		SELECT id,username,password_hash,role,display_name,is_enabled,COALESCE(is_setup_admin,0),created_at,last_login,password_changed_at,password_version,mfa_enabled,mfa_secret,mfa_pending_secret,mfa_recovery_codes,mfa_last_timestep,mfa_pending_fails,login_failed_attempts,login_locked_until,auth_provider,oidc_subject,oidc_issuer FROM users;
		DROP TABLE users;
		ALTER TABLE users_not_null RENAME TO users;`); err != nil {
			return fmt.Errorf("rebuild users table: %w", err)
		}
		return nil
	})
}

// migrateSecurityPoliciesNullable：历史 NOT-NULL 窗口期建库的
// security_policies 四列（geoip_countries/geoip_mode/waf_check_response/
// block_status_code）永久停留 NOT NULL——fresh CREATE 与 newColumns 迁移
// 现均为可空，但二者对「列已存在」的窗口期库都不生效，无收敛路径；NOT NULL
// 形态会拒绝 restoreTable/快照通道携带的 NULL 行（与 :757 刻意可空口径
// 冲突）。检测任一列 notnull=1 即整表重建为当前 fresh CREATE 形状并保数据，
// 幂等：已收敛的库四列 notnull=0，直接返回。
func migrateSecurityPoliciesNullable() error {
	var notNullCount int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('security_policies')
		WHERE name IN ('geoip_countries','geoip_mode','waf_check_response','block_status_code') AND "notnull"=1`).Scan(&notNullCount); err != nil {
		return fmt.Errorf("inspect security_policies nullability: %w", err)
	}
	if notNullCount == 0 {
		return nil
	}
	if err := withTableRebuild(context.Background(), "security_policies", func(tx *sql.Tx) error {
		if err := dropRebuildResidue(tx, "security_policies", "security_policies_new"); err != nil {
			return err
		}
		// CC 动作两列经补列通道到达；直接调本迁移的 legacy 库（测试/带外）
		// 可能尚未补列——SELECT 侧按列存在性取列值或字面量默认，避免 no such column。
		hasCol := func(col string) bool {
			var n int
			_ = tx.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('security_policies') WHERE name=?`, col).Scan(&n)
			return n > 0
		}
		ccActionSel, ccWaitSel := "'challenge'", "0"
		if hasCol("cc_trigger_action") {
			ccActionSel = "COALESCE(cc_trigger_action,'challenge')"
		}
		if hasCol("cc_queue_wait_sec") {
			ccWaitSel = "COALESCE(cc_queue_wait_sec,0)"
		}
		// 默认策略身份列同属补列通道：直接调本迁移的 legacy 库可能尚未补列。
		defaultPolicySel := "0"
		if hasCol("is_default_policy") {
			defaultPolicySel = "COALESCE(is_default_policy,0)"
		}
		// rule_pack_refs 与 CC 阈值两列同属补列通道：直接调本迁移的 legacy 库
		// 可能尚未补列，SELECT 侧按列存在性取列值或 fresh DDL 默认值
		//（与上方 CC/默认策略列同法）。拷贝清单缺列会把显式值静默重置为
		// fresh DDL 默认（rule_pack 引用清空、CC 阈值回默认），机器守卫
		// （TestSecurityPoliciesRebuild_copylistCoversAllColumns）钉「拷贝清单
		// =表列全集」。
		rulePackRefsSel := "'[]'"
		if hasCol("rule_pack_refs") {
			rulePackRefsSel = "COALESCE(rule_pack_refs,'[]')"
		}
		ccMinReqSel := fmt.Sprintf("%d", DefaultCCMinRequests)
		if hasCol("cc_min_requests") {
			ccMinReqSel = fmt.Sprintf("COALESCE(cc_min_requests,%d)", DefaultCCMinRequests)
		}
		// 场景防护三列同属补列通道：直接调本迁移的 legacy 库可能尚未补列，
		// SELECT 侧按列存在性取列值或 fresh DDL 默认（与上方 CC/默认策略列同法）。
		ccPathRulesSel := "'[]'"
		if hasCol("cc_path_rules") {
			ccPathRulesSel = "COALESCE(cc_path_rules,'[]')"
		}
		queueConfigSel := "'{}'"
		if hasCol("queue_config") {
			queueConfigSel = "COALESCE(queue_config,'{}')"
		}
		crsDirectionSel := "'both'"
		if hasCol("crs_direction") {
			crsDirectionSel = "COALESCE(crs_direction,'both')"
		}
		cc4xxCountSel := fmt.Sprintf("%d", DefaultCC4xxCount)
		if hasCol("cc_4xx_count") {
			cc4xxCountSel = fmt.Sprintf("COALESCE(cc_4xx_count,%d)", DefaultCC4xxCount)
		}
		// 响应安全头十列同属补列通道：直接调本迁移的 legacy 库可能尚未补列，
		// SELECT 侧按列存在性取列值或 fresh DDL 默认值（与上方 CC/默认策略列同法）。
		responseHeaderSels := make([]string, 0, 10)
		for _, column := range []struct{ name, fallback string }{
			{"response_headers_x_content_type_options", "'off'"},
			{"response_headers_referrer_policy", "'off'"},
			{"response_headers_x_frame_options", "'off'"},
			{"response_headers_hsts_enabled", "0"},
			{"response_headers_hsts_max_age", "0"},
			{"response_headers_hsts_include_subdomains", "0"},
			{"response_headers_csp_mode", "'off'"},
			{"response_headers_csp_value", "''"},
			{"response_headers_csp_template", "'custom'"},
			{"response_headers_csp_config", "'{}'"},
		} {
			if hasCol(column.name) {
				responseHeaderSels = append(responseHeaderSels, fmt.Sprintf("COALESCE(%s,%s)", column.name, column.fallback))
			} else {
				responseHeaderSels = append(responseHeaderSels, column.fallback)
			}
		}
		// rebuild 必须与「fresh CREATE + newColumns 稳态」同形状并搬运其数据
		//（含人机/CC 十列——它们只经补列通道到达，fresh DDL 不携带）——
		// 陈旧 DDL 会把同一 runMigrations 早前 newColumns 刚加的列丢掉
		//（窗口期库首启安全策略子系统整体 no such column / 人机 CC 配置丢失）。
		if _, err := tx.Exec(fmt.Sprintf(`CREATE TABLE security_policies_new (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			description TEXT DEFAULT '',
			mode TEXT DEFAULT 'off',
			anomaly_threshold INTEGER DEFAULT %d,
			ip_acl_mode TEXT DEFAULT '',
			ip_acl_list TEXT DEFAULT '[]',
			ip_acl_enabled BOOLEAN DEFAULT FALSE,
			ip_whitelist TEXT DEFAULT '[]',
			ip_blacklist TEXT DEFAULT '[]',
			crs_rule_groups TEXT DEFAULT '[]',
			crs_excluded_rules TEXT DEFAULT '[]',
			custom_rules TEXT DEFAULT '[]',
			block_page_id INTEGER DEFAULT 0,
			block_status_code INTEGER DEFAULT 0,
			block_response_mode TEXT DEFAULT 'auto',
			rule_pack_refs TEXT DEFAULT '[]',
			enabled BOOLEAN DEFAULT TRUE,
			updated_by INTEGER DEFAULT 0,
			created_at DATETIME DEFAULT (datetime('now')),
			updated_at DATETIME DEFAULT (datetime('now')),
			ip_whitelist_enabled INTEGER DEFAULT 1,
			geoip_countries TEXT DEFAULT '[]',
			geoip_mode TEXT DEFAULT 'deny',
			waf_check_response INTEGER DEFAULT 0,
			log_request_body INTEGER DEFAULT 0,
			ip_acl_list_refs TEXT DEFAULT '[]',
			ip_whitelist_refs TEXT DEFAULT '[]',
			policy_type TEXT NOT NULL DEFAULT '',
			trust_detection BOOLEAN NOT NULL DEFAULT 0,
			geoip_crawler_exempt INTEGER NOT NULL DEFAULT 0,
			geoip_crawler_engines TEXT NOT NULL DEFAULT '[]',
			human_verify_mode TEXT NOT NULL DEFAULT 'off',
			human_verify_type TEXT NOT NULL DEFAULT '%s',
			human_verify_ttl INTEGER NOT NULL DEFAULT %d,
			human_exempt_paths TEXT NOT NULL DEFAULT '[]',
			cc_detect_enabled INTEGER NOT NULL DEFAULT 0,
			cc_rps_limit INTEGER NOT NULL DEFAULT %d,
			cc_rps_window INTEGER NOT NULL DEFAULT %d,
			cc_4xx_ratio INTEGER NOT NULL DEFAULT %d,
			cc_min_requests INTEGER NOT NULL DEFAULT %d,
			cc_4xx_count INTEGER NOT NULL DEFAULT %d,
			cc_session_anomaly INTEGER NOT NULL DEFAULT 0,
			cc_session_ua_threshold INTEGER NOT NULL DEFAULT %d,
			cc_trigger_action TEXT NOT NULL DEFAULT 'challenge',
			cc_queue_wait_sec INTEGER NOT NULL DEFAULT 0,
			is_default_policy INTEGER NOT NULL DEFAULT 0,
			response_headers_x_content_type_options TEXT NOT NULL DEFAULT 'off',
			response_headers_referrer_policy TEXT NOT NULL DEFAULT 'off',
			response_headers_x_frame_options TEXT NOT NULL DEFAULT 'off',
			response_headers_hsts_enabled BOOLEAN NOT NULL DEFAULT 0,
			response_headers_hsts_max_age INTEGER NOT NULL DEFAULT 0,
			response_headers_hsts_include_subdomains BOOLEAN NOT NULL DEFAULT 0,
			response_headers_csp_mode TEXT NOT NULL DEFAULT 'off',
			response_headers_csp_value TEXT NOT NULL DEFAULT '',
			response_headers_csp_template TEXT NOT NULL DEFAULT 'custom',
			response_headers_csp_config TEXT NOT NULL DEFAULT '{}',
			cc_path_rules TEXT NOT NULL DEFAULT '[]',
			queue_config TEXT NOT NULL DEFAULT '{}',
			crs_direction TEXT NOT NULL DEFAULT 'both'
		);
		INSERT INTO security_policies_new (id,name,description,mode,anomaly_threshold,ip_acl_mode,ip_acl_list,ip_acl_enabled,
			ip_whitelist,ip_blacklist,crs_rule_groups,crs_excluded_rules,
			custom_rules,block_page_id,block_status_code,block_response_mode,rule_pack_refs,enabled,updated_by,created_at,updated_at,ip_whitelist_enabled,geoip_countries,geoip_mode,waf_check_response,
			log_request_body,ip_acl_list_refs,ip_whitelist_refs,policy_type,trust_detection,geoip_crawler_exempt,geoip_crawler_engines,
			human_verify_mode,human_verify_type,human_verify_ttl,human_exempt_paths,
			cc_detect_enabled,cc_rps_limit,cc_rps_window,cc_4xx_ratio,cc_min_requests,cc_4xx_count,cc_session_anomaly,cc_session_ua_threshold,cc_trigger_action,cc_queue_wait_sec,is_default_policy,
			response_headers_x_content_type_options,response_headers_referrer_policy,response_headers_x_frame_options,
			response_headers_hsts_enabled,response_headers_hsts_max_age,response_headers_hsts_include_subdomains,
			response_headers_csp_mode,response_headers_csp_value,response_headers_csp_template,response_headers_csp_config,
			cc_path_rules,queue_config,crs_direction)
		SELECT id,name,description,mode,anomaly_threshold,ip_acl_mode,ip_acl_list,ip_acl_enabled,
			ip_whitelist,ip_blacklist,crs_rule_groups,crs_excluded_rules,
			custom_rules,block_page_id,block_status_code,COALESCE(block_response_mode,'auto'),%s,enabled,updated_by,created_at,updated_at,COALESCE(ip_whitelist_enabled,1),geoip_countries,geoip_mode,waf_check_response,
			COALESCE(log_request_body,0),COALESCE(ip_acl_list_refs,'[]'),COALESCE(ip_whitelist_refs,'[]'),policy_type,COALESCE(trust_detection,0),COALESCE(geoip_crawler_exempt,0),COALESCE(geoip_crawler_engines,'[]'),
			COALESCE(human_verify_mode,'off'),COALESCE(human_verify_type,'%s'),COALESCE(human_verify_ttl,%d),COALESCE(human_exempt_paths,'[]'),
			COALESCE(cc_detect_enabled,0),COALESCE(cc_rps_limit,%d),COALESCE(cc_rps_window,%d),COALESCE(cc_4xx_ratio,%d),%s,%s,COALESCE(cc_session_anomaly,0),COALESCE(cc_session_ua_threshold,%d),%s,%s,%s,
			%s,%s,%s,%s
		FROM security_policies;
		DROP TABLE security_policies;
		ALTER TABLE security_policies_new RENAME TO security_policies;`, DefaultAnomalyThreshold,
			DefaultHumanVerifyType, DefaultHumanVerifyTTL, DefaultCCRPSLimit, DefaultCCRPSWindow, DefaultCC4xxRatio, DefaultCCMinRequests, DefaultCC4xxCount, DefaultCCSessionUAThreshold,
			rulePackRefsSel, DefaultHumanVerifyType, DefaultHumanVerifyTTL, DefaultCCRPSLimit, DefaultCCRPSWindow, DefaultCC4xxRatio,
			ccMinReqSel, cc4xxCountSel, DefaultCCSessionUAThreshold,
			ccActionSel, ccWaitSel, defaultPolicySel, strings.Join(responseHeaderSels, ","),
			ccPathRulesSel, queueConfigSel, crsDirectionSel)); err != nil {
			return fmt.Errorf("rebuild security_policies table: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	log.Printf("Rebuilt security_policies with nullable geoip/waf columns (converged %d NOT NULL columns)", notNullCount)
	return nil
}

// queryDuplicateLbRulesCaddyIDs 返回重复 caddy_id 的字面清单（去重留痕用），
// 顺序稳定便于审计对照；最多取 20 个以免单条审计详情失控（超出截断提示）。
func queryDuplicateLbRulesCaddyIDs(ctx context.Context) ([]string, error) {
	rows, err := DB.QueryContext(ctx, `SELECT COALESCE(caddy_id,'') FROM lb_rules
		GROUP BY caddy_id HAVING COUNT(*) > 1 ORDER BY caddy_id LIMIT 20`)
	if err != nil {
		return nil, fmt.Errorf("failed to inspect duplicate lb_rules caddy_id before primary key migration: %w", err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to scan duplicate lb_rules caddy_id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate duplicate lb_rules caddy_id: %w", err)
	}
	return ids, nil
}

// lbRulesSurvivorRankingSQL 是「同 caddy_id 组内保留优先级」的单源：去重删除
// （rn>1 的行）与 upstream 改挂（rn>1 → rn=1）共用同一窗口排序，改排序不会让
// 两者指向不同的保留行。
const lbRulesSurvivorRankingSQL = `SELECT rowid AS rowid, id, caddy_id, ROW_NUMBER() OVER (
			PARTITION BY caddy_id
			ORDER BY COALESCE(updated_at, created_at, '') DESC, COALESCE(id, 0) DESC
		) AS rn
		FROM lb_rules`

// lbRulesDedupeSQL 是 lb_rules 主键重建（id → caddy_id）前的去重语句：旧表
// caddy_id 无唯一约束（仅重建后成为 PK），旧版本导入/手改/历史竞态都可能留下
// 同 caddy_id 的多行——不先去重则 INSERT 主键冲突 → 回滚 → runMigrations 上抛
// → **启动永久失败**（只能人工改库）。保留「最近更新 > 最大 id」一行：upstreams/
// path_rules 以 caddy_id 关联，行级副本丢失不影响被引用关系，仅旧配置文本被
// 较新版本取代。与同族 nodes/cert_jobs/IP 名单去重同口径（迁移前先去重）。
// 被删行的 upstream 由 lbRulesUpstreamRemapSQL 先改挂到保留行——否则拷贝阶段
// 的 JOIN 按旧整数 rule_id 只认保留行，被删行的上游静默消失（少一个后端）。
const lbRulesDedupeSQL = `DELETE FROM lb_rules WHERE rowid NOT IN (
	SELECT rowid FROM (` + lbRulesSurvivorRankingSQL + `) WHERE rn = 1
)`

// lbRulesUpstreamRemapSQL 把将被去重删除的规则行上的 upstream 改挂到该 caddy_id
// 的保留行：并集语义（全部上游行保留，行 id/顺序不变），不丢行也不产生重复行
// 判定——合流后的上游集合=两条重复行上游的并集，取决于库中原有数据而非执行序。
const lbRulesUpstreamRemapSQL = `UPDATE upstreams SET rule_id = (
		SELECT keep.id FROM (` + lbRulesSurvivorRankingSQL + `) keep
		WHERE keep.rn = 1
		  AND keep.caddy_id = (SELECT dropped.caddy_id FROM lb_rules dropped WHERE dropped.id = upstreams.rule_id)
	)
	WHERE rule_id IN (SELECT id FROM (` + lbRulesSurvivorRankingSQL + `) WHERE rn > 1)`

// nodesDedupeSQL 是 nodes 整表重建前的去重语句。
// 旧实现只保留 MIN(id)——若重复行里低 id 是旧的未批准行、被删的高 id 才是
// 已批准/持 cluster_token_hash/registration_secret 的当前节点，升级后该节点
// 直接从注册表消失（需重新注册/审批，令牌与 last_seen 一并丢失）。
// 现按「已批准 > 持令牌/注册密钥 > 最近上报 > 最小 id」保留，与两处历史升级
// 路径共用本条单源语句（此前逐字复制两份）。
const nodesDedupeSQL = `DELETE FROM nodes WHERE id NOT IN (
	SELECT id FROM (
		SELECT id, ROW_NUMBER() OVER (
			PARTITION BY ip_address, port
			ORDER BY
				IIF(is_approved IN ('1', 1), 1, 0) DESC,
				IIF(COALESCE(NULLIF(cluster_token_hash, ''), NULLIF(registration_secret, '')) IS NULL, 0, 1) DESC,
				COALESCE(last_seen, '') DESC,
				id ASC
		) AS rn
		FROM nodes
	) WHERE rn = 1
)`

// dedupeNodesTx 在 nodes 重建事务内执行去重并返回删除条数（去重语句单源）。
// 留痕归调用方在事务提交成功后统一执行（recordNodesDedupeAudit）——回滚的
// 迁移不得留下「已删行」记录。
// nodesDedupeExecer 是去重语句的最小执行面：*sql.Tx 与测试替身（构造
// RowsAffected 失败形态）均满足——错误传播路径不借助驱动行为漂移才能自动化。
type nodesDedupeExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func dedupeNodesTx(tx nodesDedupeExecer) (int64, error) {
	result, err := tx.Exec(nodesDedupeSQL)
	if err != nil {
		return 0, fmt.Errorf("dedupe nodes: %w", err)
	}
	removed, rowsErr := result.RowsAffected()
	if rowsErr != nil {
		// 吞错会把「已删 N 行」伪装成「删了 0 行」——recordNodesDedupeAudit 在
		// removed<=0 时直接 return，节点从注册表消失的原因就此在操作审计中缺失
		//（该审计存在的理由）。口径边界：仓内另有若干 RowsAffected 调用刻意
		// 吞错——它们的结果仅用于日志/审计条数或按「未知」继续（配 warn 留痕），
		// 不参与控制流；这里上抛是因为计数就是审计内容本身。
		return 0, fmt.Errorf("dedupe nodes: read rows affected: %w", rowsErr)
	}
	return removed, nil
}

// recordNodesDedupeAudit 在 nodes 重建提交后为去重删行留痕：被删行可能连同
// cluster_token_hash/registration_secret 一起消失（认证侧按 nodes.id 取注册
// 密钥，行没了即认证失败），只写进程 stdout 会让「节点为何从注册表消失、
// 为何需重新注册」在操作日志里不可追溯。与 cert_jobs/IP 名单去重、孤儿
// path_rules/upstream 清理同口径落「全操作审计」。
func recordNodesDedupeAudit(removed int64) {
	if removed <= 0 {
		return
	}
	detail, _ := i18n.Text("audit.migrateNodesDeduped", removed)
	log.Print("WARN: " + detail)
	recordSystemAudit("启动迁移", "集群节点", "audit.migrateNodesDeduped", removed)
}

// ensureDefaultCAProviders 播种内置 CA 提供商（marker 门，一次性）。四条语句
// ——INSERT 两条、SELECT Let's Encrypt id、UPDATE 默认 CA、写 marker——必须同
// 事务：分步自动提交时中途失败/进程被杀会留下「提供商已存在 + marker 未写」，
// 下次启动因 caCount>0 跳过播种却写入 marker，default_ca_provider_id 永久停
// 在 0——GetDefaultCAProvider 把 0 归为「首个启用提供商」，默认签发商从播种
// 意图的 Let's Encrypt 静默漂移成 ZeroSSL（限额/端点策略不同），无错误、无
// 审计且 marker 阻断自愈。
func ensureDefaultCAProviders() error {
	var caSeeded int
	if err := DB.QueryRow(`SELECT COALESCE(ca_providers_seeded,0) FROM global_config WHERE id=1`).Scan(&caSeeded); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("failed to read CA provider seed marker: %w", err)
	}
	if caSeeded != 0 {
		return nil
	}
	var caCount int
	if err := DB.QueryRow("SELECT COUNT(*) FROM ca_providers").Scan(&caCount); err != nil {
		return fmt.Errorf("failed to count CA providers: %w", err)
	}
	seeded := false
	if err := withWriteTx("seed default CA providers", func(tx *sql.Tx) error {
		if caCount == 0 {
			if _, err := tx.Exec(`
				INSERT INTO ca_providers (name, provider, directory_url, credentials, max_concurrent, min_interval_ms, enabled)
				VALUES
					('ZeroSSL', 'zerossl', 'https://acme.zerossl.com/v2/DV90', '{}', 1, 10000, 1),
					('Let''s Encrypt', 'letsencrypt', 'https://acme-v02.api.letsencrypt.org/directory', '{}', 2, 5000, 1)
			`); err != nil {
				return fmt.Errorf("failed to seed CA providers: %w", err)
			}
			// LastInsertId returns the last row of the multi-row insert (Let's Encrypt),
			// so look up Let's Encrypt's actual ID directly and set it as the default.
			var leid int64
			if err := tx.QueryRow("SELECT id FROM ca_providers WHERE provider = 'letsencrypt' ORDER BY id LIMIT 1").Scan(&leid); err != nil {
				return fmt.Errorf("failed to find seeded Let's Encrypt provider: %w", err)
			}
			res, err := tx.Exec("UPDATE global_config SET default_ca_provider_id = ? WHERE id = 1", leid)
			if err != nil {
				return fmt.Errorf("failed to set default CA provider: %w", err)
			}
			rowsAffected, err := res.RowsAffected()
			if err != nil {
				return fmt.Errorf("failed to read default CA provider update result: %w", err)
			}
			if rowsAffected == 0 {
				return fmt.Errorf("failed to set default CA provider: global config singleton not found")
			}
			seeded = true
		}
		if _, err := tx.Exec(`UPDATE global_config SET ca_providers_seeded=1 WHERE id=1`); err != nil {
			return fmt.Errorf("failed to record CA provider seed marker: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	if seeded {
		log.Print("已播种默认 CA 提供商（ZeroSSL / Let's Encrypt）")
	}
	return nil
}

// migrateNodesModeLegacy：nodes.mode 的唯一写点（注册路径）恒写 'slave'，
// 主节点巡检按 mode='slave' 过滤。旧构建导入/带外直改遗留的其它取值既让该
// 节点永久退出离线/滞后判定，又会让当前版本导出的自备份在导入行级门被拒
// （实例无法还原自己的备份）。启动收敛为 'slave'（幂等，收敛库零写）；
// 导出侧 sanitizeNodeRowsForExport 同口径归一，杜绝再次自毒。
func migrateNodesModeLegacy() error {
	write := migrationWrite{
		table: "nodes",
		where: "COALESCE(mode,'')<>'slave'",
		write: "UPDATE nodes SET mode='slave' WHERE COALESCE(mode,'')<>'slave'",
	}
	result, err := execMigrationWriteIfNeeded(write)
	if err != nil {
		return fmt.Errorf("normalize legacy nodes.mode: %w", err)
	}
	if result == nil {
		return nil
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read normalized legacy nodes.mode count: %w", err)
	}
	if affected == 0 {
		return nil
	}
	detail, _ := i18n.Text("audit.migrateNodesModeNormalized", affected)
	log.Print(detail)
	recordSystemAudit("启动迁移", "集群节点", "audit.migrateNodesModeNormalized", affected)
	return nil
}

func migrateNodesDeadColumns() error {
	var legacyColumns int
	if err := DB.QueryRow("SELECT COUNT(*) FROM pragma_table_info('nodes') WHERE name IN ('sync_enabled','sync_scope')").Scan(&legacyColumns); err != nil {
		return fmt.Errorf("inspect nodes legacy columns: %w", err)
	}
	if legacyColumns == 0 {
		return nil
	}
	var removed int64
	err := withTableRebuild(context.Background(), "nodes", func(tx *sql.Tx) error {
		// 重建目标对齐新 schema(无 master_id/自引用 FK,idx_nodes_master；
		// 补 UNIQUE(ip,port))——master_id 死列经本路径与 migrateNodesDropMasterID
		// 双路径收敛为同一形态。
		// 重建 DDL 必须携 server_map_lat/lon 并 COALESCE 保值——
		// 此前漏列，升级重建丢坐标（第二次 ensureNewColumns 仅以默认 0 补回 schema，
		// 值已丢失）。
		// DDL 与拷贝 SELECT 抽到 nodesRebuildDDL/
		// nodesRebuildCopySQL 单源——本路径与 migrateNodesDropMasterID 曾各自
		// 手写一份并已文本分叉（cluster_token_delivered DEFAULT 0/FALSE），
		// 未来给 nodes 加列只需改单源。
		if err := dropRebuildResidue(tx, "nodes", "nodes_without_legacy_sync"); err != nil {
			return err
		}
		deduped, dedupeErr := dedupeNodesTx(tx)
		if dedupeErr != nil {
			return dedupeErr
		}
		removed = deduped
		if _, err := tx.Exec(nodesRebuildDDL("nodes_without_legacy_sync") + nodesRebuildCopySQL("nodes_without_legacy_sync") + `
		DROP TABLE nodes;
		ALTER TABLE nodes_without_legacy_sync RENAME TO nodes;
		`); err != nil {
			return fmt.Errorf("rebuild nodes table: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	recordNodesDedupeAudit(removed)
	return nil
}

// nodesRebuildDDL 与 nodesRebuildCopySQL 是 nodes 整表重建的唯一 DDL 单源
// 两条历史升级路径——migrateNodesDeadColumns
// （legacy sync 列）与 migrateNodesDropMasterID（master_id 死列）——共用本形态，
// 杜绝「加列只改一处、另一条升级路径静默丢值」（丢过
// server_map_lat/lon）。target 为迁移期临时表名。
//
// 列集合关系与 fresh CREATE（createTables）**不是**包含关系：本 DDL 携带
// access_url 等「重建后新增列」，而 fresh 建表的初始列集不含它们——fresh 稳态
// 靠 newColumns 补列补齐（旧注释「fresh 是超集」与事实相反）。真正的约束是
// 双向覆盖：新增列须同时登记 newColumns（存量库补列）与本 DDL（重建保留），
// 由 db_truth_defaults_test 的 nodes 全形 parity 钉测（fresh/重建两种稳态逐列
// 比对 name/type/notnull/default/pk）与反方向 fresh→registry 门共同把守。
func nodesRebuildDDL(target string) string {
	return `CREATE TABLE ` + target + ` (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name VARCHAR(100) NOT NULL,
		mode VARCHAR(10) NOT NULL DEFAULT 'slave',
		ip_address VARCHAR(45) NOT NULL,
		port INTEGER DEFAULT 8000,
		protocol VARCHAR(10) DEFAULT 'http',
		access_url VARCHAR(255) DEFAULT '',
		is_approved BOOLEAN DEFAULT FALSE,
		sync_interval INTEGER DEFAULT 60,
		status VARCHAR(20) DEFAULT 'offline',
		cluster_token_hash VARCHAR(64),
		registration_secret VARCHAR(64),
		registration_secret_expires_at DATETIME,
		cluster_token_delivered BOOLEAN DEFAULT FALSE,
		reported_version INTEGER DEFAULT 0,
		health_json TEXT,
		last_sync_at DATETIME,
		last_sync_error TEXT,
		last_seen DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		server_map_lat REAL NOT NULL DEFAULT 0,
		server_map_lon REAL NOT NULL DEFAULT 0,
		UNIQUE(ip_address, port)
	);`
}

// nodesRebuildCopySQL 与 nodesRebuildDDL 同源配套：列清单与 COALESCE 归一
// 必须逐项对应（mode/protocol/access_url/坐标在存量脏行上可能为 NULL，重建
// 时归一到当前默认，避免 NOT NULL 列拒绝拷贝）。
// status/cluster_token_delivered/sync_interval 三列随重建原样搬运——三列
// 长期保留（旧备份/旧快照回放兼容契约，见 fresh DDL 头注释），重建不得丢列。
func nodesRebuildCopySQL(target string) string {
	return `INSERT INTO ` + target + ` (id,name,mode,ip_address,port,protocol,access_url,is_approved,sync_interval,status,cluster_token_hash,registration_secret,registration_secret_expires_at,cluster_token_delivered,reported_version,health_json,last_sync_at,last_sync_error,last_seen,created_at,server_map_lat,server_map_lon)
		SELECT id,name,COALESCE(mode,'slave'),ip_address,port,COALESCE(protocol,'http'),COALESCE(access_url,''),is_approved,sync_interval,status,cluster_token_hash,registration_secret,registration_secret_expires_at,cluster_token_delivered,reported_version,health_json,last_sync_at,last_sync_error,last_seen,created_at,COALESCE(server_map_lat,0),COALESCE(server_map_lon,0) FROM nodes;`
}

// oidcIdentityIndexScans / Skips 启动期查重路径的观测计数：Scans=真正执行了
// users 全表 GROUP BY 查重的次数，Skips=命中 sqlite_master 唯一索引直接跳过的
// 次数（每次重启 +1）。仅测试消费（与 securityEventsTransactionIndex* 同形）。
var (
	oidcIdentityIndexScans atomic.Int64
	oidcIdentityIndexSkips atomic.Int64
)

// oidcDupIdentityMarkerColumn 是「已告警的重复 OIDC 身份集合」指纹列
// （global_config，newColumns 登记）。空串=未告警或冲突已解除。
const oidcDupIdentityMarkerColumn = "oidc_dup_identity_fp"

// readOIDCDupIdentityMarker 读已告警指纹：读失败返回错误交由调用方点名留痕
// 后按「未告警」处理——错误与「确无已告警指纹」是两种状态，静默折叠成空串
// 会让「同一重复集合只留一条审计」失效且无排查线索（与威胁名单占名冲突
// 指纹同族同口径）。
func readOIDCDupIdentityMarker() (string, error) {
	var stored string
	if err := DB.QueryRow(`SELECT COALESCE(` + oidcDupIdentityMarkerColumn + `,'') FROM global_config WHERE id=1`).Scan(&stored); err != nil {
		return "", err
	}
	return stored, nil
}

// writeOIDCDupIdentityMarker 写指纹；失败只告警不阻断启动（下次启动重报）。
// UPDATE 命中 0 行=global_config 单行缺失或不可写，同样只告警。
func writeOIDCDupIdentityMarker(fingerprint string) {
	res, err := DB.Exec(`UPDATE global_config SET `+oidcDupIdentityMarkerColumn+`=? WHERE id=1`, fingerprint)
	if err != nil {
		log.Printf("启动迁移：OIDC 重复身份告警指纹写入失败（下次启动将重报）: %v", err)
		return
	}
	if n, rerr := res.RowsAffected(); rerr == nil && n == 0 {
		log.Printf("WARN: 启动迁移：global_config 单行缺失或不可写，OIDC 重复身份告警指纹无法持久化（下次启动将重报）")
	}
}

// migrateOidcIdentityUniqueIndex：OIDC 身份三元组唯一
// 索引——JIT 开户在并发回调窗口（双请求同走 no-rows 分支）下可产生重复
// (oidc_issuer, oidc_subject) 行，命中 SELECT 无 ORDER BY 时取行不确定，会话
// 随机落到重复行之一。partial 索引只约束 auth_provider='oidc' 且 subject 非空
// 的行，本地用户与历史空串行不受影响。安全阀：建索引前先查重，存量库存在
// 重复身份则跳过建索引并告警（绝不因历史脏数据拖垮启动；重复行需人工合并/
// 清理后重启自动建索引）。幂等：IF NOT EXISTS，重跑零开销。
func migrateOidcIdentityUniqueIndex() error {
	// 先探测唯一索引是否在位：唯一部分索引一旦建立，其约束域
	// （auth_provider='oidc' AND oidc_subject<>''）内不可能存在重复身份
	// （写入侧即被拒绝），全表 GROUP BY 查重没有任何可发现对象——直接跳过
	// （与 ensureSecurityEventsTransactionIndex / migrateSystemIPListUniqueIndex
	// 同款探测门）。存量库（索引缺失）才进入查重+建索引路径。历史重复身份库
	// 每次启动重复告警的噪声也随之一并消除。
	_, matches, err := uniqueIndexState(DB, "u_oidc_identity", oidcIdentityIndexSQL)
	if err != nil {
		return fmt.Errorf("inspect u_oidc_identity index: %w", err)
	}
	if matches {
		oidcIdentityIndexSkips.Add(1)
		return nil
	}
	oidcIdentityIndexScans.Add(1)
	rows, err := DB.Query(`SELECT oidc_issuer, oidc_subject, COUNT(*) FROM users
		WHERE auth_provider='oidc' AND oidc_subject<>'' GROUP BY oidc_issuer, oidc_subject HAVING COUNT(*)>1`)
	if err != nil {
		return fmt.Errorf("inspect duplicate oidc identities: %w", err)
	}
	var duplicates []string
	for rows.Next() {
		var issuer, subject string
		var count int
		if err := rows.Scan(&issuer, &subject, &count); err != nil {
			rows.Close()
			return fmt.Errorf("scan duplicate oidc identities: %w", err)
		}
		duplicates = append(duplicates, fmt.Sprintf("%s/%s×%d", issuer, subject, count))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate duplicate oidc identities: %w", err)
	}
	if len(duplicates) > 0 {
		fingerprint := strings.Join(duplicates, ", ")
		log.Printf("WARN: users 表存在重复 OIDC 身份(%s)，跳过 u_oidc_identity 唯一索引创建——请人工合并/清理重复行后重启", fingerprint)
		// 该僵持态只能人工处置（合并/删除重复行后重启），每次重启都重写一条
		// 一模一样的审计会冲淡真实信号——指纹命中只留 WARN，指纹变化（新增
		// 重复或人工部分合并后残留）才重报。账号面板据此可见「为何登录身份
		// 可能落到不同行」。读取失败按未告警继续（fail-open 不变），但点名留痕。
		stored, rerr := readOIDCDupIdentityMarker()
		if rerr != nil {
			log.Printf("WARN: 启动迁移：OIDC 重复身份告警指纹读取失败（按未告警继续，同一重复集合可能重报一条审计）: %v", rerr)
		}
		if rerr != nil || stored != fingerprint {
			recordSystemAudit("启动迁移", "用户", "audit.migrateOIDCDupIdentitySkipped", fingerprint)
			writeOIDCDupIdentityMarker(fingerprint)
		}
		return nil
	}
	// 冲突已解除（人工合并后重启）：清除指纹，未来复发可重新上报。
	if stored, rerr := readOIDCDupIdentityMarker(); rerr == nil && stored != "" {
		writeOIDCDupIdentityMarker("")
	}
	if err := ensureUniqueIndex(DB, "u_oidc_identity", oidcIdentityIndexSQL); err != nil {
		return fmt.Errorf("create u_oidc_identity index: %w", err)
	}
	return nil
}

func migrateLegacyDNSCredentials() error {
	// 逐列探测（只读，不取写锁）：历史中断可能只留下 dns_id 或 dns_key
	// 单列；旧实现要求两列同时存在，残形会被永久跳过。两列均不存在
	//（收敛库常态）时不开写事务——二次启动零写口径。
	var hasID, hasKey bool
	if err := DB.QueryRow(`SELECT
		EXISTS(SELECT 1 FROM pragma_table_info('certificate_configs') WHERE name='dns_id'),
		EXISTS(SELECT 1 FROM pragma_table_info('certificate_configs') WHERE name='dns_key')`).Scan(&hasID, &hasKey); err != nil {
		return fmt.Errorf("failed to check legacy certificate credential columns: %w", err)
	}
	if !hasID && !hasKey {
		return nil
	}
	if err := withWriteTx("legacy certificate credentials", func(tx *sql.Tx) error {
		if hasID || hasKey {
			idExpr, keyExpr := "''", "''"
			if hasID {
				idExpr = "COALESCE(dns_id,'')"
			}
			if hasKey {
				keyExpr = "COALESCE(dns_key,'')"
			}
			rows, err := tx.Query("SELECT id, " + idExpr + ", " + keyExpr + " FROM certificate_configs WHERE dns_credentials IS NULL OR dns_credentials = ''")
			if err != nil {
				return fmt.Errorf("failed to query legacy certificate credentials: %w", err)
			}
			type legacyCredential struct {
				id            int
				dnsID, dnsKey string
			}
			var credentials []legacyCredential
			for rows.Next() {
				var credential legacyCredential
				if err := rows.Scan(&credential.id, &credential.dnsID, &credential.dnsKey); err != nil {
					closeErr := rows.Close()
					return errors.Join(fmt.Errorf("failed to scan legacy certificate credentials: %w", err), closeErr)
				}
				credentials = append(credentials, credential)
			}
			if err := rows.Err(); err != nil {
				closeErr := rows.Close()
				return errors.Join(fmt.Errorf("failed to iterate legacy certificate credentials: %w", err), closeErr)
			}
			if err := rows.Close(); err != nil {
				return fmt.Errorf("failed to close legacy certificate credential rows: %w", err)
			}
			for _, credential := range credentials {
				if credential.dnsID == "" && credential.dnsKey == "" {
					continue
				}
				encoded, err := json.Marshal(map[string]string{"app_id": credential.dnsID, "app_token": credential.dnsKey})
				if err != nil {
					return fmt.Errorf("failed to encode legacy certificate credentials: %w", err)
				}
				if _, err := tx.Exec("UPDATE certificate_configs SET dns_credentials = ? WHERE id = ?", string(encoded), credential.id); err != nil {
					return fmt.Errorf("failed to migrate certificate credentials for config %d: %w", credential.id, err)
				}
			}
			// 值已迁入 dns_credentials 后同事务删除两份明文旧列：失败整体回滚，
			// 不出现「新值已提交但退役列仍随 SELECT * 备份外泄」的中间态。
			drop := ""
			if hasID {
				drop += "ALTER TABLE certificate_configs DROP COLUMN dns_id;"
			}
			if hasKey {
				drop += "ALTER TABLE certificate_configs DROP COLUMN dns_key;"
			}
			if drop != "" {
				if _, err := tx.Exec(drop); err != nil {
					return fmt.Errorf("failed to drop legacy certificate credential columns: %w", err)
				}
			}
		}
		return nil
	}); err != nil {
		return err
	}
	return nil
}

// readForeignKeysSetting 读取连接当前 foreign_keys 设置（0/1）。表重建
// 迁移临时关闭 foreign_keys 前先记原值，结束后还原原值而非无条件 =ON——
// 调用方若刻意保持关闭，迁移不得悄悄改写会话设置。
func readForeignKeysSetting(ctx context.Context, conn *sql.Conn) (int, error) {
	var setting int
	if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&setting); err != nil {
		return 0, err
	}
	return setting, nil
}

// restoreForeignKeysSetting 将连接 foreign_keys 还原为迁移前读到的原值。
func restoreForeignKeysSetting(ctx context.Context, conn *sql.Conn, setting int) error {
	_, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA foreign_keys=%d", setting))
	return err
}

// migrateLbRulesPrimaryKey rebuilds lb_rules and upstreams tables to use caddy_id as primary key
func migrateLbRulesPrimaryKey() error {
	// Check if lb_rules already has caddy_id as primary key (checked via pragma)
	var pkName string
	err := DB.QueryRow("SELECT name FROM pragma_table_info('lb_rules') WHERE pk = 1").Scan(&pkName)
	if err != nil {
		return fmt.Errorf("failed to check primary key: %w", err)
	}

	// If primary key is already 'caddy_id', nothing to do
	if pkName == "caddy_id" {
		log.Println("lb_rules already uses caddy_id as primary key")
		return nil
	}

	// 拷贝阶段的 INNER JOIN 会丢弃 FK OFF 历史期积累的孤儿 upstream（rule_id
	// 无对应规则）。计数放在事务内「去重 + upstream 改挂」之后（见下方），
	// 否则被去重删行的上游会被误算成孤儿、或反过来静默消失。
	var orphanUpstreams int

	log.Println("Migrating lb_rules to use caddy_id as primary key...")

	// 重复 caddy_id 的字面点名（去重前取，供提交后聚合留痕）。
	duplicateCaddyIDs, err := queryDuplicateLbRulesCaddyIDs(context.Background())
	if err != nil {
		return err
	}

	if err := withTableRebuild(context.Background(), "lb_rules", func(tx *sql.Tx) error {
		// 两条临时表同属本重建（lb_rules 与 upstreams）；旧构建残留的任一
		// 同名表都会让 CREATE 报 already exists。逐表按各自主表裁决数据副本
		// 风险——两张残留表的主表不同，不能共用 lb_rules 的空判据。
		if err := dropRebuildResidue(tx, "lb_rules", "lb_rules_new"); err != nil {
			return err
		}
		if err := dropRebuildResidue(tx, "upstreams", "upstreams_new"); err != nil {
			return err
		}
		// 去重前先把将被删除的重复规则行的 upstream 改挂到保留行：拷贝阶段
		// 按旧整数 rule_id JOIN 新表，未改挂的上游既不进新表也不计入孤儿统计
		// （静默丢后端）。
		if _, err := tx.Exec(lbRulesUpstreamRemapSQL); err != nil {
			return fmt.Errorf("remap upstreams of deduped lb_rules: %w", err)
		}
		// caddy_id 即将成为主键：先去重（否则 INSERT 主键冲突 → 回滚 →
		// 启动永久失败）。去重行数不参与任何分支（明确丢弃 result，
		// 不用 RowsAffected），只要求语句本身成功。
		if _, err := tx.Exec(lbRulesDedupeSQL); err != nil {
			return fmt.Errorf("dedupe lb_rules before primary key rebuild: %w", err)
		}
		// 改挂 + 去重之后计数，才等于拷贝阶段真正丢弃的行（历史孤儿）；
		// 计数失败整体回滚，不带着未知丢弃量提交。
		if err := tx.QueryRow(`SELECT COUNT(*) FROM upstreams u
			LEFT JOIN lb_rules r ON u.rule_id=r.id WHERE r.id IS NULL`).Scan(&orphanUpstreams); err != nil {
			return fmt.Errorf("failed to count orphan upstreams before lb_rules primary key migration: %w", err)
		}
		// Create new lb_rules table with caddy_id as primary key
		_, err = tx.Exec(`
		CREATE TABLE lb_rules_new (
			id INTEGER,
			name VARCHAR(100) NOT NULL,
			description VARCHAR(300),
			protocol VARCHAR(10) NOT NULL,
			domain VARCHAR(255),
			listen_port INTEGER NOT NULL,
			strategy VARCHAR(20) DEFAULT 'weighted_round_robin',
			dynamic_dns BOOLEAN DEFAULT FALSE,
			enable_dns_server BOOLEAN DEFAULT FALSE,
			dns_server VARCHAR(255) DEFAULT '',
			dns_family VARCHAR(20) DEFAULT 'ipv4',
			health_check_path VARCHAR(255),
			health_check_interval INTEGER NOT NULL DEFAULT 10,
			-- 重建 DDL 与 fresh CREATE 同形——健康检查族五列
			-- 均为 NOT NULL + 治理默认（回填 defaultUpdates 在本重建之前已收敛
			-- NULL/<=0，重建拷贝不再可能写入 NULL）。
			health_check_timeout INTEGER NOT NULL DEFAULT 2,
			health_check_unhealthy_threshold INTEGER NOT NULL DEFAULT 3,
			health_check_healthy_threshold INTEGER NOT NULL DEFAULT 2,
			enable_active_health_check BOOLEAN DEFAULT FALSE,
			tcp_health_check_port INTEGER DEFAULT 0,
			tcp_proxy_protocol BOOLEAN DEFAULT 0,
			tcp_try_duration INTEGER DEFAULT 0,
			tcp_try_interval INTEGER NOT NULL DEFAULT 250,
			request_body_max_size_mb INTEGER DEFAULT 0,
			upstream_keepalive_timeout INTEGER DEFAULT 0,
			server_tokens_hidden INTEGER DEFAULT 0,
			-- 与 fresh CREATE 同步携带（ensureNewColumns 已加列，陈旧 DDL 会把列
			-- 连同值一并丢弃——先例）。
			ntlm_compatible INTEGER NOT NULL DEFAULT 0,
			upstream_force_http1 INTEGER NOT NULL DEFAULT 0,
			-- 与 fresh CREATE 同步携带认证网关四件套（同上先例）。
			forward_auth_enabled INTEGER NOT NULL DEFAULT 0,
			forward_auth_upstream TEXT NOT NULL DEFAULT '',
			forward_auth_uri TEXT NOT NULL DEFAULT '',
			forward_auth_copy_headers TEXT NOT NULL DEFAULT '',
			custom_routes_enabled BOOLEAN NOT NULL DEFAULT 0,
			proxy_dial_timeout INTEGER NOT NULL DEFAULT 0,
			proxy_response_header_timeout INTEGER NOT NULL DEFAULT 0,
			proxy_read_timeout INTEGER NOT NULL DEFAULT 0,
			proxy_write_timeout INTEGER NOT NULL DEFAULT 0,
			proxy_stream_timeout INTEGER NOT NULL DEFAULT 0,
			proxy_flush_interval INTEGER NOT NULL DEFAULT 0,
			proxy_stream_close_delay INTEGER NOT NULL DEFAULT 0,
			host_header VARCHAR(255),
			-- 与 fresh CREATE 同步携带（ensureNewColumns 在本重建之前已加列，
			-- 陈旧 DDL 会把列连同值一并丢弃——先例）。
			health_check_host TEXT NOT NULL DEFAULT '',
			enable_tls BOOLEAN DEFAULT FALSE,
			tls_cert TEXT,
			tls_key TEXT,
			tls_http_redirect BOOLEAN DEFAULT FALSE,
			tls_source VARCHAR(20) DEFAULT 'manual',
			acme_config_id INTEGER DEFAULT 0,
			ca_provider_id INTEGER DEFAULT 0,
			enable_compress BOOLEAN DEFAULT FALSE,
			compress_types VARCHAR(100) DEFAULT 'gzip',
			enabled BOOLEAN NOT NULL DEFAULT 1,
			log_enabled BOOLEAN DEFAULT 0,
			-- 与 fresh CREATE 同步携带阶段拦截页四列——
			-- ensureNewColumns 在本重建之前已加列，陈旧 DDL 会把列连同值一并
			-- 丢弃，且本重建位于二次 ensureNewColumns 安全网之后（无同启动自愈）。
			block_page_stage1_id INTEGER NOT NULL DEFAULT 0,
			block_page_stage1_status INTEGER NOT NULL DEFAULT 0,
			block_page_stage3_id INTEGER NOT NULL DEFAULT 0,
			block_page_stage3_status INTEGER NOT NULL DEFAULT 0,
			created_by INTEGER,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME,
			updated_by INTEGER,
			caddy_id VARCHAR(20) PRIMARY KEY
		)
	`)
		if err != nil {
			return fmt.Errorf("failed to create lb_rules_new: %w", err)
		}

		// Copy data from old table to new table。注意：ip_acl_mode / ip_acl_list 是已废弃的规则级
		// IP ACL 列（已迁入 security_policies 的策略级 ip_acl_*），此处列清单与 INSERT...SELECT
		// 映射有意排除它们，重建时随旧表一并丢弃。
		_, err = tx.Exec(`
		INSERT INTO lb_rules_new (
			id, name, description, protocol, domain, listen_port,
			strategy, dynamic_dns, enable_dns_server, dns_server, dns_family,
			health_check_path, health_check_interval, health_check_timeout,
			health_check_unhealthy_threshold, health_check_healthy_threshold,
			enable_active_health_check, tcp_health_check_port, tcp_proxy_protocol, tcp_try_duration, tcp_try_interval,
			request_body_max_size_mb, upstream_keepalive_timeout, server_tokens_hidden,
			ntlm_compatible, upstream_force_http1,
			forward_auth_enabled, forward_auth_upstream, forward_auth_uri, forward_auth_copy_headers,
			custom_routes_enabled,
			proxy_dial_timeout, proxy_response_header_timeout, proxy_read_timeout, proxy_write_timeout, proxy_stream_timeout, proxy_flush_interval, proxy_stream_close_delay,
			host_header, health_check_host, enable_tls, tls_cert,
			tls_key, tls_http_redirect, tls_source, acme_config_id,
			ca_provider_id, enable_compress, compress_types, enabled, log_enabled,
			created_by, created_at, updated_at, updated_by, caddy_id,
			block_page_stage1_id, block_page_stage1_status, block_page_stage3_id, block_page_stage3_status
		)
		SELECT
			id, name, description, protocol, domain, listen_port,
			strategy, dynamic_dns, enable_dns_server, dns_server, dns_family,
			health_check_path,
			-- 重建目标列 NOT NULL——启动序中 defaultUpdates 已先收敛
			-- NULL/<=0，COALESCE 仅覆盖直接调用迁移（测试/运维脚本）的旧形态。
			COALESCE(health_check_interval,` + fmt.Sprint(DefaultHealthCheckInterval) + `),
			COALESCE(health_check_timeout,` + fmt.Sprint(DefaultHealthCheckTimeout) + `),
			COALESCE(health_check_unhealthy_threshold,` + fmt.Sprint(DefaultHealthCheckUnhealthyThreshold) + `),
			COALESCE(health_check_healthy_threshold,` + fmt.Sprint(DefaultHealthCheckHealthyThreshold) + `),
			enable_active_health_check, tcp_health_check_port, tcp_proxy_protocol, tcp_try_duration, COALESCE(tcp_try_interval,` + fmt.Sprint(DefaultTCPTryInterval) + `),
			request_body_max_size_mb, upstream_keepalive_timeout, server_tokens_hidden,
			COALESCE(ntlm_compatible,0), COALESCE(upstream_force_http1,0),
			COALESCE(forward_auth_enabled,0), COALESCE(forward_auth_upstream,''), COALESCE(forward_auth_uri,''), COALESCE(forward_auth_copy_headers,''),
			COALESCE(custom_routes_enabled,0),
			COALESCE(proxy_dial_timeout,0), COALESCE(proxy_response_header_timeout,0), COALESCE(proxy_read_timeout,0), COALESCE(proxy_write_timeout,0), COALESCE(proxy_stream_timeout,0), COALESCE(proxy_flush_interval,0), COALESCE(proxy_stream_close_delay,0),
			host_header, COALESCE(health_check_host,''), enable_tls, tls_cert,
			tls_key, tls_http_redirect, tls_source, acme_config_id,
			ca_provider_id, enable_compress, compress_types, COALESCE(enabled,0), COALESCE(log_enabled,0),
			created_by, created_at, updated_at, updated_by, caddy_id,
			COALESCE(block_page_stage1_id,0), COALESCE(block_page_stage1_status,0), COALESCE(block_page_stage3_id,0), COALESCE(block_page_stage3_status,0)
		FROM lb_rules
	`)
		if err != nil {
			return fmt.Errorf("failed to copy lb_rules data: %w", err)
		}

		// Drop old table
		_, err = tx.Exec("DROP TABLE lb_rules")
		if err != nil {
			return fmt.Errorf("failed to drop old lb_rules: %w", err)
		}

		// Rename new table
		_, err = tx.Exec("ALTER TABLE lb_rules_new RENAME TO lb_rules")
		if err != nil {
			return fmt.Errorf("failed to rename lb_rules_new: %w", err)
		}

		// Create new upstreams table with VARCHAR rule_id
		// enabled 与 fresh CREATE 对齐为 NOT NULL DEFAULT 1（消除双通道
		// schema 漂移）；本迁移先于导入侧 NULL 归一化执行，拷贝侧以
		// COALESCE(enabled,0) 兜底（与 lb_rules_new 拷贝同口径，NULL 视禁用）。
		_, err = tx.Exec(`
		CREATE TABLE upstreams_new (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			rule_id VARCHAR(20) NOT NULL,
		host VARCHAR(255) NOT NULL,
		port INTEGER NOT NULL,
		weight INTEGER DEFAULT 1,
		dynamic_dns BOOLEAN DEFAULT FALSE,
		enabled BOOLEAN NOT NULL DEFAULT 1,
		protocol VARCHAR(10) DEFAULT 'http',
	max_connections INTEGER DEFAULT 0,
origin_domain TEXT NOT NULL DEFAULT '',
		FOREIGN KEY (rule_id) REFERENCES lb_rules(caddy_id) ON DELETE CASCADE
	)
`)
		if err != nil {
			return fmt.Errorf("failed to create upstreams_new: %w", err)
		}

		// Copy data from old upstreams table to new (convert rule_id from int to string)
		_, err = tx.Exec(`
	INSERT INTO upstreams_new (id, rule_id, host, port, weight, dynamic_dns, enabled, protocol, max_connections, origin_domain)
	SELECT u.id, r.caddy_id, u.host, u.port, u.weight, u.dynamic_dns, COALESCE(u.enabled, 0), u.protocol,
		       COALESCE(u.max_connections, 0), COALESCE(u.origin_domain, '')
		FROM upstreams u
		JOIN lb_rules r ON u.rule_id = r.id
	`)
		if err != nil {
			return fmt.Errorf("failed to copy upstreams data: %w", err)
		}

		// Drop old upstreams table
		_, err = tx.Exec("DROP TABLE upstreams")
		if err != nil {
			return fmt.Errorf("failed to drop old upstreams: %w", err)
		}

		// Rename new upstreams table
		_, err = tx.Exec("ALTER TABLE upstreams_new RENAME TO upstreams")
		if err != nil {
			return fmt.Errorf("failed to rename upstreams_new: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	if orphanUpstreams > 0 {
		detail, _ := i18n.Text("audit.migrateOrphanUpstreamsDropped", orphanUpstreams)
		log.Print("WARN: " + detail)
		recordSystemAudit("启动迁移", "系统配置", "audit.migrateOrphanUpstreamsDropped", orphanUpstreams)
	}
	if len(duplicateCaddyIDs) > 0 {
		// 去重删行必须留痕：这些规则行连同其证书材料/阶段页引用一并消失，
		// 「规则为何不见了」只能在操作审计里追溯。
		detail, _ := i18n.Text("audit.migrateRuleCaddyIDsDeduped", strings.Join(duplicateCaddyIDs, "、"))
		log.Print("WARN: " + detail)
		recordSystemAudit("启动迁移", "负载规则", "audit.migrateRuleCaddyIDsDeduped", strings.Join(duplicateCaddyIDs, "、"))
	}
	log.Println("Successfully migrated lb_rules to use caddy_id as primary key")
	return nil
}

var statusInConstraintPattern = regexp.MustCompile(`(?i)\bstatus\s+IN\s*\(([^)]*)\)`)

func hasExactStatusConstraint(tableSQL string, requiredStatuses []string) bool {
	match := statusInConstraintPattern.FindStringSubmatch(tableSQL)
	if len(match) != 2 {
		return false
	}
	statuses := strings.Split(match[1], ",")
	if len(statuses) != len(requiredStatuses) {
		return false
	}
	required := make(map[string]struct{}, len(requiredStatuses))
	for _, status := range requiredStatuses {
		required[status] = struct{}{}
	}
	seen := make(map[string]struct{}, len(statuses))
	for _, rawStatus := range statuses {
		rawStatus = strings.Join(strings.Fields(rawStatus), "")
		if len(rawStatus) < 2 || rawStatus[0] != rawStatus[len(rawStatus)-1] || (rawStatus[0] != '\'' && rawStatus[0] != '"') {
			return false
		}
		status := rawStatus[1 : len(rawStatus)-1]
		if _, ok := required[status]; !ok {
			return false
		}
		seen[status] = struct{}{}
	}
	return len(seen) == len(required)
}

// migrateCertJobsStatusConstraint rebuilds cert_jobs to enforce the allowed
// status CHECK constraint and the 'queued' default value on existing databases.
// 此类 CHECK 收敛迁移仅适用于
// 跨版本演化过的表（cert_jobs 的约束集随版本多次扩充，存量库存在旧形态）；
// auto_backups/task_runs 等同版引入的表以 fresh DDL 为准——首版 DDL 即含
// 全量约束，不存在需要收敛的旧库形态，刻意不建同型迁移。
func migrateCertJobsStatusConstraint() error {
	var tableSQL string
	if err := DB.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='cert_jobs'").Scan(&tableSQL); err != nil {
		return fmt.Errorf("failed to read cert_jobs schema: %w", err)
	}
	requiredStatuses := CertJobStatuses()
	constraintComplete := hasExactStatusConstraint(tableSQL, requiredStatuses)
	defaultQueued := false
	statusNotNull := false
	rows, err := DB.Query("PRAGMA table_info(cert_jobs)")
	if err != nil {
		return fmt.Errorf("failed to read cert_jobs columns: %w", err)
	}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("failed to scan cert_jobs columns: %w", err)
		}
		if name == "status" {
			defaultQueued = defaultValue.Valid && strings.Trim(defaultValue.String, "'\"") == "queued"
			statusNotNull = notNull == 1
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("failed to iterate cert_jobs columns: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("failed to close cert_jobs columns: %w", err)
	}
	if constraintComplete && defaultQueued && statusNotNull {
		return nil
	}

	log.Println("Migrating cert_jobs status constraint...")

	// 非法状态（已废弃/拼写错误/历史 DDL 允许的 NULL）是用户可见数据改写——
	// 一律归一到终态 failed（保守：failed 不会被签发队列拾取，且
	// certificates.go 的「无 expires_at 的 failed」重签路径可手动恢复），
	// 不再回 'queued'（活跃起始态，会被队列立刻拾取并触发一次无审计的签发/
	// 部署尝试）。NULL 与枚举外值同保守度，且同样计入留痕（此前 NULL 走
	// 回 'queued' 分支且零留痕，与枚举外策略相反）。改写数量先计数，重建
	// 提交后聚合写一条系统审计。
	var unknownStatusRows int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM cert_jobs WHERE status IS NULL OR status NOT IN (` + certJobStatusListSQL() + `)`).Scan(&unknownStatusRows); err != nil {
		return fmt.Errorf("failed to count unknown cert_jobs statuses: %w", err)
	}

	// 消息键列可能尚不存在（直调迁移的旧形态表；生产顺序由 ensureNewColumns
	// 保证建表后立刻补列）。按列存在性选择拷贝投影，缺列时新行键列落 NULL。
	var messageKeyColumns int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('cert_jobs') WHERE name IN ('message_key','message_params')`).Scan(&messageKeyColumns); err != nil {
		return fmt.Errorf("failed to inspect cert_jobs message key columns: %w", err)
	}
	insertColumns := "id, rule_id, domain, status, message, expires_at, cert_pem, key_pem,\n" +
		"\t\t\tca_provider_id, renewal_attempts, ca_available_after, last_error_code, deployment_attempts, deployment_available_after,\n" +
		"\t\t\tcreated_at, updated_at"
	selectColumns := "id, rule_id, domain,\n" +
		"\t\t\tCASE WHEN status IN (" + certJobStatusListSQL() + ") THEN status ELSE 'failed' END,\n" +
		"\t\t\tmessage, expires_at, cert_pem, key_pem,\n" +
		"\t\t\tca_provider_id, renewal_attempts, ca_available_after, last_error_code, deployment_attempts, deployment_available_after,\n" +
		"\t\t\tcreated_at, updated_at"
	if messageKeyColumns == 2 {
		insertColumns = "id, rule_id, domain, status, message, message_key, message_params, expires_at, cert_pem, key_pem,\n" +
			"\t\t\tca_provider_id, renewal_attempts, ca_available_after, last_error_code, deployment_attempts, deployment_available_after,\n" +
			"\t\t\tcreated_at, updated_at"
		selectColumns = "id, rule_id, domain,\n" +
			"\t\t\tCASE WHEN status IN (" + certJobStatusListSQL() + ") THEN status ELSE 'failed' END,\n" +
			"\t\t\tmessage, message_key, message_params, expires_at, cert_pem, key_pem,\n" +
			"\t\t\tca_provider_id, renewal_attempts, ca_available_after, last_error_code, deployment_attempts, deployment_available_after,\n" +
			"\t\t\tcreated_at, updated_at"
	}

	if err := withTableRebuild(context.Background(), "cert_jobs", func(tx *sql.Tx) error {
		// 旧构建在 RENAME 之后崩溃会留下 cert_jobs_old，本轮 RENAME 即报
		// already exists；先清残留（cert_jobs 本体存在性由事务提交语义保证）。
		if err := dropRebuildResidue(tx, "cert_jobs", "cert_jobs_old"); err != nil {
			return err
		}
		if _, err := tx.Exec("ALTER TABLE cert_jobs RENAME TO cert_jobs_old"); err != nil {
			return fmt.Errorf("failed to rename cert_jobs: %w", err)
		}

		if _, err := tx.Exec(`
		CREATE TABLE cert_jobs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			rule_id VARCHAR(20) NOT NULL,
			domain VARCHAR(255) NOT NULL,
			status VARCHAR(20) NOT NULL DEFAULT 'queued' ` + certJobStatusCheckSQL() + `,
			message TEXT,
			message_key TEXT,
			message_params TEXT,
			expires_at DATETIME,
			cert_pem TEXT,
			key_pem TEXT,
			ca_provider_id INTEGER DEFAULT 0,
			renewal_attempts INTEGER DEFAULT 0,
			ca_available_after DATETIME,
			last_error_code VARCHAR(20),
			deployment_attempts INTEGER DEFAULT 0,
			deployment_available_after DATETIME,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME
		)
	`); err != nil {
			return fmt.Errorf("failed to create new cert_jobs table: %w", err)
		}

		if _, err := tx.Exec("INSERT INTO cert_jobs (" + insertColumns + ") SELECT " + selectColumns + " FROM cert_jobs_old"); err != nil {
			return fmt.Errorf("failed to copy cert_jobs data: %w", err)
		}

		if _, err := tx.Exec("DROP TABLE cert_jobs_old"); err != nil {
			return fmt.Errorf("failed to drop old cert_jobs table: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	log.Println("cert_jobs status constraint migration completed")
	if unknownStatusRows > 0 {
		detail, _ := i18n.Text("audit.migrateCertJobStatusNormalized", unknownStatusRows)
		log.Print(detail)
		recordSystemAudit("启动迁移", "证书任务", "audit.migrateCertJobStatusNormalized", unknownStatusRows)
	}
	return nil
}

func Close() error {
	// 收尾尾检 flush（api_keys.last_used）：surface-sweep daemon 已随
	// 引擎排空停止，Close 前最后一次落库兜底（teardown 清理，非循环）。
	flushErr := FlushAPIKeyLastUsed()
	var err error
	err = errors.Join(err, flushErr)
	// Close 后包级句柄必须清空——残留的已关闭 *sql.DB
	// 会让 GetDB()/后台循环把「已关闭句柄」当有效连接使用，且在测试间泄漏。
	// currentDB 同步复位（flush 已在关闭前完成）；重复 Close 因 nil 判定而幂等。
	SetDB(nil)
	if AuditDB != nil {
		err = errors.Join(err, AuditDB.Close())
		AuditDB = nil
	}
	if MetricsDB != nil {
		err = errors.Join(err, MetricsDB.Close())
		MetricsDB = nil
	}
	if DB != nil {
		err = errors.Join(err, DB.Close())
		DB = nil
	}
	return err
}

// generateCaddyIDForMigration generates a unique caddy_id for migration
func generateCaddyIDForMigration() string {
	const charset = "abcdefghijklmnopqrstuvwxyz0123456789"
	randomBytes := make([]byte, 10)
	if _, err := rand.Read(randomBytes); err != nil {
		panic(fmt.Sprintf("crypto/rand unavailable for migration id: %v", err))
	}
	id := make([]byte, 13)
	id[0] = 'l'
	id[1] = 'b'
	id[2] = '_'
	for i := 3; i < 13; i++ {
		id[i] = charset[int(randomBytes[i-3])%len(charset)]
	}
	return string(id)
}

func migrateSyncSwitches() error {
	// 直调兼容：marker 列的 canonical 登记点是 newColumns；此处保证单函数被
	// 直接调用（测试/局部迁移）时列已存在，行为与 runMigrations 路径一致。
	if err := ensureNewColumns(map[string]string{"global_config.sync_switches_migrated": "BOOLEAN DEFAULT 0"}, nil); err != nil {
		return err
	}
	var done bool
	if err := DB.QueryRow("SELECT COALESCE(sync_switches_migrated,0) FROM global_config WHERE id=1").Scan(&done); err != nil && err != sql.ErrNoRows {
		return err
	}
	// 系统数据恒同步(2026-09-11 约定):存量 sync_users=0 回填 1——幂等
	// UPDATE(合法态恒 1,零副作用),移出 marker 门:已迁移库(marker=1)的
	// 存量 0 值同样回填,Status API 与四处强制点显示一致。
	// 探测门：sync_users 已是 1 的收敛库零命中，不取写锁。
	if _, err := execMigrationWriteIfNeeded(updateWhere("global_config", "sync_users=1", "COALESCE(sync_users,0)=0")); err != nil {
		return err
	}
	if done {
		return nil
	}
	// 分类开关语义历经两轮收敛(sync_caddy_config → 五类开关 → 三分类合并):
	// 旧 sync_caddy_config 仅覆盖 Caddy 全局配置且默认关,五类开关覆盖
	// 日志/时区/Caddy 全部全局项且默认开,语义不同因此不搬运旧值;曾依赖
	// 旧开关关闭同步的用户需在设置卡片重新关闭对应类别。sync_caddy_config
	// 列与其后收敛删除的 sync_global_config/sync_waf_files 列均已随迁移删除。
	_, err := DB.Exec("UPDATE global_config SET sync_switches_migrated=1 WHERE id=1")
	return err
}

// migrateNodesDropMasterID 存量库 nodes 表重建
// master_id 为死列(无业务读写),连同自引用 FK 与 idx_nodes_master 一并移除;
// 补 UNIQUE(ip_address, port) 防深度(应用层单未用令牌不变式已防竞态,此处
// 为改库/代码回归兜底)。重建前按 (ip,port) 去重保 MIN(id)。幂等:新形态
// (无 master_id 列)直接跳过。
func migrateNodesDropMasterID() error {
	var hasMasterID int
	if err := DB.QueryRow("SELECT COUNT(*) FROM pragma_table_info('nodes') WHERE name='master_id'").Scan(&hasMasterID); err != nil {
		return err
	}
	if hasMasterID == 0 {
		return nil
	}
	// conn+foreign_keys 存/关/还原+事务——与同文件
	// 全部兄弟表重建迁移(migrateNodesDeadColumns 等)同模式。此前裸 DB.Exec
	// 逐语句自动提交:半失败→nodes_new 残留→重跑 CREATE 报 already exists→
	// 启动死循环;DROP 与 RENAME 之间崩溃→nodes 表丢失→下次启动静默重建
	// 空表,节点注册表全量丢失。事务化后失败整体回滚、重跑幂等（骨架
	// 已收敛到 withTableRebuild）。
	var removed int64
	err := withTableRebuild(context.Background(), "nodes master_id", func(tx *sql.Tx) error {
		// DDL/拷贝 SELECT 与 migrateNodesDeadColumns
		// 共用 nodesRebuildDDL/nodesRebuildCopySQL 单源。
		if err := dropRebuildResidue(tx, "nodes", "nodes_new"); err != nil {
			return err
		}
		if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_nodes_master;`); err != nil {
			return fmt.Errorf("drop legacy nodes index: %w", err)
		}
		deduped, dedupeErr := dedupeNodesTx(tx)
		if dedupeErr != nil {
			return dedupeErr
		}
		removed = deduped
		if _, err := tx.Exec(nodesRebuildDDL("nodes_new") + nodesRebuildCopySQL("nodes_new") + `
	DROP TABLE nodes;
	ALTER TABLE nodes_new RENAME TO nodes;`); err != nil {
			return fmt.Errorf("rebuild nodes: %w", err)
		}
		return nil
	})
	if err != nil {
		return err
	}
	recordNodesDedupeAudit(removed)
	return nil
}

func ensureClusterAppliedSections() error {
	_, err := DB.Exec(`CREATE TABLE IF NOT EXISTS cluster_applied_sections (
		section TEXT PRIMARY KEY,
		hash TEXT NOT NULL DEFAULT '',
		applied_version INTEGER NOT NULL DEFAULT 0,
		applied_at DATETIME
	)`)
	return err
}

func migrateTCPRuleSecurityPolicyBindings() error {
	// L4 阶段 0/1 语义：TCP 规则可绑定 stage0/stage1 特征策略（渲染链消费），
	// 仅清理指向「含 G2（CC 防护）/G3（WAF）特征」策略的绑定——这类绑定在 TCP
	// 渲染链零效果（预检 coraza/CC 防护/WAF 都是 HTTP 链专属），只会虚增策略
	// rule_count/绑定视图。stage0/stage1 绑定为合法状态，保留。
	// 删除改变同步表 security_policy_bindings：在同一事务内沿用现有
	// cluster_version bump 表达式，让从端按既有版本门于下一轮收敛。
	// 先探测再开事务：重复启动无待清理绑定时零写入、零版本扰动。
	var stale int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings b
		JOIN lb_rules r ON r.caddy_id=b.rule_caddy_id AND r.protocol='tcp'
		JOIN security_policies p ON p.id=b.policy_id
		WHERE ` + tcpRuleUnsupportedBindingPredicate).Scan(&stale); err != nil {
		return fmt.Errorf("failed to inspect TCP rule policy bindings: %w", err)
	}
	if stale == 0 {
		return nil
	}
	var removed int64
	if err := withWriteTx("TCP rule policy binding cleanup", func(tx *sql.Tx) error {
		res, err := tx.Exec(TCPRuleUnsupportedBindingPruneSQL)
		if err != nil {
			return fmt.Errorf("failed to delete TCP rule policy bindings: %w", err)
		}
		removed, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to read deleted TCP rule policy binding count: %w", err)
		}
		if removed > 0 {
			if _, err := tx.Exec(`UPDATE global_config SET cluster_version=COALESCE(cluster_version,0)+1 WHERE id=1`); err != nil {
				return fmt.Errorf("failed to bump cluster_version after TCP rule policy binding cleanup: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if removed > 0 {
		// 用户策略绑定被删除须留痕（与 TCP 死字段/跨模式 TLS 残留等姊妹迁移
		// 同口径：聚合一行 + 事务内实际变更计数）。
		detail, _ := i18n.Text("audit.migrateTcpPolicyBindingsRemoved", removed)
		log.Print(detail)
		recordSystemAudit("启动迁移", "安全策略", "audit.migrateTcpPolicyBindingsRemoved", removed)
	}
	return nil
}

// normalizeRuleTimestampsMigration（2026-10-11 约定「时间戳格式本来就应该
// 统一」）：lb_rules/path_rules 的 created_at/updated_at 历史三种并存格式
// （RFC3339 Z[旧版 Go 直写]/Go time +00:00[从端落库]/SQLite 平面[datetime('now')]）
// 统一为 SQLite 平面格式（UTC 存储=audit 先例，展示层按配置时区转换）。
// 幂等：平面格式行 strftime 后原样，LIKE 门只触达非平面行。
//
// 不 bump cluster_version：纯表示层格式归一，每节点本地启动迁移各自收敛；
// 同版本前提下快照节哈希在两侧一致（归一是确定性的），无需版本门触发重拉。
// tcpRuleUnsupportedBindingPredicate 是「TCP 规则绑定的策略携带 L4 不支持特征」
// 的判定谓词单一事实源（策略行别名 p）：G2（CC：human_verify_mode≠off 或
// cc_detect_enabled=1）或 G3（WAF：mode∈blocking/detection/custom_only 或自定义
// 规则引用数组非空）。特征判定与 models.PolicyTypeFeatures 同语义（G2/G3 字面量
// 口径）；custom_rules 仅认 JSON 数组形态（对象旧形态与 models.CustomRulesRefCount
// 同判 0）；畸形 JSON 经 json_valid 门按 0 计（与渲染侧「不认领」口径一致）。
// 消费方：启动迁移探测（migrateTCPRuleSecurityPolicyBindings）与清理语句
// TCPRuleUnsupportedBindingPruneSQL——两处必须同源，探测偏窄会把待清理绑定
// 静默留在库里，偏宽会空开写事务并扰动 cluster_version。
const tcpRuleUnsupportedBindingPredicate = `COALESCE(p.policy_type,'')='response_headers'
	OR COALESCE(p.response_headers_x_content_type_options,'off') NOT IN ('','off')
	OR COALESCE(p.response_headers_referrer_policy,'off') NOT IN ('','off')
	OR COALESCE(p.response_headers_x_frame_options,'off') NOT IN ('','off')
	OR COALESCE(p.response_headers_hsts_enabled,0)=1 OR COALESCE(p.response_headers_hsts_max_age,0)!=0
	OR COALESCE(p.response_headers_hsts_include_subdomains,0)=1 OR COALESCE(p.response_headers_csp_mode,'off') NOT IN ('','off')
	OR COALESCE(p.response_headers_csp_value,'')!=''
	OR (COALESCE(p.human_verify_mode,'off') NOT IN ('','off') OR COALESCE(p.cc_detect_enabled,0)=1)
	OR COALESCE(p.mode,'off') IN ('blocking','detection','custom_only')
	OR CASE WHEN json_valid(COALESCE(p.custom_rules,'[]')) AND json_type(COALESCE(p.custom_rules,'[]'))='array'
		THEN json_array_length(COALESCE(p.custom_rules,'[]')) ELSE 0 END > 0`

// TCPRuleUnsupportedBindingPruneSQL 是「TCP 规则上 L4 不支持的策略绑定」清理
// 语句单一事实源（L4 阶段 0/1 语义）：TCP 规则可绑定 stage0/stage1 特征策略
// （信任/IP ACL/黑名单/GeoIP，渲染链 buildTCPSecurityRoutes 消费），仅当绑定
// 的策略命中 tcpRuleUnsupportedBindingPredicate 时清理。
// 消费方：启动迁移 migrateTCPRuleSecurityPolicyBindings、导入事务
// pruneTCPRuleBindings、保存/启用终态收口（handlers 共用本常量，禁止第二份
// 字面量）。指向已删除策略的悬挂绑定不在本语句范围（悬挂族通用清理管辖）。
// 删除粒度=（规则,策略）对：谓词必须以 EXISTS 关联到外层行的 policy_id——
// 「IN (SELECT rule_caddy_id …)」投影只含规则 id，任一策略命中会把该规则上
// 的 stage0/1 合法绑定一并清除（RED 钉测抓出的第一版缺陷）。
const TCPRuleUnsupportedBindingPruneSQL = `DELETE FROM security_policy_bindings
	WHERE EXISTS (
		SELECT 1 FROM lb_rules r
		JOIN security_policies p ON p.id = security_policy_bindings.policy_id
		WHERE r.caddy_id = security_policy_bindings.rule_caddy_id AND r.protocol='tcp'
			AND (` + tcpRuleUnsupportedBindingPredicate + `))`

// TCPRuleUnsupportedBindingRuleIDsSQL 是 TCPRuleUnsupportedBindingPruneSQL 的查询
// 形态（同一份谓词）：返回将被清理的绑定所属 TCP 规则 caddy_id（去重升序）。写路径
// 在清理**之前**执行它，把受影响规则写进审计——清理后绑定行已不在，事后无从追查
// 是哪些规则失去了防护。与清理语句的等价性由
// TestTCPRuleUnsupportedBindingRuleIDs_matchesPruneScope 钉住。
const TCPRuleUnsupportedBindingRuleIDsSQL = `SELECT DISTINCT r.caddy_id FROM security_policy_bindings b
	JOIN lb_rules r ON r.caddy_id = b.rule_caddy_id AND r.protocol='tcp'
	JOIN security_policies p ON p.id = b.policy_id
	WHERE (` + tcpRuleUnsupportedBindingPredicate + `)
	ORDER BY r.caddy_id`

func normalizeRuleTimestampsMigration() error {
	for _, table := range []string{"lb_rules", "path_rules"} {
		for _, col := range []string{"created_at", "updated_at"} {
			// 探测门：全平面格式的收敛库零命中，四条 UPDATE 不取写锁。
			// 谓词单源见 RuleTimestampNormalizePredicate（导入归一同源）。
			if _, err := execMigrationWriteIfNeeded(updateWhere(table,
				col+`=strftime('%Y-%m-%d %H:%M:%S', `+col+`)`,
				fmt.Sprintf(RuleTimestampNormalizePredicate, col))); err != nil {
				return fmt.Errorf("failed to normalize %s.%s timestamp format: %w", table, col, err)
			}
		}
	}
	return nil
}

// migrateTCPRuleDeadFields（2026-10-11 约定「如果没有就都应该没有」）：
// 主端存量 TCP 行的 HTTP 专属死字段清零——与 normalizeRuleForTransport
// 及保存族同口径归一。此前仅导出侧归一，用户
// 约定改为存储也归零：主端 DB、导出 canonical、从端落库三面同值，快照缓存
// 的 canonical 变化由本迁移写侧触发 cluster_version bump 随下轮同步收敛。
// WHERE 谓词与归一函数逐字对齐：enable_tls=1 即入选（
// 此前要求证书材料非空会漏掉「TCP+enable_tls=1+双空证书」形态的存量行）。
// 证书材料列本身也是触发列：`enable_tls=0 AND tls_source='manual' AND
// tls_cert<>”` 的行既不满足其他谓词、也让传输归一（以 EnableTLS 为门）跳过，
// 私钥正文因此可长期随备份/快照放大——tls_cert/tls_key 非空必须入选。
// tcpDeadFieldsStalePredicate 是「TCP 行存在 HTTP 专属死值」的统一谓词：
// 探测（tcpDeadFieldsProbeSQL）与复位（TCPRuleDeadFieldsResetSQL）由它拼出，
// 不再有两份手写字面量靠注释「改一侧必改另一侧」维系——只改一侧会变成
// 「有脏数据但探测看不到 → 永远不清」或反之，且日志全绿。
// 可空的布尔列（enable_compress/request_body_max_size_mb/
// upstream_keepalive_timeout/server_tokens_hidden/dynamic_dns/enable_tls/
// tls_http_redirect/log_enabled）用 COALESCE(col,-1)<>0，可空 TEXT 列用 COALESCE(col,”)：
// 裸 =1 / <>0 在三值逻辑下对带外 NULL 行恒为 NULL，会同时逃过探测与复位
// （-1 让 NULL 保持“非规范值”，归一后恒为零值形态）。
const tcpDeadFieldsStalePredicate = `protocol='tcp' AND (
		COALESCE(host_header,'')<>'' OR COALESCE(health_check_path,'')<>'' OR COALESCE(health_check_host,'')<>'' OR COALESCE(domain,'')<>''
		OR COALESCE(enable_compress,-1)<>0 OR COALESCE(compress_types,'')<>''
		OR COALESCE(request_body_max_size_mb,-1)<>0 OR COALESCE(upstream_keepalive_timeout,-1)<>0 OR COALESCE(server_tokens_hidden,-1)<>0 OR ntlm_compatible<>0 OR upstream_force_http1<>0
		OR proxy_dial_timeout<>0 OR proxy_response_header_timeout<>0 OR proxy_read_timeout<>0 OR proxy_write_timeout<>0 OR proxy_stream_timeout<>0 OR proxy_flush_interval<>0 OR proxy_stream_close_delay<>0
		OR custom_routes_enabled=1 OR COALESCE(dynamic_dns,-1)<>0
		OR COALESCE(strategy,'') IN ('cookie','')
		OR COALESCE(dns_family,'')<>'ipv4'
		OR COALESCE(enable_tls,-1)<>0 OR COALESCE(tls_source,'')<>'manual' OR COALESCE(tls_http_redirect,-1)<>0
		OR COALESCE(tls_cert,'')<>'' OR COALESCE(tls_key,'')<>''
		OR COALESCE(log_enabled,-1)<>0
	)`

// tcpDeadFieldsResetSetProjection 是 TCP 死值归一的 UPDATE 头 + SET 投影
// （不含 WHERE）：批量版拼 tcpDeadFieldsStalePredicate，单规则版由
// TCPRuleDeadFieldsResetForRuleSQL 拼 protocol+caddy_id——投影字面量只有
// 这一份，禁止对成品 SQL 做文本 Cut 派生单规则版（改谓词措辞即 panic 的
// 脆断面，handlers 旧实现前科）。
const tcpDeadFieldsResetSetProjection = `UPDATE lb_rules SET
	host_header='', health_check_path='', health_check_host='', domain='', enable_compress=0, compress_types='',
	request_body_max_size_mb=0, upstream_keepalive_timeout=0, server_tokens_hidden=0, ntlm_compatible=0, upstream_force_http1=0,
	proxy_dial_timeout=0, proxy_response_header_timeout=0, proxy_read_timeout=0, proxy_write_timeout=0, proxy_stream_timeout=0, proxy_flush_interval=0, proxy_stream_close_delay=0,
	custom_routes_enabled=0, dynamic_dns=0,
	strategy=CASE WHEN strategy='cookie' OR strategy='' OR strategy IS NULL THEN 'weighted_round_robin' ELSE strategy END,
	dns_family='ipv4',
	enable_tls=0, tls_source='manual', tls_http_redirect=0, tls_cert='', tls_key='',
	log_enabled=0`

// TCPRuleDeadFieldsResetSQL：TCP 行 HTTP 专属死值清零（HTTP 头/健康检查/
// 压缩/请求体/NTLM/force_http1 + TLS 来源、跳转与材料 + 代理超时族七列 +
// 自定义路由 + dynamic_dns + strategy(cookie/空串) + dns_family(ipv4)
// + log_enabled，共 28 列 SET；规则级阶段页四列已停用（2026-11 约定）故不入列）的 SQL 字面量单源——启动迁移（migrateTCPRuleDeadFields）
// 与导入归一（handlers normalizeRuleRowsForTransport）共用本常量；此前跨包
// 双份逐字镜像靠测试字符串 parity 维系，任一侧扩列漏同步即终态漂移。
// WHERE 谓词与探测共用 tcpDeadFieldsStalePredicate（单一出处，禁止再抄第二份）。
const TCPRuleDeadFieldsResetSQL = tcpDeadFieldsResetSetProjection + ` WHERE ` + tcpDeadFieldsStalePredicate

// TCPRuleDeadFieldsResetForRuleSQL 返回单规则版死值归一 SQL：SET 投影与批量版
// 逐字同源（tcpDeadFieldsResetSetProjection 单源），WHERE 收敛为
// 「protocol='tcp' AND caddy_id = <arg>」（arg 为占位符或字面量；handlers
// 唯一调用点传 "?"）。供启用单条 TCP 规则时在事务内落库归一，不触碰其他行。
func TCPRuleDeadFieldsResetForRuleSQL(arg string) string {
	return tcpDeadFieldsResetSetProjection + ` WHERE protocol='tcp' AND caddy_id = ` + arg
}

// RuleTimestampNormalizePredicate 是规则时间戳「非平面格式」的统一谓词模板
// （%[1]s = 列名）。用「strftime 结果 ≠ 列值」而非 LIKE '%T%' OR '%+%' 启发式：
// 导入校验接受的 'YYYY-MM-DD HH:MM'（分钟精度）与 'YYYY-MM-DD HH:MM:SS.999999999'
// （小数秒）两种布局既无 T 也无 +，启发式会把它们判成「已规范」而跳过——落库
// 长期非规范形态，未来任何严格 Parse 消费点即复现证书域 +00:00 同型事故。
// 可解析性由 strftime(...) IS NOT NULL 单独把守（不可解析值不在此归一）。
const RuleTimestampNormalizePredicate = `%[1]s IS NOT NULL
	  AND strftime('%%Y-%%m-%%d %%H:%%M:%%S', %[1]s) IS NOT NULL
	  AND strftime('%%Y-%%m-%%d %%H:%%M:%%S', %[1]s) <> %[1]s`

// NormalizeRuleTimestamps 把 lb_rules/path_rules 的 created_at/updated_at 归一到
// SQLite 平面格式 'YYYY-MM-DD HH:MM:SS'（UTC）。启动迁移（探测门版）与 handlers
// 导入归一（事务内）共用本实现与上面的谓词——此前两侧各抄一份逐字 SQL，漏同步
// 即口径分叉。幂等：平面格式行 strftime 后与自身相等，谓词不命中。
func NormalizeRuleTimestamps(ctx context.Context, execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}) error {
	for _, table := range []string{"lb_rules", "path_rules"} {
		for _, col := range []string{"created_at", "updated_at"} {
			statement := `UPDATE ` + table + ` SET ` + col + `=strftime('%Y-%m-%d %H:%M:%S', ` + col + `) WHERE ` +
				fmt.Sprintf(RuleTimestampNormalizePredicate, col)
			if _, err := execer.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("failed to normalize %s.%s timestamp format: %w", table, col, err)
			}
		}
	}
	return nil
}

// TCPRulePathRulesResetSQL：TCP 规则残留路径规则清理——custom_routes_enabled
// 归零后 path_rules 行成为孤儿（TCP 渲染零消费路径分支），随导出/备份导入
// 被引用校验放大。与 TCPRuleDeadFieldsResetSQL 同为跨包单源（启动迁移与
// 导入归一共用）。
const TCPRulePathRulesResetSQL = `DELETE FROM path_rules WHERE rule_id IN (SELECT caddy_id FROM lb_rules WHERE protocol='tcp')`

// TCPRuleUpstreamOriginResetSQL：TCP 规则上游回源域名残留清零——origin_domain
// 只有 HTTP 回源消费（buildTCPProxyRoute 零读取），保存族自该字段引入起即拒绝
// TCP 携带，故存储侧残留只可能来自直改库/外来写入/旧实现。残留行会随 rules 节
// 同步到从端，并让系统自身导出的备份在导入校验被整包 400 拒绝（备份自毒）。
const TCPRuleUpstreamOriginResetSQL = `UPDATE upstreams SET origin_domain=''
	WHERE COALESCE(origin_domain,'')<>'' AND rule_id IN (SELECT caddy_id FROM lb_rules WHERE protocol='tcp')`

// tcpDeadFieldsProbeSQL 死值探测（与下方 UPDATE 同谓词 + TCP 孤儿路径规则）：
// 无命中时零写事务、零版本扰动。谓词必须与 UPDATE WHERE 逐字对齐（改一侧
// 必改另一侧）。
const tcpDeadFieldsProbeSQL = `SELECT
		(SELECT COUNT(*) FROM lb_rules WHERE ` + tcpDeadFieldsStalePredicate + `)
		+ (SELECT COUNT(*) FROM path_rules WHERE rule_id IN (SELECT caddy_id FROM lb_rules WHERE protocol='tcp'))
		+ (SELECT COUNT(*) FROM upstreams WHERE COALESCE(origin_domain,'')<>'' AND rule_id IN (SELECT caddy_id FROM lb_rules WHERE protocol='tcp'))`

func migrateTCPRuleDeadFields() error {
	// 清零与 cluster_version bump 必须同事务。此前两条
	// 独立语句：bump 失败→启动失败，但清零已提交→下次启动 WHERE 不再命中→
	// bump 永不发生（主从 canonical 分叉不收敛）。对照 TCP 绑定清理
	// （migrateTCPRuleSecurityPolicyBindings）已在同一事务内完成删除+bump。
	// 先探测再开事务（与姊妹迁移同口径）：无命中时零写事务、零版本扰动——
	// 此前每次启动都无条件开写事务（SET + DELETE 两条写语句）。
	var stale int
	if err := DB.QueryRow(tcpDeadFieldsProbeSQL).Scan(&stale); err != nil {
		return fmt.Errorf("failed to inspect TCP dead fields: %w", err)
	}
	if stale == 0 {
		return nil
	}
	var affected, removedPathRules, clearedOrigins int64
	if err := withWriteTx("TCP dead-field cleanup", func(tx *sql.Tx) error {
		res, err := tx.Exec(TCPRuleDeadFieldsResetSQL)
		if err != nil {
			return fmt.Errorf("failed to zero TCP dead fields: %w", err)
		}
		affected, err = res.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to read zeroed TCP rule count: %w", err)
		}
		// TCP 自愈族：TCP 渲染零消费路径规则（buildTCPProxyRoute 无自定义
		// 路径分支）——custom_routes_enabled 归零后残留 path_rules 行成为孤儿，
		// 随导出/备份导入被引用校验放大。与 SET 同事务删除（幂等：无 TCP 规则时
		// 零行命中）。字面量单源=TCPRulePathRulesResetSQL（导入归一共用）。
		pathRes, err := tx.Exec(TCPRulePathRulesResetSQL)
		if err != nil {
			return fmt.Errorf("failed to delete TCP rule path rules: %w", err)
		}
		removedPathRules, err = pathRes.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to read deleted TCP path rule count: %w", err)
		}
		// TCP 上游回源域名残留同批清零（origin_domain 仅 HTTP 消费；残留会
		// 随快照同步到从端并让自身备份在导入校验被整包拒绝）。
		originRes, err := tx.Exec(TCPRuleUpstreamOriginResetSQL)
		if err != nil {
			return fmt.Errorf("failed to zero TCP upstream origin domain: %w", err)
		}
		clearedOrigins, err = originRes.RowsAffected()
		if err != nil {
			return fmt.Errorf("failed to read cleared TCP upstream origin count: %w", err)
		}
		if affected > 0 || removedPathRules > 0 || clearedOrigins > 0 {
			// 快照缓存随版本失效；bump 让从端下一轮拉到归一后 canonical，
			// rules 节哈希两侧收敛（「分区滞后」自愈）。
			if _, err := tx.Exec(`UPDATE global_config SET cluster_version=COALESCE(cluster_version,0)+1 WHERE id=1`); err != nil {
				return fmt.Errorf("failed to bump cluster_version after TCP dead-field cleanup: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if affected > 0 || removedPathRules > 0 || clearedOrigins > 0 {
		// 用户规则数据被改写须留痕（与 TCP stale DNS / legacy HTTPS /
		// 孤儿 upstream 三个姊妹迁移同口径，聚合一行+计数）。
		detail, _ := i18n.Text("audit.migrateTcpDeadFieldsCleared", affected, removedPathRules, clearedOrigins)
		log.Print(detail)
		recordSystemAudit("启动迁移", "系统配置", "audit.migrateTcpDeadFieldsCleared", affected, removedPathRules, clearedOrigins)
	}
	return nil
}

// ruleTLSModeResidueProbeSQL：HTTP 规则跨模式 TLS 残留探测（无命中时零写
// 事务、零版本扰动）。三条谓词与下方复位 SQL、保存族（Create/Update/
// Duplicate）及导入后置归一逐字对齐。
const (
	// 三条「跨模式 TLS 残留」谓词：探测与三条复位语句由它们拼出（单一出处）。
	ruleTLSResidueCertPredicate       = `protocol<>'tcp' AND COALESCE(tls_source,'manual')<>'manual' AND (COALESCE(tls_cert,'')<>'' OR COALESCE(tls_key,'')<>'')`
	ruleTLSResidueCAProviderPredicate = `protocol<>'tcp' AND COALESCE(tls_source,'manual')<>'acme_dns' AND COALESCE(ca_provider_id,0)<>0`
	ruleTLSResidueACMEConfigPredicate = `protocol<>'tcp' AND COALESCE(tls_source,'manual')<>'acme_dns' AND COALESCE(acme_config_id,0)<>0`
)

const ruleTLSModeResidueProbeSQL = `SELECT
	(SELECT COUNT(*) FROM lb_rules WHERE ` + ruleTLSResidueCertPredicate + `)
	+ (SELECT COUNT(*) FROM lb_rules WHERE ` + ruleTLSResidueCAProviderPredicate + `)
	+ (SELECT COUNT(*) FROM lb_rules WHERE ` + ruleTLSResidueACMEConfigPredicate + `)`

// ruleTLSModeResidueResetSQLs 跨模式 TLS 残留复位（顺序无关、幂等）：
// 非 manual 源不保留证书材料（私钥正文随导出/备份/快照放大）；非 acme_dns
// 源不保留 CA 提供商引用与 ACME 配置引用（ResolveCAProviderID 对非 0 不校验
// 存在性，残留死引用签发期才暴露；空来源与 manual 同理）。三种残留渲染零消费，
// 但会让同一终态在「主端库 / 导出 canonical / 从端落库」呈现两种形态。
var ruleTLSModeResidueResetSQLs = []string{
	`UPDATE lb_rules SET tls_cert='', tls_key='' WHERE ` + ruleTLSResidueCertPredicate,
	`UPDATE lb_rules SET ca_provider_id=0 WHERE ` + ruleTLSResidueCAProviderPredicate,
	`UPDATE lb_rules SET acme_config_id=0 WHERE ` + ruleTLSResidueACMEConfigPredicate,
}

// migrateRuleTLSModeResidue：HTTP 规则跨模式 TLS 残留清零（存储侧自愈）。
// 保存族自跨模式归一引入起即清理，但升级前遗留行此前只有再编辑/导入才会
// 自愈——本迁移与 TCP 死字段迁移同口径（探测→单事务→bump 一次）。
func migrateRuleTLSModeResidue() error {
	var stale int
	if err := DB.QueryRow(ruleTLSModeResidueProbeSQL).Scan(&stale); err != nil {
		return fmt.Errorf("failed to inspect rule TLS cross-mode residue: %w", err)
	}
	if stale == 0 {
		return nil
	}
	// 审计数取事务内实际变更行数：探测值可重复计数（同一行命中多条子查询），
	// 且探测与执行之间行可能已被并发修正——按探测值写会把「未变更」报成
	// 「已清零 N 处」。
	var changed int64
	if err := withWriteTx("rule TLS cross-mode residue cleanup", func(tx *sql.Tx) error {
		for _, statement := range ruleTLSModeResidueResetSQLs {
			res, err := tx.Exec(statement)
			if err != nil {
				return fmt.Errorf("failed to zero rule TLS cross-mode residue: %w", err)
			}
			affected, err := res.RowsAffected()
			if err != nil {
				return fmt.Errorf("failed to read zeroed rule TLS residue count: %w", err)
			}
			changed += affected
		}
		if changed > 0 {
			if _, err := tx.Exec(`UPDATE global_config SET cluster_version=COALESCE(cluster_version,0)+1 WHERE id=1`); err != nil {
				return fmt.Errorf("failed to bump cluster_version after rule TLS residue cleanup: %w", err)
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if changed == 0 {
		return nil
	}
	detail, _ := i18n.Text("audit.migrateRuleTLSResidueCleared", changed)
	log.Print(detail)
	recordSystemAudit("启动迁移", "系统配置", "audit.migrateRuleTLSResidueCleared", changed)
	return nil
}

// retireRateLimitQuota 彻底删除已下线的配额限流三列（rate_limit_enabled/rps/burst）。
// 列删除后旧备份/旧快照的 rate_limit_* 由导入/同步侧裁剪（不进入 INSERT），
// 旧规则绑定不受影响。幂等：列不存在时零操作。
func retireRateLimitQuota() error {
	for _, column := range []string{"rate_limit_enabled", "rate_limit_rps", "rate_limit_burst"} {
		if _, err := dropColumnIfExists("security_policies", column); err != nil {
			return fmt.Errorf("failed to drop retired security_policies.%s: %w", column, err)
		}
	}
	return nil
}

// retireCCResponse 删除已退役的 CC「封禁」响应列（2026-11-13 约定：CC 统一
// 走挑战页，封禁由自动封禁管线承载）。列删除后旧备份/旧快照的 cc_response 由
// 导入/同步侧裁剪（不进入 INSERT）。幂等：列不存在时零操作。
func retireCCResponse() error {
	if _, err := dropColumnIfExists("security_policies", "cc_response"); err != nil {
		return fmt.Errorf("failed to drop retired security_policies.cc_response: %w", err)
	}
	return nil
}

// backfillHumanEventPolicyAttribution 一次性回填历史人机挑战事件的规则/策略归属。
// 早期 ingest-human 未写 policy_id/rule_name/policy_name，触发详情会把合法 CC
// 挑战显示成“本次事件无策略归属”；按 rule_caddy_id 回填当时绑定的阶段 2
// 策略。metrics_meta 标记保证只跑一次。
//
// 口径要点：
//   - 规则查无（sql.ErrNoRows：规则已删）→ 默认归属「人机验证」，不阻断启动；
//     其它查询错误必须向上返回且不置 marker——吞错后置 marker 会让入库失败
//     的历史事件永久停在「无策略归属」。
//   - 归属回填与 marker 写入同一事务批处理：逐行自动提交下，中途失败会留下
//     部分行已改、marker 未置位的半迁移态，下次启动还会重跑并重复写。
//   - human_pass（挑战成功=放行结果，非安全事件）不参与回填——这些行随后由
//     删除迁移清理，先回填纯属白写；调用序也保证删除迁移先行。
func backfillHumanEventPolicyAttribution() error {
	if MetricsDB == nil || DB == nil {
		return nil
	}
	const marker = "human_event_attribution_backfill_v1"
	var exists string
	err := MetricsDB.QueryRow(`SELECT value FROM metrics_meta WHERE key=?`, marker).Scan(&exists)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	rows, err := MetricsDB.Query(`SELECT id, COALESCE(rule_caddy_id,'') FROM security_events
		WHERE event_type='human' AND COALESCE(policy_id,0)<=0 AND COALESCE(rule_triggered,'')<>'human_pass'`)
	if err != nil {
		return fmt.Errorf("query human events pending attribution: %w", err)
	}
	type pending struct {
		id     int64
		ruleID string
	}
	var items []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.ruleID); err != nil {
			rows.Close()
			return fmt.Errorf("scan human event pending attribution: %w", err)
		}
		items = append(items, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("iterate human events pending attribution: %w", err)
	}
	rows.Close()
	type attribution struct {
		policyID   int
		ruleName   string
		policyName string
	}
	cache := map[string]attribution{}
	tx, err := MetricsDB.Begin()
	if err != nil {
		return fmt.Errorf("begin human event attribution backfill: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	updated := 0
	for _, item := range items {
		attr, ok := cache[item.ruleID]
		if !ok {
			attr = attribution{}
			if item.ruleID != "" {
				// 归属口径与实时直写（handlers.handleIngestHuman 的
				// lookupHumanEventAttribution）单源：stage2 ∪ mixed——只认
				// stage2 会让升级库中 mixed 策略的历史人机事件永久
				// policy_id=0（触发详情「无策略归属」）。stage2 优先、mixed
				// 兜底（渲染层按内容特征选属主，不看 policy_type）。
				err := DB.QueryRow(`SELECT COALESCE(r.name,''), CASE WHEN p.id IS NOT NULL THEN b.policy_id ELSE 0 END, CASE WHEN p.id IS NOT NULL THEN p.name ELSE '' END
					FROM lb_rules r
					LEFT JOIN security_policy_bindings b ON b.rule_caddy_id=r.caddy_id
					LEFT JOIN security_policies p ON p.id=b.policy_id AND p.policy_type IN ('stage2','mixed')
					WHERE r.caddy_id=?
					ORDER BY CASE WHEN p.policy_type='stage2' THEN 0 WHEN p.policy_type='mixed' THEN 1 ELSE 2 END, b.rank, b.policy_id
					LIMIT 1`, item.ruleID).Scan(&attr.ruleName, &attr.policyID, &attr.policyName)
				switch {
				case err == nil:
				case errors.Is(err, sql.ErrNoRows):
					// 规则已删：按「人机验证」默认归属保留事件。
				default:
					return fmt.Errorf("lookup attribution of human event %d (rule %q): %w", item.id, item.ruleID, err)
				}
			}
			cache[item.ruleID] = attr
		}
		ruleName := attr.ruleName
		if ruleName == "" {
			ruleName = "人机验证"
		}
		if _, err := tx.Exec(`UPDATE security_events SET policy_id=?, rule_name=?, policy_name=? WHERE id=?`, attr.policyID, ruleName, attr.policyName, item.id); err != nil {
			return fmt.Errorf("update human event %d attribution: %w", item.id, err)
		}
		updated++
	}
	if _, err := tx.Exec(`INSERT OR REPLACE INTO metrics_meta (key,value) VALUES (?,?)`, marker, strconv.Itoa(updated)); err != nil {
		return fmt.Errorf("persist human event attribution marker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit human event attribution backfill: %w", err)
	}
	if updated > 0 {
		log.Printf("回填人机挑战事件策略归属: %d 条", updated)
		// 改写用户可见的安全事件历史行：与姊妹迁移同口径落系统审计（迁移期走
		// 内存缓冲，InitializeAuditDB 末尾 flush 落库）。
		recordSystemAudit("启动迁移", "安全事件", "audit.migrateHumanEventAttributionBackfilled", updated)
	}
	return nil
}

// cleanupHumanPassEvents 一次性清理存量 human_pass 事件（2026-11-13 约定：
// 挑战成功是放行结果，不是安全事件）。新事件已在摄取侧跳过落库；此处清理历史
// 行，metrics_meta 标记保证只跑一次。
func cleanupHumanPassEvents() error {
	if MetricsDB == nil {
		return nil
	}
	const marker = "human_pass_events_cleanup_v1"
	var exists string
	err := MetricsDB.QueryRow(`SELECT value FROM metrics_meta WHERE key=?`, marker).Scan(&exists)
	if err == nil {
		return nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	// 删除与 marker 同事务提交：分属两次提交时，marker 没落下而行已删——下次启动
	// 读到「无 marker」重跑只删到 0 行，已删的行永远没有审计（与归属回填迁移同口径）。
	tx, err := MetricsDB.Begin()
	if err != nil {
		return fmt.Errorf("begin human_pass cleanup: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`DELETE FROM security_events WHERE event_type='human' AND rule_triggered='human_pass'`)
	if err != nil {
		return fmt.Errorf("delete human_pass events: %w", err)
	}
	deleted, _ := res.RowsAffected()
	if _, err := tx.Exec(`INSERT OR REPLACE INTO metrics_meta (key,value) VALUES (?,?)`, marker, strconv.FormatInt(deleted, 10)); err != nil {
		return fmt.Errorf("persist human_pass cleanup marker: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit human_pass cleanup: %w", err)
	}
	if deleted > 0 {
		log.Printf("清理存量挑战成功事件（human_pass，非安全事件）: %d 条", deleted)
		// 删除用户可见的安全事件历史行：与姊妹迁移同口径落系统审计。
		recordSystemAudit("启动迁移", "安全事件", "audit.migrateHumanPassEventsCleaned", deleted)
	}
	return nil
}

// migrateAutobanScopeMultiselect 一次性把旧单值口径（blocked/logged/all）+
// count_human_failed 开关迁移为四维多选集合（2026-11-13 约定），随后删除
// 退役的 count_human_failed 列。marker 置位后不再触碰运行期写值。
// 映射语义与 services.MigrateLegacyAutobanScope 单源同口径（db 包不反向依赖
// services，此处内联镜像；改一处必须同步另一处，db_autoban_scope_migration_test 钉测对齐）。
func migrateAutobanScopeMultiselect() error {
	if err := ensureNewColumns(map[string]string{"global_config.autoban_scope_multiselect_v1": "BOOLEAN DEFAULT 0"}, nil); err != nil {
		return err
	}
	var done bool
	if err := DB.QueryRow("SELECT COALESCE(autoban_scope_multiselect_v1,0) FROM global_config WHERE id=1").Scan(&done); err != nil && err != sql.ErrNoRows {
		return err
	}
	if done {
		return nil
	}
	// 旧列可能已被前次迁移删除（marker 未置位的中间态）：列缺席按默认口径处理。
	var hasCountCol int
	if err := DB.QueryRow("SELECT COUNT(*) FROM pragma_table_info('global_config') WHERE name='autoban_count_human_failed'").Scan(&hasCountCol); err != nil {
		return err
	}
	countHuman := false
	if hasCountCol == 1 {
		if err := DB.QueryRow("SELECT COALESCE(autoban_count_human_failed,0) FROM global_config WHERE id=1").Scan(&countHuman); err != nil && err != sql.ErrNoRows {
			return err
		}
	}
	var scope string
	if err := DB.QueryRow("SELECT COALESCE(autoban_scope,'') FROM global_config WHERE id=1").Scan(&scope); err != nil && err != sql.ErrNoRows {
		return err
	}
	migrated := legacyAutobanScopeToSet(scope, countHuman)
	if _, err := DB.Exec("UPDATE global_config SET autoban_scope=? WHERE id=1", migrated); err != nil {
		return err
	}
	if hasCountCol == 1 {
		if _, err := dropColumnIfExists("global_config", "autoban_count_human_failed"); err != nil {
			return err
		}
	}
	if _, err := DB.Exec("UPDATE global_config SET autoban_scope_multiselect_v1=1 WHERE id=1"); err != nil {
		return err
	}
	// 值确实变化才留痕（与姊妹迁移同口径：配置值被改写须留痕）——全新库
	// scope 已是合法集合、映射原样返回，值未变的「单选 X → 多选集合 X」行
	// 是噪音。迁移运行于审计库就绪之前：审计进内存缓冲，由 InitializeAuditDB
	// 末尾 flush 落 audit_log；marker 置位后不再触发，漏记无法补。
	if migrated != scope {
		detail, _ := i18n.Text("audit.migrateAutobanScopeMultiselect", scope, migrated)
		log.Printf("%s", detail)
		recordSystemAudit("启动迁移", "系统配置", "audit.migrateAutobanScopeMultiselect", scope, migrated)
	}
	return nil
}

// legacyAutobanScopeToSet 镜像 services.MigrateLegacyAutobanScope（见上注释）：
// 合法新集合原样保留；旧单值 blocked/logged/all 映射；非法值原样返回（交启动
// 回填收敛到默认，迁移不得把损坏值伪装成合法默认）。
func legacyAutobanScopeToSet(scope string, countHumanFailed bool) string {
	if validAutobanScopeSet(scope) {
		return scope
	}
	switch strings.TrimSpace(scope) {
	case "blocked":
		return "blocked"
	case "logged":
		return "logged"
	case "all":
		if countHumanFailed {
			return "blocked,logged,challenge_failed"
		}
		return "blocked,logged"
	default:
		return scope
	}
}

// validAutobanScopeSet 镜像 services.ValidAutobanScope（db 不反向依赖 services）：
// 非空、逐成员属四维、无重复。
func validAutobanScopeSet(scope string) bool {
	dims := map[string]bool{"blocked": true, "logged": true, "challenge_issued": true, "challenge_failed": true}
	parts := strings.Split(scope, ",")
	seen := make(map[string]bool, len(parts))
	count := 0
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || !dims[part] || seen[part] {
			return false
		}
		seen[part] = true
		count++
	}
	return count > 0
}

// migratePolicyStagesV1 阶段合并（2026-11-12 约定，一次性）：
//
//	CC 防护 = 阶段 2（人机挑战）——旧人机策略(stage3)并入同规则的 CC
//	策略(stage2)：吸收人机模式/方式/有效期/豁免与 cc_* 阈值（配额限流列
//	已由 retireRateLimitQuota 退役）；内容防护(WAF) = 阶段 3——旧 stage4 重编号。
//
// 同规则同时存在两条策略时：选定最小 id 的 stage2 为目标，逐条人机策略把配置
// 合并进目标、删除该规则上的人机绑定；若人机策略仍绑定其他规则则保留行并改型
// 为 stage2（无绑定且已被合并的行删除）。一次性门置位后重跑零改写——否则
// WAF(stage3) 会被当成人机再次合并。
// 人机候选与改型都带特征甄别（human_verify_mode!='off' 或 cc_detect_enabled=1）：
// v2.4.3 及更早正式库 stage3=WAF（五阶段中间态仅 dev 库可达），无甄别会把 WAF
// 当人机删除/改型（2026-11-13 用户报障根因）。已受损库由 repairPolicyStageMergeV2
// 还原。幂等：门置位后重跑零改写。
func migratePolicyStagesV1() error {
	if err := ensureNewColumns(map[string]string{
		"global_config.policy_stage_merge_v1": "BOOLEAN DEFAULT 0",
		"security_policies.human_verify_mode": "TEXT NOT NULL DEFAULT 'off'",
		"security_policies.cc_detect_enabled": "INTEGER NOT NULL DEFAULT 0",
	}, nil); err != nil {
		return err
	}
	var done bool
	if err := DB.QueryRow("SELECT COALESCE(policy_stage_merge_v1,0) FROM global_config WHERE id=1").Scan(&done); err != nil && err != sql.ErrNoRows {
		return err
	}
	if done {
		return nil
	}
	// 合并只在同规则内进行：先把 (rule, target, human) 三元组取全。
	// 人机候选必须带人机特征（human_verify_mode!='off' 或 cc_detect_enabled=1，
	// 与 models.PolicyTypeFeatures 的 G2 同口径）：v2.4.3 及更早正式库里
	// stage3=WAF（五阶段 stage4 中间态从未发布），无特征甄别的旧判据会把
	// WAF 策略当人机合并删除/改型——2026-11-13 用户报障「升级后 WAF 丢失」根因。
	type rulePair struct {
		rule   string
		target int64
		human  int64
	}
	var pairs []rulePair
	rows, err := DB.Query(`SELECT b2.rule_caddy_id, MIN(b2.policy_id), b3.policy_id
		FROM security_policy_bindings b2
		JOIN security_policies p2 ON p2.id=b2.policy_id AND p2.policy_type='stage2'
		JOIN security_policy_bindings b3 ON b3.rule_caddy_id=b2.rule_caddy_id
		JOIN security_policies p3 ON p3.id=b3.policy_id AND p3.policy_type='stage3'
			AND (COALESCE(p3.human_verify_mode,'off') != 'off' OR COALESCE(p3.cc_detect_enabled,0)=1)
		GROUP BY b2.rule_caddy_id, b3.policy_id
		ORDER BY b2.rule_caddy_id, b3.policy_id`)
	if err != nil {
		return fmt.Errorf("列出阶段合并候选: %w", err)
	}
	for rows.Next() {
		var rp rulePair
		if err := rows.Scan(&rp.rule, &rp.target, &rp.human); err != nil {
			rows.Close()
			return fmt.Errorf("读取阶段合并候选: %w", err)
		}
		pairs = append(pairs, rp)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("遍历阶段合并候选: %w", err)
	}
	rows.Close()

	mergedHumans := map[int64]struct{}{}
	var changed int64
	if err := withWriteTx("policy stage merge v1", func(tx *sql.Tx) error {
		for _, rp := range pairs {
			// 人机配置快照（以人机行为准：模式/方式/有效期/豁免与 cc_* 全量
			// 覆盖目标——含 cc_detect_enabled 本身；迁移一次性完成，不做条件覆盖）。
			var humanMode, humanType, humanPaths string
			var humanTTL int
			var ccEnabled bool
			var ccRPS, ccWindow, cc4xx, ccMinReq, ccCount4xx, ccUASession int
			var ccSessionAnomaly bool
			if err := tx.QueryRow(fmt.Sprintf(`SELECT COALESCE(human_verify_mode,'off'), COALESCE(human_verify_type,'%s'),
				COALESCE(human_verify_ttl,%d), COALESCE(human_exempt_paths,'[]'),
				COALESCE(cc_detect_enabled,0), COALESCE(cc_rps_limit,%d), COALESCE(cc_rps_window,%d),
				COALESCE(cc_4xx_ratio,%d), COALESCE(cc_min_requests,%d), COALESCE(cc_4xx_count,%d), COALESCE(cc_session_anomaly,0), COALESCE(cc_session_ua_threshold,%d)
				FROM security_policies WHERE id=?`,
				DefaultHumanVerifyType, DefaultHumanVerifyTTL, DefaultCCRPSLimit, DefaultCCRPSWindow, DefaultCC4xxRatio, DefaultCCMinRequests, DefaultCC4xxCount, DefaultCCSessionUAThreshold), rp.human).
				Scan(&humanMode, &humanType, &humanTTL, &humanPaths, &ccEnabled, &ccRPS, &ccWindow, &cc4xx, &ccMinReq, &ccCount4xx, &ccSessionAnomaly, &ccUASession); err != nil {
				return fmt.Errorf("读取人机策略 %d: %w", rp.human, err)
			}
			if _, err := tx.Exec(`UPDATE security_policies SET
				human_verify_mode=?, human_verify_type=?, human_verify_ttl=?, human_exempt_paths=?,
				cc_detect_enabled=?, cc_rps_limit=?, cc_rps_window=?, cc_4xx_ratio=?, cc_min_requests=?, cc_4xx_count=?, cc_session_anomaly=?, cc_session_ua_threshold=?
				WHERE id=?`,
				humanMode, humanType, humanTTL, humanPaths,
				ccEnabled, ccRPS, ccWindow, cc4xx, ccMinReq, ccCount4xx, ccSessionAnomaly, ccUASession, rp.target); err != nil {
				return fmt.Errorf("合并人机策略 %d → %d: %w", rp.human, rp.target, err)
			}
			// 该规则上的人机绑定由目标承接（目标 rank 优先；重复绑定忽略）。
			if _, err := tx.Exec(`DELETE FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=?`, rp.rule, rp.human); err != nil {
				return fmt.Errorf("移除重复绑定 %s/%d: %w", rp.rule, rp.human, err)
			}
			mergedHumans[rp.human] = struct{}{}
			changed++
		}
		// 已被合并且不再绑定任何规则的人机行删除（配置已落在目标策略里）。
		for id := range mergedHumans {
			var bound int
			if err := tx.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE policy_id=?`, id).Scan(&bound); err != nil {
				return fmt.Errorf("统计人机策略 %d 绑定: %w", id, err)
			}
			if bound == 0 {
				if _, err := tx.Exec(`DELETE FROM security_policies WHERE id=? AND policy_type='stage3'`, id); err != nil {
					return fmt.Errorf("删除已合并人机策略 %d: %w", id, err)
				}
			}
		}
		// 剩余人机策略改型为 CC 阶段——同样只认带人机特征的行：
		// v2.4.3 存量 stage3=WAF，无特征行保持 stage3（内容防护）。
		res, err := tx.Exec(`UPDATE security_policies SET policy_type='stage2'
			WHERE policy_type='stage3'
			AND (COALESCE(human_verify_mode,'off') != 'off' OR COALESCE(cc_detect_enabled,0)=1)`)
		if err != nil {
			return fmt.Errorf("人机策略改型为 stage2: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			changed += n
		}
		// 旧 WAF 阶段重编号。
		res, err = tx.Exec(`UPDATE security_policies SET policy_type='stage3' WHERE policy_type='stage4'`)
		if err != nil {
			return fmt.Errorf("WAF 策略重编号为 stage3: %w", err)
		}
		if n, _ := res.RowsAffected(); n > 0 {
			changed += n
		}
		if _, err := tx.Exec(`UPDATE global_config SET policy_stage_merge_v1=1 WHERE id=1`); err != nil {
			return fmt.Errorf("置位阶段合并门: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	if changed > 0 {
		detail, _ := i18n.Text("audit.migratePolicyStageMerged", changed)
		log.Print(detail)
		recordSystemAudit("启动迁移", "安全策略", "audit.migratePolicyStageMerged", changed)
	}
	return nil
}

// repairPolicyStageMergeV2 一次性还原被 v1 旧判据误改型的存量 WAF 策略。
//
// 背景（2026-11-13 用户报障「升级后 WAF 安全策略丢失」）：v1 迁移假设升级前
// 库里 stage3=人机、stage4=WAF（五阶段中间态），但五阶段从未发布——v2.4.3 及
// 更早正式库里 stage3=WAF。v1 无特征甄别地把全部 stage3 当人机：配对合并删
// WAF 绑定/行、剩余整体改型 stage2。本迁移把「stage2 ∧ 无 CC 特征 ∧ 有 WAF
// 特征」的行还原 stage3（字段未被动过，可无损还原）。
//
// 边界：
//   - 已被 v1 物理删除、或改型后又被保存归零（mode=off 且 CRS/自定义清空）的行
//     无 WAF 特征可认，代码不可恢复——只能走升级前备份，报告单独披露。
//   - WAF+human 混合行（有 CC 特征）不还原：属 mixed 语义，留人工拆分，
//     避免把真 CC 策略误判回 WAF。
//   - 特征谓词与 models.PolicyTypeFeatures 的 G2/G3 同口径（custom_rules 仅认
//     JSON 数组，畸形经 json_valid 门按 0 计，与 TCPRuleUnsupportedBindingPruneSQL
//     同源），不反向依赖 handlers。
//
// 幂等：policy_stage_merge_v2 门置位后重跑零改写。首装库 v1 已修正判据、无
// 误改型行，本迁移零命中零审计。
func repairPolicyStageMergeV2() error {
	if err := ensureNewColumns(map[string]string{
		"global_config.policy_stage_merge_v2": "BOOLEAN DEFAULT 0",
		"security_policies.human_verify_mode": "TEXT NOT NULL DEFAULT 'off'",
		"security_policies.cc_detect_enabled": "INTEGER NOT NULL DEFAULT 0",
	}, nil); err != nil {
		return err
	}
	var done bool
	if err := DB.QueryRow("SELECT COALESCE(policy_stage_merge_v2,0) FROM global_config WHERE id=1").Scan(&done); err != nil && err != sql.ErrNoRows {
		return err
	}
	if done {
		return nil
	}
	// 候选：stage2 ∧ 无 CC 特征（G2 假）∧ 有 WAF 特征（G3 真）。
	const wafFeatureSQL = `(COALESCE(mode,'off') IN ('blocking','detection','custom_only')
		OR CASE WHEN json_valid(COALESCE(custom_rules,'[]')) AND json_type(COALESCE(custom_rules,'[]'))='array'
			THEN json_array_length(COALESCE(custom_rules,'[]')) ELSE 0 END > 0)`
	const ccFeatureSQL = `(COALESCE(human_verify_mode,'off') NOT IN ('','off') OR COALESCE(cc_detect_enabled,0)=1)`
	type victim struct {
		id   int64
		name string
	}
	var victims []victim
	rows, err := DB.Query(`SELECT id, name FROM security_policies
		WHERE policy_type='stage2' AND NOT ` + ccFeatureSQL + ` AND ` + wafFeatureSQL + ` ORDER BY id`)
	if err != nil {
		return fmt.Errorf("列出阶段合并修复候选: %w", err)
	}
	for rows.Next() {
		var v victim
		if err := rows.Scan(&v.id, &v.name); err != nil {
			rows.Close()
			return fmt.Errorf("读取阶段合并修复候选: %w", err)
		}
		victims = append(victims, v)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("遍历阶段合并修复候选: %w", err)
	}
	rows.Close()

	if err := withWriteTx("policy stage merge repair v2", func(tx *sql.Tx) error {
		for _, v := range victims {
			if _, err := tx.Exec(`UPDATE security_policies SET policy_type='stage3' WHERE id=? AND policy_type='stage2'`, v.id); err != nil {
				return fmt.Errorf("还原 WAF 策略 %d: %w", v.id, err)
			}
		}
		if _, err := tx.Exec(`UPDATE global_config SET policy_stage_merge_v2=1 WHERE id=1`); err != nil {
			return fmt.Errorf("置位阶段合并修复门: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	// 逐条留痕（v1 只留聚合计数，被删/改型行无法对账——本次补上逐条审计）。
	for _, v := range victims {
		detail, _ := i18n.Text("audit.migratePolicyStageMergeRepaired", v.name, v.id)
		log.Print(detail)
		recordSystemAudit("启动迁移", "安全策略", "audit.migratePolicyStageMergeRepaired", v.name, v.id)
	}
	return nil
}

// ── 默认策略目录与按需创建（约定 2026-11-20）──
// 启动不再自动播种；面板「默认策略」按钮驱动 ApplyDefaultSecurityPolicies：
// 逐项检查地址列表与策略——缺失创建、已存在复用、脏引用（引用的列表已删）
// 删除重建。地址列表只建列表与引用关系，不填条目。

type DefaultApplyItem struct {
	Kind    string `json:"kind"` // "list" | "policy"
	Name    string `json:"name"`
	NameKey string `json:"name_key"` // 预置内容的显示键（models.DefaultCatalogPresetIdentities 单源；空=未登记）
	Stage   string `json:"stage,omitempty"`
	Status  string `json:"status"` // created | exists | rebuilt | updated | disabled（updated=默认定义更新后按新定义重建）
	ID      int64  `json:"id"`
}

type DefaultCatalogList struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	NameKey  string `json:"name_key"` // 显示键（只下发；客户端提交值一律忽略——身份按 Name 匹配）
	Desc     string `json:"desc"`
	Category string `json:"category"`
	Status   string `json:"status"` // missing | exists
}

type DefaultCatalogPolicy struct {
	Name           string   `json:"name"`
	NameKey        string   `json:"name_key"` // 显示键（只下发；身份按 Name + is_default_policy 匹配）
	Desc           string   `json:"desc"`
	PolicyType     string   `json:"policy_type"`
	Content        string   `json:"content"` // 策略内容一行（展开详情）
	Status         string   `json:"status"`  // missing | exists | dirty | disabled | outdated（默认定义已更新，待 apply 更新）
	ListRefs       []string `json:"list_refs"`
	SystemListRefs []string `json:"system_list_refs"`
}

// DefaultCatalogSystemList 内置系统名单的身份（策略 system_list_refs 里
// "sys:<名>" 的展示键查找表；名字本身是 refs 键的组成部分，不得改动）。
type DefaultCatalogSystemList struct {
	Name    string `json:"name"`
	NameKey string `json:"name_key"`
}

type DefaultSecurityCatalog struct {
	Lists       []DefaultCatalogList       `json:"lists"`
	Policies    []DefaultCatalogPolicy     `json:"policies"`
	SystemLists []DefaultCatalogSystemList `json:"system_lists"`
}

type defaultPolicySeed struct {
	name, desc, ptype    string
	legacyNames          []string // 模板曾用名：改名后按旧名匹配存量默认行并只改标签（不改行为字段），避免同名默认策略重复创建
	content              string
	mode                 string
	ipWLEnabled          int
	ipWLRefKeys          []string
	ipACLEnabled         int
	ipACLMode            string
	ipACLRefKeys         []string // 用户列表 key；"sys:名字" 前缀解析系统名单
	geoipMode            string
	geoipCountries       string
	crsGroups            string
	wafCheckResp         int
	logReqBody           int
	humanMode, humanType string
	ccEnabled            int
	ccSessionAnomaly     int
	ccSessionUAThreshold int
	blockPageID          int
	responseHeaders      models.SecurityHeaderValues
}

var defaultIPListSeeds = []DefaultCatalogList{
	{Key: "trust", Name: "信任名单地址列表", Desc: "[默认规则] 内网/可信 IP 网段；可在安全事件页点 IP 经快捷弹框快速添加/移除；由“信任名单”策略引用", Category: "内网"},
	{Key: "manual_blacklist", Name: "手动黑名单地址列表", Desc: "[默认规则] 手动维护的拒绝 IP/网段；可在安全事件页点 IP 经快捷弹框快速添加/移除；由“手动黑名单”策略引用", Category: "黑名单"},
}

var defaultPolicySeeds = []defaultPolicySeed{
	{
		name: "信任名单", content: "名单内 IP 直通上游，跳过全部安全阶段", desc: "[默认规则] 引用“信任名单地址列表”，名单内 IP 跳过全部安全阶段；地址可经安全事件页 IP 快捷弹框快速添加/移除",
		ptype: "stage0", mode: "off",
		ipWLEnabled: 1, ipWLRefKeys: []string{"trust"},
	},
	{
		name: "威胁情报拦截", content: "命中威胁名单 IP 即拒绝（403）", desc: "[默认规则] 拒绝内置威胁情报名单（中科大/FireHOL/ET/NetAPI 失陷主机）中的已知恶意 IP；威胁库可经规则集页面更新",
		ptype: "stage1", mode: "off",
		ipACLEnabled: 1, ipACLMode: "deny",
		// sys: 引用取内置威胁名单单源（threatlists.go），禁止第二份字面量。
		ipACLRefKeys: ThreatSystemListRefKeys(),
		blockPageID:  1, // 内置默认拦截页；无页时被拦截请求只剩 Caddy 默认 403 空响应
	},
	{
		name: "手动黑名单", content: "命中名单 IP/网段即拒绝（403）", desc: "[默认规则] 引用“手动黑名单地址列表”，手动添加需封禁的 IP/网段；地址可经安全事件页 IP 快捷弹框快速添加/移除",
		ptype: "stage1", mode: "off",
		ipACLEnabled: 1, ipACLMode: "deny", ipACLRefKeys: []string{"manual_blacklist"},
		blockPageID: 1,
	},
	{
		name: "自动封禁联动", content: "命中自动封禁名单即拒绝（403）", desc: "[默认规则] 引用“自动封禁名单”，自动封禁触发的 IP 由本策略拦截；需在安全事件页手动开启自动封禁功能后生效",
		ptype: "stage1", mode: "off",
		ipACLEnabled: 1, ipACLMode: "deny", ipACLRefKeys: []string{SystemListRefKey(AutobanPresetListName)},
		blockPageID: 1,
	},
	{
		name: "地域拦截", content: "海外区域流量拒绝，其他放行", desc: "[默认规则] 拦截所选海外区域（其他放行）；IP 库可经规则集页面更新；地理库 IPv6 未启用时 IPv6 客户端同样按海外拦截",
		ptype: "stage1", mode: "off",
		geoipMode: "deny", geoipCountries: `["海外"]`,
		blockPageID: 1,
	},
	{
		name: "基础 CC 防护", content: "突刺/4xx/多 UA 任一命中触发滑块挑战，通过后放行", desc: "[默认规则] 突刺/4xx/多 UA 任一命中即触发人机验证",
		ptype: "stage2", mode: "off",
		humanMode: "auto", humanType: "slider", ccEnabled: 1,
		// 文案宣称「多 UA」触发：会话异常检测必须随种子启用
		// ——此前只开 cc_detect_enabled，多 UA 维度实际未生效）。
		ccSessionAnomaly: 1, ccSessionUAThreshold: DefaultCCSessionUAThreshold,
		blockPageID: 9005, // services.builtinHumanVerifyPageID（滑块页，包私有故字面量）
	},
	{
		name: "WAF 请求防护", content: "CRS 请求方向 15 组规则阻断", desc: "[默认规则] CRS 阻断模式，全选请求方向规则组；请求体记录默认关闭（命中记录可能含敏感信息，排障期间再开启）",
		ptype: "stage3", mode: "blocking",
		// 基础设施组 49（请求评估）/59（响应评估）由渲染与写侧强制包含/剥离，
		// 种子不得再宣称。
		crsGroups:   `["05","11","13","20","21","22","30","31","32","33","34","41","42","43","44"]`,
		blockPageID: 1,
	},
	{
		name: "WAF 响应防护", legacyNames: []string{"WAF 响应检测"}, content: "CRS 响应方向 8 组规则阻断，检查响应体", desc: "[默认规则] CRS 阻断模式，全选响应方向规则组；开启响应体检查",
		ptype: "stage3", mode: "blocking",
		crsGroups: `["50","51","52","53","54","55","56","80"]`, wafCheckResp: 1,
		blockPageID: 1,
	},
	{
		name: "基础响应安全头", content: "设置 nosniff、严格来源引用策略与 SAMEORIGIN 框架保护", desc: "[默认规则] 响应安全头基线；HSTS 与 CSP 默认关闭；创建后需手动绑定规则",
		ptype: models.PolicyTypeResponseHeaders, mode: "off",
		responseHeaders: models.SecurityHeaderValues{
			XContentTypeOptions: models.SecurityHeadersNosniff,
			ReferrerPolicy:      "strict-origin-when-cross-origin",
			XFrameOptions:       "SAMEORIGIN",
		},
	},
}

// GetDefaultSecurityCatalog 返回默认策略目录（预览弹框数据源）。
// Status 为实时库态：列表按名+system=0；策略按名+is_default_policy=1，
// missing/exists/dirty/disabled（dirty=引用的列表已删，apply 会删除重建；
// disabled=默认策略被用户禁用，apply 不改写，重置可恢复）。
// 存在性探测只把 sql.ErrNoRows 当「缺席」，其余库错误上抛——读故障不得被
// 静默呈现成「未创建」。
func GetDefaultSecurityCatalog() (DefaultSecurityCatalog, error) {
	cat := DefaultSecurityCatalog{}
	for _, l := range defaultIPListSeeds {
		item := l
		item.NameKey = models.DefaultCatalogPresetKey(l.Name)
		item.Status = "missing"
		found, err := rowExists(DB, `SELECT 1 FROM security_ip_lists WHERE name=? AND system=0`, l.Name)
		if err != nil {
			return DefaultSecurityCatalog{}, fmt.Errorf("inspect default IP list %q: %w", l.Name, err)
		}
		if found {
			item.Status = "exists"
		}
		cat.Lists = append(cat.Lists, item)
	}
	for _, sd := range defaultPolicySeeds {
		// ListRefs/SystemListRefs 恒空切片起底——nil 会序列化为 null，
		// 前端展开 ...null 直接崩渲染（2026-11-20 实测）。
		cp := DefaultCatalogPolicy{Name: sd.name, NameKey: models.DefaultCatalogPresetKey(sd.name), Desc: sd.desc, PolicyType: sd.ptype, Content: sd.content, ListRefs: []string{}, SystemListRefs: []string{}, Status: "missing"}
		cp.ListRefs = append(cp.ListRefs, sd.ipWLRefKeys...)
		cp.ListRefs = append(cp.ListRefs, sd.ipACLRefKeys...)
		var pid int64
		var enabled int
		err := DB.QueryRow(`SELECT id, COALESCE(enabled,1) FROM security_policies WHERE name=? AND is_default_policy=1`, sd.name).Scan(&pid, &enabled)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// missing（同名用户自建行不匹配）
		case err != nil:
			return DefaultSecurityCatalog{}, fmt.Errorf("inspect default policy %q: %w", sd.name, err)
		default:
			cp.Status = "exists"
			if enabled == 0 {
				// 用户禁用的默认策略：apply 不改写（保留用户意图），重置可恢复。
				cp.Status = "disabled"
			} else if valid, verr := policyRefsValid(DB, pid); verr != nil {
				return DefaultSecurityCatalog{}, fmt.Errorf("validate default policy %q refs: %w", sd.name, verr)
			} else if !valid {
				cp.Status = "dirty"
			} else if match, merr := policyRefsMatchSeed(DB, pid, sd); merr != nil {
				return DefaultSecurityCatalog{}, fmt.Errorf("compare default policy %q refs with seed: %w", sd.name, merr)
			} else if !match {
				// 默认定义有更新（如新增内置威胁名单）而库内策略仍是旧引用：有效但过期。
				// 跟进动作由用户在默认策略弹框触发（apply 更新引用，reset 全量重建）。
				cp.Status = "outdated"
			}
		}
		// 系统名单引用面：信任名单/ACL 两个 refs 列都可能携带 sys: 键
		// （此前只扫 ipACLRefKeys，未来 sys: 进白名单列会漏展示）。
		for _, refs := range [][]string{sd.ipWLRefKeys, sd.ipACLRefKeys} {
			for _, r := range refs {
				if name, ok := parseSystemListRef(r); ok {
					cp.SystemListRefs = append(cp.SystemListRefs, name)
				}
			}
		}
		// 纯系统引用不进 ListRefs（预览只展示用户可建列表）
		userOnly := make([]string, 0, len(cp.ListRefs))
		for _, r := range cp.ListRefs {
			if _, ok := parseSystemListRef(r); ok {
				continue
			}
			userOnly = append(userOnly, r)
		}
		cp.ListRefs = userOnly
		cat.Policies = append(cat.Policies, cp)
	}
	// 内置系统名单展示键查找表：策略 system_list_refs 里 "sys:<名>" 的名字本身
	// 是 refs 键（不改动），界面按本表的 name_key 渲染。来源=实际播种源
	// （威胁情报库三源 + 自动封禁预置名单），不另立清单。
	cat.SystemLists = make([]DefaultCatalogSystemList, 0, len(threatSystemLists)+1)
	for _, sl := range threatSystemLists {
		cat.SystemLists = append(cat.SystemLists, DefaultCatalogSystemList{Name: sl.Name, NameKey: models.DefaultCatalogPresetKey(sl.Name)})
	}
	cat.SystemLists = append(cat.SystemLists, DefaultCatalogSystemList{Name: AutobanPresetListName, NameKey: models.DefaultCatalogPresetKey(AutobanPresetListName)})
	return cat, nil
}

// parseSystemListRef 解析策略 refs 的 "sys:<名单名>" 系统名单引用键。
func parseSystemListRef(ref string) (string, bool) {
	if !strings.HasPrefix(ref, systemListRefPrefix) {
		return "", false
	}
	name := strings.TrimPrefix(ref, systemListRefPrefix)
	if name == "" {
		return "", false
	}
	return name, true
}

// tableQuerier 是只读探测的最小查询面（*sql.DB 与 *sql.Tx 共用）。
type tableQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
}

// policyRefsMatchSeed 判断已存在的默认策略两列 refs 是否与默认定义（种子）一致。
// 种子键解析为名单 id（"sys:"→系统名单名；其余→用户列表名，缺失的键不计），与库内
// refs 按排序后的 id 列表逐列比对（与顺序无关）。用于目录的 outdated 判定与 apply 的更新。
func policyRefsMatchSeed(q tableQuerier, policyID int64, sd defaultPolicySeed) (bool, error) {
	resolve := func(keys []string) ([]int64, error) {
		ids := make([]int64, 0, len(keys))
		for _, key := range keys {
			var query string
			var name string
			if sysName, ok := parseSystemListRef(key); ok {
				query, name = `SELECT id FROM security_ip_lists WHERE name=? AND system=1`, sysName
			} else {
				found := false
				for _, l := range defaultIPListSeeds {
					if l.Key == key {
						query, name, found = `SELECT id FROM security_ip_lists WHERE name=? AND system=0`, l.Name, true
						break
					}
				}
				if !found {
					continue
				}
			}
			var id int64
			err := q.QueryRow(query, name).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
		return ids, nil
	}
	wantWL, err := resolve(sd.ipWLRefKeys)
	if err != nil {
		return false, err
	}
	wantACL, err := resolve(sd.ipACLRefKeys)
	if err != nil {
		return false, err
	}
	var wlRaw, aclRaw string
	if err := q.QueryRow(`SELECT COALESCE(ip_whitelist_refs,'[]'), COALESCE(ip_acl_list_refs,'[]') FROM security_policies WHERE id=?`, policyID).Scan(&wlRaw, &aclRaw); err != nil {
		return false, err
	}
	var gotWL, gotACL []int64
	if err := json.Unmarshal([]byte(wlRaw), &gotWL); err != nil {
		return false, fmt.Errorf("ip_whitelist_refs: %w", err)
	}
	if err := json.Unmarshal([]byte(aclRaw), &gotACL); err != nil {
		return false, fmt.Errorf("ip_acl_list_refs: %w", err)
	}
	slices.Sort(wantWL)
	slices.Sort(gotWL)
	slices.Sort(wantACL)
	slices.Sort(gotACL)
	return slices.Equal(wantWL, gotWL) && slices.Equal(wantACL, gotACL), nil
}

// rowExists 只读存在性探测：sql.ErrNoRows=缺席，其余错误上抛。
func rowExists(q tableQuerier, query string, args ...any) (bool, error) {
	var one int
	if err := q.QueryRow(query, args...).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// policyRefsValid 校验策略两个 refs JSON 数组里的列表 id 全部存在。
// 空串/空白 refs 视为合法空集（与渲染端 parseIPListRefsChecked 的
// TrimSpace→空集 同口径，2026-11-21）；畸形 JSON
// 判非法（数据问题而非库故障）；行缺失判非法；库故障上抛。
func policyRefsValid(q tableQuerier, policyID int64) (bool, error) {
	var wlRefs, aclRefs string
	err := q.QueryRow(`SELECT COALESCE(ip_whitelist_refs,'[]'), COALESCE(ip_acl_list_refs,'[]') FROM security_policies WHERE id=?`, policyID).Scan(&wlRefs, &aclRefs)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, raw := range []string{wlRefs, aclRefs} {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var ids []int64
		if err := json.Unmarshal([]byte(raw), &ids); err != nil {
			return false, nil
		}
		for _, id := range ids {
			if id <= 0 {
				return false, nil
			}
			exists, err := rowExists(q, `SELECT 1 FROM security_ip_lists WHERE id=?`, id)
			if err != nil {
				return false, err
			}
			if !exists {
				return false, nil
			}
		}
	}
	return true, nil
}

// BackfillDefaultPolicyMarkers 幂等补标 is_default_policy：种子名 + 种子描述
// 前缀「[默认规则]」+ policy_type 与种子一致的存量行视为默认策略（列引入前
// 的 apply 产物与旧备份恢复行）。用户自建同名行不带该前缀、不补标——防误伤
// 优先；false-negative（描述被用户改掉、或阶段型漂移的真默认行）只会让
// apply 多建一条默认行，绝不会删除用户行。导出供导入提交后补标（旧备份不带
// is_default_policy 列时同样需要；接线在导入收尾，见 config_backup）。
// 只读探测零命中即返回（收敛库启动零写）。
func BackfillDefaultPolicyMarkers() error {
	pending, err := countLegacyDefaultPolicyRows(DB)
	if err != nil {
		return err
	}
	if pending == 0 {
		return nil
	}
	if _, err := DB.Exec(legacyDefaultPolicyMarkSQL(), legacyDefaultPolicyMarkArgs()...); err != nil {
		return err
	}
	log.Printf("启动迁移：默认策略身份补标 %d 行（is_default_policy）", pending)
	return nil
}

// countLegacyDefaultPolicyRows 统计待补标行（只读探测，收敛库零命中）。
func countLegacyDefaultPolicyRows(q tableQuerier) (int, error) {
	var pending int
	err := q.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE `+legacyDefaultPolicyWhere(), legacyDefaultPolicyMarkArgs()...).Scan(&pending)
	return pending, err
}

// legacyDefaultPolicyWhere 是补标谓词：种子名（含曾用名）+ 种子描述前缀 +
// policy_type 与种子一致（同名同前缀但阶段型不符的行不误标）。参数顺序=
// 前缀两次（substr 长度与比较值）+ 每种子（名、阶段型）对（曾用名紧跟当前
// 名）——与 defaultPolicySeeds 的顺序严格同序。
func legacyDefaultPolicyWhere() string {
	conds := make([]string, 0, len(defaultPolicySeeds))
	for _, sd := range defaultPolicySeeds {
		for range append([]string{sd.name}, sd.legacyNames...) {
			conds = append(conds, "(name=? AND policy_type=?)")
		}
	}
	return `is_default_policy=0 AND substr(COALESCE(description,''),1,length(?))=? AND (` + strings.Join(conds, " OR ") + `)`
}

func legacyDefaultPolicyMarkArgs() []any {
	args := []any{defaultPolicySeedDescPrefix, defaultPolicySeedDescPrefix}
	for _, sd := range defaultPolicySeeds {
		args = append(args, sd.name, sd.ptype)
		for _, name := range sd.legacyNames {
			args = append(args, name, sd.ptype)
		}
	}
	return args
}

func legacyDefaultPolicyMarkSQL() string {
	return `UPDATE security_policies SET is_default_policy=1 WHERE ` + legacyDefaultPolicyWhere()
}

// markLegacyDefaultPoliciesTx 在 apply 事务内先补标：备份恢复（旧备份不带
// is_default_policy）后立即点「默认策略」时，真默认行尚未被启动迁移标记——
// 不补标会把它们当用户行并重复创建同名策略。与启动补标同一谓词单源。
func markLegacyDefaultPoliciesTx(tx *sql.Tx) error {
	if _, err := tx.Exec(legacyDefaultPolicyMarkSQL(), legacyDefaultPolicyMarkArgs()...); err != nil {
		return fmt.Errorf("mark legacy default policies: %w", err)
	}
	return nil
}

// renameLegacyDefaultPoliciesTx 把曾用名的存量默认行改名为当前模板名：只改
// 标签（enabled/策略字段一律不动），且仅当新名尚无同名行时执行——避免 apply
// 因模板改名重复创建一条默认策略，也不与用户自建同名行撞名。
func renameLegacyDefaultPoliciesTx(tx *sql.Tx) error {
	for _, sd := range defaultPolicySeeds {
		for _, legacy := range sd.legacyNames {
			if _, err := tx.Exec(`UPDATE security_policies SET name=?
				WHERE name=? AND policy_type=? AND COALESCE(is_default_policy,0)=1
				  AND substr(COALESCE(description,''),1,length(?))=?
				  AND NOT EXISTS (SELECT 1 FROM security_policies WHERE name=?)`,
				sd.name, legacy, sd.ptype, defaultPolicySeedDescPrefix, defaultPolicySeedDescPrefix, sd.name); err != nil {
				return fmt.Errorf("rename legacy default policy %q: %w", legacy, err)
			}
		}
	}
	return nil
}

// defaultPolicySeedDescPrefix 是默认策略种子的描述前缀（身份标记，见
// BackfillDefaultPolicyMarkers 与 seeds 的 desc 字段）。
const defaultPolicySeedDescPrefix = "[默认规则]"

// ApplyDefaultSecurityPolicies 逐项创建/复用/重建默认地址列表与策略。
// 单事务贯穿列表+策略+绑定迁移+悬空清理：中途
// 失败整体回滚，不留下半批默认行；并发调用由写锁互斥（handler 侧另持
// caddyOpMu 串行化用户请求）。actorID 落 updated_by。
func ApplyDefaultSecurityPolicies(actorID int64) ([]DefaultApplyItem, error) {
	return applyDefaultSecurityPolicies(actorID, false)
}

// ApplyDefaultSecurityPoliciesReset 重新创建（约定 2026-11-21）：全部默认
// 策略（is_default_policy=1）删除重建（恢复默认字段值，绑定迁移到新 id，
// status=rebuilt）；删除按「名 + 本列」覆盖全部命中行（历史重复默认行一并
// 收敛为一行）；地址列表不动（保留用户条目），用户自建同名策略不动。
// 用于「全部已存在」时的重置默认策略入口。
func ApplyDefaultSecurityPoliciesReset(actorID int64) ([]DefaultApplyItem, error) {
	return applyDefaultSecurityPolicies(actorID, true)
}

func applyDefaultSecurityPolicies(actorID int64, reset bool) ([]DefaultApplyItem, error) {
	items := make([]DefaultApplyItem, 0, len(defaultIPListSeeds)+len(defaultPolicySeeds))
	err := withWriteTx("apply default security policies", func(tx *sql.Tx) error {
		items = items[:0]
		// 旧备份恢复等形态：真默认行尚未带身份标记——同事务补标，避免把
		// 它们当用户同名行重复创建。
		if err := markLegacyDefaultPoliciesTx(tx); err != nil {
			return err
		}
		// 模板改名（名称对齐行为）：存量默认行按曾用名匹配后只改标签，不改
		// 任何行为字段，也不重复创建同名默认策略。必须在补标之后（曾用名行
		// 需先带身份标记）。
		if err := renameLegacyDefaultPoliciesTx(tx); err != nil {
			return err
		}
		// 1) 用户地址列表：按名复用，缺失创建（空条目）。列表侧维持按名匹配
		// （风险低：reset 从不动列表；同名=同一意图，策略引用语义不变）。
		listIDs := make(map[string]int64, len(defaultIPListSeeds))
		for _, l := range defaultIPListSeeds {
			var id int64
			status := "exists"
			err := tx.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND system=0`, l.Name).Scan(&id)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				res, ierr := tx.Exec(`INSERT INTO security_ip_lists (name,description,category,entries,system,created_at,updated_at) VALUES (?,?,?,?,0,datetime('now'),datetime('now'))`,
					l.Name, l.Desc, l.Category, `[]`)
				if ierr != nil {
					return fmt.Errorf("create list %q: %w", l.Name, ierr)
				}
				id, _ = res.LastInsertId()
				status = "created"
			case err != nil:
				return fmt.Errorf("inspect list %q: %w", l.Name, err)
			}
			listIDs[l.Key] = id
			items = append(items, DefaultApplyItem{Kind: "list", Name: l.Name, NameKey: models.DefaultCatalogPresetKey(l.Name), Status: status, ID: id})
		}
		// 2) 策略
		for _, sd := range defaultPolicySeeds {
			var wlIDs, aclIDs []int64
			for _, key := range sd.ipWLRefKeys {
				if id, ok := listIDs[key]; ok {
					wlIDs = append(wlIDs, id)
				}
			}
			for _, ref := range sd.ipACLRefKeys {
				if sysName, ok := parseSystemListRef(ref); ok {
					var id int64
					err := tx.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND system=1`, sysName).Scan(&id)
					switch {
					case errors.Is(err, sql.ErrNoRows):
						// 系统名单缺失（威胁源未初始化）不阻塞创建，引用留空
					case err != nil:
						return fmt.Errorf("inspect system list %q: %w", sysName, err)
					default:
						aclIDs = append(aclIDs, id)
					}
					continue
				}
				if id, ok := listIDs[ref]; ok {
					aclIDs = append(aclIDs, id)
				}
			}
			wlJSON, _ := json.Marshal(wlIDs)
			aclJSON, _ := json.Marshal(aclIDs)

			var existingID int64
			var existingEnabled int
			status := "created"
			// 重建前捕获旧绑定（rule_caddy_id, rank）——重建后重指到新 id，否则
			// 绑定悬空、渲染层静默跳过该策略（2026-11-21 实测安全链不生成）。
			type boundRule struct {
				ruleCaddyID string
				rank        int64
			}
			var oldBindings []boundRule
			rebuild := false
			// 身份匹配 = 名 + is_default_policy=1：用户自建同名行不匹配。历史
			// 脏态可能有同名默认行多条（旧版本重复创建）——任一启用行即按启用
			// 处理（排序取启用行优先、id 序稳定），避免把仍有生效行的策略误判
			// disabled 而跳过修复。
			err := tx.QueryRow(`SELECT id, COALESCE(enabled,1) FROM security_policies WHERE name=? AND COALESCE(is_default_policy,0)=1 ORDER BY COALESCE(enabled,1) DESC, id LIMIT 1`, sd.name).Scan(&existingID, &existingEnabled)
			switch {
			case errors.Is(err, sql.ErrNoRows):
				// create
			case err != nil:
				return fmt.Errorf("inspect default policy %q: %w", sd.name, err)
			default:
				valid, verr := policyRefsValid(tx, existingID)
				if verr != nil {
					return fmt.Errorf("validate refs of %q: %w", sd.name, verr)
				}
				outdated := false
				if existingEnabled != 0 && valid {
					match, merr := policyRefsMatchSeed(tx, existingID, sd)
					if merr != nil {
						return fmt.Errorf("compare refs of %q with seed: %w", sd.name, merr)
					}
					outdated = !match
				}
				switch {
				// 用户禁用优先于引用已脏/过期：disabled 的默认策略
				// 即使引用的列表被删也不重建不改写（保留用户意图），仅 reset
				// 恢复——与目录 status 判定序一致（disabled 压过 dirty/outdated）。
				case reset || (existingEnabled != 0 && (!valid || outdated)):
					// 删除覆盖全部同名默认行（不只选中的单行）：
					// 历史重复默认行随重建一并收敛；绑定从全部命中行捕获迁移。
					rows, qerr := tx.Query(`SELECT rule_caddy_id, COALESCE(rank,0) FROM security_policy_bindings
						WHERE policy_id IN (SELECT id FROM security_policies WHERE name=? AND COALESCE(is_default_policy,0)=1)`, sd.name)
					if qerr != nil {
						return fmt.Errorf("read bindings of %q: %w", sd.name, qerr)
					}
					for rows.Next() {
						var br boundRule
						if e := rows.Scan(&br.ruleCaddyID, &br.rank); e != nil {
							rows.Close()
							return fmt.Errorf("scan binding of %q: %w", sd.name, e)
						}
						oldBindings = append(oldBindings, br)
					}
					if e := rows.Err(); e != nil {
						rows.Close()
						return fmt.Errorf("iterate bindings of %q: %w", sd.name, e)
					}
					rows.Close()
					if _, derr := tx.Exec(`DELETE FROM security_policies WHERE name=? AND COALESCE(is_default_policy,0)=1`, sd.name); derr != nil {
						return fmt.Errorf("clean dirty policy %q: %w", sd.name, derr)
					}
					status = "rebuilt"
					if !reset && valid && outdated {
						// 默认定义更新后的跟进：按新定义重建（绑定迁移同重建路径），结果报「已更新」。
						status = "updated"
					}
					rebuild = true
				case existingEnabled == 0:
					// 用户禁用的默认策略：保留原貌（不改写用户意图，即使引用
					// 已脏也不重建）；重置路径（reset）已在上分支重建恢复。
					status = "disabled"
				default:
					status = "exists"
				}
			}
			if status != "exists" && status != "disabled" {
				res, ierr := tx.Exec(`INSERT INTO security_policies
					(name, description, mode, policy_type, enabled, is_default_policy, updated_by,
					 ip_whitelist_enabled, ip_whitelist_refs,
					 ip_acl_enabled, ip_acl_mode, ip_acl_list_refs,
					 geoip_mode, geoip_countries,
					 crs_rule_groups, waf_check_response, log_request_body,
					 human_verify_mode, human_verify_type, human_verify_ttl,
					cc_detect_enabled, cc_session_anomaly, cc_session_ua_threshold,
					cc_rps_limit, cc_rps_window, cc_4xx_ratio, cc_min_requests, cc_4xx_count, block_page_id,
					response_headers_x_content_type_options, response_headers_referrer_policy, response_headers_x_frame_options,
					response_headers_hsts_enabled, response_headers_hsts_max_age, response_headers_hsts_include_subdomains,
					response_headers_csp_mode, response_headers_csp_value)
				VALUES (`+strings.TrimSuffix(strings.Repeat("?,", 37), ",")+`)`,
					sd.name, sd.desc, sd.mode, sd.ptype, 1, 1, actorID,
					sd.ipWLEnabled, string(wlJSON),
					sd.ipACLEnabled, orString(sd.ipACLMode, "deny"), string(aclJSON),
					orString(sd.geoipMode, "off"), orString(sd.geoipCountries, "[]"),
					orString(sd.crsGroups, "[]"), sd.wafCheckResp, sd.logReqBody,
					orString(sd.humanMode, "off"), orString(sd.humanType, DefaultHumanVerifyType), DefaultHumanVerifyTTL,
					sd.ccEnabled, sd.ccSessionAnomaly, sd.ccSessionUAThreshold,
					DefaultCCRPSLimit, DefaultCCRPSWindow, DefaultCC4xxRatio, DefaultCCMinRequests, DefaultCC4xxCount, sd.blockPageID,
					orString(sd.responseHeaders.XContentTypeOptions, models.SecurityHeadersOff), orString(sd.responseHeaders.ReferrerPolicy, models.SecurityHeadersOff), orString(sd.responseHeaders.XFrameOptions, models.SecurityHeadersOff),
					sd.responseHeaders.HSTSEnabled, sd.responseHeaders.HSTSMaxAge, sd.responseHeaders.HSTSIncludeSubdomains,
					orString(sd.responseHeaders.CSPMode, models.SecurityHeadersOff), sd.responseHeaders.CSPValue)
				if ierr != nil {
					return fmt.Errorf("create policy %q: %w", sd.name, ierr)
				}
				existingID, _ = res.LastInsertId()
				if rebuild {
					for _, br := range oldBindings {
						if _, berr := tx.Exec(`INSERT OR REPLACE INTO security_policy_bindings (rule_caddy_id,policy_id,rank) VALUES (?,?,?)`, br.ruleCaddyID, existingID, br.rank); berr != nil {
							return fmt.Errorf("migrate binding %s→%q: %w", br.ruleCaddyID, sd.name, berr)
						}
					}
				}
			}
			items = append(items, DefaultApplyItem{Kind: "policy", Name: sd.name, NameKey: models.DefaultCatalogPresetKey(sd.name), Stage: sd.ptype, Status: status, ID: existingID})
		}
		// 悬空绑定清理（指向已删除策略的历史行——含本批重建残留与更早的孤儿）
		if _, derr := tx.Exec(`DELETE FROM security_policy_bindings WHERE policy_id NOT IN (SELECT id FROM security_policies)`); derr != nil {
			return fmt.Errorf("clean dangling bindings: %w", derr)
		}
		return nil
	})
	if err != nil {
		// 单事务回滚：部分成功不可能，返回空进度避免误导「已建 N 项」。
		return nil, err
	}
	return items, nil
}

func orString(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
