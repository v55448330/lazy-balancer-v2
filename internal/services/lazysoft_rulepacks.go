package services

// LazySoft 商业规则包同步：列出云端目录，版本变化的包才下载；下载字节先核对
// SHA-256（传输完整性），再原样交给授权能力安装——签名校验与解密属于授权能力
// （专业版模块），这里一个字节都不解释。任何一个包装不上都如实报错，已装好的
// 包保留。

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

// RulePackSyncResult 一次规则包同步的结果摘要。
type RulePackSyncResult struct {
	Installed []string                   `json:"installed"`
	Unchanged []string                   `json:"unchanged"`
	Catalog   []entitlement.RulePackInfo `json:"catalog"`
}

// LazySoftManifestKey 云端清单签名公钥（base64）；授权能力安装规则包时按同一把
// 公钥验签，专业版模块经此读取，不再各自配置。
func LazySoftManifestKey() string { return lazySoftManifestKey() }

// LazySoftCloudURL 当前配置的云端源（已归一）；未配置返回空串。专业版叠加层与节点
// 自身共用这一个读取口，不各自解析环境变量。
func LazySoftCloudURL() string {
	if settings := lazySoftCloud.Load(); settings != nil {
		return settings.URL
	}
	return ""
}

// syncRulePacks 同步全部已发布的商业规则包到本节点。
func syncRulePacks(ctx context.Context) (RulePackSyncResult, error) {
	var out RulePackSyncResult
	if err := updateRunWriteGate(ctx); err != nil {
		return out, err
	}
	client, err := lazySoftNodeClient()
	if err != nil {
		return out, err
	}
	if strings.TrimSpace(lazySoftManifestKey()) == "" {
		return out, ErrLazySoftManifestKeyMissing
	}
	packs, err := client.ListRulePacks(ctx)
	if err != nil {
		return out, fmt.Errorf("获取商业规则包目录失败: %w", err)
	}
	installed := map[string]string{}
	for _, info := range entitlement.RulePackCatalog() {
		installed[info.PackID] = info.Version
	}
	for _, pack := range packs {
		if err := CheckRulePackMinLBVersion(pack.MinLBVersion, CurrentCloudAgentIdentity().LBVersion); err != nil {
			// 目标节点 LB 版本低于规则包最低兼容版本时跳过该包，避免单个高版本包下载/安装失败中断整批同步。
			continue
		}
		if installed[pack.ID] == pack.Version {
			out.Unchanged = append(out.Unchanged, pack.ID)
			continue
		}
		raw, declared, err := client.DownloadRulePack(ctx, pack.ID)
		if err != nil {
			return out, fmt.Errorf("下载商业规则包 %s 失败: %w", pack.ID, err)
		}
		sum := sha256.Sum256(raw)
		if declared == "" || !strings.EqualFold(declared, hex.EncodeToString(sum[:])) {
			return out, fmt.Errorf("商业规则包 %s 下载摘要与云端声明不符", pack.ID)
		}
		if _, err := entitlement.InstallRulePack(raw); err != nil {
			return out, fmt.Errorf("安装商业规则包 %s 失败: %w", pack.ID, err)
		}
		out.Installed = append(out.Installed, pack.ID)
	}
	out.Catalog = entitlement.RulePackCatalog()
	return out, nil
}

// rulePackVersionsInstalled 当前已安装的规则包版本（包 ID → 版本），供接口与心跳读取。
func rulePackVersionsInstalled() map[string]string {
	versions := map[string]string{}
	for _, info := range entitlement.RulePackCatalog() {
		versions[info.PackID] = info.Version
	}
	return versions
}

// LazySoftContentSyncResult 手动同步两类云端内容的结果。
type LazySoftContentSyncResult struct {
	RulePacks        RulePackSyncResult `json:"rule_packs"`
	IPFeed           IPFeedSyncResult   `json:"ip_feed"`
	ConfigReloaded   bool               `json:"config_reloaded"`
	RulePacksSkipped bool               `json:"rule_packs_skipped,omitempty"`
	IPFeedSkipped    bool               `json:"ip_feed_skipped,omitempty"`
}

// ManagedDefenseContentStatus 一类托管内容的当前生效版本、last-known-good 与
// 最近一次同步错误。版本只从已安装目录/已成功落盘状态读取，失败不会伪造新版。
type ManagedDefenseContentStatus struct {
	Version              string `json:"version"`
	LastKnownGoodVersion string `json:"last_known_good_version"`
	ErrorCode            string `json:"error_code,omitempty"`
	AutoUpdate           bool   `json:"auto_update"`
	AutoUpdateKnown      bool   `json:"auto_update_known"`
}

// ManagedDefenseStatus 对外只暴露一个聚合策略版本；两类内容仍各自保留稳定版
// 本与错误，任一类同步失败不会抹掉另一类的 last-known-good。
type ManagedDefenseStatusView struct {
	PolicyVersion string                      `json:"policy_version"`
	RulePacks     ManagedDefenseContentStatus `json:"rule_packs"`
	IPFeed        ManagedDefenseContentStatus `json:"ip_feed"`
	// 定时更新排程（星期集 + HH:MM），与其它规则库同一形态。
	ScheduleDays  []int  `json:"schedule_days"`
	ScheduleTime  string `json:"schedule_time"`
	ScheduleKnown bool   `json:"schedule_known"`
}

var managedDefenseRunErrors = struct {
	sync.RWMutex
	rulePacks             string
	ipFeed                string
	rulePackReloadPending bool
}{}

var errManagedDefenseReload = errors.New("托管防护配置重下发失败")

// ErrManagedDefenseInvalidSource 稳定地区分请求形态错误与持久化故障。
var ErrManagedDefenseInvalidSource = errors.New("未知托管内容源")

func recordManagedDefenseResult(content string, err error) {
	managedDefenseRunErrors.Lock()
	defer managedDefenseRunErrors.Unlock()
	code := managedDefenseErrorCode(err)
	switch content {
	case "rule_packs":
		managedDefenseRunErrors.rulePacks = code
	case "ip_feed":
		managedDefenseRunErrors.ipFeed = code
	}
}

// managedDefenseErrorCode 是界面消费的稳定错误码；后端错误原文只进任务日志，
// 不作为前端判断或展示键。
func managedDefenseErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrLazySoftNotActivated):
		return "not_activated"
	case errors.Is(err, ErrLazySoftOfflineLicensed):
		return "offline_no_credentials"
	case errors.Is(err, ErrLazySoftManifestKeyMissing):
		return "manifest_key_missing"
	case errors.Is(err, errManagedDefenseReload):
		return "reload_failed"
	case errors.Is(err, ErrLazySoftCloudNotConfigured):
		return "cloud_not_configured"
	case errors.Is(err, ErrLazySoftContentFrozen):
		return "update_service_expired"
	case errors.Is(err, ErrCloudServicesDisabled):
		return "cloud_services_off"
	case errors.Is(err, taskengine.ErrTaskSkipped):
		return "role_skipped"
	case IsCloudUnreachableError(err):
		return "cloud_unreachable"
	default:
		return "sync_failed"
	}
}

// SetManagedDefenseAutoUpdate 持久化一个托管内容源的自动更新选择（global_config
// 同步列：随集群快照 users 节与配置备份传播）。两个源共用 rule-pack-update 任务；
// 显式立即更新不读这些自动运行开关。
func SetManagedDefenseAutoUpdate(source string, enabled bool) error {
	database := db.GetDB()
	if database == nil {
		return errors.New("数据库未初始化")
	}
	var column string
	switch source {
	case "rule_packs":
		column = "lazysoft_rule_packs_auto_update"
	case "ip_feed":
		column = "lazysoft_ip_feed_auto_update"
	default:
		return fmt.Errorf("%w: %q", ErrManagedDefenseInvalidSource, source)
	}
	// 专业版规则库与地址库的自动更新不受云服务开关限制（2026-12-31 用户裁定）；
	// 离线无凭据节点执行面仍有凭据门保证零出站。
	// 偏好随 global_config 集群同步列传播（升主/迁移接管后保持用户选择，不再
	// 存 lazysoft_ip_feed 节点本地运行态表）；写列在版本触发器 OF 清单内，
	// 主端保存即 bump 集群版本，同值写零 bump。
	_, err := database.Exec(`UPDATE global_config SET `+column+`=? WHERE id=1`, enabled)
	return err
}

func managedDefenseAutoUpdateFlags() (rulePacks, ipFeed bool, err error) {
	database := db.GetDB()
	if database == nil {
		return false, false, errors.New("数据库未初始化")
	}
	err = database.QueryRow(`SELECT COALESCE(lazysoft_rule_packs_auto_update,1),COALESCE(lazysoft_ip_feed_auto_update,1) FROM global_config WHERE id=1`).Scan(&rulePacks, &ipFeed)
	return rulePacks, ipFeed, err
}

// ManagedDefenseStatus 返回当前真实安装/落盘状态的只读投影。聚合版本由稳定包 ID、
// 包版本与情报版本确定；任一内容变化都会改变它，与下载端点及 pack ID 无关。
func ManagedDefenseStatus() ManagedDefenseStatusView {
	var out ManagedDefenseStatusView
	packVersions := describeRulePackVersions()
	feed, _ := CommercialIPFeedState()
	out.RulePacks.Version = packVersions
	out.RulePacks.LastKnownGoodVersion = packVersions
	out.IPFeed.Version = feed.Version
	out.IPFeed.LastKnownGoodVersion = feed.Version
	managedDefenseRunErrors.RLock()
	out.RulePacks.ErrorCode = managedDefenseRunErrors.rulePacks
	out.IPFeed.ErrorCode = managedDefenseRunErrors.ipFeed
	managedDefenseRunErrors.RUnlock()
	rulePacksAuto, ipFeedAuto, flagsErr := managedDefenseAutoUpdateFlags()
	out.RulePacks.AutoUpdate, out.IPFeed.AutoUpdate = rulePacksAuto, ipFeedAuto
	out.RulePacks.AutoUpdateKnown = flagsErr == nil
	out.IPFeed.AutoUpdateKnown = flagsErr == nil
	if days, hhmm, err := globalTaskScheduleStrict("lazysoft"); err == nil {
		out.ScheduleDays, out.ScheduleTime, out.ScheduleKnown = days, hhmm, true
	} else {
		// 排程不可读时不拿默认值冒充（与库更新弹框「不得用默认值冒充库内
		// 排程」同口径）：ScheduleKnown=false，界面据此禁用排程编辑。
		out.ScheduleDays = []int{}
	}
	if packVersions == "" && feed.Version == "" {
		return out
	}
	digest := sha256.Sum256([]byte("rule_packs=" + packVersions + "\nip_feed=" + feed.Version))
	out.PolicyVersion = "mds-" + hex.EncodeToString(digest[:8])
	return out
}

// SyncLazySoftContent 是托管防护服务唯一内容协调工作体：两类已获权内容各自
// 拉取、验签并保留 last-known-good；一类失败不阻断另一类。规则包有成功变更时
// 只重下发一次配置，任一错误都如实返回，且成功项仍在状态中可见。
func SyncLazySoftContent(ctx context.Context) (LazySoftContentSyncResult, error) {
	return syncLazySoftContent(ctx, false)
}

// syncLazySoftContent 的 automatic=true 仅供 rule-pack-update 周期执行体使用；
// 手动页脚与云端显式指令更新全部已授权内容，不受逐源自动更新选择影响。
func syncLazySoftContent(ctx context.Context, automatic bool) (LazySoftContentSyncResult, error) {
	var out LazySoftContentSyncResult
	if lazySoftContentFrozen() {
		recordManagedDefenseResult("rule_packs", ErrLazySoftContentFrozen)
		recordManagedDefenseResult("ip_feed", ErrLazySoftContentFrozen)
		return out, ErrLazySoftContentFrozen
	}
	wafEntitled := entitlement.FeatureEnabled(entitlement.FeatureCommercialWAF)
	ipEntitled := entitlement.FeatureEnabled(entitlement.FeatureCommercialIP)
	wafEnabled := wafEntitled
	ipEnabled := ipEntitled
	if automatic {
		wafAuto, ipAuto, err := managedDefenseAutoUpdateFlags()
		if err != nil {
			return out, fmt.Errorf("读取托管内容逐源自动更新开关失败: %w", err)
		}
		out.RulePacksSkipped = wafEnabled && !wafAuto
		out.IPFeedSkipped = ipEnabled && !ipAuto
		wafEnabled = wafEnabled && wafAuto
		ipEnabled = ipEnabled && ipAuto
	}
	// 授权先于开关：未激活的节点不是「云服务已关闭」，保留它既有的错误契约
	// （未激活），无论提供方是否声称持有内容能力。
	if !entitlement.CurrentStatus().Active {
		_, err := syncRulePacks(ctx)
		recordManagedDefenseResult("rule_packs", err)
		recordManagedDefenseResult("ip_feed", err)
		return out, err
	}
	if !wafEntitled && !ipEntitled {
		// 有效 Pro 但两项内容都未授予：统一准入门。
		return out, ErrTaskNotEntitled
	}
	// 离线授权节点零出站：原因如实说明是「离线授权没有云端通道」，不与「云服务已关闭」
	// 混为一谈——后者只说明给持有凭据、却没开云服务的在线节点。
	if !cloudCredentialsPresent() {
		recordManagedDefenseResult("rule_packs", ErrLazySoftOfflineLicensed)
		recordManagedDefenseResult("ip_feed", ErrLazySoftOfflineLicensed)
		return out, ErrLazySoftOfflineLicensed
	}
	// 在线节点持有云端凭据即可同步专业版规则库与地址库（用户裁定不受云服务开关限制）。

	var packErr error
	if wafEnabled {
		out.RulePacks, packErr = syncRulePacks(ctx)
		recordManagedDefenseResult("rule_packs", packErr)
	}
	var feedErr error
	if ipEnabled {
		out.IPFeed, feedErr = syncCommercialIPFeed(ctx)
		recordManagedDefenseResult("ip_feed", feedErr)
	}

	managedDefenseRunErrors.Lock()
	managedDefenseRunErrors.rulePackReloadPending = managedDefenseRunErrors.rulePackReloadPending || len(out.RulePacks.Installed) > 0
	reloadPending := managedDefenseRunErrors.rulePackReloadPending
	managedDefenseRunErrors.Unlock()

	var reloadErr error
	if reloadPending {
		if reload := currentLazySoftReloader(); reload != nil {
			if err := reload(); err != nil {
				reloadErr = fmt.Errorf("%w: %v", errManagedDefenseReload, err)
			}
		}
		managedDefenseRunErrors.Lock()
		managedDefenseRunErrors.rulePackReloadPending = reloadErr != nil
		managedDefenseRunErrors.Unlock()
		if reloadErr != nil {
			recordManagedDefenseResult("rule_packs", reloadErr)
		} else {
			// 本轮实际同步的规则包在重下发成功后只保留拉取/验签错误；跳过的源
			// 未被本轮触碰，既有错误与状态必须原样保留。
			if !out.RulePacksSkipped {
				recordManagedDefenseResult("rule_packs", packErr)
			}
			out.ConfigReloaded = true
		}
	}
	return out, errors.Join(packErr, feedErr, reloadErr)
}

// ---- 策略的规则包选择：载荷校验与渲染钩子 ----

var (
	packIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	packVersionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)
)

// ParseRulePackSelections 严格解析并校验一份规则包选择载荷（策略的 rule_pack_refs
// 列）：必须是 JSON 数组，每项恰为授权能力的选择结构——未知键拒绝（防止把规则
// 正文之类的字段塞进策略列），pack_id/version 只接受安全字符，排除项必须带
// rule_id、路径以 / 开头、逗号分隔来源逐项为合法地址；显式空作用域拒绝，
// 只有完全省略作用域字段才是全局排除。同一规则包不得重复出现。
func ParseRulePackSelections(raw string) ([]entitlement.RulePackSelection, error) {
	text := strings.TrimSpace(raw)
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	var selections []entitlement.RulePackSelection
	if err := decoder.Decode(&selections); err != nil {
		return nil, fmt.Errorf("规则包选择不是合法的选择数组: %w", err)
	}
	if decoder.More() {
		return nil, errors.New("规则包选择载荷含多余内容")
	}
	if selections == nil {
		selections = []entitlement.RulePackSelection{}
	}
	// 保留排除字段的“出现与否”：显式空 client_ip/listRefs/path_prefix 是不完整
	// 作用域，不能在结构体零值归一后退化成全局排除；省略全部三者才是全局排除。
	var exclusionFields []struct {
		ExcludedRules []map[string]json.RawMessage `json:"excluded_rules"`
	}
	if err := json.Unmarshal([]byte(text), &exclusionFields); err != nil {
		return nil, fmt.Errorf("规则包排除项形状读取失败: %w", err)
	}
	seen := map[string]bool{}
	for index, selection := range selections {
		switch {
		case !packIDPattern.MatchString(selection.PackID):
			return nil, fmt.Errorf("第 %d 项的规则包标识 %q 不合法", index+1, selection.PackID)
		case selection.Version != "" && !packVersionPattern.MatchString(selection.Version):
			return nil, fmt.Errorf("第 %d 项的版本号 %q 不合法", index+1, selection.Version)
		case seen[selection.PackID]:
			return nil, fmt.Errorf("规则包 %s 重复出现", selection.PackID)
		}
		seen[selection.PackID] = true
		for _, group := range selection.SelectedGroups {
			if strings.TrimSpace(group) == "" {
				return nil, fmt.Errorf("规则包 %s 的分组选择含空值", selection.PackID)
			}
		}
		for _, ruleID := range selection.SelectedRules {
			if strings.TrimSpace(ruleID) == "" {
				return nil, fmt.Errorf("规则包 %s 的规则选择含空值", selection.PackID)
			}
		}
		for exclusionIndex, exclusion := range selection.ExcludedRules {
			fields := exclusionFields[index].ExcludedRules[exclusionIndex]
			if _, present := fields["path_prefix"]; present && strings.TrimSpace(exclusion.PathPrefix) == "" {
				return nil, fmt.Errorf("规则包 %s 的排除项 %s 显式携带了空路径", selection.PackID, exclusion.RuleID)
			}
			if _, present := fields["client_ip"]; present && strings.TrimSpace(exclusion.ClientIP) == "" {
				return nil, fmt.Errorf("规则包 %s 的排除项 %s 显式携带了空来源 IP", selection.PackID, exclusion.RuleID)
			}
			if _, present := fields["listRefs"]; present && len(exclusion.ListRefs) == 0 {
				return nil, fmt.Errorf("规则包 %s 的排除项 %s 显式携带了空名单引用", selection.PackID, exclusion.RuleID)
			}
			switch {
			case strings.TrimSpace(exclusion.RuleID) == "":
				return nil, fmt.Errorf("规则包 %s 的排除项缺少规则号", selection.PackID)
			case exclusion.PathPrefix != "" && !strings.HasPrefix(exclusion.PathPrefix, "/"):
				return nil, fmt.Errorf("规则包 %s 的排除项路径 %q 必须以 / 开头", selection.PackID, exclusion.PathPrefix)
			case exclusion.ClientIP != "" && len(exclusion.ListRefs) > 0:
				return nil, fmt.Errorf("规则包 %s 的排除项 %s 不允许同时携带 client_ip 与 listRefs", selection.PackID, exclusion.RuleID)
			case exclusion.ClientIP != "":
				for _, entry := range strings.Split(exclusion.ClientIP, ",") {
					entry = strings.TrimSpace(entry)
					if entry == "" {
						return nil, fmt.Errorf("规则包 %s 的排除项来源 %q 含空地址", selection.PackID, exclusion.ClientIP)
					}
					if _, err := netip.ParsePrefix(entry); err != nil {
						if _, err := netip.ParseAddr(entry); err != nil {
							return nil, fmt.Errorf("规则包 %s 的排除项来源条目 %q 不是合法地址", selection.PackID, entry)
						}
					}
				}
			}
			seenListRefs := make(map[int64]struct{}, len(exclusion.ListRefs))
			for _, listID := range exclusion.ListRefs {
				if listID <= 0 {
					return nil, fmt.Errorf("规则包 %s 的排除项 %s 含非正数名单引用 %d", selection.PackID, exclusion.RuleID, listID)
				}
				if _, duplicate := seenListRefs[listID]; duplicate {
					return nil, fmt.Errorf("规则包 %s 的排除项 %s 重复引用名单 %d", selection.PackID, exclusion.RuleID, listID)
				}
				seenListRefs[listID] = struct{}{}
			}
		}
	}
	return selections, nil
}

// RulePackIPListRefs 收集托管规则排除引用的全部名单 ID，去重并保持首次出现顺序。
// 保存、删除守卫、备份导入与渲染共用这一引用面，避免某个入口漏掉嵌套 listRefs。
func RulePackIPListRefs(selections []entitlement.RulePackSelection) []int64 {
	var refs []int64
	seen := make(map[int64]struct{})
	for _, selection := range selections {
		for _, exclusion := range selection.ExcludedRules {
			for _, listID := range exclusion.ListRefs {
				if _, duplicate := seen[listID]; duplicate {
					continue
				}
				seen[listID] = struct{}{}
				refs = append(refs, listID)
			}
		}
	}
	return refs
}

// resolveRulePackIPListRefs 仅在渲染副本上展开名单当前条目。ResolvedIPs 的
// JSON 标签为 "-"，因此无论后续如何序列化选择，都不会把地址写回策略列。
func resolveRulePackIPListRefs(store caddyConfigStore, selections []entitlement.RulePackSelection) error {
	refs := RulePackIPListRefs(selections)
	if len(refs) == 0 {
		return nil
	}
	entriesByID, failedIDs, err := loadIPListEntriesVia(store, refs)
	if err != nil {
		return fmt.Errorf("装载托管规则排除名单失败: %w", err)
	}
	for _, listID := range refs {
		if failedIDs[listID] {
			return fmt.Errorf("托管规则排除名单 #%d 的条目装载失败", listID)
		}
		if _, exists := entriesByID[listID]; !exists {
			return fmt.Errorf("托管规则排除引用了不存在的 IP 列表 #%d", listID)
		}
	}
	for selectionIndex := range selections {
		for exclusionIndex := range selections[selectionIndex].ExcludedRules {
			exclusion := &selections[selectionIndex].ExcludedRules[exclusionIndex]
			if len(exclusion.ListRefs) == 0 {
				continue
			}
			resolved := make([]string, 0)
			seen := make(map[string]struct{})
			for _, listID := range exclusion.ListRefs {
				for _, entry := range entriesByID[listID] {
					entry = strings.TrimSpace(entry)
					if entry == "" {
						continue
					}
					if _, duplicate := seen[entry]; duplicate {
						continue
					}
					seen[entry] = struct{}{}
					resolved = append(resolved, entry)
				}
			}
			exclusion.ResolvedIPs = resolved
		}
	}
	return nil
}

// RulePackFeatureEnabled 商业规则包此刻能否进入策略：授权含该能力即可。
// 本地已下载内容在策略中的生效不随云服务开关关闭（2026-12-31 用户裁定）。
func RulePackFeatureEnabled() bool {
	return entitlement.FeatureEnabled(entitlement.FeatureCommercialWAF)
}

// policyRulePackIncludeLines 渲染钩子：读取策略的规则包选择，逐项交给授权能力
// 渲染成不透明的指令行。社区版/未激活时零查询零发射；授权能力报错、给出
// 空行或多行文本都算渲染失败——商业规则的明文永远不出现在这里，也不允许
// 借指令行夹带第二条指令。
func policyRulePackIncludeLines(policyID int, policyName string, store caddyConfigStore) ([]string, error) {
	if !RulePackFeatureEnabled() {
		return nil, nil
	}
	// 单策略路径（非批量预载）传 nil store：与 resolvePolicyCustomRules 同约定
	// 回退全局库；库未装配（极早窗口）时无选择可读。句柄先以具体类型判空再
	// 装接口——nil *sql.DB 装进接口后接口非 nil（typed nil），按接口判空守卫
	// 永不成立，会对 nil 句柄 QueryRow 直接 panic。
	if store == nil {
		if database := db.GetDB(); database == nil {
			return nil, nil
		} else {
			store = database
		}
	}
	var raw string
	if err := store.QueryRow(`SELECT COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE id=?`, policyID).Scan(&raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("读取策略 %q 的规则包选择失败: %w", policyName, err)
	}
	selections, err := ParseRulePackSelections(raw)
	if err != nil {
		return nil, fmt.Errorf("策略 %q 的规则包选择不可用（%v）——请在策略编辑器里重新保存规则包选择", policyName, err)
	}
	if err := resolveRulePackIPListRefs(store, selections); err != nil {
		return nil, fmt.Errorf("策略 %q 的规则包选择不可用: %w", policyName, err)
	}
	// 从节点缺包兜底：本地缺某引用包时记录告警并跳过该 selection，保留策略其余
	// 防护与整份 Caddy 配置收敛（不因单包缺失冻结全部规则/证书下发）；主节点自身
	// 配置错误绝不静默跳过（is_master 读取失败也按主节点严格口径处理）。
	isSlave := false
	if len(selections) > 0 {
		var slaveCount int
		if err := store.QueryRow(`SELECT COUNT(*) FROM global_config WHERE id=1 AND NOT (` + db.MasterRoleConditionSQL + `)`).Scan(&slaveCount); err == nil {
			isSlave = slaveCount > 0
		}
	}
	var lines []string
	for _, selection := range selections {
		if isSlave && !localRulePackInstalledForSelection(selection) {
			Logf("warn", "从节点本地缺少规则包 %s（引用版本 %q），已跳过该包的规则引用，策略其余防护继续生效（待规则包同步收敛后自动补齐）", selection.PackID, selection.Version)
			continue
		}
		emitted, err := entitlement.RulePackIncludes(selection)
		if err != nil {
			return nil, fmt.Errorf("策略 %q 的商业规则包 %s 无法渲染: %w", policyName, selection.PackID, err)
		}
		for _, line := range emitted {
			line = strings.TrimRight(line, " \t")
			if line == "" {
				continue
			}
			if strings.ContainsAny(line, "\r\n") {
				return nil, fmt.Errorf("策略 %q 的商业规则包 %s 返回了多行指令（一条指令一行，拒绝发射）", policyName, selection.PackID)
			}
			lines = append(lines, line)
		}
	}
	return lines, nil
}

// ---- 专业版规则根文件系统接缝 ----

// corazaEmbeddedRuleRoot 让 waf handler 多带一个 load_owasp_crs：coraza-caddy 据此把
// 规则根文件系统设为「内置规则集盘 ∪ 系统盘」。专业版叠加层在进程启动时打开它，
// 并在同进程的 Caddy 插件里用「商业规则内存盘 ∪ 内置规则集盘」替换内置规则集盘，
// 商业规则因此能以内存盘的形式被 Include 读取（磁盘、配置快照零明文）。社区版
// 保持关闭：产出的处理器对象与现在逐字节一致。
var corazaEmbeddedRuleRoot atomic.Bool

// EnableEmbeddedRuleRootFS 打开内置规则根（仅专业版叠加层在启动时调用）。
func EnableEmbeddedRuleRootFS() { corazaEmbeddedRuleRoot.Store(true) }

// wafHandlerFields waf 处理器对象的单一构造点（策略 WAF / 预检 / 信任检测三处共用）。
func wafHandlerFields(directives string) map[string]interface{} {
	handler := map[string]interface{}{"handler": "waf", "directives": directives}
	if corazaEmbeddedRuleRoot.Load() {
		handler["load_owasp_crs"] = true
	}
	return handler
}
