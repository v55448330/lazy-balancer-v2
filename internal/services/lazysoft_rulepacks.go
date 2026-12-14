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
	"sync/atomic"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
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
	RulePacks      RulePackSyncResult `json:"rule_packs"`
	IPFeed         IPFeedSyncResult   `json:"ip_feed"`
	ConfigReloaded bool               `json:"config_reloaded"`
}

// SyncLazySoftContent 同步商业规则包与商业 IP 情报库（手动同步入口；两个定时
// 任务各自调用同一对工作体）。装了新规则包时重新下发配置。
func SyncLazySoftContent(ctx context.Context) (LazySoftContentSyncResult, error) {
	var out LazySoftContentSyncResult
	packs, err := syncRulePacks(ctx)
	if err != nil {
		return out, err
	}
	out.RulePacks = packs
	feed, err := syncCommercialIPFeed(ctx)
	if err != nil {
		return out, err
	}
	out.IPFeed = feed
	if len(packs.Installed) > 0 {
		if reload := currentLazySoftReloader(); reload != nil {
			if err := reload(); err != nil {
				return out, fmt.Errorf("规则包已更新但配置重下发失败: %w", err)
			}
		}
		out.ConfigReloaded = true
	}
	return out, nil
}

// ---- 策略的规则包选择：载荷校验与渲染钩子 ----

var (
	packIDPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	packVersionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{0,64}$`)
)

// ParseRulePackSelections 严格解析并校验一份规则包选择载荷（策略的 rule_pack_refs
// 列）：必须是 JSON 数组，每项恰为授权能力的选择结构——未知键拒绝（防止把规则
// 正文之类的字段塞进策略列），pack_id/version 只接受安全字符，排除项必须带
// rule_id、路径以 / 开头、来源 IP 是合法地址，同一规则包不得重复出现。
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
		for _, exclusion := range selection.ExcludedRules {
			switch {
			case strings.TrimSpace(exclusion.RuleID) == "":
				return nil, fmt.Errorf("规则包 %s 的排除项缺少规则号", selection.PackID)
			case exclusion.PathPrefix != "" && !strings.HasPrefix(exclusion.PathPrefix, "/"):
				return nil, fmt.Errorf("规则包 %s 的排除项路径 %q 必须以 / 开头", selection.PackID, exclusion.PathPrefix)
			case exclusion.ClientIP != "":
				if _, err := netip.ParsePrefix(exclusion.ClientIP); err != nil {
					if _, err := netip.ParseAddr(exclusion.ClientIP); err != nil {
						return nil, fmt.Errorf("规则包 %s 的排除项来源 %q 不是合法地址", selection.PackID, exclusion.ClientIP)
					}
				}
			}
		}
	}
	return selections, nil
}

// RulePackFeatureEnabled 当前授权是否允许策略使用商业规则包。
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
	// 回退全局库；库未装配（极早窗口）时无选择可读。
	if store == nil {
		if store = db.GetDB(); store == nil {
			return nil, nil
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
	var lines []string
	for _, selection := range selections {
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
