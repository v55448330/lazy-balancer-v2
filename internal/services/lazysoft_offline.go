package services

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"lazy-balancer-v2/wafiplist"
)

// 云端集中纳管下发的两份内置名单：system=1 行，内容只由云端指令 sync_ip_lists 写入，
// 面板里与其它内置名单一样只读；策略通过 IP 访问控制 / IP 白名单引用它们。自动封禁
// 预置名单是同形先例（system=1、条目存库）。首次同步时才创建——社区版构建里不会
// 出现空的云端名单。
const (
	CloudBlacklistListName = "云端下发黑名单"
	CloudWhitelistListName = "云端下发白名单"
	// 两份名单的库存描述：名单行首次创建时写入，也是界面中文词条的母本。
	CloudBlacklistListDescription = "由 LazySoft 云端集中纳管下发的黑名单；命中的来源直接拒绝，内容只随云端指令更新"
	CloudWhitelistListDescription = "由 LazySoft 云端集中纳管下发的白名单；命中的来源直接放行，内容只随云端指令更新"
)

// CloudManagedListDescription 一份云端下发名单的库存描述。
func CloudManagedListDescription(name string) string {
	if name == CloudWhitelistListName {
		return CloudWhitelistListDescription
	}
	return CloudBlacklistListDescription
}

// IsCloudManagedListName 报告一个名单是否由云端集中纳管下发。
func IsCloudManagedListName(name string) bool {
	return name == CloudBlacklistListName || name == CloudWhitelistListName
}

// LazySoftIPFeedSnapshot 离线授权包里的商业 IP 情报库快照。它随归档整体签名，由专业版
// 模块验过归档签名后交给 ApplyOfflineIPFeed；这里只负责落盘与形态校验。
type LazySoftIPFeedSnapshot struct {
	Version    string
	UpdatedAt  string
	Tier1CIDRs []string
	Tier2CIDRs []string
}

// ValidateOfflineIPFeed 校验离线授权包里的商业 IP 情报库快照：任何一个网段解析不了都
// 整体拒绝，不出半份名单。
func ValidateOfflineIPFeed(snapshot LazySoftIPFeedSnapshot) error {
	if strings.TrimSpace(snapshot.Version) == "" {
		return errors.New("离线商业 IP 情报库缺少版本号")
	}
	for _, tier := range []struct {
		label string
		cidrs []string
	}{{"一级", snapshot.Tier1CIDRs}, {"二级", snapshot.Tier2CIDRs}} {
		for _, cidr := range tier.cidrs {
			if _, err := wafiplist.ParseIPEntry(cidr); err != nil {
				return fmt.Errorf("离线商业 IP 情报库%s名单含无法解析的网段 %q", tier.label, cidr)
			}
		}
	}
	return nil
}

// ApplyOfflineIPFeed 把离线授权包里的商业 IP 情报库落成两个内置只读名单，与在线同步走
// 同一落盘路径（断网节点没有在线同步，离线包是它拿到名单的唯一途径），不改动上一次
// 落盘的内容除非本次全部成功。contentKey 是归档授权里携带的商业内容密钥（导入方已
// 验签归档）：名单以密文落盘，而此刻导入尚未提交、运行期授权仍是导入前的那一份，
// 密钥必须由调用方带入。
func ApplyOfflineIPFeed(snapshot LazySoftIPFeedSnapshot, contentKey []byte) (IPFeedApplyResult, error) {
	if err := ValidateOfflineIPFeed(snapshot); err != nil {
		return IPFeedApplyResult{}, err
	}
	if err := validateCommercialContentKey(contentKey); err != nil {
		return IPFeedApplyResult{}, err
	}
	// 离线导入持导入锁（导入窗口全部配置写入被拒绝）：失败恢复照旧回退集群
	// 版本（原语义，见 applyOfflineIPFeedAtomic 契约）。
	return applyOfflineIPFeedAtomic(&CommercialIPFeed{
		Version:     snapshot.Version,
		GeneratedAt: snapshot.UpdatedAt,
		Tier1CIDRs:  snapshot.Tier1CIDRs,
		Tier2CIDRs:  snapshot.Tier2CIDRs,
		SHA256:      offlineIPFeedDigest(snapshot),
	}, contentKey, true)
}

// offlineIPFeedDigest 离线快照没有自己的签名，内容摘要按网段集合计算（与顺序无关），
// 落在同步状态的 sha256 列里供排查对照。
func offlineIPFeedDigest(snapshot LazySoftIPFeedSnapshot) string {
	digest := func(cidrs []string) string {
		sorted := append([]string(nil), cidrs...)
		sort.Strings(sorted)
		return strings.Join(sorted, ",")
	}
	sum := sha256.Sum256([]byte("lazysoft-ipfeed-offline:" + snapshot.Version + "|" + digest(snapshot.Tier1CIDRs) + "|" + digest(snapshot.Tier2CIDRs)))
	return hex.EncodeToString(sum[:])
}
