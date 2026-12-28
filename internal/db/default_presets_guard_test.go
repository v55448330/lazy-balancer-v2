package db

// 默认策略目录预置身份的守卫：models.DefaultCatalogPresetIdentities 必须与
// 实际播种源双向一致（2026-11-25 多语言约定——预置内容是产品内容，不是用户数据，
// 界面按 name_key 渲染；漏登记=英文界面直出中文，死条目=清单漂移成空壳）。
//
//   - 地址列表：defaultIPListSeeds（预置地址列表身份，system=0 行，按名认行）
//   - 阶段策略：defaultPolicySeeds（默认策略身份，is_default_policy=1 行，按名认行）
//   - 系统名单：ThreatSystemLists() + AutobanPresetListName（system=1 行，策略 refs 的 sys: 键）
//   - 威胁源展示名：threatSourceSeeds（security_threat_sources.display_name，规则库更新弹框）

import (
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestDefaultCatalogPresetIdentitiesCoverSeedSources(t *testing.T) {
	seedKind := map[string]string{}
	for _, l := range defaultIPListSeeds {
		seedKind[l.Name] = models.DefaultCatalogPresetKindList
	}
	for _, sd := range defaultPolicySeeds {
		seedKind[sd.name] = models.DefaultCatalogPresetKindPolicy
	}
	for _, sl := range ThreatSystemLists() {
		seedKind[sl.Name] = models.DefaultCatalogPresetKindSystemList
	}
	// Lazy 地址库两级名单：名单行在首次成功同步时按注册表名创建（社区版零痕迹），
	// 身份与显示键仍须登记——否则英文界面直出中文名。
	for _, sl := range CommercialSystemLists() {
		seedKind[sl.Name] = models.DefaultCatalogPresetKindSystemList
	}
	seedKind[AutobanPresetListName] = models.DefaultCatalogPresetKindSystemList
	for _, src := range threatSourceSeeds {
		seedKind[src.DisplayName] = models.DefaultCatalogPresetKindThreatSource
	}

	seen := map[string]bool{}
	for _, identity := range models.DefaultCatalogPresetIdentities {
		if identity.Kind == models.DefaultCatalogPresetKindCrawlerList {
			// 爬虫地址库名单的名字由 services.CrawlerSystemListNames 产出
			// （db 不依赖 services）——双向一致性在该包的守卫里钉。
			seen[identity.Name] = true
			continue
		}
		if identity.Kind == models.DefaultCatalogPresetKindCloudList {
			// 云端下发名单的名字由 services 的常量产出，首次云端同步时才创建——
			// 双向一致性同样在 services 包的守卫里钉。
			seen[identity.Name] = true
			continue
		}
		kind, ok := seedKind[identity.Name]
		if !ok {
			t.Errorf("预置身份 %q 不是任何播种源里的条目（死条目：清单与实际预置漂移）", identity.Name)
			continue
		}
		if seen[identity.Name] {
			t.Errorf("预置身份 %q 重复登记（身份判据是名字，重名会让 refs/apply 认错行）", identity.Name)
		}
		seen[identity.Name] = true
		if kind != identity.Kind {
			t.Errorf("预置身份 %q 类别=%q，但播种源里是 %q", identity.Name, identity.Kind, kind)
		}
	}
	for name, kind := range seedKind {
		if !seen[name] {
			t.Errorf("播种源条目 %q（%s）未登记显示键——英文界面会直出中文名", name, kind)
		}
	}
}

// 受信代理地址列表（场景拥有的固定名单，与信任名单地址列表同形）必须登记预置身份——
// 否则英文界面直出中文库名。它的播种源在 services（apply 执行期创建），与爬虫 / 云端名单同类。
func TestDefaultCatalogPresetIdentities_includeTrustedProxyList(t *testing.T) {
	const name = DefaultTrustedProxyListSeedName
	for _, identity := range models.DefaultCatalogPresetIdentities {
		if identity.Name == name {
			if identity.Kind != models.DefaultCatalogPresetKindList {
				t.Fatalf("受信代理地址列表身份类别应为 list，got %q", identity.Kind)
			}
			if identity.NameKey != models.DefaultCatalogPresetKeyPrefix+"trustedProxyList" {
				t.Fatalf("显示键应为 default_preset.trustedProxyList，got %q", identity.NameKey)
			}
			return
		}
	}
	t.Fatalf("预置身份清单缺 %q（前端按 NameKey 渲染名字，缺登记则英文界面直出中文）", name)
}
