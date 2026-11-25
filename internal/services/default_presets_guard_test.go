package services

// 默认策略目录预置名称显示键守卫（2026-11-25 多语言裁定：英文界面不得出现中文；
// 产品预置内容=界面文案，必须与内置拦截页同口径键化）。
//
//  1. models.DefaultCatalogPresetIdentities 的显示码唯一、格式合法
//     （`default_preset.<驼峰后缀>`），中文库存名非空（身份判据/审计母本）。
//  2. 前端 zh/en 词条 app.security.policies.defaults.presets.<后缀>.{name,desc[,content]}
//     与清单双向一致：缺词条=英文界面漏译；多余条目=死词条。
//  3. zh 的 name 逐字等于库存中文名（母本不漂移），zh desc 非空、策略 content 非空；
//     en 三个字段都不得含汉字（漏译即红）。
//
// 清单与播种源（地址列表/策略/系统名单）的双向一致性由 internal/db 的
// default_presets_guard_test.go 钉住。

import (
	"regexp"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

// localePresetsBlock 取 locale 文件里 `"presets": { … }` 的整块文本。
// 花括号计数跳过字符串字面量内部（词条值可能含 { }）。
func localePresetsBlock(t *testing.T, content, locale string) string {
	t.Helper()
	marker := `"presets": {`
	start := strings.Index(content, marker)
	if start < 0 {
		t.Fatalf("%s 词条缺少 %s 段", locale, marker)
	}
	depth := 0
	inString := false
	for i := start + len(marker); i < len(content); i++ {
		c := content[i]
		if inString {
			if c == '\\' {
				i++ // 跳过转义字符
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{':
			depth++
		case '}':
			if depth == 0 {
				return content[start : i+1]
			}
			depth--
		}
	}
	t.Fatalf("%s 词条的 presets 段未闭合", locale)
	return ""
}

// localeUnescape 还原 TS 字符串字面量里的 \" 与 \\ 转义（词条值用双引号包裹）。
func localeUnescape(value string) string {
	value = strings.ReplaceAll(value, `\"`, `"`)
	return strings.ReplaceAll(value, `\\`, `\`)
}

var (
	presetEntryLineRe = regexp.MustCompile(`(?m)^\s*"([A-Za-z][A-Za-z0-9]*)": \{ (.*) \},?$`)
	presetFieldRe     = regexp.MustCompile(`"([a-z]+)": "((?:[^"\\]|\\.)*)"`)
)

// localePresetEntry 解析一条预置词条（字段名 → 原文值）。
func localePresetEntry(block, suffix string) (map[string]string, bool) {
	for _, m := range presetEntryLineRe.FindAllStringSubmatch(block, -1) {
		if m[1] != suffix {
			continue
		}
		fields := map[string]string{}
		for _, f := range presetFieldRe.FindAllStringSubmatch(m[2], -1) {
			fields[f[1]] = localeUnescape(f[2])
		}
		return fields, true
	}
	return nil, false
}

func TestDefaultCatalogPresetDisplayKeysAreStableAndLocalized(t *testing.T) {
	keys := map[string]bool{}
	names := map[string]bool{}
	for _, identity := range models.DefaultCatalogPresetIdentities {
		if names[identity.Name] {
			t.Errorf("预置库存名 %q 重复登记", identity.Name)
		}
		names[identity.Name] = true
		if identity.Name == "" {
			t.Errorf("预置 %q 缺中文库存名（身份判据/审计母本）", identity.NameKey)
		}
		if keys[identity.NameKey] {
			t.Errorf("预置显示码 %q 重复", identity.NameKey)
		}
		keys[identity.NameKey] = true
		if !strings.HasPrefix(identity.NameKey, models.DefaultCatalogPresetKeyPrefix) {
			t.Errorf("预置 %q 的显示码 %q 缺 %q 前缀", identity.Name, identity.NameKey, models.DefaultCatalogPresetKeyPrefix)
		}
		if hanPattern.MatchString(identity.NameKey) || !enumCodeFormat.MatchString(identity.NameKey) {
			t.Errorf("预置 %q 的显示码 %q 不合规（应形如 default_preset.<驼峰后缀>）", identity.Name, identity.NameKey)
		}
		switch identity.Kind {
		case models.DefaultCatalogPresetKindList, models.DefaultCatalogPresetKindPolicy,
			models.DefaultCatalogPresetKindSystemList, models.DefaultCatalogPresetKindCrawlerList:
		default:
			t.Errorf("预置 %q 的类别 %q 未知", identity.Name, identity.Kind)
		}
	}

	type localeFixture struct{ locale, content string }
	fixtures := []localeFixture{
		{"zh", readWebLocale(t, "zh", "security.ts")},
		{"en", readWebLocale(t, "en", "security.ts")},
	}
	blocks := map[string]string{}
	for _, fx := range fixtures {
		block := localePresetsBlock(t, fx.content, fx.locale)
		blocks[fx.locale] = block
		// 条目数必须与清单一致：少了=漏词条，多了=死词条。
		entries := presetEntryLineRe.FindAllStringSubmatch(block, -1)
		if len(entries) != len(models.DefaultCatalogPresetIdentities) {
			t.Errorf("%s presets 段有 %d 条，身份清单有 %d 条——词条与单源不同步",
				fx.locale, len(entries), len(models.DefaultCatalogPresetIdentities))
		}
	}

	for _, identity := range models.DefaultCatalogPresetIdentities {
		suffix := strings.TrimPrefix(identity.NameKey, models.DefaultCatalogPresetKeyPrefix)
		zh, ok := localePresetEntry(blocks["zh"], suffix)
		if !ok {
			t.Errorf("zh 缺预置词条 %s（后端已下发该码）", suffix)
			continue
		}
		en, ok := localePresetEntry(blocks["en"], suffix)
		if !ok {
			t.Errorf("en 缺预置词条 %s（后端已下发该码）", suffix)
			continue
		}
		if zh["name"] != identity.Name {
			t.Errorf("zh 预置 %s 的名称 %q 必须逐字等于库存名 %q（母本不漂移）", suffix, zh["name"], identity.Name)
		}
		if en["name"] == "" {
			t.Errorf("en 预置 %s 缺名称", suffix)
		}
		if (identity.Kind == models.DefaultCatalogPresetKindSystemList || identity.Kind == models.DefaultCatalogPresetKindCrawlerList) && zh["desc"] == "" && en["desc"] == "" {
			continue // 系统/爬虫名单在界面上只展示名称
		}
		if zh["desc"] == "" || en["desc"] == "" {
			t.Errorf("预置 %s 缺用途词条（zh=%q en=%q）", suffix, zh["desc"], en["desc"])
		}
		if identity.Kind == models.DefaultCatalogPresetKindPolicy {
			if zh["content"] == "" || en["content"] == "" {
				t.Errorf("预置 %s 是策略，必须有 content 词条（zh=%q en=%q）", suffix, zh["content"], en["content"])
			}
		}
		for field, value := range en {
			if hanPattern.MatchString(value) {
				t.Errorf("en 预置 %s.%s 含汉字（英文界面漏译）：%q", suffix, field, value)
			}
		}
	}
}

// 内置爬虫地址库名单（services.CrawlerSystemListNames 的引擎注册表）必须与
// 身份清单双向一致：新增引擎却不登记显示键 → 英文界面直出中文名单名；清单里
// 留着已退役引擎 → 死条目。
func TestCrawlerPresetIdentitiesCoverEngineRegistry(t *testing.T) {
	registry := map[string]bool{}
	for _, name := range CrawlerSystemListNames() {
		registry[name] = true
	}
	seen := map[string]bool{}
	for _, identity := range models.DefaultCatalogPresetIdentities {
		if identity.Kind != models.DefaultCatalogPresetKindCrawlerList {
			continue
		}
		if !registry[identity.Name] {
			t.Errorf("爬虫名单身份 %q 不在引擎注册表里（死条目）", identity.Name)
		}
		seen[identity.Name] = true
	}
	for name := range registry {
		if !seen[name] {
			t.Errorf("引擎注册表名单 %q 未登记显示键——英文界面会直出中文名", name)
		}
	}
}
