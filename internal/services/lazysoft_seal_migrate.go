package services

// 旧构建遗留的商业地址库明文分级文件的一次性迁移。
//
// 早期构建把分级写成明文（主节点形态：threat-<源>.iplist 文本 + .fast 二进制；从节点
// 形态：集群同步只带 .fast）。现在磁盘上只允许密文：启动时（任意角色）把还能读出来
// 的旧明文读入内存后重新密封并删除明文；读不出内容的非信封文件同样删除——它在任何
// 读取路径上都是不可用的，留在磁盘上只是隐患。拿不到内容密钥时旧明文一并删除：这
// 种授权下它本来就读不出来（没有密钥即读取失败），留着只是明文残留，名单由下一次
// 更新或离线导入重新下发。

import (
	"errors"
	"os"
	"path/filepath"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/wafiplist"
)

// ReconcileCommercialAddressStorageAtStartup 启动期对账（任意角色；须在云端签名公钥
// 配置之后、首个渲染之前调用）：旧明文分级迁移成密文 → 把分级装载进内存（落点提示
// 索引就绪，首个渲染据此把相关投影直接落到内存盘）→ 把启动快照解回内存盘。磁盘投影
// 目录里含商业网段的旧明文不在这里清——那时运行中的还是 last_good，清理挂在每次已
// 提交配置落盘之后（persistSealedProjectionSnapshot）。
func ReconcileCommercialAddressStorageAtStartup(dataDir string) {
	migrated, err := MigrateLegacyCommercialTiers()
	if err != nil {
		Logf("error", "迁移旧版商业地址库明文名单失败（下次启动重试）: %v", err)
	} else if migrated > 0 {
		Logf("info", "已把 %d 个旧版明文商业地址库分级迁移为密文", migrated)
	}
	for _, sl := range db.CommercialSystemLists() {
		if _, err := commercialTiers.load(sl.Source); err != nil && !errors.Is(err, os.ErrNotExist) {
			Logf("warn", "商业地址库分级 %s 暂不可读，引用它的名单按空集渲染: %v", sl.Source, err)
		}
	}
	restored, err := RestoreSealedProjectionsForBoot(dataDir)
	if err != nil {
		Logf("error", "解回内存盘名单投影失败（引用商业地址库的名单暂缺文件，首次渲染后恢复）: %v", err)
	} else if restored > 0 {
		Logf("info", "已从启动快照解回 %d 个内存盘名单投影", restored)
	}
}

// MigrateLegacyCommercialTiers 迁移两个分级，返回迁移（重新密封或删除）的分级数。
func MigrateLegacyCommercialTiers() (int, error) {
	migrated := 0
	for _, sl := range db.CommercialSystemLists() {
		done, err := migrateLegacyCommercialTier(sl.Source)
		if err != nil {
			return migrated, err
		}
		if done {
			migrated++
		}
	}
	return migrated, nil
}

func migrateLegacyCommercialTier(source string) (bool, error) {
	path := commercialTierSealPath(source)
	raw, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if errors.Is(err, os.ErrNotExist) {
		// 没有 .fast：旧版可能只留了明文文本（比如同步/清除做到一半）。
		if _, statErr := os.Stat(filepath.Join(wafDir, "threat-"+source+".iplist")); statErr != nil {
			return false, nil // 从未有过这个分级
		}
	}
	if isCommercialSealEnvelope(raw) {
		// 已是密文：旧版可能还留着明文文本文件，顺带删掉。
		if err := os.Remove(filepath.Join(wafDir, "threat-"+source+".iplist")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
		return false, nil
	}
	entries := legacyTierEntries(path)
	if len(entries) == 0 {
		if err := removeLegacyCommercialTierFiles(source); err != nil {
			return false, err
		}
		Logf("warn", "商业地址库分级 %s 的名单文件既不是密文也读不出内容，已删除（下一次更新重新下发）", source)
		return true, nil
	}
	key, err := commercialContentKey()
	if err != nil {
		if err := removeLegacyCommercialTierFiles(source); err != nil {
			return false, err
		}
		Logf("warn", "商业地址库分级 %s 仍是旧版明文，当前拿不到内容密钥、无法重新密封，已删除（名单由下一次更新或离线导入重新下发）: %v", source, err)
		return true, nil
	}
	if err := writeCommercialTierSealed(source, wafiplist.AggregateIPEntries(entries), key); err != nil {
		return false, err
	}
	Logf("info", "商业地址库分级 %s 已由旧版明文迁移为密文", source)
	return true, nil
}

// removeLegacyCommercialTierFiles 删除一个分级的非信封 .fast 与明文 .iplist 文本。
func removeLegacyCommercialTierFiles(source string) error {
	var errs []error
	for _, path := range []string{commercialTierSealPath(source), filepath.Join(wafDir, "threat-"+source+".iplist")} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	commercialTiers.drop(source)
	return errors.Join(errs...)
}

// legacyTierEntries 从旧明文形态读出条目：先按 .fast 二进制（从节点只有它），读不出
// 再按 .iplist 文本。两条路径都走既有的名单解析口径。
func legacyTierEntries(fastPath string) []string {
	if entries, err := expandThreatFastEntries(fastPath); err == nil && len(entries) > 0 {
		return entries
	}
	data, err := readIplistTextBounded(fastPath[:len(fastPath)-len(".fast")])
	if err != nil {
		return nil
	}
	var entries []string
	iterIPListTextLines(data, func(line string) bool {
		if _, err := wafiplist.ParseIPEntry(line); err == nil {
			entries = append(entries, line)
		}
		return true
	})
	return entries
}
