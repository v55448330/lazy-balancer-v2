package services

// 策略名单投影的落点辅助：降级说明、磁盘明文清理、启动快照的脏标记与写计数。
// 落点判定本身（writeIPListFile 里按「触及商业网段且供出过商业条目」）在
// iplistfile.go 与 lazysoft_tier.go；这里只放它周边的收尾动作。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"

	"lazy-balancer-v2/wafiplist"
)

// committedProjectionPaths 最近一份已提交配置（last_good）引用的全部投影路径——@ipListFast
// 的参数。nil 表示本进程尚未落过已提交配置。
var committedProjectionPaths atomic.Pointer[map[string]struct{}]

// projectionPathInConfig 配置 JSON 里形如文件路径的 .txt 字符串（候选投影路径）。
var projectionPathInConfig = regexp.MustCompile(`[A-Za-z0-9_./-]+\.txt`)

// noteCommittedProjectionPaths 随每份已提交配置更新引用集：配置里 @ipListFast 的参数
// 是绝对路径，落在投影目录（磁盘目录或其下的内存盘子目录）下的才算投影。
func noteCommittedProjectionPaths(configJSON []byte) {
	set := map[string]struct{}{}
	prefix := IPListDataDir + string(filepath.Separator)
	for _, candidate := range projectionPathInConfig.FindAllString(string(configJSON), -1) {
		path := filepath.Clean(filepath.FromSlash(candidate))
		if strings.HasPrefix(path, prefix) {
			set[path] = struct{}{}
		}
	}
	committedProjectionPaths.Store(&set)
}

// sealedProjectionsDirty 内存盘上的投影自上次启动快照之后变过（写、删、回写）。
var sealedProjectionsDirty atomic.Bool

// sealedSnapshotWrites 启动快照实际落盘次数（测试观测热路径的写放大）。
var sealedSnapshotWrites atomic.Int64

// commercialStorageDegradation 本次全量渲染引用了商业地址库、而内存盘未挂载时的降级说明
// （随配置下发到应用横幅）；就绪或未引用为空。
func commercialStorageDegradation() string {
	if !commercialReferenceSeen.Load() || CommercialAddressStorageReady() {
		return ""
	}
	return "商业地址库（Lazy 地址库）的内存盘未挂载：引用它的名单暂按空集生效（不拦截）；把 /app/waf/ip-lists/ram 挂载为 tmpfs 后自动恢复"
}

// joinRenderDegradation 把多条渲染降级说明并成一段（分号分隔）。
func joinRenderDegradation(notes ...string) string {
	kept := make([]string, 0, len(notes))
	for _, note := range notes {
		if note != "" {
			kept = append(kept, note)
		}
	}
	return strings.Join(kept, "；")
}

// purgeCommercialPlaintextProjections 清除磁盘投影目录里**已提交配置不再引用**、且含
// 落在商业网段内条目的投影，返回清除数。
//
// 引用集是判据而不是内容：用户自有名单里恰好落在商业网段内的地址，在商业条目没有供出
// 的渲染里就是普通投影、就留在磁盘，只要已提交配置还引用着它就必须保留。真正无人
// 引用的这类文件只可能来自上一版本的明文投影或被回滚的渲染——不等 24 小时的孤儿
// GC，磁盘上不该有商业网段多留一刻。没装载过商业名单（提示索引为空）或本进程尚未落
// 过已提交配置时无从判断，什么都不清。
func purgeCommercialPlaintextProjections() int {
	if v4, v6, _ := commercialTiers.hints(); len(v4) == 0 && len(v6) == 0 {
		return 0
	}
	referenced := committedProjectionPaths.Load()
	if referenced == nil {
		return 0
	}
	entries, err := os.ReadDir(IPListDataDir)
	if err != nil {
		return 0
	}
	removed := 0
	var deleted []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".txt") {
			continue
		}
		path := filepath.Join(IPListDataDir, entry.Name())
		if _, live := (*referenced)[path]; live {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil || !ipListEntriesTouchCommercial(strings.Split(strings.TrimSpace(string(raw)), "\n")) {
			continue
		}
		if err := os.Remove(path); err != nil {
			Logf("warn", "清除含商业网段的磁盘投影 %s 失败: %v", path, err)
			continue
		}
		deleted = append(deleted, path)
		removed++
	}
	if len(deleted) > 0 {
		wafiplist.EvictIPListCache(deleted...)
		Logf("warn", "已清除 %d 个含商业地址库网段的磁盘投影（这类投影现在只驻内存盘）", removed)
	}
	return removed
}
