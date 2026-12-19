package services

// 内存盘投影的启动桥。
//
// 含商业地址库网段的名单投影只落内存盘（iplistfile.go 的 sealedIPListDir），而内存盘
// 随容器重启清空；Caddy 又先于面板按 last_good 快照恢复——没有这座桥，重启后到面板
// 第一次渲染之前，引用了商业地址库的策略名单全部缺文件（引擎按未命中处理，同一份
// 投影里用户自有的拒绝名单一并失效）。
//
// 做法：面板每次持久化 last_good、以及投影热路径收敛时，把内存盘上当前的投影文件
// 密封成一份快照存进数据目录（密文，密钥同分级信封）；容器启动时 entrypoint 先执行
// `lazy-balancer --restore-ram-projections` 把快照解回内存盘，再回放 last_good，面板
// 启动早期在首个渲染之前再兜一次（慢启动、entrypoint 未能回放的形态）。投影路径
// 恒定，解回即生效；面板的第一次权威渲染照常重写投影。

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"lazy-balancer-v2/internal/db"
)

// sealedProjectionSnapshotFile 快照文件名（落在数据目录根下）。
const sealedProjectionSnapshotFile = "lazysoft-ip-projections.seal"

// sealedProjectionSnapshotPath 快照落点：<数据目录>/lazysoft-ip-projections.seal。
func sealedProjectionSnapshotPath(dataDir string) string {
	return filepath.Join(dataDir, sealedProjectionSnapshotFile)
}

// persistSealedProjectionSnapshot 配置提交路径与投影热路径的调用入口：内存盘上的投影
// 自上次快照之后变过才写（每次热路径收敛都在全局锁内，内容没变就重写一遍是纯粹的写
// 放大），顺带清除磁盘投影目录里不该存在的商业网段明文。数据目录取当前数据库句柄。
// 失败只留痕——快照是启动加速桥，缺了它启动仍可按 last_good 恢复，只是多一段名单
// 缺文件的窗口。
func persistSealedProjectionSnapshot() {
	// 清理放在已提交配置落盘之后：此刻运行配置引用的就是本轮渲染的落点，磁盘目录里
	// 还含商业网段的投影已无人引用。提示索引为空时扫描零成本。
	purgeCommercialPlaintextProjections()
	if !sealedProjectionsDirty.Load() {
		return
	}
	dataDir := db.DataDir()
	if dataDir == "" {
		return
	}
	if err := persistSealedProjectionSnapshotTo(dataDir); err != nil {
		Logf("error", "持久化名单投影启动快照失败: %v", err)
		return
	}
	sealedProjectionsDirty.Store(false)
}

// FlushSealedProjectionSnapshot 事务视图的热路径收敛之后、提交成功时的调用入口：
// 未提交视图不写快照，提交后由这里补上（内存盘投影没变则无事可做）。
func FlushSealedProjectionSnapshot() { persistSealedProjectionSnapshot() }

// noteSealedProjectionsChanged 内存盘上的投影被写入、删除或回写时调用。
func noteSealedProjectionsChanged() { sealedProjectionsDirty.Store(true) }

// persistSealedProjectionSnapshotTo 把内存盘上全部 .txt 投影密封后原子写入 dataDir。
// 内存盘上没有投影时删除旧快照——节点不再引用商业地址库后不留付费内容。
func persistSealedProjectionSnapshotTo(dataDir string) error {
	files, err := readRAMProjectionFiles()
	if err != nil {
		return err
	}
	path := sealedProjectionSnapshotPath(dataDir)
	if len(files) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		sealedSnapshotWrites.Add(1)
		return nil
	}
	key, err := commercialContentKey()
	if err != nil {
		// 已失权（取不到密钥）：内存盘上残留的是上一轮的投影，没有可持久化的付费
		// 内容——删掉旧快照即可，不算错误（失权后每次写 last-good 都会走到这里）。
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	plaintext, err := json.Marshal(files)
	if err != nil {
		return err
	}
	envelope, err := sealBlob(projectionSnapshotSealLabel, plaintext, key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	if err := writeFileAtomicSynced(path, envelope, 0o600); err != nil {
		return err
	}
	sealedSnapshotWrites.Add(1)
	return nil
}

// readRAMProjectionFiles 读取内存盘目录里的投影文件（文件名 → 内容）；目录不存在即空。
func readRAMProjectionFiles() (map[string]string, error) {
	entries, err := os.ReadDir(sealedIPListDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	files := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !ipListProjectedFileName.MatchString(entry.Name()) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sealedIPListDir(), entry.Name()))
		if err != nil {
			return nil, err
		}
		files[entry.Name()] = string(raw)
	}
	return files, nil
}

// RestoreSealedProjectionsForBoot 容器启动桥：把 dataDir 里的快照解回内存盘，返回解回
// 的文件数。没有快照（从未引用过商业地址库）即无事可做，也不创建内存盘目录；拿不到
// 内容密钥或内存盘不是内存盘时报错且不写任何文件——明文不得借启动之名落到磁盘。
// 内存盘上已有投影时同样不动：这说明是同一容器内的 Caddy 重启（内存盘未清空），
// 在役内容比快照新，回放旧快照只会让名单短暂倒退。
func RestoreSealedProjectionsForBoot(dataDir string) (int, error) {
	if files, err := readRAMProjectionFiles(); err != nil || len(files) > 0 {
		return 0, err
	}
	envelope, err := os.ReadFile(sealedProjectionSnapshotPath(dataDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	key, err := commercialContentKey()
	if err != nil {
		return 0, err
	}
	plaintext, err := openBlob(projectionSnapshotSealLabel, envelope, key)
	if err != nil {
		return 0, err
	}
	var files map[string]string
	if err := json.Unmarshal(plaintext, &files); err != nil {
		return 0, fmt.Errorf("名单投影启动快照不是合法 JSON: %w", err)
	}
	if len(files) == 0 {
		return 0, nil
	}
	if err := ensureSealedIPListDir(); err != nil {
		return 0, err
	}
	names := make([]string, 0, len(files))
	for name := range files {
		if !ipListProjectedFileName.MatchString(name) || strings.ContainsRune(name, filepath.Separator) {
			return 0, fmt.Errorf("名单投影启动快照含非法文件名 %q", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if err := writeFileAtomicSynced(filepath.Join(sealedIPListDir(), name), []byte(files[name]), 0o644); err != nil {
			return 0, fmt.Errorf("解回名单投影 %s 失败: %w", name, err)
		}
	}
	return len(names), nil
}
