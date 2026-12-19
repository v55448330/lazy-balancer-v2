//go:build linux

package services

import "syscall"

// tmpfsMagic 是 Linux tmpfs 的 statfs 文件系统类型（linux/magic.h 的 TMPFS_MAGIC）；
// Go 标准库 syscall 包未导出该常量，按头文件取值。
const tmpfsMagic = 0x01021994

// isTmpfsDir 用 statfs 的文件系统类型判定：目录不存在或不是 tmpfs 一律 false。
func isTmpfsDir(path string) bool {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return false
	}
	return uint64(stat.Type) == tmpfsMagic
}
