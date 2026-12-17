package main

import (
	"errors"
	"os"
	"syscall"
)

const hostLockPath = "/run/lock/lazy-balancer-updater.lock"

var errUpdaterActive = errors.New("upgrade.active")

// acquireHostLock takes a non-blocking exclusive flock outside the writable
// handoff tree. The lock file is never removed: unlinking it would allow two
// waiters to hold locks on different inodes.
func acquireHostLock(path string) (func(), error) {
	// Ruling: 这里直接创建的是无内容、永不 rename 的进程锁 inode，不是配置
	// 快照。原子替换会改变 inode 并破坏跨进程 flock 互斥，故不得使用 atomicfile。
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return nil, errors.New("upgrade.updaterUnavailable")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != uint32(os.Geteuid()) {
		file.Close()
		return nil, errors.New("upgrade.updaterUnavailable")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		file.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errUpdaterActive
		}
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
	}, nil
}
