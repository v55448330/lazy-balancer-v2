//go:build linux

package services

import (
	"os"
	"testing"
)

// Linux 上真实 tmpfs 必须判「是」：容器里 compose 挂的 /app/waf/ip-lists/ram 就是这个
// 形态，/dev/shm 是每个容器都有的同款 tmpfs，用它做真实挂载点的实证。
func TestIsTmpfsDir_tmpfsMountIsMemoryBacked(t *testing.T) {
	if _, err := os.Stat("/dev/shm"); err != nil {
		t.Skip("/dev/shm 不存在，无法构造真实 tmpfs 目录")
	}
	dir, err := os.MkdirTemp("/dev/shm", "lb-memdir-")
	if err != nil {
		t.Skipf("无法在 /dev/shm 下建目录: %v", err)
	}
	defer os.RemoveAll(dir)
	if !isTmpfsDir(dir) {
		t.Fatalf("%s 位于 tmpfs，必须判成内存盘", dir)
	}
}
