package services

import (
	"path/filepath"
	"testing"
)

// 内存盘判定是商业地址库投影的安全闸：判错成「是」就等于把明文写到了磁盘。
// 普通目录与不存在的路径在任何平台都必须判否。
func TestIsTmpfsDir_ordinaryDirectoryIsNotMemoryBacked(t *testing.T) {
	if isTmpfsDir(t.TempDir()) {
		t.Fatal("磁盘上的普通目录不得被判成内存盘")
	}
	if isTmpfsDir(filepath.Join(t.TempDir(), "missing")) {
		t.Fatal("不存在的路径不得被判成内存盘")
	}
}
