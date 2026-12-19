//go:build !linux

package services

// isTmpfsDir 非 Linux 平台没有 tmpfs（开发机、非容器部署）：恒为 false——商业地址库的
// 投影因此只在这类环境里不可用，由界面给出原因，不会落到磁盘。
func isTmpfsDir(string) bool { return false }
