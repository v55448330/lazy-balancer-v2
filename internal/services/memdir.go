package services

// 内存盘判定：含商业地址库网段的名单投影与它的启动桥只往 tmpfs 写明文。实现按平台
// 分文件（Linux 用 statfs 的文件系统类型）；这里只定义调用入口，测试替换该变量。
// 判定为「不是内存盘」时调用方必须拒绝写入，不得退回磁盘——否则加密落盘在
// 部署少挂一个 tmpfs 时就静默失效。

// dirIsMemoryBacked 报告目录是否位于内存盘（tmpfs）。
var dirIsMemoryBacked = isTmpfsDir
