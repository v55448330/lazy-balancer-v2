# 任务引擎登记表（v2.8）

本表是任务引擎标准中**必须与代码逐字同步**的部分，由守卫钉测
`internal/services/taskengine_scope_guards_test.go` 在测试时读取。标准的完整正文
（职责边界、调度循环、控制面、记录口径、修订记录）不随公开仓分发。

改动下面任一项，都要同时改代码里的登记表与守卫常量；只改一边守卫会判红。

## 1. 任务清单（18 注册任务；实时全集以 `DescribeAll` 为准）

| 类型 | 数量 | 执行形态 |
|---|---|---|
| 定时（5） | 5 | 排程槽驱动，Run 纯业务 |
| 常驻（9） | 9 | Run 阻塞至停止：`RunTicker` 节拍，或第 2 节登记的自管理阻塞循环 |
| 循环（2） | 2 | 固定间隔，每轮独立执行并记录 |
| 触发（2） | 2 | 由业务事件唤醒，执行一次 |

## 2. 常驻任务的 Run 体自管理阻塞循环

这些常驻任务的 Run 体不经过 `RunTicker`，而是自己持有阻塞循环。判据：循环函数能在登记的源文件中定位，
其 ticker 行带 `//scope-exempt: daemon-run-body-loop` 标注；存活期等于 Run 的 ctx，引擎停止或角色切换取消 ctx 即退出。

| 任务 | 循环函数 | 源文件 |
|---|---|---|
| `security-events-ingestion` | `runIngestionLoop` | `internal/services/securityevents.go` |
| `cluster-sync` | `masterSyncServingLoop` | `internal/services/cluster_masterserving.go` |
| `notification-delivery` | `RunDeliveryLoop` | `internal/notify/daemon.go` |
| `qq-bot-connection` | `RunQQBotConnection` | `internal/notify/qqbot.go` |
| `feishu-bot-connection` | `RunFeishuBotConnection` | `internal/notify/feishu_ws.go` |
| `cloud-agent` | `runCloudAgentLoop` | `internal/services/taskengine_wire_lazysoft.go` |

引擎附属对账循环：`startRoleReconciler`（`internal/services/taskengine_wire.go`），服务于引擎自身的角色与状态收敛，
有代际停机与有界排空，不受用户停止看门狗影响。

## 3. `//scope-exempt:` 标注词表

生产代码里出现 `time.NewTicker` 或 `time.AfterFunc` 时必须带 `//scope-exempt: <类别>` 标注，类别只能是下面四个；
词表之外的类别等于变相豁免。

| 类别 | 含义 |
|---|---|
| `daemon-run-body-loop` | daemon Run 体自管理阻塞循环（第 2 节） |
| `engine-reconciler` | 引擎附属对账循环 |
| `one-shot-deadline-callback` | 一次性延迟回调，canceled / deadline 收口，不跨调用自续 |
| `one-shot-bounded-poll` | 单次调用内的有界轮询，deadline 收口 |
