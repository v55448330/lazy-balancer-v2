# 任务引擎标准 v2.0（四类型）

> 2026-10-01 用户裁定重构。任务类型决定一切——调度方式、记录策略、日志行为、控制面。
> 零 flag、零补丁、零特判；任务体只写业务逻辑，引擎处理全部基础设施。
>
> 口径说明：本文是工程标准文档（不在 README 用户文档索引内），用于工程实现与裁定溯源；面向用户/官网的文案不得引用内部流程口径。

## 0. 职责与边界（v2.2，用户裁定 2026-10-30）

**原则**：统一任务引擎提供通用全生命周期能力（调度、单飞、角色、启停、取消、运行历史、日志滚动、状态镜像、导入屏障）；任务与业务逻辑解耦；**禁止引擎外的调度与生命周期入口**。

### 0.1 归口矩阵

| 关注点 | 引擎 | 任务体（业务） |
|---|---|---|
| 何时执行（节拍/槽/间隔） | ✅ `RunTicker` / `IntervalFn` / `NextSlotFn` | ❌ 不得自建 ticker |
| 启停/取消/角色翻转/导入屏障/单飞 | ✅ StartLoop/StopLoop/Cancel/SetRole | ❌ 不得自起常驻 goroutine |
| 运行历史、日志滚动、`[start]/[done]` | ✅ | 只经 `TaskLogf`/`TeeTaskLog` 写业务行 |
| 状态镜像（执行态词表：idle/running/failed，空=回落实态；业务事实不走镜像，走任务监控 `business_detail` 稳定键+参数） | ✅ `StatusFn` | 提供纯只读投影 |
| 业务判定、准入闸门、外部 API、业务写入 | ❌ | ✅ |

### 0.2 唯一许可的四种执行形态

| 形态 | 适用 | 禁止 |
|---|---|---|
| `Daemon` + **`taskengine.RunTicker(ctx, interval, wake, fn)`** | 高频/事件驱动常驻（节拍不限——daemon 形态零 task_runs 噪音） | 业务体内手写 `for/select/ticker` |
| `Daemon` + 自管理阻塞循环（仅当循环含协议状态机，如从节点拉取） | 长生命周期连接/同步 | 为绕开 `RunTicker` 而自建 |
| `Periodic`（`IntervalFn`） | 节拍 ≥10s 的轮询 | 用高频 Periodic 制造 task_runs 噪音 |
| `Scheduled` / `Oneshot` | 排程/手动 | 借 BootSync 绕过调度 |

**第五种形态不存在**：任何"引擎外常驻循环/子资源自建 goroutine/独立 ticker 泵"均违规（含按业务实体拆分出的 per-provider、per-tenant、per-rule 循环）。

### 0.3 唤醒协议

- 业务事件只能表达三种意图：**唤醒**（`RearmLoop(id, hasWork=true)`）、**停止**（`StopLoop(id)`）、**复位节拍**（`RearmLoop(id,false)`）。
- 业务**不得**在事件里直接执行任务体，也不得用 `StartLoop` 越过用户停止态。
- 唤醒信号是"提示"：错过唤醒只会延迟下一次节拍，不得导致漏执行（引擎按库内时间/到期判定兜底）。

### 0.4 子资源（队列/租户/提供商/规则）归属

- 子资源只允许**状态与准入策略**（pending/在途/并发上限/最小间隔）留在业务域。
- 子资源的**泵**必须由宿主 daemon 的 `RunTicker` 的 `fn` 遍历驱动（如 `Manager.DispatchOnce`），不得 `go queue.loop()`。

### 0.5 分类：违规（必须修）与范围外（定义排除）

**违规 = 独立于任务运行、自行定期触发工作的循环。必须改为注册任务，无例外、无豁免、无「后续迁移」。**

| 违规项（v2.2 立案） | 立案位置（修复前） | 状态 |
|---|---|---|
| 每个 CA 提供商一个 `go q.loop()` | `internal/services/caqueue.go:1163-1166` | 已归口 → `cert-issuance` daemon `RunTicker` 派发泵 |
| `MetricsService.Start` 30s 抓取 + 24h 清理 | `internal/services/services.go:79-114` | 已归口 → `metrics-collector` daemon + `maintenance-retention` 的指标历史步 |
| rollup warmer 60s（启动即首轮） | `internal/handlers/security_threat_screen.go:1085-1124` | 已归口 → `security-events-ingestion` 循环的 rollup 预热子步骤（原 `threat-rollup-warmer` daemon，2026-12-23 并入） |
| caddy-restart 触发源 2s 轮询 | `internal/handlers/handlers.go:1175-1203` | 已归口 → `runtime-config-refresh` 的 2s 节拍子步骤（原 `caddy-restart-watcher` daemon，2026-12-24 并入） |
| API-Key last_used 1min flush + 1h 清理 | `internal/db/apikey_last_used.go:76-125` | 已归口 → `runtime-config-refresh` 的 60s 清扫子步骤（原 `apikey-usage-flusher` → `surface-sweep` daemon，2026-12-22/24 并入） |
| 运行日志尺寸阈值 30s | `internal/services/logrotate.go:41-92` | 已归口 → `runtime-log-threshold` daemon（2026-12-20 并入 `runtime-config-refresh`） |
| 时区/日志级别 30s | `internal/services/tz.go:48-92` | 已归口 → `runtime-tz-refresh` daemon（2026-12-20 并入 `runtime-config-refresh`） |
| 限流桶内存清扫 1min | `internal/middleware/middleware.go:703-708` | 已归口 → `runtime-config-refresh` 的 60s 清扫子步骤（原 `ratelimit-bucket-sweep` → `surface-sweep` daemon，2026-12-22/24 并入） |
| legacy `RecordRunStart/Finish` 直写 `task_runs` | `internal/handlers/autobackup.go:354-366` | 已归口 → 符号删除（`task_runs` 唯一写方=引擎） |

**范围外（不是调度器，不构成任何豁免）**：

| 类别 | 判据 |
|---|---|
| 任务体内的子 goroutine | 由 Run 派生、被 Run 同步等待、随 Run 的 ctx 结束（如 crs/ip2region manager 的执行协程）——属执行实现 |
| 单次运行内的有界轮询/等待 | 随本次 Run ctx 结束（如 acme 3–5s 传播/验证轮询） |
| 一次性 goroutine | 有 `WaitGroup`/deadline 收口，不跨调用存活 |
| 引擎内部 ticker | 引擎自身实现（`engine.go:1960`），不属于"任务外挂调度器" |
| 生命周期 Teardown | 停止/关闭路径的清理（如 `db.Close` 内的 flusher 停止） |

### 0.6 机器守卫（缺一即视为未完成）

1. 注册表断言：每个 `Daemon` 的 `Run` 必须调用 `RunTicker`（或为范围外的阻塞协议循环，须在 §6.4 范围表登记判据，而非豁免申请）。钉测：`internal/services/taskengine_scope_guards_test.go`（登记表=机器可查常量清单，与本节/§2/§6.4 同步）。
2. 静态扫描：`internal/services`、`internal/handlers`、`internal/db`、`internal/middleware` 禁止存在 `time.NewTicker` / 常驻 `go func()` / `time.AfterFunc` 自续循环（§6.4 范围外形态须以 `//scope-exempt: <类别>` 标注并命中范围表判据，不得新增第四类）。钉测同上（零命中判红，词表外类别判红）。
3. 子资源循环守卫：禁止 `go <queue|worker>.loop()` 形态。
4. 唤醒守卫：业务侧只允许 `RearmLoop/StopLoop`；业务事件路径禁止 `StartLoop`——仅控制面（用户操作）与**角色翻转恢复已开启态**（`loopEnabled` 保留语义，promote/demote 恢复分支）除外。执行「禁止任何业务事件/导入/就绪路径调用 StartLoop」。

## 1. 四类型定义

| 维度 | 定时 Scheduled | 常驻 Daemon | 循环 Periodic | 触发 Oneshot |
|---|---|---|---|---|
| **调度方式** | `NextSlotFn() → time.Time` 引擎每 tick 重读，槽到点执行 | `Run(ctx)` 引擎启动时调用一次，阻塞直到 ctx 取消 | `IntervalFn() → Duration` 每间隔执行一次 | 仅 `Trigger()`（手动/代码） |
| **中间空窗** | **零活动**（零执行/零 task_runs/零日志） | Run 持续运行，引擎不干预 | 间隔等待 | 空闲 |
| **task_runs** | 每次排程执行 1 行 | 每生命周期 1 行（boot 落行即记 success——启动是既成事实，2026-10-01 用户裁定；异常退出补记 failed） | 每轮 1 行 | 每次触发 1 行 |
| **日志（tasks/{id}.log）** | [done]+业务行 | [start]+[done]+失败行+业务行 | 每轮 [done]+业务行 | [start]/[done]+业务行 |
| **调度开关** | ✅ 停止/恢复调度 | ✅ 启停自管理循环 | ✅ 停止/恢复调度 | ❌ 显示禁用开关（页面一致性） |
| **手动触发** | ✅ | ❌（启停即可） | ✅ | ✅（唯一执行方式） |
| **取消** | ✅ 执行中可取消 | 用停止代替 | 每轮自动完成 | 每次自动完成 |

### 1.1 引擎调度循环（每 1s tick）

```
Scheduled: loopEnabled && !running && EnabledFn()≠false && 槽已到期 && 槽未消费 → Run
           （槽缓存 + 降频求值；EnabledFn=false 整分支跳过：零评估零落行）
Periodic : loopEnabled && !running && now-lastCheck ≥ IntervalFn() → Run
           （EnabledFn=false 同跳过且不推进节拍——恢复后下一 tick 到期即跑）
Daemon   : 不进 tick——StartLoop 启动 Run 一次（阻塞）；StopLoop 取消 ctx；
           EnabledFn 不可用（Daemon 调度面永不消费——Register 期响亮拒绝，
           常驻业务门归 Run 体首行）
Oneshot  : 不进 tick——仅 Trigger
```

Scheduled 槽语义（槽缓存 + 同一槽只执行一次）：

- **降频求值**：槽由 `NextSlotFn` 求值后缓存；仅「到期前导窗内（`schedSlotEvalLead`=30s）」
  与「重评地板到点（`schedSlotEvalFloor`=1min）」重读，其余 tick 零闭包求值零 DB 读。
  槽为零（未武装，或全局开关开但所有单源关）同样受地板约束——首槽武装的发现延迟
  上界=地板周期。
- **同一槽只执行一次**：成功落定后重读槽仍未到期推进（仍过期/未变）即写入
  `schedDoneSlot` 消费本槽，tick 要求 `slot > schedDoneSlot`；业务推进/重排为新槽后
  自然恢复。失败轮不消费（走 1s→5s→30s 退避重投，仅「已到期槽未推进+failed」形态）。
- **用户取消**：仅**自动轮**的**已到期**槽被消费（取消=显式放弃本槽）。手动触发轮不改
  预约（未来槽是下一次预约，与手动轮无归属关系），取消手动轮也不得消费槽——否则未来
  槽被水位永久压住，自动更新静默停摆。`CancelHook` 返回 false（取消未生效）不消费；调用前复核运行代际，执行期间拒绝新代占位，返回后再次复核，旧取消请求不得作用于新一轮。
- **成功轮的槽推进**（业务写侧门，`slotSuccessGateSQL` 单源）：`auto` 轮推进
  **空槽或过期槽**，`manual` 轮**只推进已过期槽**。引擎成功轮（含手动轮）会消费过期槽，
  业务侧不推进则水位与业务槽单边分叉（tick 的「槽 > 已消费水位」门永不成立 → 该族自动
  更新永久静默停摆，人工反复「立即更新」只会反复加固）。空槽不在 manual 范围：零值槽
  不会进入引擎消费分支（无停摆面），且预约只由排程保存/启用/启动武装路径建立。失败轮与
  取消轮仍只走 auto 门（手动轮失败时引擎按退避重投同一槽，业务抢先推进会把该自动槽吃掉）。
- **槽域 = 运行域**：`NextSlotFn` 取「启用源最早槽」时，源集合必须与运行体的处理集合
  一致（威胁族=内置注册表源名，爬虫族=全部启用行）。槽域宽于运行域时，运行域外的启用行
  槽没有任何推进写点，一旦过期「最早槽」恒钉过去 → 该族自动更新永久停摆。
- **显式复位**：`StartLoop` 关→开与业务侧重排槽（`RearmSecurityLibrarySlots`）经
  `ResetScheduleProgress` 清空槽缓存/水位/退避——否则旧水位会压住新预约。
- **导入排空**（`CancelInFlightRuns`）与 demote 取消不消费槽：恢复后到期轮补跑。

单飞：引擎 CAS 强制（in-flight 拒绝重入，全部 Kind 统一）。

### 1.2 Descriptor 接口

```go
type Descriptor struct {
    ID, Family, Name, Description, Category string
    Kind Kind // Scheduled | Daemon | Periodic | Oneshot
    NextSlotFn func() time.Time      // Scheduled：返回下次执行时间（zero=无配置）
    IntervalFn func() time.Duration  // Periodic：固定间隔
    Run        func(RunContext) error // Daemon: 阻塞直到 ctx.Done()
    CancelHook func() bool; EnabledFn func() bool
    BootSync bool // Oneshot：引擎初始化尾部同步执行一次（trigger=startup）
    StatusFn func() string
    Cancelable bool
    RunsOn Role // 角色门唯一事实源（MasterOnly bool 双机制历史收敛删除——调度/手动触发守卫统一 roleAllows）
    RestartOnRoleFlip bool // Run 体按角色分流时置位（2026-10-03 裁定，cluster-sync 引入）
}
```

`BootSync` 两条注册约束（注册期强制，违反即注册失败）：

1. 仅 `Kind=Oneshot` 允许置位——定时/循环/常驻的启动行为由调度语义承担，
   不得借 BootSync 绕过。
2. 必须显式声明 `RunsOn=RoleAny`（含空值拒绝）——启动执行面无角色语义，
   漏声明不得回落到旧任务兼容默认值。

`Daemon` 不得声明 `Cancelable`（注册期拒绝）：`Cancel` 只按 `Cancelable` 路由，被取消的
常驻任务走「非异常退出」分支——`loop_on` 保持 true 而 `running=false`，监控判 idle，常驻
采集/签发/同步永久停摆且无任何异常信号。常驻族启停一律 `StartLoop`/`StopLoop`。同理
`EnabledFn` 仅 Scheduled/Periodic、`RestartOnRoleFlip` 仅 Daemon 可声明（越界即注册失败）。

已删除：`SilentProbes`/`RecordFailuresOnly`/`SignalledWork`/`AsKind`/`Cadence`/`Singleton`——Kind 单独决定全部行为；`ToggleFn`/`ToggleName`（2026-10-11）——v2.0 调度开关统一（StartLoop/StopLoop）后声明族零消费退役，TaskMeta/TaskInfo 的 `toggleable`/`toggle_name` 序列化字段一并删除；`ManualRun`（勘误）——手动触发能力由 Kind 派生（DescribeAll `CanTrigger`），声明字段无消费；`TaskMeta.Enabled`（任务监控只认 `loop_on`，`Lookup/DescribeAll` 不再求值 `EnabledFn`）——`Descriptor.EnabledFn` 仍保留为 Scheduled/Periodic 调度门。

## 2. 任务清单（18 注册任务；实时全集以 `DescribeAll` 为准）

### 定时（5）——排程槽驱动，Run 纯业务

| 任务 | NextSlotFn 数据源 | Run 体 |
|---|---|---|
| security-library-update | 四个库各自 `next_update` 中**开启且最早**的那个：`security_threat_sources` / `security_crawler_sources` 取启用源最早值（UTC），`security_crs_version` / `security_ip2region_version` 取版本行（2026-12-22 四库合并为一个排程任务） | `runSecurityLibraryUpdateTask`：只执行开启且到期的库，逐库调各自执行体（threat/crawler 的 `RunUpdate` 直达，crs/ip2region 的 `StartUpdate`+wait）；全部成功后过收敛门，仍有到期库的槽没推进即按失败返回。四个库的自动更新开关互相独立，全部关闭才停调度 |
| auto-backup | `nextAutoBackupSlot()`（last_run 感知——漏跑追补/已跑步进） | `runAutoBackupScheduled` |
| notification-daily-report | 每日 09:00 本地时间（错过跨点下一 tick 立即补发一次） | 渲染昨日摘要→Publish(daily_report)（发送全走投递 Daemon）；**RunsOn=MasterOnly**（通道/订阅/日报配置只在主节点） |
| rule-pack-update | 星期+HH:MM 排程槽 `lazySoftNextUpdateSlot()`（专业版；唯一托管防护内容更新任务，协调 Lazy 情报规则库与 Lazy 威胁地址库；只开放手动准入，安装或激活不自动开启周期调度；用户显式停止优先；EnabledFn=rulePackUpdateAutoUpdateEnabled（授权∩逐源自动更新开关，业务开关门而非授权隐藏门），RunsOn=MasterOnly） |
| cloud-backup | 日/周/月+HH:MM 排程槽（专业版；业务驱动任务——调度唯一前提=设置开启且授权含 `cloud_mgmt` 并有节点凭据，设置三列随 users 节同步；节点侧加密后分块上传，云端零知识；**RunsOn=MasterOnly**） |

到期检查全部移出 Run 体——引擎保证在排程槽调用，Run 只执行业务。

**固有边界（裁定：文档化，不修）**：定时族 DB 全不可读时，NextSlotFn
fail-closed 返回零值槽 → 永不到期 → 零执行、零落行——任务历史不会出现
failed 行（没有执行就没有 task_runs 记录）。该形态的可观测性由应用日志
承担（排程读取失败按状态翻转留 WARN，恢复留 INFO），任务监控的「下次
执行」列显示「—」。引擎层对「槽未推进+本轮 failed」另有退避兜底
（1s→5s→30s 封顶，连续失败节流 WARN）——但那要求 Run 至少执行过一次；
纯排程读取失败（连首轮都无法投递）不在退避覆盖面内。

### 常驻（9）——Run 阻塞至停止（`RunTicker` 节拍或自管理阻塞循环）

| 任务 | Run 体 | 实际工作 |
|---|---|---|
| security-events-ingestion | `runIngestionLoop(ctx)`（形态② 自管理循环，内部 2s ticker）+ rollup 预热子步骤（原 threat-rollup-warmer daemon 并入，2026-12-23 任务聚合：墙钟 60s 门控/启动即首轮、异步收尾、独立超时留痕，慢轮不饿死摄取；daemon 停止即不再开新轮） | 尾读 coraza 审计日志；每 60s 预固化威胁大屏分钟级聚合（工作体 `handlers.RunThreatRollupWarmerRound` 经 `SetThreatRollupWarmerRound` 注入） |
| cloud-agent | `runCloudAgentLoop(ctx)`（形态② 自管理阻塞循环：资格满足时运行专业版注入的出向长连接）——scope-exempt: daemon-run-body-loop + 规则命中汇总子步骤（原 rule-stats-report 任务并入，2026-12-23 任务聚合：墙钟 24h 门控/启动后首轮即做、异步收尾、独立超时+单飞，失败只留任务日志；授权门=commercial_waf，与原任务体同源）+ 众包情报上报子步骤（原 crowd-telemetry-report 任务并入，2026-12-24 任务聚合：循环顶部与资格复核节拍两个调用点、墙钟 10min 门控、独立超时+单飞、异步收尾；资格门=主节点 ∧ 用户已自愿 ∧ 节点具备资格，与原 RunsOn=MasterOnly + 业务驱动调度门同源；撤回同意中止在途轮，重新开启下一拍即到期并唤醒代理） | 专业版云端集中纳管：逐节点确认开启后经同一代理 enroll/心跳/执行云端指令并回执，每日汇总规则命中统计随心跳上报（工作体 `runRuleStatsAggregation`，上传本身已随心跳）；用户开启威胁数据共享后每 10 分钟上报脱敏后的拦截观测（工作体 `runCrowdTelemetryReport`，只含来源 IP、攻击类别、规则号、命中数与时间）；**RunsOn=RoleAny**。`SyncCloudAgentTaskDriver` 以有效授权、opt-in、凭据和 agent 装配为调度前提；未满足即真实 `StopLoop`，显式用户停止优先，运行中失权/关闭即取消连接 |
| cert-issuance | daemonLifecycleRun（真实 StartACME/StopACME 挂钩——B 完全标准化）+ `RunTicker(100ms, WakeCh, DispatchOnce)` 派发泵 + 补扫子步骤（每 30s 一次、异步收尾不阻塞节拍；2026-12-22 并入原 cert-waiting-ca，见 §3）+ 证书到期类子步骤（每 1h 一次：续期扫描与对账、手动证书到期巡检——原到期检查任务的前两步，2026-12-24 归位；与补扫共用单飞标记与导入屏障，见 `taskengine_cert_expiry_steps.go`） | CAQueueManager+证书 worker + CA 冷却/滞留/断链补扫（引擎 daemon 即生命周期所有者）——**RunsOn=MasterOnly** |
| cluster-sync | Run 体按角色分流：从节点=daemonLifecycleRun（真实 SyncService.Start/Stop 挂钩，Halted/Resume 内部状态机保留）；主节点=masterSyncServingLifecycleRun（服务面巡检：节点在线/版本滞后，`masterSyncServingLoop` 内部 ticker） | **RunsOn=RoleAny + RestartOnRoleFlip**（2026-10-03 裁定：两角色同启停语义，角色翻转换代重启使 Run 分支与角色同步切换；原「RunsOn=SlaveOnly」口径已随主节点巡检引入过期） |
| metrics-collector | `RunTicker(cfg.MetricsInterval)`（bootstrap 立即首轮） | Caddy admin `/metrics` 抓取与仪表盘聚合 |
| runtime-config-refresh | `RunTicker(2s)`（四合一，2026-12-20/22/24 三轮任务聚合；节拍取最快子步骤，其余子步骤按墙钟各保持原节奏，到期判定在节拍体内做业务闸门，非第二调度源）：⓪ 授权到期检查（任意角色）与 API 密钥临期预警（仅主节点，步内每日一次门）每 1h 一轮（原到期检查任务的后两步，2026-12-24 归位；**强制安全任务**——调度开关不可关闭，不新增状态词）；① Caddy 重启触发文件探测逐拍执行（原 caddy-restart-watcher daemon 2s；单飞+异步收尾，在途轮不与下一拍叠加）；② 参数刷新 30s、首拍即首轮（原 runtime-log-threshold 与 runtime-tz-refresh daemon，同为「读 global_config 单行并应用到进程」）；③ 配置漂移检查 60s、满 60s 才做首轮（原 config-watchdog Periodic）；④ 请求面清扫 60s、首拍即首轮（原 surface-sweep daemon，2026-12-22 由 ratelimit-bucket-sweep 与 apikey-usage-flusher 合并；附表清理 1h 业务闸门）。慢子步骤各自带独立超时，任一子步骤卡住不饿死其余子步骤；任务体 `taskengine_runtime_patrol.go` | 运行态巡检：① 探测监督器 Caddy 重启触发文件 → `caddy-restart` 触发执行与启动一致的配置载入（失败退避 2s→30s，工作体 `handlers.CaddyRestartWatcherOnce`）；② `RefreshRuntimeLogSizeOnce`（运行日志滚动阈值）+ `RefreshTimezoneOnce`（面板/任务/审计展示时区）+ `RefreshIP2RegionOnce`（IP 地理库来源形态兜底对账）；③ `WatchdogCheckOnce`（比对运行中 Caddy 配置与数据库期望配置，漂移时面板横幅告警），stage=watchdog；④ 清理已过窗的登录限流内存桶、`api_keys.last_used` 批量落库并按小时清理过期吊销 JWT / 集群注册密钥 |
| notification-delivery | 自管理循环（10s tick+唤醒通道）——scope-exempt: daemon-run-body-loop | 投递队列扫描：pending→按用户启用通道发送（webhook/邮件/QQ/飞书/MCP 推送），失败重试；MCP 会话超时清理（本循环不含通道健康探测） |
| qq-bot-connection | 自管理阻塞循环（WebSocket 长连：鉴权/心跳/Resume 重连）——scope-exempt: daemon-run-body-loop | QQ 官方机器人事件网关（绑定指令收）；**RunsOn=MasterOnly**，掉线触发 notify_channel_down 告警 |
| feishu-bot-connection | 自管理阻塞循环（WS 长连：事件分发/断线指数退避重连）——scope-exempt: daemon-run-body-loop | 飞书应用机器人事件长连接（接收配对绑定指令）；**RunsOn=MasterOnly**，无凭据时空转等待配对 |

运行期常驻族 2 个 daemon（metrics-collector/runtime-config-refresh）描述符在 `taskengine_wire_runtime.go`，运行态巡检的任务体在 `taskengine_runtime_patrol.go`；指标历史清理已并入 `maintenance-retention`（`taskengine_wire.go`，工作体 `services.go`）；rollup 预热已并入 `security-events-ingestion` 的循环子步骤（钩子与子步骤实现同在 `taskengine_wire_runtime.go`）。跨包工作体经 `Set*` 钩子注入（main 在 `InitTaskEngine` 前装配）：metrics-collector 钩子未接线时空载体阻塞至停止（零 task_runs 噪音）；运行态巡检里依赖钩子的两个子步骤（Caddy 重启探测、限流桶清扫）未接线时静默跳过，同节拍的 db 直连子步骤照常执行。

系统启动即运行（默认 StartLoop）；关闭调度=启动也不运行；允许手动停止和启用。

**Daemon 角色门（2026-10-01 追加）**：StartLoop 仅在 roleAllows 时启动 Run；
SetRole（promote/demote）自动拉起/停止角色不符的 daemon（loopEnabled 保留——
再 promote 自动恢复）。显示用实际运行态（TaskMeta.Running）：Run 存活=运行中；
调度开但角色不符=空闲；调度关=空闲（方案 A，2026-10-12：状态列只承载执行语义，调度语义归开关列）。

**Daemon 启动计数（2026-10-01 用户裁定）**：启动即记 success 1 行（启动是既成
事实——成功列体现启动计数）；异常退出（Run 返回错误且非 ctx 取消）补记
failed 行（真实时长与错误）；取消/正常停止不增行。启动行不发布终态事件
（仅异常退出补记的 failed 行发布）。

**Daemon 异常退出自愈（2026-10-18）**：异常退出且调度仍开
（`loopEnabled && 角色允许 && 引擎未停止`）时按有界退避自动重拉——默认
1s/5s/30s 三次（`taskengine.Options.DaemonRestartDelays` 可覆盖），每次重拉在
`tasks/{id}.log` 留 `[restart]` 行；次数用尽后置 `loop_on=false` 并留 `[done] … 已用尽`
行；可直接 `StartLoop` 恢复调度并重置预算，无需重启进程。Run 存活 ≥1 分钟后再崩视为新故障（预算归零）；用户显式
关→开（StartLoop/control restart）同样重置预算。退避窗口内 `TaskMeta.Running=false`
且状态列呈现 `failed`（修复前恒 `idle`「空闲」，采集/签发静默停摆无信号）；
显式停止调度后回 `idle`。

### 循环（2）——固定间隔，每轮独立执行+记录

| 任务 | 间隔 |
|---|---|
| maintenance-retention | 24h（六步一轮：日志轮转清理、审计与 90 天任务历史保留、安全事件保留、指标历史（含 L4 与日聚合）、孤儿规则指标、通知投递记录保留（原独立任务 notification-delivery-retention 并入，仅主节点执行）；单步失败留痕后继续其余步骤，轮末汇总失败步骤；RunsOn=RoleAny） |
| autoban | 60s（调度唯一前提=业务启用：PUT 保存联动启停+启动按库实态对齐，Descriptor 无 EnabledFn；观察模式默认开） |

> 节点统计上报（原 `notification-node-stats-report`，每日 00:05 上报昨日统计块）已并入
> cluster-sync 从节点同步循环（2026-12-23 任务聚合）；排程槽 helper（`nodeStatsSlotAt`）
> 与主端接收窗口语义不变。规则命中统计（原 `rule-stats-report`）与 rollup 预热
> （原 `threat-rollup-warmer`）分别并入 cloud-agent 与 security-events-ingestion 的
> 宿主 daemon 子步骤（见 §2 常驻表）；三者失去独立启停开关与逐轮运行历史
>（用户裁定接受），旧调度偏好行按注册表外残留清理、不折算宿主停止态。
> 到期类检查归位（2026-12-24 用户裁定：任务列表不出现「到期检查」任务）：先合并出的
> expiry-check（cert-scan/cert-manual-poll/notification-apikey-expiry/license-expiry-check
> 四合一）已取消注册，四个子步骤按业务归位到各自宿主——证书续期扫描与对账、手动
> 证书到期巡检挂证书签发泵（每 1h，墙钟计时）；授权到期检查与 API 密钥临期预警挂
> 运行态巡检（每 1h）。各子步骤原工作体与告警去重门全部保留：证书步骤的结论行仍写
> `tasks/expiry-check.log`（该文件只是日志归属，不再是任务），授权与密钥步骤的结论行
> 写 `tasks/runtime-config-refresh.log`。唤醒面不变：手动证书上传（UpdateAdminTLS 落库
> 后）、备份导入携带证书材料（materializeImportCertificates）与 SetActiveCertificateService
> 均调 `services.WakeExpiryCheck()`（把证书步骤的下次到期拉到当前，泵下一拍执行）。
> 旧调度偏好行按注册表外残留清理（授权到期检查是强制安全子步骤，旧行不折算停止态）。
> 运行态巡检四合一与众包上报并入（2026-12-24）：caddy-restart-watcher（2s daemon）、
> surface-sweep（60s daemon，含其前身 ratelimit-bucket-sweep / apikey-usage-flusher）
> → runtime-config-refresh 的墙钟子步骤（节拍 2s）；crowd-telemetry-report（10min
> 循环）→ cloud-agent 的墙钟子步骤。五个旧任务都真实在宿主节拍里执行（非仅日志
> 改道），失去独立启停开关与逐轮运行历史（用户裁定接受）。调度偏好：显式停止过
> caddy-restart-watcher 的节点，合并任务继承停止态（重启自愈不违背用户意愿重新开启，
> 可在任务页重新开启）；请求面轻量清扫及其前身（ratelimit-bucket-sweep /
> apikey-usage-flusher）的停止偏好同样折算（任一停止即停止——任务改名/合并必须带偏好
> 迁移，否则用户显式停止的调度设置会丢；结果是这些节点的整支巡检含 Caddy 重启自愈
> 都保持停止，直到用户在任务页重新开启）；crowd-telemetry-report 是业务驱动任务，
> 不写偏好，开关写入经 `crowdTelemetryOptInChanged` 对齐子步骤。

另：cert-job 动态行（`cert_jobs` 表逐单镜像）为签发工作项视图，不入引擎注册表。
**行存在即显示**（2026-10-01 用户裁定——无状态/时间过滤，曾按「issued 超 1 天
隐藏」过滤致主节点签发行消失；24h 计数仍按窗口）；仅排除从节点材料物化行
（message=「从主节点同步…」——非签发任务，从节点禁签发）。

**任务监控=通用任务视图（2026-10-22 用户裁定）**：任务列表只呈现通用字段
（名称/分类/类型/状态/调度/执行时间/计数/操作），状态列词表=引擎执行语义
三态——空闲 / 运行中 / 失败。cert-job 动态行映射：终态成功
（issued/downloaded）与退役行（disabled）=空闲；失败=失败；其余（含
queued/pending/waiting_ca 限流停车）=运行中。业务生命周期态
（`cert_jobs.status` 等，如已签发/限流中/已禁用）**不属于任务面**——由
免费证书页与规则 TLS 列维护；任务列表的任何列（名称列、状态列、状态词表、
兜底）均不得引入业务词表。`TaskStatus` 枚举与前端状态列模板由钉测固化。

**状态归属本进程生命周期**：状态列的「运行中」只由本进程真实在途执行支撑。
crs/ip2region 状态镜像仅在对应 manager 本进程在途时采纳——持久化活动态可能是
上次进程崩溃残留或集群快照回放，采纳即伪造「运行中」死态；启动装配把残留
活动态归一为 failed（message「进程重启回收」）。`task_runs` 终态更新失败按
有界退避重试，仍有残留 running 行时视图按中断呈现，且进程内无在途执行时不再
显示运行中（「运行」按钮可用）。从节点上的 master-only 族状态镜像不采纳。

### 触发（2）

| 任务 | 说明 |
|---|---|
| startup:config-load | 引擎 BootSync 启动单次 + 手动重载 + `caddy-restart` 自愈触发 |
| app-upgrade | 任意角色（`RoleAny`）：主节点由面板「升级到此版本」手动触发；从节点由主节点经集群服务控制通道下发的签名升级工单触发（从节点自行验签）。把已验签镜像摘要、版本与一致性备份组成一次性计划交给本机的主机更新器；任务成功只表示交接完成，容器替换、健康门禁与回滚阶段由升级面板的持久状态文件呈现，从节点的进度经节点上报带回主节点 |

## 3. CA 等待补扫并入 cert-issuance 泵（2026-12-22 用户裁定任务聚合）

原 `cert-waiting-ca`（Periodic 30s，默认关闭 + 唤醒/自停）并入 `cert-issuance`
派发泵（Daemon，`RunTicker(100ms, WakeCh, DispatchOnce)`）为节拍体内的补扫子步骤
（`taskengine_cert_pump.go`）：

```
节奏：按原 30s 间隔（墙钟计时，不随派发唤醒节拍加速）；泵启动首拍对齐一次
门控：certJobsActive()==false → 零扫描零动作（原任务的无活门控保留；
      failed 分支与补扫谓词单源对齐——配置下调后超限行不再被任何自动通道消费）；
      「全部终态自停」随独立任务退役——泵常驻，门控即空闲
唤醒（四处入队成功路径，入口不变）：
      证书签发泵的续期扫描子步骤入队后 → `markCertWaitingCARescanRequested()`
      CreateOrRequeueCertJobWithChange / RetryCertJob / DeleteCertJob 成功路径
      （后三处=`services.WakeCertWaitingCAForEnqueuedJob()`）→ 同一标记
      → 泵下一拍（≤100ms）立即补扫，不等 30s 间隔
节拍不等补扫：子步骤异步收尾（RunTicker 单线程——同步等待会让卡住的补扫阻塞
      后续 DispatchOnce 最长一个超时窗），单飞标记保证不叠加并发补扫；
      certIssuanceRescanTimeout 是 watchdog 留痕阈值（超时留一行说明，不强制
      清标记——清掉会让卡住的补扫与下一拍叠加）
导入屏障：BeginConfigImportHold 持有期间补扫不启动（导入事务期间零写入）；
      导入 begin 在 WaitInFlightRuns 之后有界等待在途补扫落定
      （WaitCertIssuanceRescanIdle，超时留痕后继续）——补扫写点不得落在导入
      事务之后（requeueWaitingCAJobs 的孤儿 disabled 分支可误置导入后已绑定
      规则的同行）
失败可见性：原 task_runs 逐轮行随合并退役（用户裁定接受）；失败由两层日志
      留痕承担——工作体失败摘要行 + 泵日志「CA 补扫未完成」提示行（两行都在
      宿主任务日志 tasks/cert-issuance.log，见 §5「并入子步骤的日志归属」）
```

- 用户裁定已接受：补扫失去独立启停开关与逐轮运行历史；显式停止
  `cert-issuance` 即同时停止派发与补扫。唤醒只把补扫标记为待执行，不改写
  `task_loop_prefs`、不复活用户停止的调度（标准 §0.3）。
- `NextRunAt`：原 cert-waiting-ca 行的「下次 CA 可用时间」展示查询（视图层查
  `cert_jobs.ca_available_after`）随合并挂在 cert-issuance 行上，用户可见信息
  不因合并丢失。
- 偏好迁移：cert-waiting-ca 旧行按「默认关闭任务」折算——只传播显式开启
  （`task_loop_prefs.go` mergedTaskStartOnlyTargets）；enabled=0 行多为自停
  回写产物而非用户显式停止，按残留清理、不停签发泵。

## 4. 控制面（API + 页面）

| 操作 | 端点 | 语义 |
|---|---|---|
| 手动触发 | `POST /system/tasks/{id}/trigger` | 定时/循环/触发类；单飞由引擎 CAS |
| 调度开关 | `POST /system/tasks/{id}/toggle` `{enabled}` | 统一路由 StartLoop/StopLoop（按 Kind 分语义）；触发类 400 |
| 重启 | `POST /system/tasks/{id}/control` `{action:"restart"}` | 仅常驻族 |
| 取消 | `POST /system/tasks/{id}/cancel` | 仅 Cancelable 声明族 |

页面（任务监控）：
- 类型标签四色：定时(蓝)/常驻(绿)/循环(青)/触发(橙)
- 筛选：全部/定时/常驻/循环/触发
- 调度列：非触发类=开关（绑定 loop_on）；触发类=禁用开关（一致性）；cert-job 动态行=「—」；
  `role_applicable=false`（从节点上的 master-only 族，服务端按 `RunsOn` 派生）的行改显
  「仅主节点」标签并解释从节点不调度，对应「下次执行」列显示「—」——避免把主节点语义的
  预约时刻误读为即将运行；`/system/tasks` 的 `next_run_at` 同口径置空（门覆盖全部来源：
  定时族 `NextSlotFn`、周期族「最近运行 + 间隔」兜底与 cert 等待时刻），直接消费该字段的
  脚本不得对角色不适用任务排程；详情弹框同步展示「角色适用性」
- `/system/tasks` 视图字段 `triggerable` = 引擎 `CanTrigger`（Kind≠常驻）∧ `role_applicable`：
  本节点角色不适用的行（主节点上的 slave-only、从节点上的 master-only 与证书签发行）不暴露
  「运行」入口——按钮可点但引擎角色门恒拒（且 `ErrNotMaster` 哨兵文案方向相反）、多记一条
  「触发失败」审计是交互噪音；直接调 `POST /system/tasks/:id/trigger` 仍由引擎角色门 403
- 常驻族停止需确认弹框；操作列常驻族有「重启」

### 4.1 逐任务启停持久化（2026-10-18 用户裁定）

用户经任务监控显式停止/恢复的调度写入节点本地表 `task_loop_prefs`
（`task_id` / `enabled` / `updated_at`）。`InitTaskEngine` 先按 §2 默认清单
启动，再套用偏好覆盖：

- `enabled=0`：即使属于默认启动清单，进程重启/角色翻转后保持停止；
- `enabled=1`：恢复未列入默认清单任务的调度（如用户显式开启 `rule-pack-update`）；
- 无记录：保持 §2 默认启动清单（现行默认）。

边界：

- 业务驱动任务（规则与情报库更新 security-library-update / auto-backup /
  autoban / cloud-backup）不写偏好、套用时跳过——业务开关是唯一
  事实源，任务监控开关只读；
- 触发类（Oneshot）不可调度，不写偏好；
- 内部自动提示（证书入队 `WakeCertWaitingCAForEnqueuedJob` 把补扫标记为待执行等）
  只影响工作执行，不改写偏好、不复活用户停止的调度；只有用户显式 Toggle/Control
  才写入（Control restart 终态为运行）；
- `task_loop_prefs` 为节点本地表，不进入集群快照与配置备份/导入。

### 4.2 业务开关与调度开关同源（2026-10-17 用户裁定）

四个业务驱动任务（security-library-update/auto-backup/autoban/cloud-backup）的业务启用状态**就是调度任务本身**，因此业务开关与引擎调度开关必须双向同源。其中规则与情报库更新由四个库的开关共同驱动：任一库开启即调度，四个全关才停——`applyBusinessTaskLoop` 把库 id 折算到合并任务后读合并态（三态：任一库开启→开启可判定；全关→关闭可判定；无库开启且有库读不到→不可判定，保持上一次调度态）：

- 业务页开启 → 写业务字段后立即 `StartLoop`；关闭 → 立即 `StopLoop`。
- 任务监控的业务驱动任务（四个，`businessTaskDrivers` 清单 7 行去重）调度开关**只读**：只允许查看 `loop_on`，不得从引擎或任务监控反写业务配置；非业务驱动任务仍可由任务监控启停。任务清单唯一事实源=`businessTaskDrivers`。
- 启动装配按业务实态对齐 `loop_on`；首槽武装必须覆盖全部四个规则库源表，缺槽时开启业务即补槽。
- `EnabledFn` 仅作执行面纵深校验，不向任务视图暴露额外「业务开关」字段；`TaskMeta.Enabled` 已删除，任务监控与详情只展示 `loop_on` 调度开关（`Lookup/DescribeAll` 不求值 `EnabledFn`），另以只读 `business_driven` 标记驱动 toggle 禁用（不是第二个开关）。
- 对齐时的读取分三态（`known`）：库瞬断/未初始化（`known=false`）**不得**落 `StopLoop`——保留上一次生效的调度态并登记待重试，由 60s 角色对账周期重对齐，读恢复即收敛到业务实态；tick 侧 `EnabledFn` 仍按二态 fail-closed（读错本轮不跑、下轮重新求值），两者不得混用同一口径。

### 4.3 API 写门与执行角色分层

- `Trigger/Toggle/Cancel/Control` 四个任务写端点统一 `requireMasterNode`，与路由组 `readOnlyGuard` 共同保证从节点只读和同步 403。角色查询失败（DB 故障/迁移窗口）返回 `500`「节点角色查询失败」，不得报 403（403 会把排障方向误导为集群角色问题）。
- `Descriptor.RunsOn` 是**执行调度**唯一角色事实源（引擎 tick/Trigger/RunSync/BootSync）；它不承担面板 API 权限语义，不与集群只读写门混用。
- 写端点状态码统一：引擎未初始化 `503`、任务不存在 `404`、语义拒绝（常驻族触发、触发类 toggle、业务驱动族 toggle 等）`400`。
- 引擎角色种子（启动装配读 `global_config.is_master`）读失败时 warn + 重试一次，仍失败按**从节点 fail-closed** 启动（不得沿用引擎默认主节点——否则会拉起 master-only daemon 并放开写面）；后续并发角色翻转由 `SetRole` 正常收敛。

### 4.4 授权驱动任务的自动启停（2026-12-16 用户裁定）

- `rule-pack-update` 的调度由当前签名授权驱动：失权自动 `StopLoop`，有效授权恢复自动 `StartLoop`。激活、刷新、清除、集群授权应用立即收敛，**不新增调度器**。规则命中统计（原 `rule-stats-report`）已并入 cloud-agent 子步骤（2026-12-23 任务聚合）：授权门（`commercial_waf`）由子步骤自身承担，无独立调度面，也不再进 `entitlementTaskDrivers`。
- `runtime-config-refresh`（运行态巡检）是强制安全任务：授权到期检查与失权收敛是它的小时级子步骤（2026-12-24 归位），Community 也默认运行；用户关闭其调度返回 `system.taskMandatorySafety`，启动与偏好套用忽略 legacy `enabled=0`，引擎正常关停与手动 Trigger 语义不变。界面上只禁用调度开关，不新增状态词。硬到期的规则/feed 收敛不新增调度器。授权子步骤不在授权驱动清单：失权收敛越过授权门执行，Community 节点上证书与 API 密钥子步骤照常运行。
- 自动启停不写 `task_loop_prefs`。用户显式 `enabled=0` 永远优先，跨失权→复权→进程重启均保持停止；自动恢复只适用于无显式停止记录或用户显式开启的任务。
- 上述描述符不得用授权型 `EnabledFn` 制造 `loop_on=true` 却永久零执行的隐藏态。内容冻结、凭据缺失、云端拒绝等只能形成真实运行结果/日志，或真实停止调度。
- 未获权时，通用任务监控的手动 Trigger 与恢复调度 Start 同步返回 `409 license.taskUnavailable`，不落运行行、不写 `enabled=1` 偏好；执行体另有同一授权门，准入后失权或其他代码入口直跑时返回 `ErrTaskSkipped`，由引擎落真实 `skipped` 运行记录与任务日志。
- 自动对账的启动决策经 `StartLoopIf` 在引擎任务控制锁内重读当前偏好与授权。函数起点的偏好快照只用于筛选；若快照之后用户已写入 `enabled=0` 并 `StopLoop`，对账不得用旧快照复活任务。
- `cloud-backup` 仍是业务驱动任务：授权只是业务资格之一，复权不得越过用户备份开关；失权由既有业务驱动对账停调。众包情报上报已并入 cloud-agent 子步骤：授权与云服务只是资格之一，子步骤资格门每个节拍重判，复权不得越过用户的威胁数据共享同意。
- `cloud-agent` 复用唯一常驻代理承载连接状态，并由 `SyncCloudAgentTaskDriver` 在授权、opt-in 或凭据变化时真实启停。云端服务必须逐节点 opt-in；授权激活、集群同步只传播签名授权与集群身份，不隐式开启云端服务或众包，也不同步任何节点的私有 agent token。显式停止不会被自动对账复活。

## 5. 记录与日志口径

| 场景 | task_runs | 日志 |
|---|---|---|
| 定时槽间隙 | 0 行 | 0 行 |
| 定时执行 | 1 行（引擎预插 running→终态） | [done]+业务 |
| 常驻生命周期 | 启动即记 success；异常退出补 failed 行（真实时长与错误 message） | [start]；停止 [done stopped]；失败 [done failed]；异常退出重拉 [restart]（有界 1s/5s/30s，用尽后 [done] 已用尽） |
| 循环每轮 | 1 行 | [done]+业务 |
| 触发执行 | 1 行 | [start]/[done]+业务 |
| 手动触发 | 1 行（trigger=manual） | 同上 |
| 崩溃恢复 | 残留 running → interrupted | — |
| 用户取消自动轮 | 本轮 1 行（终态 cancelled） | [done] cancelled |
| 零到期源的成功轮 | 1 行（success） | 一行「本轮无更新」业务摘要；审计动作「更新」+ detail「无到期源」 |

用户取消（`Cancel`）只消费「自动轮所属的已到期槽」：本轮 `task_runs` 落 cancelled，
本槽不再投递；业务推进/重排新槽后恢复。手动触发轮被取消不改预约（不消费槽），
`CancelHook` 返回 false（取消未生效）同样不消费。

task_runs 保留 90 天（maintenance-retention 每日清理）。`Engine.Stop` 先取消全部运行，再等待 Scheduled/Periodic/Oneshot 在途 Run 与全部 daemon 落定终态；停止后新的 Trigger/RunSync 返回 `ErrEngineStopped`。

**并入子步骤的日志归属**（2026-12-24 用户反馈「运行态巡检只有启停、没有业务日志」）：
被并入任务的业务行必须能在宿主任务的日志里看到——任务监控只读各注册任务自己的
文件，写进已退役任务 ID 的行用户永远看不到。

- 子步骤一律改写宿主任务 ID：漂移检查 → `runtime-config-refresh`，CA 补扫 →
  `cert-issuance`。
- 原文件另有界面在读的才登记 `taskLogHosts`（四库更新流水被规则集页「更新详情」按库
  读取），由 `writeTaskLog`（任务日志单一出口）把同一行同时写进宿主日志，stage 前缀
  子步骤 ID（如 `crs.checking`）。新登记须在表前注释里写明原文件为什么必须保留。
- 并入过子步骤的常驻任务（`runtime-config-refresh` / `security-events-ingestion` /
  `cert-issuance` / `cloud-agent`）无事件时每小时一条心跳行，覆盖只在状态变化时留痕
  的子步骤；事件行照旧立即写。心跳口径沿用「一致轮不逐轮记录、收敛为小时级心跳」。
- 守卫：`TestTaskLogTargets_areRegisteredTasks`——非测试源码里以字面量任务 ID 为
  日志目标的调用，目标必须是注册任务或 `taskLogHosts` 的键，且宿主本身必须是注册任务。

**未授权不启动**：`cloud-agent` 在默认启动清单里按节点侧连接条件（授权、云服务开关、
凭据）判定——不满足时不启动并留一行原因（未授权即关闭；不再先启动再由授权对账
停止，那种形态只留下一对 0ms 的启停行）。运行中因条件失效被对账停止时同样留原因行。

**配置导入暂停/排空**：`PauseScheduling` 与 `ResumeScheduling` 成对使用，均在 `e.mu` 内提交暂停状态，与 `runNow` 的 `inFlight` 登记严格定序。暂停后 tick 不再派发，`Trigger`、`RunSync` 及已越过入口检查的迟到 `runNow` 均返回 `ErrSchedulingPaused`；仅装配期 BootSync（`trigger=startup`）豁免。因此除该启动路径外，暂停返回后 `inFlight` 只减不增，导入可安全排空在途执行；恢复同样在 `e.mu` 内提交，暂停/恢复边界不留下登记窗口。

**装配期启动屏障**：`Options.StartPaused` 只覆盖 tick 投递与 `Trigger`/`RunSync`/`runNow` 登记，**不覆盖常驻族启停**——默认清单里 `security-events-ingestion`/`cert-issuance`/`cluster-sync` 先于 `startup:config-load` 被 `StartLoop` 拉起，其 Run 体起步即真实接管服务（证书签发 → `StartACME` → CA 队列 / 证书部署重试 → Caddy `/load`）。其中只有 `cert-issuance` 写部署面。因此装配方在启动默认清单**之前**进入配置屏障（`BeginConfigImportHold`），BootSync（规则库载入 → 证书物化 → Caddy 渲染/应用）完成后 `EndConfigImportHold` 兑现被延迟的队列与生命周期启动：配置载入前面板不得已有证书部署写入运行配置。**屏障的实际覆盖范围只有部署面**（`startCertIssuanceLifecycle` 与 `caqueue` 的 `configImportHoldActive` 门）：`security-events-ingestion`（只读尾读）与 `cluster-sync` 照常先启动，行为与引入屏障前一致（从节点快照应用由快照应用自身收敛），不得据此宣称「全部常驻族被挡在配置载入之后」。不得把常驻启停并入 `schedPaused`（会与 `loopEnabled`/`pendingRestart` 语义纠缠）。

**调度自动停摆的留痕口径**：两类「引擎自行停止调度」都必须与用户主动停止可区分——① `IntervalFn` 返回非正周期：立即停调并落一条 `failed` 运行行（状态列呈现 failed，含原因）+ `[error]` 日志；② 定时槽连续 `scheduledFailStreakStopLimit`（4）轮**自动轮**未推进且本轮失败/跳过：停调 + `[error]` 日志（失败轮本身已有 failed 行），并在任务元数据透出 `schedule_stopped_reason=fail-streak`（视图据此把「引擎停调」与「用户停止」分开呈现，业务驱动任务提示到业务页重新保存自动更新）。手动轮失败只走退避节流，不消耗停调预算。恢复入口：`StartLoop` 关→开（业务驱动任务=对应业务页重新保存开关）、`ResetScheduleProgress` 或重启进程，均清空停调来源与退避/槽水位。

**角色翻转保持用户停止态（cluster-sync 切从）**：`BecomeSlave`/角色对账降级遇 cluster-sync 已被用户停止（`loop_on=false`）时保持停止——不 `StartLoop`、不复活 Halted 同步服务、不回写调度偏好，并以 warn + 操作审计显式提示真实恢复路径：「已停止：切从后不会同步。恢复方法：提升为主节点后在任务监控开启 cluster-sync 调度，再切回从节点」。任务写端点统一 `requireMasterNode`（§4.3），从节点本地开关不可达，提示不得写「请手动开启」这类在从节点无法执行的指引。handler 侧重新注册/手动同步的同步复活必须经 `services.ResumeSyncIfUserEnabled` 门控（`loop_on=false` 不复活），与服务层同口径。

## 6. 业务侧 helper

- `TaskLogf(taskID, stage, format, ...)` — 业务摘要行（经 `writeTaskLog` 单一出口落任务日志；`taskLogHosts` 登记的子步骤 ID 同时写宿主日志）
- `taskengine.TeeTaskLog` — 分阶段流水
- `taskRunStartedAt(rc)` — 业务状态表开始/检查时刻唯一时间源：回读 `task_runs.started_at` 并归一 UTC；threat/CRS/IP2Region/crawler 共用

### 6.1 统一日志滚动与统计（2026-10-17 用户裁定）

所有任务日志只使用一种滚动标准：**写入前按真实文件大小滚动**。

- 统一入口为 `taskengine.RotateTaskLogBeforeWrite`：`size(path)+len(待写入行) > task_log_size_mb` 时先 `RotateTaskLogFile` 再追加。`taskLogAppend`、`TeeTaskLog` 与证书任务日志全部经过该入口，禁止另设每日巡检滚动或第二套滚动实现。
- 普通任务与证书任务日志共用 `taskengine.TruncateTaskLogLine`：滚动判定前将单行按 UTF-8 安全截到 4096 字节并保留显式截断标记，避免巨型错误行突破活动文件尺寸治理。
- 主流水 `tasks/{id}.log` 保 1 份，证书任务 `tasks/certjobs/*.log` 保 5 份；归档份数是保留策略差异，不是第二种滚动机制。
- `maintenance-retention` 的日志清理步只负责保留期清理，不再负责尺寸滚动。`tasks/` 根日志删除统一经 `taskengine.RemoveTaskLogIfModifiedBefore`，在路径写锁内重新 stat 后删除（避免锁外旧 FileInfo 与 `rotate→rename→append` 交错误删新一代）；`tasks/certjobs/` 子目录仍由 ruleID 写锁同源复核。
- 每个 `tasks/{id}.log` 只能由该任务执行链写入：cluster-sync/普通配置导入不得写三库日志；`SecurityEventsPollOnce` 只返回条数，ingestion 自行记录；autoban 仅 Run/候选修剪同链写日志，摄取热路径不直接写。
- 普通任务路径=`TaskLogPath`；`cert-job:<job_id>` 先解析 `rule_id` 再进 `tasks/certjobs/certjob-<rule>.log`，API/MCP/`/logs/stats` 共用 `systemTaskLogPath`。
- 日志统计与弹框使用 `task:<id>`：每个任务对应自己的真实文件、活动大小、轮转副本和阈值；禁止用 `tasks/*.log` 目录聚合值代替当前任务。

### 6.2 新增任务注册门禁

新增/修改任务必须同时满足，缺一即视为未完成：

1. Descriptor 的 ID/Name/Kind/Run/角色门/调度函数齐全；重复 ID、空 Name、nil Run、非法 Kind/RunsOn 均注册失败，禁止复用其他任务 ID、状态表、日志或生命周期。wire 必须经 `mustRegisterTask`，注册错误启动即失败。
2. 非 oneshot 任务进入默认 `StartLoop`（或写入带理由的显式豁免清单）；首槽/首间隔有真实可执行值。动态 `IntervalFn` 仅在 tick 锁外求值，非正周期立即停止该任务调度且不执行 Run，禁止注册期调用函数。
3. 业务自动更新开关与调度开关双向同源（若任务有业务开关）。
4. 业务日志走 `TaskLogf`/`TeeTaskLog`，状态与 `task_runs` 时间同源；写入前滚动自然覆盖，禁止自行实现第二种滚动。
5. `/logs/stats` 返回 `task:<id>` 真实文件统计，任务监控弹框不得使用目录聚合值。
6. 注册级测试必须覆盖：默认调度、精确槽值/间隔与 **`DescribeAll` 注册全集**（不写死条数——全集以注册表/`DescribeAll` 输出为准，本文 §2 的「当前 N 个」仅作对照；曾写死 18 与实际的 19 分叉）、全部业务开关双向同源、日志与状态时间、逐任务真实文件统计、停止/取消/角色翻转/崩溃恢复、旧调度器零旁路。

### 6.3 仅测试消费的 API 面（勿新增生产消费方）

以下导出符号**没有生产调用方**，保留供测试装配与排障断言；生产线走注明的替代入口。登记目的是避免后续轮次重复判定为死代码：

| 符号 | 替代/说明 |
|---|---|
| `Engine.RunAsync` | 生产手动触发唯一入口=`services.TriggerTaskAsync`→`Engine.RunAsyncResult`（需 onDone 补记补偿审计） |
| `Engine.Stats24h` | 任务视图走 `Engine.RunOverview` 批量聚合（同 SQL 单源） |
| `Engine.Trigger` | 同步驱动测试；生产走异步入口 |
| `Engine.IsRunning` | 诊断投影（`Run 存活 或 loopEnabled∧roleAllows`），**不得**用作「是否正在执行」判据——该语义用 `IsTaskInFlight` |

**角色门三值语义（生产同用，非测试专用）**：`RunsOn` 是执行面的唯一角色闸门，
不设 `loopEnabled`——`StartLoop` 恒按默认清单置 `loopEnabled=true`，是否真正
执行由 `roleAllows` 判定（主节点角色门拦 `RoleSlaveOnly`，从节点拦
`RoleMasterOnly`，`RoleAny` 恒通过）。三值均有生产消费者：

| RunsOn | 语义 | 生产消费者（示例） |
|---|---|---|
| `RoleAny` | 两角色均调度 | cluster-sync、通知投递 etc. |
| `RoleMasterOnly` | 仅主节点调度（从节点空闲，调度开关仍为开） | notification-daily-report、qq-bot-connection |
| `RoleSlaveOnly` | 仅从节点调度（主节点空闲） | 当前注册表无 `RoleSlaveOnly` 任务（节点统计上报已并入 cluster-sync 从节点循环，2026-12-23 任务聚合）——角色门语义保留，新增此类任务仍必须进默认 `StartLoop` 清单 |

新增 `RoleSlaveOnly` 任务同样必须进默认 `StartLoop` 清单（§6.2-2）——角色门只
拦执行，不构成豁免；把它列进「默认关闭/测试豁免」会让从节点侧永不调度。

### 6.4 范围外形态登记（判据，不是豁免）

| 形态 | 判据（机器可判） | 现有示例 |
|---|---|---|
| 任务体内子协程 | 由 Run 派生 + Run 同步等待 + ctx 结束即止 | `internal/services/crsupdate.go:348-361`、`internal/services/ip2regionupdate.go:173-176` |
| 运行内有界轮询 | 存活期 ⊆ 单次 Run，且带宽上限 | `internal/acme/issuer.go:491/645/883` |
| 一次性协程 | `WaitGroup`/deadline 收口 | `internal/services/cluster_apply.go:31-34`、`internal/handlers/config_import_coordinator.go:594-598` |
| 引擎内部 tick | 位于 `internal/taskengine` | `engine.go:934/1960` |
| Teardown 清理 | 仅在停止/关闭路径执行 | `db.Close` 内 flusher 停止 |
| daemon Run 体自管理阻塞循环（§0.2 形态②） | Run 派生 + ctx 取消即退 + Run 存活即任务运行中 | `runIngestionLoop`（securityevents.go）、`masterSyncServingLoop`（cluster_masterserving.go）、`runCloudAgentLoop`（taskengine_wire_lazysoft.go） |
| 引擎附属对账循环 | 位于 internal/services、服务于引擎自身角色/状态收敛、不受用户停止看门狗影响、有代际停机与有界排空（判据可机器识别：函数名+代际停机断言） | `taskengine_wire.go` `startRoleReconciler` |

新增任何超出上表的循环形态 = 违规，必须先注册任务。

`//scope-exempt: <类别>` 标注词表（与守卫钉测 `internal/services/taskengine_scope_guards_test.go` 的常量词表逐字同步，词表外类别=变相豁免即违规）：`daemon-run-body-loop`（daemon Run 体自管理阻塞循环，§0.2 形态②）、`engine-reconciler`（引擎附属对账循环）、`one-shot-deadline-callback`（一次性延迟回调，canceled/deadline 收口，不跨调用自续）、`one-shot-bounded-poll`（单次调用内有界轮询，deadline 收口）。

### 6.5 归口台账（全部为必做项，完成后只保留"已完成"记录）

| # | 违规项 | 目标注册任务 | 状态 |
|---|---|---|---|
| 1 | per-provider `go q.loop()` | `cert-issuance`（Daemon + `RunTicker` 遍历 `DispatchOnce`） | 已完成（`taskengine_wire.go` cert-issuance Run：`RunTicker(100ms, WakeCh, DispatchOnce)`；工作体 `caqueue.go` `DispatchOnce` 单源） |
| 2 | `MetricsService.Start`（30s + 24h） | 新 daemon `metrics-collector`（RunsOn=RoleAny；24h 清理并入 `maintenance-retention`） | 已完成（`taskengine_wire_runtime.go`：`metrics-collector` daemon；`maintenance-retention` 指标历史步在 `taskengine_wire.go`；工作体 `services.go`/`metrics.go`） |
| 3 | rollup warmer（60s） | `security-events-ingestion` 循环的预热子步骤（2026-12-23 任务聚合并入——墙钟 60s 门控、异步收尾不阻塞摄取节拍、独立超时留痕；工作体仍是 `handlers.RunThreatRollupWarmerRound`，经 `SetThreatRollupWarmerRound` 注入） | 已完成（`taskengine_wire_runtime.go` `threatRollupWarmerStep`；调用点 `securityevents.go` `runIngestionLoop`） |
| 4 | caddy-restart 触发源（2s） | daemon `caddy-restart-watcher`（Daemon 生命周期只落 1 行，无 task_runs 噪音；2026-12-24 并入 `runtime-config-refresh` 的 2s 节拍子步骤） | 已完成（`taskengine_runtime_patrol.go`；工作体 `handlers.CaddyRestartWatcherOnce`） |
| 5 | API-Key last_used（1min/1h） | daemon `apikey-usage-flusher`（循环移出 db 包，db 只暴露 flush/cleanup 函数；2026-12-22 并入 `surface-sweep`，2026-12-24 并入 `runtime-config-refresh` 的清扫子步骤） | 已完成（`taskengine_runtime_patrol.go` `surfaceSweepTick`；db 只暴露 `FlushAPIKeyLastUsed`/`CleanupAPIKeyAuxTables`） |
| 6 | 运行日志尺寸阈值（30s） | 新 daemon `runtime-log-threshold`（装配序调整：daemon 先于日志消费启动；2026-12-20 与时区刷新合并为 `runtime-config-refresh`） | 已完成（`taskengine_wire_runtime.go`；装配期同步首跑与 daemon 节拍共用 `RefreshRuntimeLogSizeOnce`） |
| 7 | 时区/日志级别（30s） | 新 daemon `runtime-tz-refresh`（2026-12-20 与日志阈值刷新合并为 `runtime-config-refresh`） | 已完成（`taskengine_wire_runtime.go`；`RefreshTimezoneOnce` 同 Once 口径） |
| 8 | 限流桶内存清扫（1min） | daemon `ratelimit-bucket-sweep`（middleware 暴露 sweep 函数；2026-12-22 并入 `surface-sweep`，2026-12-24 并入 `runtime-config-refresh` 的清扫子步骤） | 已完成（`taskengine_runtime_patrol.go`；工作体 `middleware.SweepRateLimitBuckets`） |
| 9 | legacy `RecordRunStart/Finish` | 删除该兜底：`engineRunID<=0` 时响亮失败，不再自写 `task_runs` | 已完成（`internal/taskengine` 符号删除，`task_runs` 唯一写方=引擎终态路径） |

## 7. 修订记录

- **v2.8（2026-12-24，到期检查任务取消）**：注册全集 19 → 18——`expiry-check` 不再注册（用户裁定任务列表不出现「到期检查」任务）：证书续期扫描与对账、手动证书到期巡检归位为证书签发泵的小时级子步骤；授权到期检查、API 密钥临期预警归位为运行态巡检的小时级子步骤。强制安全任务由 `expiry-check` 改指 `runtime-config-refresh`（`IsMandatorySafetyTask` 单源）。四个工作体、告警去重门与唤醒面（`WakeExpiryCheck`）不变。

- **v2.7（2026-12-24，任务聚合：运行态巡检四合一 + 众包上报并入）**：注册全集 22 → 19——① `caddy-restart-watcher`（2s daemon）与 `surface-sweep`（60s daemon）并入 `runtime-config-refresh`：节拍取最快子步骤（2s），参数刷新 30s / 漂移检查 60s / 清扫 60s 按墙钟门控，慢子步骤独立超时、重启处理单飞+异步收尾（§2 常驻表）；② `crowd-telemetry-report`（10min 循环）并入 `cloud-agent`：循环顶部与资格复核节拍两个调用点，墙钟 10min 门控，资格门与原任务同源（§2 常驻表）。都是代码级合并——原工作体在宿主节拍里真实执行；五个旧任务失去独立启停开关与逐轮运行历史（用户裁定接受）。调度偏好折算见 §2 循环表后注。

- **v2.6（2026-12-24，到期检查四合一）**：注册全集 25 → 22——`cert-scan`（6h）/`cert-manual-poll`（10min）/`notification-apikey-expiry`（24h）/`license-expiry-check`（24h，强制安全）合并为 `expiry-check`（1h，RoleAny，强制安全任务；见 §2 循环表与循环表后注）。四个子步骤原工作体不变、按序各跑各的，单步失败留痕后继续；API 密钥预警的每日一次由任务体内存日门承担（手动触发越过日门并记日）；授权子步骤的强制安全属性随合并任务整体继承（IsMandatorySafetyTask 单源改指 expiry-check）；四个旧 ID 的调度偏好行按注册表外残留清理。
- **v2.5（2026-12-23，任务聚合三合一）**：注册全集 28 → 25——① 规则命中统计 `rule-stats-report` 并入 `cloud-agent`（每日汇总随心跳上报；子步骤带独立超时/单飞，失败只留任务日志）；② rollup 预热 `threat-rollup-warmer` 并入 `security-events-ingestion`（60s 子步骤异步收尾，慢轮不饿死摄取）；③ 节点统计上报 `notification-node-stats-report` 并入 `cluster-sync` 从节点循环。三者失去独立启停开关与逐轮运行历史（用户裁定接受）；旧调度偏好行按注册表外残留清理、不折算宿主 daemon 停止态；五项云端任务（cloud-agent/cloud-backup/rule-pack-update/license-expiry-check/crowd-telemetry-report）归入新「云服务」分类。
- **v2.4（2026-12-22，任务聚合）**：按用户裁定「任务聚合全部采纳」把四个规则 / 情报库更新任务（threat/crs/ip2region/crawlerbot-update）合并为一个排程任务 `security-library-update`（§2 定时表 4 行 → 1 行，注册全集 34 → 31）。合并不改任何库的行为：四个库的自动更新开关、状态、版本、手动更新与日志（各写 `tasks/<库>.log`）都保留；调度槽取开启中的库里最早的；一轮只执行开启且到期的库；到期库执行后槽没推进时本轮不以 success 收尾（见 §2 与 §4.2）。任务监控失去每库单独的「运行 / 取消」与独立运行历史（用户已裁定接受）。

- **v2.3（2026-10-30，标准回写与守卫落地）**：按代码实况回写——§0.5 违规表 9 项全部「已归口」并注明去向；§6.5 台账 9 项全部「已完成（实现位置）」，#3 目标口径按实际实现改写（独立 `threat-rollup-warmer` daemon，未并入 ingestion——60s 预热与 2s 摄取不同节拍/生命周期域）；§2 重写为 v2.3 当时的 27 任务（定时 5/常驻 10/循环 11/触发 1，历史计数不适用现行）；此后通知族/运行期族扩充，现行 29 任务（定时 7/常驻 13/循环 8/触发 1，一律以 §2 为准）并补齐 8 个运行期任务行；§6.4 行号更新（`internal/acme/issuer.go:491/645/883`；`internal/handlers/config_import_coordinator.go:594-598` 标包路径）并新增「daemon Run 体自管理阻塞循环（形态②）」「引擎附属对账循环」两判据行与 `//scope-exempt` 标注词表（登记 `startRoleReconciler`）；§0.6-1/2 守卫钉测落地（`taskengine_scope_guards_test.go`：注册表断言+静态扫描+词表外类别判红）；§0.2 daemon 形态「节拍不限（零 task_runs 噪音）」；§0.3 删除 `WakeTask` 字样统一为 `RearmLoop(id, hasWork)`；§0.6-4 唤醒守卫措辞改为「业务事件路径禁止 StartLoop；控制面与角色翻转恢复已开启态除外」；legacy `RecordRunStart/Finish` 符号删除（§6/§6.3 不再登记）；钩子未接线的 runtime daemon 契约改为空载体阻塞至停止（零 task_runs 噪音、不触发 premature-exit 重拉）。

- **v2.2（2026-10-30，用户裁定「标准即底线，不得有例外/待办/可接受」）**：删除 §6.4「豁免登记」与一切"后续迁移/可接受"口径，改为**范围外形态判据**（任务体内子协程/运行内有界轮询/一次性协程/引擎内部 tick/Teardown，均按定义排除，不构成豁免）；§0.5 重写为「违规（必须修）／范围外（定义排除）」二分，列出 9 项既有违规；§6.5 改为**归口台账（全部必做）**；§0.6 守卫取消"命中豁免"出口，`StartLoop` 仅限控制面；取消 `BecomeSlave` 强制 `StartLoop` 例外（保持用户停止态 + 显式提示）。

- **v2.1（2026-10-30，用户裁定）**：新增 §0「职责与边界」——归口矩阵、唯一许可的四种执行形态（`RunTicker`）、唤醒协议、子资源归属、违规反例、机器守卫；新增 §6.4 循环豁免登记与 §6.5 待归口清单（per-provider 队列泵 / metrics 采集 / rollup warmer）。起因：`caqueue.go:1163` 每提供商自建 goroutine 绕开引擎，导致不可枚举/不可停止/不可观测，并让证书签发派发节拍长期游离于引擎之外。

- v2.0.9（2026-10-24）：联动契约收敛——① 「活动态只属执行进程」补上导入通道：配置导入把四表 `update_status` 的活动态（版本表四活动词 + 源表 `running`）按类判据 `services.IsActiveUpdateStatus` 归一为 failed + 归属文案，`running` 补入共享词表（不再被误判为词表外值归 idle）；② 「槽域=运行域」落到写侧：威胁族首槽武装、时区重排与排程保存统一按注册表源名过滤，注册表外启用行的槽不再被清理后的武装反向补回；③ 角色不适用任务的 `next_run_at` 全部来源置空（定时族 `NextSlotFn`/cert 等待时刻同门），与 `role_applicable=false` 不再自相矛盾；④ 规则库读面（`/security/crs`、`/security/ip2region`、`/security/overview`）接入角色投影，从节点残留活动态与状态端点同结论。
- v2.0.8（2026-10-24）：停调语义与恢复入口口径收敛——① 只有自动轮消耗停调预算：手动轮失败/跳过只走退避节流、不推进 `schedFailStreak`（不再让几次手动重试提前用尽自动停调预算）；② 引擎停调来源机器可读（`schedule_stopped_reason=fail-streak`），任务视图把「引擎停调」与「用户停止」分开呈现，业务驱动任务给出「到业务页重新保存自动更新 / 重启进程」的可执行恢复入口；`[error]` 日志文案同步改为可执行指引；③ `RearmLoop(hasWork=true)` 只在「已停止→开启」过渡复位 Scheduled 槽水位/退避（已开启任务的普通唤醒不再把已消费的过期槽重新投递，与 `StartLoop` 同口径）；④ 源表族启动归一的告警写入注册任务 ID `threat`（此前写入不存在的 `threat-update`，产生游离日志文件且任务日志弹框不可见）；⑤ 任务/审计日志尺寸的兜底值单源 `db.DefaultTaskLogSizeMB`/`db.DefaultAuditLogSizeMB`（删除各自字面量）；⑥ 已停引擎的 `Cancel` 与 toggle/control 同口径回 503，`Register` 的停止门移到描述符校验之后（先报真正缺失的字段）；⑦ §5 装配期屏障口径收窄为「只覆盖部署面」。
- v2.0.7（2026-10-24）：调度自动停摆与观测口径收敛——① Periodic 的 `IntervalFn`
  返回非正周期时停调并落 failed 运行行 + `[error]` 日志（此前只有日志行，与用户
  主动停止同形；失败行让状态列与「近 24 小时」失败计数可见）；② 定时槽连续
  `scheduledFailStreakStopLimit`（4）轮未推进且本轮失败/跳过 → 停调（只对自动轮，
  手动轮有界不触发），退避兜底不再是无限重投；③ `RearmLoop(hasWork=true)` 越过
  停止态时复位 Scheduled 槽水位/退避（否则旧水位永久压住当前槽）；④ 装配期服务
  屏障：常驻族先于 `startup:config-load` 启动，配置载入完成前用
  `BeginConfigImportHold`/`EndConfigImportHold` 挡住部署面启动；⑤ 调度闭包 panic
  告警按任务分桶（跨任务不再互相遮蔽，被抑制次数随下次放行披露）；⑥ 运行历史与
  列表共用残留 `running` 行判定（归一 `interrupted` + 同源文案）；⑦ 从节点上
  角色不适用任务不再推算「下次执行」；⑧ 引擎已停止时调度写端点回 503 且
  `Register` 返回 `ErrEngineStopped`（不再回 200 假成功）；⑨ §6.3 登记仅测试
  消费的 API 面。
- v2.0.6（2026-10-24）：补充 §1.1「成功轮的槽推进」（auto=空/过期、manual=仅过期，
  `slotSuccessGateSQL` 单源）与「槽域=运行域」（威胁族槽按内置注册表源名收窄，注册表外
  启用行的槽在启动期清空）；§1.2 登记 `Daemon ∧ Cancelable` 注册期拒绝（及
  `EnabledFn`/`RestartOnRoleFlip` 的 Kind 约束）。§5 记录口径补：零到期源的成功轮在两族
  审计同记动作「更新」、detail 声明「无到期源，本轮无更新」，「跳过」专留降级中止。
- v2.0.5（2026-10-24）：任务状态归属本进程生命周期——状态镜像只在 manager 本进程在途时采纳、启动装配归一残留活动态（failed「进程重启回收」）、`task_runs` 终态写有界重试且残留 running 行按中断呈现；任务视图新增 `role_applicable`（从节点上 master-only 族标注「仅主节点」并解释调度开关不可用、下次执行显示「—」）；业务驱动调度对齐读失败保持上一次生效态并由 60s 角色对账重试（tick 侧 `EnabledFn` 仍二态 fail-closed）。
- v2.0.4（2026-10-23）：补充 §1.1 Scheduled 槽语义——槽缓存降频求值（前导窗 30s/地板 1min）、同一槽只执行一次（成功/自动轮到期的用户取消消费；失败退避不消费）、取消只消费「自动轮已到期槽」、`ResetScheduleProgress` 显式复位、导入排空/demote 不消费。同步 §5 记录口径（用户取消自动轮=放弃本槽）。
- v2.0.3（2026-10-14，用户裁定「启用后按配置调度」）：autoban 调度模型收编——Descriptor 去除 EnabledFn（任务监控只认 `loop_on`，启停语义全在调度开关+事件页业务开关）；PUT /security/autoban 保存联动启停（enabled=true→StartLoop、false→StopLoop；历史补：禁用保存先收敛已到期条目与暂存重载再停调度——禁用后无循环 flush/到期清理点）；启动按库内业务开关实态对齐调度；手动开调度/手动触发但未启用由 Run 体首行业务门拦停（TaskLogf「手动调度，执行失败：未启用」+task_runs failed 行+StopLoop 重禁调度）；POST /security/autoban/run「立即执行」端点与前端按钮删除。

- v2.0.2（2026-10-14，用户裁定）：新增 autoban 循环任务（60s/主节点/EnabledFn=autoban_enabled 业务开关联动）——WAF 事件固定窗口计数（摄取提交点喂入）→ 阈值判定 →「自动封禁名单」merge（清到期/保留手动/已在名单过滤/超限挤最早到期）→ 重载 60s 节流暂存合并；观察模式（dry_run 默认开）仅记建议；每轮 TaskLogf 摘要行入 tasks/autoban.log。

- v2.0.1（2026-10-14，用户裁定）：EnabledFn 调度门补全——tick 的 Scheduled/Periodic 分支业务关即整支跳过（不落行不推进节拍，恢复后下一 tick 到期即跑；手动触发不受门拦）；术语统一「已暂停」→「已停止」（任务监控开关列/详情/tooltip、API 消息与本文档）。
- v2.0（2026-10-01）：四类型标准重构。Kind 枚举 4 值替代 Continuous/Queue/Info；删除 SilentProbes/RecordFailuresOnly/SignalledWork/Singleton/AsKind/Cadence；NextSlotFn 返回 time.Time；Daemon 生命周期（StartLoop 调 Run 一次+阻塞）；cert-waiting-ca 默认调度关闭+唤醒/自停；自动备份遗留 1min 调度器删除（追补语义移入 nextAutoBackupSlot 的 last_run 感知）；ingestion 改自管理循环。
