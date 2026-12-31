package services

import (
	"context"
	"fmt"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// TaskLogf 业务摘要行（INFO 级，统一 tee 到 tasks/{id}.log）。
func TaskLogf(taskID, stage, format string, args ...any) {
	TaskLogfContext(context.Background(), taskID, stage, format, args...)
}

// TaskLogfContext 是 TaskLogf 的任务上下文形态，日志阈值读取随任务取消。
func TaskLogfContext(ctx context.Context, taskID, stage, format string, args ...any) {
	writeTaskLog(ctx, taskID, "INFO", stage, fmt.Sprintf(format, args...))
}

// TaskLogfWarn 业务告警行（WARN 级；状态变化/失败类信号使用）。
func TaskLogfWarn(taskID, stage, format string, args ...any) {
	TaskLogfWarnContext(context.Background(), taskID, stage, format, args...)
}

func TaskLogfWarnContext(ctx context.Context, taskID, stage, format string, args ...any) {
	taskengine.TeeTaskLogTimeContext(ctx, taskID, "WARN", stage, fmt.Sprintf(format, args...))
}

// taskLogHosts 被并入任务的日志归属：键=并入前的任务 ID（子步骤代码仍以它为日志
// 目标），值=承载该子步骤的宿主任务。任务聚合后宿主任务的日志只剩启停行、业务行
// 全落在已退役任务的文件里（任务监控只读注册任务自己的文件，用户看不到）。四库的
// 更新流水另被规则集页「更新详情」按库读取（任务日志文件即更新日志），所以不能
// 改走，只能同时写进宿主日志；其余被并入的子步骤一律直接改写宿主任务 ID，不进
// 本表（新登记须说明为什么原文件必须保留）。
var taskLogHosts = map[string]string{
	"crs":         SecurityLibraryUpdateTaskID,
	"ip2region":   SecurityLibraryUpdateTaskID,
	"threat":      SecurityLibraryUpdateTaskID,
	CrawlerTaskID: SecurityLibraryUpdateTaskID,
}

// writeTaskLog 落一行任务日志的单一出口：目标登记在 taskLogHosts 时，同一行同时
// 写进宿主任务日志（stage 前缀子步骤 ID，如 crs.checking），库自己的文件照旧保留。
func writeTaskLog(ctx context.Context, taskID, level, stage, message string) {
	taskengine.TeeTaskLogTimeContext(ctx, taskID, level, stage, message)
	if host := taskLogHosts[taskID]; host != "" {
		taskengine.TeeTaskLogTimeContext(ctx, host, level, taskID+"."+stage, message)
	}
}

// heartbeatWindowText 常驻任务心跳行的窗口说明（整点小时写「1 小时」，否则写「30
// 分钟」）。各宿主任务的心跳文案共用，间隔改动时文案随之同步。
func heartbeatWindowText(d time.Duration) string {
	if d%time.Hour == 0 {
		return fmt.Sprintf("%d 小时", int64(d/time.Hour))
	}
	return fmt.Sprintf("%d 分钟", int64(d/time.Minute))
}

// TaskLogfState 状态转换口径任务日志行：lvl 来自 logStateTransition
// （warn=进入失败 / info=恢复），映射 WARN/INFO 落 tasks/{id}.log。
// 运行期族 daemon 的业务行统一经此落任务日志（标准 §0），不再仅 runtime。
func TaskLogfState(taskID, stage, lvl, format string, args ...any) {
	if lvl == "warn" {
		TaskLogfWarn(taskID, stage, format, args...)
		return
	}
	TaskLogf(taskID, stage, format, args...)
}

// taskIDCtxKey 任务 ID ctx 注入键：daemon Run 起点 WithTaskID 标记，共享业务
// 函数据此区分「任务执行链」（落任务日志）与「非任务调用方」（仅 runtime，
// 标准 §3.7 任务日志只由该任务执行链写入）。
type taskIDCtxKey struct{}

// WithTaskID 在 daemon Run 起点把任务 ID 注入 ctx。
func WithTaskID(ctx context.Context, taskID string) context.Context {
	return context.WithValue(ctx, taskIDCtxKey{}, taskID)
}

func ctxTaskID(ctx context.Context) string {
	v, _ := ctx.Value(taskIDCtxKey{}).(string)
	return v
}

// TaskLogfStateCtx 仅当 ctx 属该任务执行链时落任务日志，否则回退 runtime
// （共享路径被非任务调用方复用时不得越权写任务日志）。
func TaskLogfStateCtx(ctx context.Context, taskID, stage, lvl, format string, args ...any) {
	if ctxTaskID(ctx) == taskID {
		TaskLogfState(taskID, stage, lvl, format, args...)
		return
	}
	Logf(lvl, format, args...)
}

// writeUpdateLog 更新流水日志单实现（时间戳/级别/阶段口径唯一来源——
// TeeTaskLogTime 与引擎生命周期行同用 engineLogTimeStr 斜杠形态）。
// 三族导出名保持（调用方零改动），禁止再复制「自算时间戳+TeeTaskLog」形态。
// 四库 ID 都登记在 taskLogHosts：每行同时进宿主任务 security-library-update 的日志。
func writeUpdateLog(taskID, level, stage, message string) {
	writeTaskLog(context.Background(), taskID, level, stage, message)
}

// WriteCRSUpdateLog CRS 更新流水（单一日志入口，统一 tee 到 tasks/crs.log）。
func WriteCRSUpdateLog(level, stage, message string) {
	writeUpdateLog("crs", level, stage, message)
}

// WriteIP2RegionUpdateLog IP2Region 更新流水（统一到 tasks/ip2region.log）。
func WriteIP2RegionUpdateLog(level, stage, message string) {
	writeUpdateLog("ip2region", level, stage, message)
}

// AppendThreatUpdateLog 威胁库更新流水（统一到 tasks/threat.log）。
func AppendThreatUpdateLog(level, stage, message string) {
	writeUpdateLog("threat", level, stage, message)
}

// WriteCrawlerUpdateLog 爬虫地址库更新流水（统一到 tasks/crawlerbot-update.log）。
// 错误行同样必须走本入口——直接 TeeTaskLogTime 会绕过时间戳/级别口径单源。
func WriteCrawlerUpdateLog(level, stage, message string) {
	writeUpdateLog(CrawlerTaskID, level, stage, message)
}

// 任务日志大小配置缓存（缓存机制单源 dbValueCache——此前与审计
// 侧各有一套实现，任务侧还把读库失败的回退值写进缓存）。TTL 5 分钟：设置保存
// 经 InvalidateTaskLogSizeCache 立刻生效，TTL 只覆盖带外改库。
var taskLogSizeCache = dbValueCache{ttl: 5 * time.Minute}

// InvalidateTaskLogSizeCache 使任务日志大小配置缓存失效。
// 设置保存成功后必须调用——否则改库后仍有最长 5 分钟（TTL）按旧阈值滚动。
func InvalidateTaskLogSizeCache() {
	taskLogSizeCache.invalidate()
}

// beforeTaskLogSizeQuery 保留任务日志阈值查询前注入缝，供关停交错回归测试使用。
var beforeTaskLogSizeQuery = func() {}

func getTaskLogSizeBytes(ctx context.Context) int64 {
	// 未初始化库回退治理默认值（db.DefaultTaskLogSizeMB）；后台日志写入可能
	// 存活到换库/关停之后，统一读原子句柄避免与初始化写指针数据竞争。
	defaultBytes := int64(db.DefaultTaskLogSizeMB) * 1024 * 1024
	beforeTaskLogSizeQuery()
	database := db.GetDB()
	if database == nil {
		return defaultBytes
	}
	return taskLogSizeCache.getCtx(ctx, func(queryCtx context.Context) (int64, error) {
		var sizeMB int
		if err := database.QueryRowContext(queryCtx, "SELECT COALESCE(task_log_size_mb, ?) FROM global_config WHERE id = 1", db.DefaultTaskLogSizeMB).Scan(&sizeMB); err != nil {
			// 任务取消/关停不是配置故障：静默回退默认值，不得污染状态转换日志。
			if queryCtx.Err() != nil {
				return 0, queryCtx.Err()
			}
			// SetTaskLogSizeBytesFn 在每次任务日志写入前求值，主库持续故障时
			// 裸 warn 会按写入行数洪泛并与全项目去重口径漂移。
			if lvl := logStateTransition("task-log-size-refresh", true); lvl != "" {
				Logf(lvl, "读取任务日志大小配置失败,按默认值 %dMB 降级: %v", db.DefaultTaskLogSizeMB, err)
			}
			// 失败不缓存：回退值只对本轮生效，下一轮重试。
			return 0, err
		}
		if sizeMB <= 0 {
			// 库值 <=0（带外改库/半迁移形态）与读失败同口径 fail-visible：
			// 回退默认当轮生效，但必须含库值留痕——静默回落让「面板配置形同
			// 虚设」零信号（与审计侧 getAuditLogSizeBytesContext 同源）。
			if lvl := logStateTransition("task-log-size-refresh", true); lvl != "" {
				Logf(lvl, "任务日志大小配置库值 %d 不可用（≤0），回退默认 %dMB（本轮生效）", sizeMB, db.DefaultTaskLogSizeMB)
			}
			sizeMB = db.DefaultTaskLogSizeMB
		} else if lvl := logStateTransition("task-log-size-refresh", false); lvl != "" {
			Logf(lvl, "读取任务日志大小配置已恢复")
		}
		return int64(sizeMB) * 1024 * 1024, nil
	}, defaultBytes)
}
