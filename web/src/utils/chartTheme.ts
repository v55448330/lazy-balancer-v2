// 共享 ECharts 语义色（v2.3.4 任务监控引入；B5 批收编进 designTokens c1–c6）。
//
// 色值只有一处：src/designTokens.ts 的 chart 色序（c1 主 / c2 成功 / c3 强调 /
// c4 警示 / c5 危险 / c6 青）。本模块只做「语义名 → 色序位」的别名，禁止再写 hex。
// 中性类目（无状态含义）走 tokens.info。
import { chart, tokens } from '../designTokens.ts'

/** 状态 → 色（任务监控/安全总览共用语义色）——键=TaskStatus 实际产出值
 * （running/idle/failed 三态）。已删除的零产出死键：cancelled/stopped/queued/
 * disabled（stopped/disabled/queued 已退役；cancelled 仅存在于 task_runs 的
 * result 字段，不是状态列）与 passive/no_runs（曾为零产出死条目）。*/
export const statusColor: Record<string, string> = {
  running: chart[0],
  idle: tokens.info,
  failed: chart[4],
}

/** HTTP 状态码序列色（Dashboard 流量图；色序位 c1–c6）。 */
export const httpStatusColors = {
  requests: chart[0],
  s2xx: chart[1],
  s3xx: chart[2],
  s4xx: chart[3],
  s5xx: chart[4],
  blocked: chart[5],
} as const

/** 安全事件动作色（SecurityOverview / 通知中心）：拦截=危险（c5）、检出=警示（c4）。 */
export const securityActionColors = {
  blocked: chart[4],
  detected: chart[3],
} as const
