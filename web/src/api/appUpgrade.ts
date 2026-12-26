import { request, ApiRequestError } from '@/utils/api'
import type { APIResponse } from '@/types'
import { APP_UPGRADE_ERROR_FALLBACK, appUpgradeErrorKeyOf } from '@/utils/appUpgradeErrorKey'

export interface AppUpgradeStatusEvent {
  stage: string
  state: string
  error_key?: string
  created_at: string
}

export interface AppUpgradeStatus {
  id: string
  state: string
  stage: string
  current_version?: string
  target_version?: string
  error_key?: string
  helper_required: boolean
  updated_at: string
  events: AppUpgradeStatusEvent[]
}

/** 运行形态（后端语言无关标识，一经发布不得改）：compose=有守护容器接手，可自动升级。 */
export type AppUpgradeRuntimeShape = 'compose' | 'non-compose' | 'unknown'

/** 最近一次「检查升级」的持久结论：result 是后端语言无关标识（一经发布不得改）；
 * 版本号是检查当时发现的，面板再对照当前运行版本判定是否仍然算「发现新版本」。 */
export interface AppUpgradeLastCheck {
  checked_at: string
  result: 'latest' | 'available'
  stable_version: string
  beta_version: string
  current_version: string
}

/** 升级状态：只有持久阶段与运行形态。不携带任何版本结论——有无可升级版本只来自用户触发的检查升级。 */
export interface AppUpgradeOverview {
  status: AppUpgradeStatus
  task_id: string
  downtime_notice_key: string
  runtime_shape: AppUpgradeRuntimeShape
  auto_upgrade_allowed: boolean
  /** 节点尚未检查过或记录损坏时为 null。 */
  last_check: AppUpgradeLastCheck | null
}

export interface AppUpgradeCheck {
  key: string
  status: string
}

export interface AppUpgradePreflight {
  ready: boolean
  preflight_token: string
  runtime_shape: AppUpgradeRuntimeShape
  checks: AppUpgradeCheck[]
  target_version: string
  image_ref: string
  image_digest: string
  downtime_notice_key: string
}

/** 一次检查里比当前版本新的一个可选版本，以及它的在线升级结论。清单由节点取自官网签名目录并验签。 */
export interface AppUpgradeReleaseOption {
  channel: 'stable' | 'beta'
  version: string
  theme?: string
  notes: string[]
  published_at?: string
  preflight: AppUpgradePreflight
}

/** 检查升级的结论：可选版本正式版在前、测试版在后，各至多一条。 */
export interface AppUpgradeCheckResult {
  current_version: string
  options: AppUpgradeReleaseOption[]
}

export interface AppUpgradeStartResult {
  id: string
  status: AppUpgradeStatus
  helper_required: boolean
  helper_key: string
  task_id: string
}

/** 主节点替某个从节点检查升级的结论：只按该节点上报的版本与运行形态筛选；active = 该节点已有升级在途。 */
export interface ClusterNodeUpgradeCheckResult extends AppUpgradeCheckResult {
  active: boolean
}

/** 主节点替从节点启动升级的结果：从节点已把升级计划排队（进度经它的例行上报带回）。 */
export interface ClusterNodeUpgradeStartResult {
  queued: boolean
  target_version: string
  id: string
  status: AppUpgradeStatus
}

export const emptyAppUpgradeStatus = (): AppUpgradeStatus => ({
  id: '', state: 'idle', stage: 'idle', helper_required: false, updated_at: '', events: [],
})

export async function getAppUpgrade(): Promise<AppUpgradeOverview> {
  const response = await request.get<APIResponse<AppUpgradeOverview>>('/system/app-upgrade', { silent: true })
  return requiredAppUpgradeData(response)
}

/** 检查升级：节点自己取官网签名版本目录并列出可升级版本；请求不携带任何镜像、摘要或命令。 */
export async function checkAppUpgrade(): Promise<AppUpgradeCheckResult> {
  const response = await request.post<APIResponse<AppUpgradeCheckResult>>('/system/app-upgrade/check', undefined, { silent: true })
  return requiredAppUpgradeData(response)
}

export async function startAppUpgrade(preflightToken: string): Promise<AppUpgradeStartResult> {
  const response = await request.post<APIResponse<AppUpgradeStartResult>>('/system/app-upgrade', { preflight_token: preflightToken }, { silent: true })
  return requiredAppUpgradeData(response)
}

/** 主节点替从节点检查升级：主节点读官网签名版本目录，按该节点上报的版本与运行形态给出可选项；不签发令牌。 */
export async function checkClusterNodeUpgrade(nodeId: number): Promise<ClusterNodeUpgradeCheckResult> {
  const response = await request.post<APIResponse<ClusterNodeUpgradeCheckResult>>(`/cluster/nodes/${nodeId}/app-upgrade/check`, undefined, { silent: true })
  return requiredAppUpgradeData(response)
}

/** 主节点替从节点启动升级：只报通道与版本，签名清单由主节点取自官网目录并随一次性工单交给从节点。 */
export async function startClusterNodeUpgrade(nodeId: number, channel: AppUpgradeReleaseOption['channel'], version: string): Promise<ClusterNodeUpgradeStartResult> {
  const response = await request.post<APIResponse<ClusterNodeUpgradeStartResult>>(`/cluster/nodes/${nodeId}/app-upgrade`, { channel, version }, { silent: true })
  return requiredAppUpgradeData(response)
}

function requiredAppUpgradeData<T>(response: APIResponse<T>): T {
  if (response.data === undefined) throw new ApiRequestError(APP_UPGRADE_ERROR_FALLBACK, 500, response)
  return response.data
}

/** 检查/启动失败的升级域稳定键（解析规则见 utils/appUpgradeErrorKey）。 */
export function appUpgradeErrorKey(error: unknown): string {
  return error instanceof ApiRequestError ? appUpgradeErrorKeyOf(error.data) : APP_UPGRADE_ERROR_FALLBACK
}
