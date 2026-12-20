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

/** 升级状态：只有持久阶段与运行形态。不携带任何版本结论——有无可升级版本只来自用户触发的检查升级。 */
export interface AppUpgradeOverview {
  status: AppUpgradeStatus
  task_id: string
  downtime_notice_key: string
  runtime_shape: AppUpgradeRuntimeShape
  auto_upgrade_allowed: boolean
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

function requiredAppUpgradeData<T>(response: APIResponse<T>): T {
  if (response.data === undefined) throw new ApiRequestError(APP_UPGRADE_ERROR_FALLBACK, 500, response)
  return response.data
}

/** 检查/启动失败的升级域稳定键（解析规则见 utils/appUpgradeErrorKey）。 */
export function appUpgradeErrorKey(error: unknown): string {
  return error instanceof ApiRequestError ? appUpgradeErrorKeyOf(error.data) : APP_UPGRADE_ERROR_FALLBACK
}
