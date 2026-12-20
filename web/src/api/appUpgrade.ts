import { request, ApiRequestError } from '@/utils/api'
import type { APIResponse } from '@/types'
import { APP_UPGRADE_ERROR_FALLBACK, appUpgradeErrorKeyOf } from '@/utils/appUpgradeErrorKey'

export interface AppUpgradeRelease {
  channel: string
  current_version: string
  latest_version?: string
  latest_tag?: string
  image_ref?: string
  image_digest?: string
  published_at?: string
  update_available: boolean
  signature_verified: boolean
  checked_at?: string
  check_error_key?: string
}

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

export interface AppUpgradeOverview {
  release: AppUpgradeRelease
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
  checks: AppUpgradeCheck[]
  target_version: string
  image_ref: string
  image_digest: string
  downtime_notice_key: string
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

export async function preflightAppUpgrade(): Promise<AppUpgradePreflight> {
  const response = await request.post<APIResponse<AppUpgradePreflight>>('/system/app-upgrade/preflight', undefined, { silent: true })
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

/** 预检/启动失败的升级域稳定键（解析规则见 utils/appUpgradeErrorKey）。 */
export function appUpgradeErrorKey(error: unknown): string {
  return error instanceof ApiRequestError ? appUpgradeErrorKeyOf(error.data) : APP_UPGRADE_ERROR_FALLBACK
}
