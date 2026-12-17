import { request, ApiRequestError } from '@/utils/api'
import type { APIResponse } from '@/types'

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

export interface AppUpgradeOverview {
  release: AppUpgradeRelease
  status: AppUpgradeStatus
  task_id: string
  downtime_notice_key: string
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
  if (response.data === undefined) throw new ApiRequestError('upgrade.unavailable', 500, response)
  return response.data
}

export function appUpgradeErrorKey(error: unknown): string {
  if (!(error instanceof ApiRequestError) || typeof error.data !== 'object' || error.data === null) return 'upgrade.unavailable'
  if (!('error_key' in error.data)) return 'upgrade.unavailable'
  const value = error.data.error_key
  return typeof value === 'string' && value ? value : 'upgrade.unavailable'
}
