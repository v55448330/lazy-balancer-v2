import type { CloudBackupSettingsResponse } from '@/types/license'

// The API keeps run state nested under `state`; the dialog uses a flat, render-ready projection.
export function normalizeCloudBackupStatus(data: CloudBackupSettingsResponse): CloudBackupSettingsResponse {
  return {
    ...data,
    last_run_at: data.state?.last_run_at,
    last_result: data.state?.last_result,
    last_error_key: data.state?.last_error_key,
  }
}

/** 触发后一次运行的落定结果：按「上次备份时间」是否越过触发前的值判定这次运行有没有留痕。 */
export function cloudBackupRunOutcome(
  status: Pick<CloudBackupSettingsResponse, 'last_run_at' | 'last_result'> | null | undefined,
  lastRunBefore: string | undefined,
): 'success' | 'failed' | 'not-run' {
  const lastRun = status?.last_run_at
  if (!lastRun || lastRun === lastRunBefore) return 'not-run'
  return status?.last_result === 'success' ? 'success' : 'failed'
}
