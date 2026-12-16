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
