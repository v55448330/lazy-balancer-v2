import { test } from 'node:test'
import assert from 'node:assert/strict'

import { normalizeCloudBackupStatus } from '../src/utils/cloudBackupStatus.ts'

test('云备份弹框读取后端嵌套运行态和统一下次排程', () => {
  const normalized = normalizeCloudBackupStatus({
    enabled: true,
    frequency: 'daily',
    time: '03:00',
    day: 1,
    keep: 7,
    sections: ['rules'],
    state: { last_run_at: '2026-12-16 18:16:12', last_result: 'success', last_error_key: '' },
    next_run_at: '2026-12-17 00:16:12',
    backups: [],
  })
  assert.equal(normalized.last_run_at, '2026-12-16 18:16:12')
  assert.equal(normalized.last_result, 'success')
  assert.equal(normalized.next_run_at, '2026-12-17 00:16:12')
})
