import { test } from 'node:test'
import assert from 'node:assert/strict'

import { registerModuleHooks, waitForMicrotasks } from './_helpers.ts'
import { dataModule, STUB_API, STUB_ELEMENT } from './_stubs.ts'
import type { RestoreAdapter, RestorePreview } from '../src/composables/useBackupRestoreFlow.ts'

registerModuleHooks({
  'element-plus': STUB_ELEMENT,
  'vue-i18n': dataModule(`
    export function useI18n() { return { t: (key) => key } }
    export function createI18n() { return { global: { locale: 'zh-CN', t: (key) => key } } }
  `),
  '@/i18n': dataModule(`export const i18n = { global: { locale: 'zh-CN', t: (key) => key } }`),
  '@/stores/auth': dataModule(`export function useAuthStore() { return { currentPage: 'settings-basic', setCurrentPage() {} } }`),
  '@/composables/useSettingsLeaveGuard': dataModule(`export async function confirmLeavingSettingsPage() { return true }`),
  '@/utils/api': STUB_API,
  '@/utils/feedback': dataModule(`export const toast = { warning() {}, error() {}, success() {} }`),
})

// Dynamic import is required here: module hooks must be installed before the composable
// and its Element Plus/auth dependencies are evaluated (a module-loading test boundary).
const { useBackupRestoreFlow } = await import('../src/composables/useBackupRestoreFlow.ts')

function adapter(validate: RestoreAdapter['validate'], restore?: RestoreAdapter['restore']): RestoreAdapter {
  return {
    kind: 'cloud',
    sourceType: 'cloud',
    sourceName: 'isolated-backup',
    fingerprint: 'isolated-backup-v1',
    restrictSectionsToSummary: false,
    validate,
    restore: restore ?? (async () => ({ data: {} })),
  }
}

const validPreview: RestorePreview = { valid: true, type: 'v2', summary: { lb_rules: 1 }, has_waf_files: true }

test('禁用状态不发起预览或恢复请求', async () => {
  let validations = 0
  let restores = 0
  const flow = useBackupRestoreFlow({ disabled: () => true, onSuccess() {} })
  flow.begin(adapter(async () => { validations++; return validPreview }, async () => { restores++; return { data: {} } }))
  await flow.confirm()
  assert.equal(validations, 0)
  assert.equal(restores, 0)
  assert.equal(flow.validating.value, false)
  assert.equal(flow.preview.value, null)
})

test('首轮预览失败保持明确无效状态并释放在途标记', async () => {
  const flow = useBackupRestoreFlow({ disabled: () => false, onSuccess() {} })
  flow.begin(adapter(async () => { throw new Error('validation unavailable') }))
  await waitForMicrotasks(() => flow.preview.value !== null && !flow.validating.value, 'failed initial validation settles')
  assert.equal(flow.preview.value?.valid, false)
  assert.equal(flow.acquired.value, false)
  assert.equal(flow.preview.value?.error, 'validation unavailable')
})

test('分类重校验失败使旧有效预览失效，不能继续恢复', async () => {
  let calls = 0
  let restores = 0
  const flow = useBackupRestoreFlow({ disabled: () => false, onSuccess() {} })
  flow.begin(adapter(async () => {
    calls++
    if (calls > 1) throw new Error('selection validation failed')
    return validPreview
  }, async () => { restores++; return { data: {} } }))
  await waitForMicrotasks(() => flow.acquired.value, 'initial preview acquired')
  const key = flow.sections.value[0]!
  flow.toggleSection(key)
  await waitForMicrotasks(() => flow.preview.value?.valid === false && !flow.validating.value, 'failed section revalidation settles')
  await flow.confirm()
  assert.equal(restores, 0)
})

test('备份摘要限制分类，零分类与重置均撤销有效预览', async () => {
  let restores = 0
  const restricted = { ...adapter(async () => validPreview, async () => { restores++; return { data: {} } }), restrictSectionsToSummary: true }
  const flow = useBackupRestoreFlow({ disabled: () => false, onSuccess() {} })
  flow.begin(restricted)
  await waitForMicrotasks(() => flow.acquired.value, 'summary-restricted preview acquired')
  assert.deepEqual(flow.sections.value, ['rules'])
  flow.toggleSection('rules')
  assert.deepEqual(flow.sections.value, [])
  assert.equal(flow.preview.value?.valid, false)
  flow.toggleSection('users')
  assert.deepEqual(flow.sections.value, [], '摘要没有的分类不得被重新选中')
  flow.reset()
  assert.equal(flow.preview.value, null)
  assert.equal(flow.acquired.value, false)
  await flow.confirm()
  assert.equal(restores, 0)
})

test('流程预览后被禁用会清空旧预览和选择，不允许继续恢复', async () => {
  let disabled = false
  let restores = 0
  const flow = useBackupRestoreFlow({ disabled: () => disabled, onSuccess() {} })
  flow.begin(adapter(async () => validPreview, async () => { restores++; return { data: {} } }))
  await waitForMicrotasks(() => flow.acquired.value, 'preview acquired before disable')
  disabled = true
  flow.toggleSection(flow.sections.value[0]!)
  assert.equal(flow.preview.value, null)
  assert.equal(flow.acquired.value, false)
  assert.deepEqual(flow.sections.value, [])
  await flow.confirm()
  assert.equal(restores, 0)
})

test('旧版 v1 备份仅允许规则分类且不发起分类重校验', async () => {
  let validations = 0
  const flow = useBackupRestoreFlow({ disabled: () => false, onSuccess() {} })
  flow.begin(adapter(async () => { validations++; return { valid: true, type: 'v1' } }))
  await waitForMicrotasks(() => flow.acquired.value, 'legacy preview acquired')
  assert.deepEqual(flow.sections.value, ['rules'])
  flow.toggleSection('users')
  assert.deepEqual(flow.sections.value, ['rules'])
  flow.toggleSection('rules')
  assert.deepEqual(flow.sections.value, [])
  assert.equal(validations, 1, 'v1 无分类级预览协议，不得发起第二次校验')
})

test('没有有效预览时确认不会调用恢复适配器', async () => {
  let restores = 0
  const flow = useBackupRestoreFlow({ disabled: () => false, onSuccess() {} })
  flow.begin(adapter(async () => validPreview, async () => { restores++; return { data: {} } }), false)
  await flow.confirm()
  assert.equal(restores, 0)
  assert.equal(flow.submitting.value, false)
})
