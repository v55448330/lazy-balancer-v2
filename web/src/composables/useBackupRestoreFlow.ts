import { h, ref } from 'vue'
import { ElMessageBox } from 'element-plus'
import { useI18n } from 'vue-i18n'

import { confirmLeavingSettingsPage } from '@/composables/useSettingsLeaveGuard'
import { useAuthStore } from '@/stores/auth'
import type { MessageNode } from '@/utils/apiMessage'
import { BACKUP_SECTIONS, backupSectionsInSummary, importConfirmMessage } from '@/utils/backupSections'
import { isConnectionInterruption } from '@/utils/connectionInterruption'
import { toast } from '@/utils/feedback'
import { importFailureLines, importFailureReport } from '@/utils/importFailure'
import { createImportPreviewSession, invalidateImportPreviews, type ImportPreviewSession } from '@/utils/importPreview'
import { suspendSessionExpiredHandling } from '@/utils/api'

export type RestoreFlowKind = 'import' | 'restore' | 'cloud'
export type RestoreSourceType = 'file' | 'server' | 'cloud'

interface RuleConflictOpponent {
  name?: string
  caddy_id?: string
  reason: string
}

export interface DisabledRuleConflict {
  name?: string
  caddy_id?: string
  reason: string
  conflicts_with: RuleConflictOpponent[]
}

export interface RestorePreview {
  valid: boolean
  type?: string
  has_waf_files?: boolean
  error?: string
  error_node?: MessageNode
  summary?: Record<string, number>
  warnings?: string[]
  disabled_conflicts?: DisabledRuleConflict[]
}

interface RestoreResultPayload {
  restored?: { key: string; count: number }[]
  notices?: MessageNode[]
  rule_warnings?: MessageNode[]
  reauth_required?: boolean
  disabled_conflicts?: DisabledRuleConflict[]
}

export interface RestoreResponse {
  data?: RestoreResultPayload
}

export interface RestoreResultState {
  visible: boolean
  kind: 'restore' | 'import'
  data: RestoreResultPayload
}

export interface RestoreAdapter {
  kind: RestoreFlowKind
  sourceType: RestoreSourceType
  sourceName: string
  fingerprint: string
  /** 服务器与云端备份按首轮 summary 收窄可选分类；本地文件保持原有 V1/V2 口径。 */
  restrictSectionsToSummary: boolean
  validate: (sections: readonly string[], signal: AbortSignal) => Promise<RestorePreview>
  restore: (sections: readonly string[]) => Promise<RestoreResponse>
}

interface RestoreFlowOptions {
  disabled: () => boolean
  onSuccess: () => void
}

const ALL_SECTIONS = BACKUP_SECTIONS.map((section) => section.key)

/** 本地文件、服务器备份与云备份共用的还原状态机。
 *
 * 数据源只提供 validate/restore 两个适配器；预览缓存、分类重校验、冲突确认、
 * 失败事实披露和结构化结果在这里只有一份实现。云端额外做的只是解密前准备。
 */
export const useBackupRestoreFlow = (options: RestoreFlowOptions) => {
  const { t } = useI18n()
  const authStore = useAuthStore()

  const kind = ref<RestoreFlowKind>('import')
  const sourceType = ref<RestoreSourceType>('file')
  const sourceName = ref('')
  const preview = ref<RestorePreview | null>(null)
  const sections = ref<string[]>([])
  const sourceSections = ref<readonly string[]>(ALL_SECTIONS)
  const acquired = ref(false)
  const validating = ref(false)
  const submitting = ref(false)
  const result = ref<RestoreResultState>({ visible: false, kind: 'restore', data: {} })

  let adapter: RestoreAdapter | null = null
  let previewSession: ImportPreviewSession<RestorePreview> | null = null
  let validationSeq = 0

  const selectableSections = ref<readonly string[]>(ALL_SECTIONS)
  const previewSelected = () => sections.value.length > 0

  const refreshSelectableSections = (): void => {
    selectableSections.value = ALL_SECTIONS.filter((key) =>
      !(preview.value?.type === 'v1' && key !== 'rules')
      && (!adapter?.restrictSectionsToSummary || sourceSections.value.includes(key)))
  }

  const clearPreviewState = (): void => {
    validationSeq++
    previewSession?.dispose()
    previewSession = null
    preview.value = null
    sections.value = []
    sourceSections.value = ALL_SECTIONS
    selectableSections.value = ALL_SECTIONS
    acquired.value = false
    validating.value = false
  }

  const begin = (next: RestoreAdapter, autoPreview = true): void => {
    clearPreviewState()
    invalidateImportPreviews()
    adapter = next
    kind.value = next.kind
    sourceType.value = next.sourceType
    sourceName.value = next.sourceName
    result.value = { visible: false, kind: 'restore', data: {} }
    if (autoPreview) void startValidation()
  }

  const reset = (): void => {
    clearPreviewState()
    adapter = null
    sourceName.value = ''
    submitting.value = false
  }

  const showError = (message: string): void => {
    validationSeq++
    validating.value = false
    acquired.value = false
    preview.value = { valid: false, error: message, disabled_conflicts: [] }
  }

  const normalizeRestorePreview = (value: RestorePreview): RestorePreview => ({
    ...value,
    disabled_conflicts: Array.isArray(value.disabled_conflicts) ? value.disabled_conflicts : [],
  })

  const startValidation = async (): Promise<void> => {
    const current = adapter
    if (!current || options.disabled()) return
    const seq = ++validationSeq
    validating.value = true
    preview.value = null
    sections.value = []
    acquired.value = false
    sourceSections.value = ALL_SECTIONS
    refreshSelectableSections()
    previewSession?.dispose()
    previewSession = createImportPreviewSession<RestorePreview>({
      fingerprint: current.fingerprint,
      send: (selected, signal) => current.validate(selected, signal),
    })
    try {
      const data = normalizeRestorePreview((await previewSession.validate(ALL_SECTIONS)).value ?? { valid: false })
      if (seq !== validationSeq || adapter !== current) return
      if (current.restrictSectionsToSummary) sourceSections.value = backupSectionsInSummary(data.summary)
      preview.value = data
      acquired.value = data.valid
      refreshSelectableSections()
      sections.value = [...selectableSections.value]
    } catch (error) {
      if (seq === validationSeq && adapter === current) {
        showError(error instanceof Error && error.message ? error.message : t('app.restore.validateRequestFail'))
      }
    } finally {
      if (seq === validationSeq) validating.value = false
    }
  }

  const revalidate = async (): Promise<void> => {
    const current = adapter
    const session = previewSession
    if (!current || !session) return
    if (options.disabled()) {
      clearPreviewState()
      return
    }
    if (sections.value.length === 0) {
      validationSeq++
      validating.value = false
      if (preview.value && preview.value.type !== 'v1') preview.value = { ...preview.value, valid: false }
      return
    }
    if (preview.value?.type === 'v1') return
    const seq = ++validationSeq
    validating.value = true
    if (preview.value) preview.value = { ...preview.value, valid: false }
    try {
      const data = normalizeRestorePreview((await session.validate(sections.value)).value ?? { valid: false })
      if (seq !== validationSeq || adapter !== current) return
      preview.value = data
    } catch (error) {
      if (seq === validationSeq && adapter === current) {
        // 已完成首次解密后，分类重校验失败不应重新索要恢复密钥。
        preview.value = {
          valid: false,
          error: error instanceof Error && error.message ? error.message : t('app.restore.validateRequestFail'),
          disabled_conflicts: [],
        }
      }
    } finally {
      if (seq === validationSeq) validating.value = false
    }
  }

  const toggleSection = (key: string): void => {
    if (!selectableSections.value.includes(key)) return
    const selected = new Set(sections.value)
    if (selected.has(key)) selected.delete(key)
    else selected.add(key)
    sections.value = ALL_SECTIONS.filter((section) => selected.has(section))
    if (sections.value.length === 0 && previewSession && preview.value) {
      // 0 分类只显示「未选择分类」；无预览会话的超大文件等获取错误继续保留。
      preview.value = { ...preview.value, error: undefined, error_node: undefined }
    }
    void revalidate()
  }

  const showTransferInterruption = async (message: string): Promise<void> => {
    try {
      await ElMessageBox.confirm(message, t('app.restore.interruptedTitle'), {
        type: 'warning',
        confirmButtonText: t('app.restore.gotoAuditLog'),
        cancelButtonText: t('app.restore.gotIt'),
      })
    } catch {
      return
    }
    if (await confirmLeavingSettingsPage('audit-log', authStore.currentPage)) authStore.setCurrentPage('audit-log')
  }

  const showFailure = async (error: unknown, fallback: string, title: string): Promise<void> => {
    const report = importFailureReport(error, fallback)
    if (report.warnings.length === 0 && report.conflictCount === 0) return
    const lines = importFailureLines(report)
    try {
      await ElMessageBox.alert(h('div', lines.map((line) => h('div', line))), title, {
        confirmButtonText: t('app.restore.gotIt'),
        type: 'error',
      })
    } catch {
      // 结果披露框被 ESC 关闭不改变后端已经完成的成功/失败事实。
    }
  }

  const confirm = async (): Promise<void> => {
    const current = adapter
    const currentPreview = preview.value
    if (!current || options.disabled() || !currentPreview?.valid || !acquired.value || validating.value || submitting.value) return
    if (!previewSelected()) {
      toast.warning(t('app.restore.needSection'))
      return
    }
    try {
      await ElMessageBox.confirm(
        importConfirmMessage(currentPreview.type, sections.value),
        t('app.restore.finalConfirm'),
        {
          type: 'warning',
          confirmButtonText: t(current.kind === 'import' ? 'app.restore.confirmImportBtn' : 'app.restore.confirmBtn'),
          cancelButtonText: t('app.restore.cancel'),
        },
      )
    } catch {
      return
    }

    // 确认框悬挂期间分类或数据源可能已变化；提交前始终等待最新选择重校验，
    // 再以序号与适配器双重核对，拒绝任何被后续操作取代的确认。
    if (adapter !== current) return
    const validation = revalidate()
    const seq = validationSeq
    await validation
    if (adapter !== current || seq !== validationSeq || validating.value || options.disabled()) return
    if (!preview.value?.valid || !acquired.value || !previewSelected()) return
    const selected = [...sections.value]

    submitting.value = true
    try {
      const response = await current.restore(selected)
      suspendSessionExpiredHandling()
      result.value = {
        visible: true,
        kind: current.kind === 'import' ? 'import' : 'restore',
        data: response.data ?? {},
      }
      options.onSuccess()
    } catch (error: unknown) {
      if (isConnectionInterruption(error)) {
        await showTransferInterruption(t(current.kind === 'import' ? 'app.restore.importInterrupted' : 'app.restore.restoreInterrupted'))
        return
      }
      const isImport = current.kind === 'import'
      await showFailure(
        error,
        t(isImport ? 'app.restore.importFailShort' : 'app.restore.restoreFailShort'),
        t(isImport ? 'app.restore.importFailTitle' : 'app.restore.restoreFailTitle'),
      )
    } finally {
      submitting.value = false
    }
  }

  const closeResult = (): void => {
    result.value.visible = false
  }

  return {
    kind,
    sourceType,
    sourceName,
    preview,
    sections,
    selectableSections,
    acquired,
    validating,
    submitting,
    result,
    previewSelected,
    begin,
    reset,
    showError,
    startValidation,
    toggleSection,
    confirm,
    closeResult,
  }
}
