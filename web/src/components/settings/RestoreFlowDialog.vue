<template>
  <el-dialog
    v-model="dialogVisible"
    width="min(640px, 94vw)"
    :close-on-click-modal="false"
    :close-on-press-escape="!submitting"
    :show-close="!submitting"
    class="backup-dialog restore-flow-dialog dlg-form"
    destroy-on-close
  >
    <template #header>
      <DialogHeader :icon="Upload" :title="title" :subtitle="subtitle" />
    </template>

    <div class="import-picker">
      <el-button v-if="canPickFile" size="default" :icon="Upload" :disabled="submitting" @click="$emit('pick-file')">
        {{ t('app.restore.chooseFile') }}
      </el-button>
      <template v-if="sourceName">
        <span class="import-filename">{{ sourceName }}</span>
        <StatusTag v-if="sourceType === 'server'" tone="info">{{ t('app.restore.serverBackup') }}</StatusTag>
        <StatusTag v-else-if="sourceType === 'cloud'" tone="info">{{ t('app.restore.cloudBackup') }}</StatusTag>
      </template>
      <FormNote v-else-if="canPickFile" :text="t('app.restore.formatsHint')" />
    </div>

    <!-- 云端唯一的附加步骤：取恢复密钥并解密预览。通过后才进入与本地相同的预览面。 -->
    <slot v-if="requiresDecryption && !acquired" name="acquisition" />

    <div v-if="validating" v-loading="true" class="import-validating">{{ t('app.restore.validating') }}</div>

    <template v-if="preview && !validating">
      <div v-if="!preview.valid && (preview.error_node || preview.error)" class="info-note-bar import-alert">
        <span class="info-note-desc">{{ validationErrorText(preview) }}</span>
      </div>
      <div class="import-result">
        <div class="import-sections">
          <div class="import-sections-label">{{ t('app.restore.sectionsLabel') }}</div>
          <div class="section-chips">
            <button
              v-for="sec in BACKUP_SECTIONS"
              :key="sec.key"
              type="button"
              class="section-chip"
              :aria-pressed="sections.includes(sec.key)"
              :class="{ 'is-active': sections.includes(sec.key), 'is-disabled': !selectableSections.includes(sec.key) }"
              @click="$emit('toggle-section', sec.key)"
            >{{ sec.label }}</button>
          </div>
          <FormNote
            v-if="restoreScopeNote"
            block
            :tone="(!preview.valid && sections.length > 0) || (preview.has_waf_files === false && sections.includes('security')) ? 'warning' : undefined"
            :text="restoreScopeNote"
          />
        </div>

        <template v-if="preview.valid && sections.length > 0">
          <StatusTag :tone="importVersionTone(preview.type)">
            {{ preview.type === 'v1' ? t('app.restore.v1Compat') : t('app.restore.v2Full') }}
          </StatusTag>
          <div class="import-summary restore-summary">
            <span
              v-for="(count, key) in preview.summary"
              :key="key"
              class="import-summary-chip"
              :class="{ 'is-zero': !count }"
            >{{ importSummaryLabel(String(key)) }}·{{ count }}</span>
          </div>
          <ul v-if="preview.warnings?.length" class="import-warnings">
            <li v-for="warning in preview.warnings" :key="warning">{{ warning }}</li>
          </ul>
          <ul v-if="preview.disabled_conflicts?.length" class="import-warnings import-conflicts">
            <li v-for="conflict in preview.disabled_conflicts" :key="conflict.caddy_id || conflict.name">
              {{ formatConflict(conflict) }}
            </li>
          </ul>
          <div v-if="preview.type !== 'v1'" class="info-note-bar import-alert">
            <span class="info-note-desc">{{ coverageText }}</span>
          </div>
        </template>
        <div v-else-if="sections.length === 0" class="info-note-bar import-alert">
          <span class="info-note-desc">{{ t('app.restore.noneSelected') }}</span>
        </div>
      </div>
    </template>

    <template #footer>
      <el-button size="default" :disabled="submitting" @click="dialogVisible = false">{{ t('app.restore.cancel') }}</el-button>
      <el-button
        v-if="requiresDecryption && !acquired"
        size="default"
        type="primary"
        :disabled="disabled || validating"
        :loading="validating"
        @click="$emit('preview')"
      >{{ t('app.restore.decryptPreviewBtn') }}</el-button>
      <el-button
        v-else
        size="default"
        type="primary"
        :disabled="!preview?.valid || sections.length === 0 || validating || disabled"
        :loading="submitting"
        @click="$emit('confirm')"
      >{{ kind === 'import' ? t('app.restore.confirmImportBtn') : t('app.restore.confirmBtn') }}</el-button>
    </template>
  </el-dialog>

  <RestoreResultDialog
    :kind="result.kind"
    :visible="result.visible"
    :restored="result.data.restored ?? []"
    :notices="result.data.notices ?? []"
    :rule-warnings="result.data.rule_warnings ?? []"
    :reauth="result.data.reauth_required === true"
    :conflicts-summary="resultConflictsSummary"
    :conflicts="resultConflictLines"
    @close="$emit('result-close')"
  />
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { Upload } from '@element-plus/icons-vue'

import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import RestoreResultDialog from '@/components/settings/RestoreResultDialog.vue'
import type { DisabledRuleConflict, RestoreFlowKind, RestorePreview, RestoreResultState, RestoreSourceType } from '@/composables/useBackupRestoreFlow'
import { renderMessageNode, type ApiMessageLocale, type MessageNode } from '@/utils/apiMessage'
import { BACKUP_SECTIONS } from '@/utils/backupSections'
import { importSummaryLabel } from '@/utils/importSummaryLabels'
import { importVersionTone } from '@/utils/statusTone'

const props = withDefaults(defineProps<{
  visible: boolean
  kind: RestoreFlowKind
  sourceType: RestoreSourceType
  sourceName: string
  canPickFile?: boolean
  requiresDecryption?: boolean
  acquired: boolean
  preview: RestorePreview | null
  sections: readonly string[]
  selectableSections: readonly string[]
  validating: boolean
  submitting: boolean
  disabled: boolean
  result: RestoreResultState
}>(), { canPickFile: false, requiresDecryption: false })

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'pick-file'): void
  (e: 'preview'): void
  (e: 'confirm'): void
  (e: 'toggle-section', key: string): void
  (e: 'result-close'): void
}>()

const { t, locale } = useI18n()
const dialogVisible = computed({
  get: () => props.visible,
  set: (value: boolean) => emit('update:visible', value),
})
const title = computed(() => t(props.kind === 'import' ? 'app.restore.importTitle' : props.kind === 'cloud' ? 'app.restore.cloudTitle' : 'app.restore.restoreTitle'))
const subtitle = computed(() => t(props.kind === 'import' ? 'app.restore.importSubtitle' : props.kind === 'cloud' ? 'app.restore.cloudSubtitle' : 'app.restore.restoreSubtitle'))

const conflictIdentifier = (conflict: { name?: string; caddy_id?: string }): string =>
  conflict.name || conflict.caddy_id || t('app.restore.unnamedRule')
const formatConflict = (conflict: DisabledRuleConflict, alreadyDisabled = false): string => {
  const opponents = conflict.conflicts_with.map((opponent) => {
    const name = conflictIdentifier(opponent)
    return locale.value === 'en' ? `${name} (${opponent.reason})` : `${name}（${opponent.reason}）`
  }).join(locale.value === 'en' ? '; ' : '；')
  return t('app.restore.conflictLine', {
    rule: conflictIdentifier(conflict),
    state: t(alreadyDisabled ? 'app.restore.alreadyDisabled' : 'app.restore.willDisable'),
    opponents,
  })
}

const validationErrorText = (validation: RestorePreview): string => {
  if (validation.error_node) {
    const apiLocale: ApiMessageLocale = locale.value === 'en' ? 'en' : 'zh-CN'
    const text = renderMessageNode(validation.error_node as MessageNode, apiLocale)
    if (text !== null) return text
    console.warn('[restore] error_node 渲染失败，回落中文母本', validation.error_node)
  }
  return validation.error || t('app.restore.validateRequestFail')
}

const restoreScopeNote = computed(() => [
  props.preview?.type === 'v1' ? t('app.restore.v1OnlyHint') : '',
  props.preview && !props.preview.valid && props.sections.length > 0 ? t('app.restore.revalidateHint') : '',
  props.preview?.valid && props.preview.has_waf_files === false && props.sections.includes('security') ? t('app.restore.noRuleLibNote') : '',
  props.preview?.valid && props.preview.type === 'v1' && props.sections.length > 0 ? t('app.restore.v1Scope') : '',
].filter(Boolean).join(' '))
const coverageText = computed(() => props.sections.length === BACKUP_SECTIONS.length
  ? t('app.restore.coverAll')
  : t('app.restore.coverSelected', {
    list: props.sections.map((key) => BACKUP_SECTIONS.find((section) => section.key === key)?.label || key).join(locale.value === 'en' ? ', ' : '、'),
  }))
const resultConflicts = computed(() => props.result.data.disabled_conflicts ?? [])
const resultConflictsSummary = computed(() => resultConflicts.value.length > 0
  ? t('app.restore.conflictsDisabled', { count: resultConflicts.value.length })
  : '')
const resultConflictLines = computed(() => resultConflicts.value.map((conflict) => formatConflict(conflict, true)))
</script>

<style scoped>
.import-input { display: none; }
.import-picker { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-8); margin-bottom: var(--sp-16); }
.import-filename { font-size: var(--fs-body); color: var(--text-primary); overflow-wrap: anywhere; }
.import-validating { padding: var(--sp-24) 0; text-align: center; color: var(--text-secondary); font-size: var(--fs-body); }
.import-result { display: flex; flex-direction: column; gap: var(--sp-12); }
.import-sections { border: 1px solid var(--border); border-radius: 0; padding: var(--sp-12); }
.import-sections-label { font-size: var(--fs-body); font-weight: 600; margin-bottom: var(--sp-6); }
.section-chips { display: flex; flex-wrap: wrap; gap: var(--sp-8); }
.section-chip {
  border: 1px solid var(--border);
  border-radius: 0;
  background: var(--surface-card);
  color: var(--text-regular);
  font-size: var(--fs-body);
  padding: var(--sp-4) var(--sp-16);
  cursor: pointer;
}
.section-chip:hover { border-color: var(--primary); }
.section-chip.is-active { border-color: var(--primary); background: var(--primary-bg); color: var(--primary); font-weight: 500; }
.section-chip.is-disabled { cursor: not-allowed; opacity: .5; }
.import-summary { display: flex; flex-wrap: wrap; gap: var(--sp-8) var(--sp-16); font-size: var(--fs-body); color: var(--text-primary); }
.import-summary-chip {
  display: inline-flex;
  border-radius: 0;
  align-items: center;
  padding: var(--sp-2) var(--sp-8);
  background: var(--surface-hover);
  color: var(--text-regular);
  font-size: var(--fs-note);
  font-variant-numeric: tabular-nums;
}
.import-summary-chip.is-zero { opacity: .45; }
.import-warnings { margin: 0; padding-left: var(--sp-16); font-size: var(--fs-note); color: var(--text-secondary); line-height: var(--lh-relaxed); }
.import-conflicts { color: var(--warning); }
.import-alert { margin-top: var(--sp-4); }
</style>
