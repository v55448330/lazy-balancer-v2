<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-apply-dialog" width="min(760px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="DocumentChecked" :title="mode === 'preview' ? t('app.security.scenarios.apply.previewTitle') : t('app.security.scenarios.apply.resultTitle')" tone="primary" />
    </template>

    <!-- 重载失败：结果顶部一条「已保存但未生效」，清单不清空（DS-SN-6）。 -->
    <el-alert v-if="mode === 'result' && !result.reloaded" type="warning" :closable="false" show-icon class="scenario-apply-banner">
      <template #title>{{ t('app.security.scenarios.apply.reloadBanner') }}</template>
    </el-alert>

    <!-- 变更概要（DS-SN-3 三轮单源）：与待应用条 tooltip 同一份行。 -->
    <div v-if="mode === 'preview' && summary.length > 0" class="scenario-apply-summary">
      <DialogSectionHeader :title="t('app.security.scenarios.apply.changeSummary')" />
      <ul class="scenario-apply-summary-list">
        <li v-for="line in summary" :key="line">{{ line }}</li>
      </ul>
    </div>
    <!-- 「将执行」：逐项 动作 + 对象 + 站点；结果态逐项标出 成功 / 未生效（同一清单组件）。 -->
    <DialogSectionHeader :title="t('app.security.scenarios.apply.willExecute', { n: result.actions.length })" />
    <div v-if="result.actions.length > 0" class="scenario-apply-list">
      <div v-for="(action, index) in result.actions" :key="`${action.op}-${index}`" class="scenario-apply-row">
        <span class="scenario-apply-op">{{ scenarioActionLabel(action.op) }}</span>
        <span class="scenario-apply-meta">
          <template v-if="action.scenario">{{ scenarioNameLabel(action.scenario) }}</template>
          <template v-if="action.name"> · {{ action.name }}</template>
          <template v-if="action.site_id > 0"> · {{ siteName(action.site_id) }}</template>
        </span>
        <span v-if="mode === 'result'" class="scenario-apply-status">
          <StatusTag tone="success" disable-transitions>{{ t('app.security.scenarios.result.success') }}</StatusTag>
          <StatusTag v-if="!result.reloaded" tone="warning" disable-transitions>{{ t('app.security.scenarios.result.ineffective') }}</StatusTag>
        </span>
      </div>
    </div>
    <div v-else class="scenario-apply-empty">{{ t('app.security.scenarios.apply.noActions') }}</div>

    <!-- 「需要注意」：冲突与跳过项，逐项带原因（原因码 → 词条，DS-SN-9）。
         结果态这些行标「跳过」（DS-TG-8：skipped → info）。 -->
    <template v-if="result.notices.length > 0">
      <DialogSectionHeader :title="t('app.security.scenarios.apply.needsAttention', { n: groupedNotices.length })" tone="warning" />
      <div class="scenario-apply-list">
        <div v-for="(notice, index) in groupedNotices" :key="`${notice.code}-${notice.site_id}-${index}`" class="scenario-apply-row">
          <span class="scenario-apply-op">{{ notice.scenarios.length > 1 ? t('app.security.scenarios.apply.unsupportedCount', { n: notice.scenarios.length }) : scenarioNoticeLabel(notice.code) }}</span>
          <span class="scenario-apply-meta">
            <template v-if="notice.scenarios.length > 1">{{ notice.scenarios.map((key) => scenarioNameLabel(key)).join(' / ') }}</template>
            <template v-else-if="notice.scenario">{{ scenarioNameLabel(notice.scenario) }}</template>
            <template v-if="notice.site_id > 0"> · {{ siteName(notice.site_id) }}</template>
            <template v-if="notice.policy_id > 0"> · #{{ notice.policy_id }}</template>
            <template v-if="notice.detail && notice.scenarios.length === 0"> · {{ notice.detail }}</template>
          </span>
          <span v-if="mode === 'result'" class="scenario-apply-status">
            <StatusTag tone="info" disable-transitions>{{ t('app.security.scenarios.result.skipped') }}</StatusTag>
          </span>
        </div>
      </div>
    </template>

    <template #footer>
      <template v-if="mode === 'preview'">
        <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
        <el-button size="default" type="primary" @click="emit('confirm')">{{ t('app.security.scenarios.apply.confirmApply') }}</el-button>
      </template>
      <el-button v-else size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.close') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 预览与结果共用同一清单（DS-SN-6）：preview 取自 dry_run=true 的返回，
// result 取自确认后 dry_run=false 的返回。原因与动作都按稳定码映射词条。
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { DocumentChecked } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { scenarioActionLabel, scenarioNameLabel, scenarioNoticeLabel, scenarioGroupNotices } from './scenarioVocabulary.ts'
import type { SecurityScenarioApplyResult, SecurityScenarioSite } from '@/api/securityScenarios'

const props = defineProps<{
  visible: boolean
  mode: 'preview' | 'result'
  result: SecurityScenarioApplyResult
  /** 变更概要行（单源词汇层；preview 顶部展示）。 */
  summary: string[]
  sites: SecurityScenarioSite[]
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  confirm: []
}>()

const { t } = useI18n()

const siteName = (siteId: number): string => props.sites.find((site) => site.site_id === siteId)?.name ?? `#${siteId}`
/** 「需要注意」行：unsupported_site 按站点聚合（一个 TCP 站点一行，带场景清单）。 */
const groupedNotices = computed(() => scenarioGroupNotices(props.result.notices))
</script>

<style scoped>
.scenario-apply-banner { margin-bottom: var(--sp-12); }
.scenario-apply-summary { margin-bottom: var(--sp-12); }
.scenario-apply-summary-list { margin: 0; padding-left: var(--sp-16, 16px); display: flex; flex-direction: column; gap: var(--sp-4); font-size: var(--fs-body); color: var(--text-secondary); }
.scenario-apply-list { display: flex; flex-direction: column; gap: var(--sp-4); margin-bottom: var(--sp-12); }
.scenario-apply-row { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.scenario-apply-op { flex: none; font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); }
.scenario-apply-meta { min-width: 0; font-size: var(--fs-body); color: var(--text-secondary); }
.scenario-apply-status { margin-left: auto; display: inline-flex; gap: var(--sp-4); flex: none; }
.scenario-apply-empty { margin-bottom: var(--sp-12); font-size: var(--fs-body); color: var(--text-secondary); }
</style>
