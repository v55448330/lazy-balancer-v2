<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-apply-dialog" width="min(760px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="DocumentChecked" :title="mode === 'preview' ? t('app.security.scenarios.apply.previewTitle') : t('app.security.scenarios.apply.resultTitle')" tone="primary" />
    </template>

    <!-- 重载失败：结果顶部一条「已保存但未生效」，清单不清空（DS-SN-6）。 -->
    <el-alert v-if="mode === 'result' && !result.reloaded" type="warning" :closable="false" show-icon class="scenario-apply-banner">
      <template #title>{{ t('app.security.scenarios.apply.reloadBanner') }}</template>
    </el-alert>

    <!-- 1. 变更概要（DS-SN-3 三轮单源）：用户改动的直观人话行。 -->
    <div v-if="mode === 'preview' && summary.length > 0" class="scenario-apply-summary">
      <DialogSectionHeader :title="t('app.security.scenarios.apply.changeSummary')" />
      <ul class="scenario-apply-summary-list">
        <li v-for="line in summary" :key="line">{{ line }}</li>
      </ul>
    </div>

    <!-- 2. 本次变更：直接变更默认展开；托管状态同步默认折叠成一行，展开后限高滚动。 -->
    <DialogSectionHeader :title="t('app.security.scenarios.apply.willExecute', { n: directActions.length })" />
    <div v-if="directActions.length > 0" class="scenario-apply-list scenario-apply-list-scroll">
      <div v-for="(action, index) in directActions" :key="`direct-${action.op}-${index}`" class="scenario-apply-row">
        <span class="scenario-apply-op">{{ scenarioActionLabel(action.op) }}</span>
        <span class="scenario-apply-meta">
          <template v-if="action.scenario">{{ actionScenarioLabel(action.scenario) }}</template>
          <template v-if="action.name"> · {{ action.name }}</template>
          <template v-if="action.policy_id && action.policy_id > 0"> · #{{ action.policy_id }}</template>
          <template v-if="action.site_id && action.site_id > 0"> · {{ siteName(action.site_id) }}</template>
        </span>
        <span v-if="mode === 'result'" class="scenario-apply-status">
          <template v-if="result.reloaded && result.applied">
            <StatusTag tone="success" disable-transitions>{{ t('app.security.scenarios.result.success') }}</StatusTag>
          </template>
          <template v-else>
            <StatusTag v-if="!result.reloaded" tone="warning" disable-transitions>{{ t('app.security.scenarios.result.ineffective') }}</StatusTag>
          </template>
        </span>
      </div>
    </div>
    <div v-else-if="syncActions.length === 0" class="scenario-apply-empty">{{ t('app.security.scenarios.apply.noActions') }}</div>

    <div v-if="syncActions.length > 0" class="scenario-apply-sync">
      <el-button size="small" link type="info" class="scenario-apply-sync-toggle" :aria-expanded="syncExpanded" @click="syncExpanded = !syncExpanded">
        <span aria-hidden="true">{{ syncExpanded ? '▾' : '▸' }}</span> {{ t('app.security.scenarios.apply.syncSummary', { n: syncActions.length }) }}
      </el-button>
      <div v-if="syncExpanded" class="scenario-apply-list scenario-apply-list-scroll scenario-apply-sync-list">
        <div v-for="(action, index) in syncActions" :key="`sync-${action.op}-${index}`" class="scenario-apply-row">
          <span class="scenario-apply-op">{{ scenarioActionLabel(action.op) }}</span>
          <span class="scenario-apply-meta">
            <template v-if="action.scenario">{{ actionScenarioLabel(action.scenario) }}</template>
            <template v-if="action.name"> · {{ action.name }}</template>
            <template v-if="action.policy_id && action.policy_id > 0"> · #{{ action.policy_id }}</template>
            <template v-if="action.site_id && action.site_id > 0"> · {{ siteName(action.site_id) }}</template>
          </span>
          <span v-if="mode === 'result'" class="scenario-apply-status">
            <template v-if="result.reloaded && result.applied">
              <StatusTag tone="success" disable-transitions>{{ t('app.security.scenarios.result.success') }}</StatusTag>
            </template>
            <template v-else>
              <StatusTag v-if="!result.reloaded" tone="warning" disable-transitions>{{ t('app.security.scenarios.result.ineffective') }}</StatusTag>
            </template>
          </span>
        </div>
      </div>
    </div>

    <!-- 3. 需要注意：不适用合并为一行，覆盖提示按场景聚合，其余逐条。 -->
    <template v-if="groupedNotices.length > 0">
      <DialogSectionHeader :title="t('app.security.scenarios.apply.needsAttention', { n: groupedNotices.length })" tone="warning" />
      <div class="scenario-apply-list scenario-apply-list-scroll">
        <div v-for="(notice, index) in groupedNotices" :key="`${notice.code}-${notice.scenario}-${index}`" class="scenario-apply-row">
          <template v-if="notice.kind === 'unsupported'">
            <span class="scenario-apply-op">{{ t('app.security.scenarios.apply.unsupportedSummary', { m: notice.scenarios.length, n: notice.siteIds.length }) }}</span>
            <span class="scenario-apply-meta">
              {{ notice.scenarios.map((key) => actionScenarioLabel(key)).join(' / ') }}
              <template v-if="notice.siteNames.length > 0"> · {{ siteListText(notice.siteNames) }}</template>
            </span>
          </template>
          <template v-else-if="notice.kind === 'customized'">
            <span class="scenario-apply-op">{{ scenarioNoticeLabel(notice.code) }}</span>
            <span class="scenario-apply-meta">{{ scenarioNameLabel(notice.scenario) }}<template v-if="notice.scenario"> · </template>{{ customizedMeta(notice) }}</span>
          </template>
          <template v-else>
            <span class="scenario-apply-op">{{ scenarioNoticeLabel(notice.code) }}</span>
            <span class="scenario-apply-meta">
              <template v-if="notice.scenario">{{ actionScenarioLabel(notice.scenario) }}</template>
              <template v-if="notice.siteNames.length > 0"> · {{ t('app.security.scenarios.apply.sitesLabel') }} {{ siteListText(notice.siteNames) }}</template>
              <template v-if="notice.policyIds.length > 0"> · #{{ notice.policyIds[0] }}</template>
              <template v-if="notice.detail"> · {{ notice.detail }}</template>
            </span>
          </template>
          <span v-if="mode === 'result'" class="scenario-apply-status">
            <template v-if="notice.kind === 'unsupported'">
              <StatusTag tone="info" disable-transitions>{{ t('app.security.scenarios.result.skipped') }}</StatusTag>
            </template>
            <StatusTag v-else-if="notice.code === 'reload_failed'" tone="warning" disable-transitions>{{ t('app.security.scenarios.result.ineffective') }}</StatusTag>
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
// 预览与结果共用同一清单（DS-SN-6）。preview 层把「本次改动直接驱动的动作」与
// 「托管状态同步（模板/历史对齐）」分层：同步项默认折叠但完整保留，确认仍提交全量应用。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { DocumentChecked } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { scenarioActionLabel, scenarioNameLabel, scenarioNoticeLabel } from './scenarioVocabulary.ts'
import { groupPreviewNotices, partitionPreviewActions, type GroupedPreviewNotice } from './scenarioPreview.ts'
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

const syncExpanded = ref(false)
watch(() => props.visible, (open) => {
  if (open) syncExpanded.value = false
})

const siteName = (siteId: number): string => props.sites.find((site) => site.site_id === siteId)?.name ?? `#${siteId}`
const actionScenarioLabel = (key: string): string => key === 'siteRule' ? t('app.security.scenarios.apply.siteRuleName') : scenarioNameLabel(key)

const directActions = computed(() => partitionPreviewActions(props.result.actions).direct)
const syncActions = computed(() => partitionPreviewActions(props.result.actions).sync)
const groupedNotices = computed(() => groupPreviewNotices(props.result.notices, { siteName }))

const siteListText = (names: readonly string[]): string => {
  const head = names.slice(0, 3).join('、')
  return names.length > 3 ? `${head} · ${t('app.security.scenarios.apply.moreSites', { n: names.length - 3 })}` : head
}

const customizedMeta = (item: GroupedPreviewNotice): string => {
  const ids = item.policyIds.length > 0 ? `（${item.policyIds.slice(0, 5).map((id) => `#${id}`).join(', ')}${item.policyIds.length > 5 ? '…' : ''}）` : ''
  const policyPart = `${t('app.security.scenarios.apply.policyCount', { n: item.count })}${ids}`
  const sitesPart = item.siteNames.length > 0 ? `${t('app.security.scenarios.apply.sitesLabel')} ${siteListText(item.siteNames)}` : ''
  return [policyPart, sitesPart].filter((part) => part !== '').join(' · ')
}
</script>

<style scoped>
.scenario-apply-banner { margin-bottom: var(--sp-12); }
.scenario-apply-summary { margin-bottom: var(--sp-12); }
.scenario-apply-summary-list { margin: 0; padding-left: var(--sp-16, 16px); display: flex; flex-direction: column; gap: var(--sp-4); font-size: var(--fs-body); color: var(--text-secondary); }
.scenario-apply-list { display: flex; flex-direction: column; gap: var(--sp-4); margin-bottom: var(--sp-12); }
.scenario-apply-list-scroll { max-height: 280px; overflow-y: auto; padding-right: var(--sp-4); }
.scenario-apply-sync { margin-bottom: var(--sp-12); }
.scenario-apply-sync-toggle { margin-left: 0; padding-left: 0; }
.scenario-apply-sync-list { margin-top: var(--sp-8); margin-bottom: 0; }
.scenario-apply-row { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.scenario-apply-op { flex: none; font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); }
.scenario-apply-meta { min-width: 0; font-size: var(--fs-body); color: var(--text-secondary); overflow-wrap: anywhere; }
.scenario-apply-status { margin-left: auto; display: inline-flex; gap: var(--sp-4); flex: none; }
.scenario-apply-empty { margin-bottom: var(--sp-12); font-size: var(--fs-body); color: var(--text-secondary); }
</style>
