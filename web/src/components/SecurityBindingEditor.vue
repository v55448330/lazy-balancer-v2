<template>
  <el-dialog
    :model-value="modelValue"
    class="dlg-form"
    width="min(760px, 94vw)"
    :close-on-click-modal="false"
    :close-on-press-escape="!saving"
    :show-close="!saving"
    @update:model-value="emit('update:modelValue', $event)"
    @open="onOpen"
  >
    <template #header>
      <DialogHeader :icon="Lock" :title="mode === 'rule' ? t('common.app.views.secBinding.ruleModeTitle') : t('common.app.views.secBinding.policyModeTitle')" :subtitle="bindSubtitle" />
    </template>

    <!-- 规则侧：按阶段分区选策略 -->
    <div v-if="mode === 'rule'" class="bind-stage-groups">
      <!-- 托管策略说明（DS-SN-11）：该站点有场景防护建立的绑定时，说明这些策略在场景页管理。 -->
      <FormNote v-if="managedBoundNote" class="bind-stage-note" :text="managedBoundNote" />
      <div v-for="section in stageSections" :key="section.type" class="bind-stage-group dialog-panel">
        <div class="bind-stage-head">
          <DialogSectionHeader :title="section.title" />
          <span class="bind-stage-head-meta">
            <span class="bind-stage-count">{{ t('common.app.views.secBinding.selectedCount', { count: section.selection.value.length }) }}</span>
            <!-- 存量多条 CC 防护绑定（约定：运行兼容 + 保存即引导清理）：单选控件
                 仅展示首条，徽标使显示与 ruleModeTotal 计数口径一致-->
            <StatusTag
              v-if="section.cc && section.selection.value.length > 1"
              tone="warning"
            >
              {{ t('common.app.views.secBinding.multiCcPolicyBadge', { count: section.selection.value.length }) }}
            </StatusTag>
          </span>
        </div>
        <el-select
          :model-value="section.single ? (section.selection.value[0] ?? null) : section.selection.value"
          :multiple="!section.single"
          :clearable="section.single && !singleSlotManagedOccupied(section)"
          :disabled="saving || section.tcpLocked === true"
          :placeholder="section.single ? t('common.app.views.secBinding.singlePolicyPlaceholder') : t('common.app.views.secBinding.multiPolicyPlaceholder')"
          style="width: 100%"
          @update:model-value="section.single ? (section.selection.value = $event == null ? [] : [Number($event)]) : (section.selection.value = $event)"
        >
          <el-option v-for="policy in section.options" :key="policy.id" :value="policy.id" :label="defaultPresetRowLabel(policy, 'name', t)" :disabled="section.tcpLocked === true || isManagedLocked(policy)" v-bind="singleSlotOptionLock(section, policy)">
            <span>{{ defaultPresetRowLabel(policy, 'name', t) }}</span>
            <!-- 托管策略（DS-SN-11）：带「场景」标记、一律禁选——已绑定的取消不了，未绑定的选不了。 -->
            <el-tooltip v-if="policy.scenario_key" :content="scenarioLabel(policy.scenario_key)" placement="top" :show-after="200">
              <StatusTag tone="primary" effect="light" class="bind-state-tag" :aria-label="scenarioLabel(policy.scenario_key)">{{ t('app.security.policies.managed.tag') }}</StatusTag>
            </el-tooltip>
            <StatusTag v-if="policy.acl_empty_allow" tone="warning" effect="light" class="bind-state-tag">{{ t('common.app.views.secBinding.emptyAllowTag') }}</StatusTag>
            <StatusTag :tone="boolTone(policy.enabled)" class="bind-state-tag">{{ policy.enabled ? t('common.app.views.secBinding.enabledTag') : t('common.app.views.secBinding.disabledTag') }}</StatusTag>
          </el-option>
        </el-select>
        <!-- TCP 规则的阶段 2/3 分区置灰 + 行内原因（L4 无 CC/WAF 引擎面，后端同门 400）。
             说明一律块级左对齐（左缘=分区标题/选择框左缘）、彼此 gap 4、12px；
             TCP 原因用 warning 色（2026-11-26 约定：原先多条 inline 说明重叠、无间距）。 -->
        <FormNote v-if="section.tcpLocked === true" class="bind-stage-note is-warning" :text="TCP_BIND_UNSUPPORTED_REASON" />
        <FormNote v-if="section.cc" class="bind-stage-note" :text="t('common.app.views.secBinding.singleCcPolicyTip')" />
        <FormNote v-if="section.response" class="bind-stage-note" :text="t('app.security.policies.responseHeaders.bindingTip')" />
        <FormNote v-if="section.options.length === 0" class="bind-stage-note" :text="t('common.app.views.secBinding.noPoliciesHint')" />
      </div>
      <!-- 混合策略（兼容旧版）：可选策略中过滤 mixed；当前已绑定的只读展示，不可增减选择。
           存在绑定 mixed 时保存禁用——后端按提交集全量替换绑定，照常提交会静默剥离 mixed -->
      <div v-if="boundMixedPolicies.length > 0" class="bind-stage-group bind-stage-group--readonly dialog-panel">
        <div class="bind-stage-head">
          <DialogSectionHeader :title="t('common.app.views.secBinding.mixedSectionTitle')" />
          <span class="bind-stage-count">{{ t('common.app.views.secBinding.countItems', { count: boundMixedPolicies.length }) }}</span>
        </div>
        <div class="bind-mixed-tags">
          <StatusTag v-for="policy in boundMixedPolicies" :key="policy.id" tone="warning">{{ defaultPresetRowLabel(policy, 'name', t) }}</StatusTag>
        </div>
        <FormNote class="bind-stage-note" :text="t('common.app.views.secBinding.mixedSectionTip')" />
      </div>
    </div>

    <!-- 策略侧：非只读渲染规则选择器；readonly 渲染只读绑定规则清单 -->
    <template v-if="mode === 'policy' && !readonly">
      <!-- 空白名单策略：绑定入口与保存入口同口径警示 -->
      <FormNote v-if="currentPolicyEmptyAllow" block tone="warning"><p>{{ t('common.app.views.secBinding.emptyAllowPolicyNote', { policy: policyName ?? '' }) }}</p></FormNote>
      <div class="picker-toolbar">
        <el-input v-model="pickerSearch" :placeholder="t('common.app.views.secBinding.searchPlaceholder')" clearable :prefix-icon="Search" class="picker-search" :disabled="saving" />
        <!-- 协议筛选（默认 HTTP）：TCP（阶段 0/1）放开后候选混排，默认档保持既有 HTTP 选择视野 -->
        <el-select v-model="pickerProtoFilter" class="picker-proto-filter" :aria-label="t('common.app.views.secBinding.protoFilterAria')" :disabled="saving">
          <el-option :label="t('common.app.views.secBinding.protoAll')" value="all" />
          <el-option :label="t('common.app.views.secBinding.protoHttp')" value="http" />
          <el-option :label="t('common.app.views.secBinding.protoTcp')" value="tcp" />
        </el-select>
      </div>
      <div class="picker-header">
        <el-checkbox
          :model-value="pickerAllChecked"
          :indeterminate="pickerIndeterminate"
          :disabled="pickerSelectableRules.length === 0 || saving"
          @change="toggleSelectAll"
        >{{ t('common.app.views.secBinding.selectAll') }}</el-checkbox>
        <span class="picker-header-meta">{{ t('common.app.views.secBinding.filteredCount', { count: pickerFilteredRules.length }) }}</span>
      </div>
      <div class="picker-list">
        <div v-for="rule in pickerPagedRules" :key="rule.caddy_id" class="picker-rule-item">
          <div class="picker-rule-main">
            <el-checkbox
              :model-value="pickerSelected.includes(rule.caddy_id)"
              :disabled="saving || pickerWouldExceed(rule)"
              @change="toggleRule(rule.caddy_id, $event)"
            >
              <!-- 行协议徽标在规则名左（约定）：事件日志方法列同款 el-tag -->
              <StatusTag v-if="rule.protocol === 'tcp'" class="proto-tcp-tag picker-proto-tag" tone="info">TCP</StatusTag>
              <StatusTag v-else tone="primary" class="picker-proto-tag">HTTP</StatusTag>
              <span class="picker-rule-name">{{ rule.name }}</span>
              <span class="picker-rule-meta">{{ rule.domain || '-' }}:{{ rule.listen_port }}</span>
            </el-checkbox>
            <el-tooltip :show-after="200" v-if="pickerWouldExceed(rule)" :content="rowBlockReasons.get(rule.caddy_id) ?? ''" placement="top">
              <el-icon class="picker-cap-icon"><WarningFilled /></el-icon>
            </el-tooltip>
          </div>
          <!-- 不可选原因行内直出（与 SecurityPolicies 选择器同口径）：tooltip 对触屏/读屏不足 -->
          <div class="picker-rule-detail" :class="{ 'is-empty': (bindings[rule.caddy_id] || []).length === 0 }">
            <span v-if="pickerWouldExceed(rule)" class="picker-bind-none picker-rule-block">{{ rowBlockReasons.get(rule.caddy_id) }}</span>
            <template>
            <template v-for="stage in STAGE_ORDER" :key="stage">
              <span v-if="boundPoliciesByType(rule, stage).length > 0" class="picker-bind-group">
                <em class="picker-bind-stage">{{ POLICY_TYPE_SHORT_LABELS[stage] }}</em>
                <StatusTag
                  v-for="binding in boundPoliciesByType(rule, stage)"
                  :key="binding.policy_id"
                  :tone="bindingEnabledTone(binding.enabled)"
                >{{ defaultPresetRowLabel(binding, 'name', t) }}</StatusTag>
              </span>
            </template>
            <span v-if="(bindings[rule.caddy_id] || []).length === 0" class="picker-bind-none">{{ t('common.app.views.secBinding.noBinding') }}</span>
            </template>
          </div>
        </div>
        <EmptyState v-if="pickerFilteredRules.length === 0" :description="t('common.app.views.secBinding.noRules')" :image-size="60" />
      </div>
      <TablePager
        v-model:current-page="pickerPage"
        :page-size="PICKER_PAGE_SIZE"
        :total="pickerFilteredRules.length"
        small
        :disabled="saving"
      />
        </template>
    <template v-if="mode === 'policy' && readonly">
      <p class="readonly-banner" role="status">{{ t('common.app.views.secBinding.readonlyBanner') }}</p>
      <ul v-if="readonlyBoundRules.length > 0" class="readonly-bound-list">
        <li v-for="rule in readonlyBoundRules" :key="rule.caddy_id" class="readonly-bound-item">
          <StatusTag v-if="rule.protocol === 'tcp'" tone="info" class="picker-proto-tag" disable-transitions>TCP</StatusTag><StatusTag v-else tone="primary" class="picker-proto-tag" disable-transitions>HTTP</StatusTag>
          <span class="picker-rule-name">{{ rule.name }}</span>
          <span class="picker-rule-meta">{{ rule.domain || '-' }}:{{ rule.listen_port }}</span>
        </li>
      </ul>
      <p v-else class="picker-rule-detail readonly-empty">{{ t('common.app.views.secBinding.readonlyEmpty') }}</p>
    </template>

    <template #footer>
      <div class="bind-editor-footer">
        <span v-if="mode === 'rule'" class="bind-total" :class="{ 'is-over': ruleModeTotal > MAX_POLICIES_PER_RULE }">
          {{ t('common.app.views.secBinding.ruleTotalSummary', { count: ruleModeTotal, max: MAX_POLICIES_PER_RULE }) }}
        </span>
        <span v-else class="bind-total">{{ t('common.app.views.secBinding.selectedRulesCount', { count: pickerSelected.length }) }}</span>
        <div class="bind-footer-buttons">
          <el-button size="default" :disabled="saving" @click="emit('update:modelValue', false)">{{ readonly ? t('common.app.views.secBinding.close') : t('common.app.views.secBinding.cancel') }}</el-button>
          <el-tooltip v-if="!readonly" :show-after="200"
            :disabled="!(mode === 'rule' && boundMixedPolicies.length > 0)"
            :content="t('common.app.views.secBinding.mixedBlockTooltip')"
            placement="top"
          >
            <span>
              <el-button size="default"
                type="primary"
                :loading="saving"
                :disabled="mode === 'rule' && (ruleModeTotal > MAX_POLICIES_PER_RULE || boundMixedPolicies.length > 0)"
                @click="submit"
              >{{ t('common.app.views.secBinding.saveBindings') }}</el-button>
            </span>
          </el-tooltip>
        </div>
      </div>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import TablePager from '@/components/common/TablePager.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import { computed, h, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessageBox } from 'element-plus'
import { Lock, Search, WarningFilled } from '@element-plus/icons-vue'
import { request } from '@/utils/api'
import FormNote from '@/components/common/FormNote.vue'
import { showSaveResult } from '@/utils/saveResult'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import type { APIResponse } from '@/types'
import {
  POLICY_TYPE_SHORT_LABELS,
  inferPolicyType,
  hasOtherStage2Binding,
  otherResponseHeadersBinding,
  policySupportsTcp,
  TCP_BIND_UNSUPPORTED_REASON,
  chunkForBulk,
  SECURITY_BULK_LIMITS,
  MAX_POLICIES_PER_RULE,
  flattenBindingOrder,
  needsUnbindAllConfirm,
} from '@/utils/securityStages'
import type {
  SecurityPolicyType,
  SecurityPolicyTypeInput,
  SecurityStageBinding,
} from '@/utils/securityStages'
import { mergeBulkResults } from '@/utils/bulkApplyResult'
import { responseHeadersBindingSupportsRule } from '@/utils/responseHeadersPolicy'
import { defaultPresetRowLabel } from '@/utils/defaultPresets'
import StatusTag from '@/components/common/StatusTag.vue'
import { bindingEnabledTone, boolTone } from '@/utils/statusTone'
import { isManagedLocked, managedBoundCount, scenarioLabel, withManagedBound } from '@/utils/scenarioBinding.ts'
import { toast } from '@/utils/feedback'

const PICKER_PAGE_SIZE = 20
// 绑定摘要排序严格按处理流程（任务 7）：阶段 0（最高优先）→ 1 → 2 → 3 → mixed
const STAGE_ORDER: readonly SecurityPolicyType[] = ['stage0', 'stage1', 'stage2', 'stage3', 'response_headers', 'mixed']

interface BindingEditorPolicy extends SecurityPolicyTypeInput {
  id: number
  name: string
  /** 预置策略显示名稳定码（默认策略才有；用户自建为空串）。 */
  name_key?: string
  enabled: boolean
  /** ACL 开启、模式 allow、生效条目为零——绑定到规则即全拒（后端摘要单源判定） */
  acl_empty_allow?: boolean
  /** 场景防护托管的策略（非空 = 托管；绑定关系只由场景页建立与解除） */
  scenario_key?: string
}

interface BindingEditorRule {
  caddy_id: string
  name: string
  domain: string
  listen_port: number
  protocol: string
  enable_tls?: boolean
}

const { t } = useI18n()
const props = defineProps<{
  modelValue: boolean
  mode: 'rule' | 'policy'
  readonly?: boolean
  rule?: BindingEditorRule | null
  policyId?: number | null
  policyName?: string
  policies: readonly BindingEditorPolicy[]
  bindings: Record<string, SecurityStageBinding[]>
  rules: readonly BindingEditorRule[]
}>()
const emit = defineEmits<{
  'update:modelValue': [value: boolean]
  saved: []
}>()

const bindSubtitle = computed(() =>
  props.mode === 'rule'
    ? t('common.app.views.secBinding.ruleModeSubtitle', { name: props.rule?.name ?? '' })
    : t('common.app.views.secBinding.policyModeSubtitle', { name: props.policyName ?? '' })
)

const saving = ref(false)

// ── 规则模式：按阶段分区选策略（阶段 0 置最前；打开时按现有绑定回填） ──
const bindStage0 = ref<number[]>([])
const bindStage1 = ref<number[]>([])
const bindStage2 = ref<number[]>([])
const bindStage3 = ref<number[]>([])
const bindResponseHeaders = ref<number[]>([])

const policiesByType = computed<Record<SecurityPolicyType, BindingEditorPolicy[]>>(() => {
  const grouped: Record<SecurityPolicyType, BindingEditorPolicy[]> = { stage0: [], stage1: [], stage2: [], stage3: [], response_headers: [], mixed: [] }
  for (const policy of props.policies) grouped[inferPolicyType(policy)].push(policy)
  return grouped
})

// 可选策略过滤 mixed：混合组不出现在可选区（已绑定的 mixed 由只读区展示）
// TCP 规则（阶段 0/1 放开）：阶段 2/3 分区整体置灰（tcpLocked）——CC 防护/WAF
// 在 L4 无引擎面，后端同门 400；行内原因 = TCP_BIND_UNSUPPORTED_REASON 单源。
const isTcpRule = computed(() => props.rule?.protocol === 'tcp')
interface StageSection { type: SecurityPolicyType; title: string; options: BindingEditorPolicy[]; selection: typeof bindStage0; single?: boolean; cc?: boolean; response?: boolean; tcpLocked?: boolean }
const stageSections = computed<StageSection[]>(() => [
  { type: 'stage0' as const, title: t('common.app.views.secBinding.stage0Title'), options: policiesByType.value.stage0, selection: bindStage0 },
  { type: 'stage1' as const, title: t('common.app.views.secBinding.stage1Title'), options: policiesByType.value.stage1, selection: bindStage1 },
  { type: 'stage2' as const, title: t('common.app.views.secBinding.stage2Title'), options: policiesByType.value.stage2, selection: bindStage2, single: true as const, cc: true as const, tcpLocked: isTcpRule.value },
  { type: 'stage3' as const, title: t('common.app.views.secBinding.stage3Title'), options: policiesByType.value.stage3, selection: bindStage3, tcpLocked: isTcpRule.value },
  { type: 'response_headers' as const, title: t('app.security.policies.responseHeaders.bindingTitle'), options: policiesByType.value.response_headers, selection: bindResponseHeaders, single: true as const, response: true as const, tcpLocked: isTcpRule.value },
])

// 当前规则已绑定的 mixed 策略（只读 tag，不可增减）
const boundMixedPolicies = computed(() => {
  if (props.mode !== 'rule' || !props.rule) return []
  const boundIds = new Set((props.bindings[props.rule.caddy_id] || []).map((b) => b.policy_id))
  return props.policies.filter((p) => boundIds.has(p.id) && inferPolicyType(p) === 'mixed')
})

// 单选槽（阶段 2 / 响应头）已被已绑定的托管策略占用时禁清、禁改选自建策略：
// 否则替换或清空托管项会在全量替换提交时撞上后端托管解绑门而必败（DS-SN-11）。
// v-bind 放在 :disabled 之后合并覆盖 disabled，托管选项自身的禁选不受影响。
const singleSlotManagedOccupied = (section: StageSection): boolean => {
  if (!section.single || section.tcpLocked === true) return false
  const selectedId = section.selection.value[0]
  return selectedId != null && props.policies.some((p) => p.id === selectedId && isManagedLocked(p))
}
const singleSlotOptionLock = (section: StageSection, policy: BindingEditorPolicy): { disabled?: boolean } =>
  singleSlotManagedOccupied(section) && !isManagedLocked(policy) ? { disabled: true } : {}

const ruleModeTotal = computed(() => bindStage0.value.length + bindStage1.value.length + Math.min(1, bindStage2.value.length) + bindStage3.value.length + bindResponseHeaders.value.length)

// ── 策略模式：规则选择器（搜索 + 协议筛选 + 全选筛选 + 分页 + 行内绑定集合/覆盖徽标） ──
const pickerSearch = ref('')
// 协议筛选（默认 HTTP）：全部/HTTP/TCP 三档——TCP（L4 阶段 0/1）放开后候选混排，
// 默认 HTTP 保持既有选择视野（与 SecurityPolicies 关联规则选择器同约定同形状）。
const pickerProtoFilter = ref<'all' | 'http' | 'tcp'>('http')
const pickerPage = ref(1)
const pickerSelected = ref<string[]>([])
const readonlyBoundRules = computed(() => props.rules.filter((r) => pickerSelected.value.includes(r.caddy_id)))

// 阶段 0/1 放开后 TCP 规则可绑定；含 CC 防护/WAF 特征的策略（stage2/3/混合）对 TCP
// 不可绑——选择器混列 HTTP/TCP，TCP 形态在 pickerBlockReason 置灰并给行内原因
const currentResponsePolicy = computed(() => props.policies.find((policy) => policy.id === props.policyId && inferPolicyType(policy) === 'response_headers'))
const pickerCandidateRules = computed(() => currentResponsePolicy.value?.response_headers_hsts_enabled === true
  ? props.rules.filter((rule) => rule.protocol !== 'tcp' && rule.enable_tls === true)
  : props.rules)
const pickerFilteredRules = computed(() => {
  // 协议筛选先收窄候选（默认 HTTP），搜索再在档内匹配
  const proto = pickerProtoFilter.value
  const candidates = proto === 'all'
    ? pickerCandidateRules.value
    : pickerCandidateRules.value.filter((rule) => rule.protocol === (proto === 'tcp' ? 'tcp' : 'http'))
  const query = pickerSearch.value.trim().toLowerCase()
  if (!query) return candidates
  return candidates.filter((rule) =>
    rule.name.toLowerCase().includes(query)
    || (rule.domain || '').toLowerCase().includes(query)
    || rule.caddy_id.toLowerCase().includes(query))
})
const pickerPagedRules = computed(() => {
  const start = (pickerPage.value - 1) * PICKER_PAGE_SIZE
  return pickerFilteredRules.value.slice(start, start + PICKER_PAGE_SIZE)
})

// （同族，对照 SecurityPolicies 同名选择器先例）：搜索收窄后高页码
// 会落在空页，回到第 1 页
watch(pickerSearch, () => {
  pickerPage.value = 1
})

// 切协议档同样回到第 1 页（收窄后高页码落空页）
watch(pickerProtoFilter, () => {
  pickerPage.value = 1
})

// 当前策略的阶段类型（策略侧批量绑定的后端判据需要它：阶段 2 CC 防护每规则仅一条）
const currentPolicyType = computed<SecurityPolicyType | null>(() => {
  if (props.policyId == null) return null
  return policyTypeById.value.get(props.policyId) ?? null
})

// 规则不可选原因（空串=可选）。判据与后端 bulk 校验同源：批量提交整批拒绝，
// 故凡后端必然拒绝的形态都在选择阶段置灰，避免「全选→保存→整片不生效」。
// ①TCP 规则 × 含 CC 防护/WAF 特征策略（stage2/3/混合）→ TCP_BIND_UNSUPPORTED_REASON
// （与 SecurityPolicies.pickerMeta 同谓词同文案）；
// ②阶段 2（CC 防护）策略：该规则已绑定其它 CC 防护策略；③每规则策略总数已达上限。
const pickerBlockReason = (rule: BindingEditorRule): string => {
  if (props.mode !== 'policy' || props.policyId == null) return ''
  const current = props.bindings[rule.caddy_id] || []
  if (current.some((b) => b.policy_id === props.policyId)) return ''
  if (pickerSelected.value.includes(rule.caddy_id)) return ''
  if (rule.protocol === 'tcp' && !policySupportsTcp(currentPolicyType.value ?? undefined)) {
    return TCP_BIND_UNSUPPORTED_REASON
  }
  if (currentPolicyType.value === 'response_headers') {
    const conflict = responseBindingConflictText(current)
    if (conflict !== '') return conflict
    if (currentResponsePolicy.value && !responseHeadersBindingSupportsRule(currentResponsePolicy.value, rule)) {
      return t('app.security.policies.responseHeaders.bindingHstsTls')
    }
  }
  if (currentPolicyType.value === 'stage2'
    && hasOtherStage2Binding(current, props.policyId, (id) => policyTypeById.value.get(id))) {
    return t('common.app.views.secBinding.otherCcPolicyBlock')
  }
  if (current.length >= MAX_POLICIES_PER_RULE) {
    return t('common.app.views.secBinding.policyCapBlock', { max: MAX_POLICIES_PER_RULE })
  }
  return ''
}
// 每行不可选原因一次算全表（模板 tooltip 与 pickerSelectableRules 共用）：
// 原实现每行至少重算两遍 pickerBlockReason（disabled 判定 + tooltip），其中
// hasOtherStage2Binding 逐绑定查类型。依赖（props.bindings / pickerSelected /
// policyTypeById / 过滤结果）任一变化时 computed 自动重算，行为不变。
const rowBlockReasons = computed(() => {
  const map = new Map<string, string>()
  for (const rule of pickerFilteredRules.value) map.set(rule.caddy_id, pickerBlockReason(rule))
  return map
})
const pickerWouldExceed = (rule: BindingEditorRule): boolean => (rowBlockReasons.value.get(rule.caddy_id) ?? '') !== ''

const responseBindingConflictText = (existing: SecurityStageBinding[]): string => {
  const occupant = otherResponseHeadersBinding(existing, props.policyId ?? null, (id) => policyTypeById.value.get(id))
  if (!occupant) return ''
  return t('app.security.policies.responseHeaders.bindingConflictNamed', {
    name: occupant.name ? defaultPresetRowLabel(occupant, 'name', t) : `#${occupant.policy_id}`,
  })
}

const pickerSelectableRules = computed(() => pickerFilteredRules.value.filter((rule) => !pickerWouldExceed(rule)))
const pickerAllChecked = computed(() =>
  pickerSelectableRules.value.length > 0
  && pickerSelectableRules.value.every((rule) => pickerSelected.value.includes(rule.caddy_id)))
const pickerIndeterminate = computed(() => {
  const selected = new Set(pickerSelected.value)
  const count = pickerSelectableRules.value.reduce((sum, rule) => sum + (selected.has(rule.caddy_id) ? 1 : 0), 0)
  return count > 0 && !pickerAllChecked.value
})

const toggleRule = (caddyId: string, checked: string | number | boolean): void => {
  if (saving.value) return // 保存中冻结选择：在途改动不进本次载荷，关窗即丢失
  if (checked === true) {
    if (!pickerSelected.value.includes(caddyId)) pickerSelected.value = [...pickerSelected.value, caddyId]
    return
  }
  pickerSelected.value = pickerSelected.value.filter((id) => id !== caddyId)
}

const toggleSelectAll = (checked: string | number | boolean): void => {
  if (saving.value) return
  const selectableIds = pickerSelectableRules.value.map((rule) => rule.caddy_id)
  if (checked === true) {
    pickerSelected.value = [...new Set([...pickerSelected.value, ...selectableIds])]
    return
  }
  const selectableIdSet = new Set(selectableIds)
  pickerSelected.value = pickerSelected.value.filter((id) => !selectableIdSet.has(id))
}

// 策略 id → 类型映射：策略集变化时重建一次（原实现每行每类型调用都全量构建 Map）
const policyTypeById = computed<ReadonlyMap<number, SecurityPolicyType>>(() => {
  const map = new Map<number, SecurityPolicyType>()
  for (const policy of props.policies) map.set(policy.id, inferPolicyType(policy))
  return map
})

// 托管策略说明（DS-SN-11）：该站点有场景防护建立的绑定时显示。
const managedBoundNote = computed<string>(() => {
  if (props.mode !== 'rule' || !props.rule) return ''
  const boundIds = (props.bindings[props.rule.caddy_id] || []).map((b) => b.policy_id)
  return managedBoundCount(props.policies, boundIds) > 0 ? t('common.app.views.secBinding.managedBoundNote') : ''
})

// 规则行内当前绑定集合（按策略类型分区）
const boundPoliciesByType = (rule: BindingEditorRule, type: SecurityPolicyType): SecurityStageBinding[] =>
  (props.bindings[rule.caddy_id] || []).filter((binding) => policyTypeById.value.get(binding.policy_id) === type)

const onOpen = (): void => {
  saving.value = false
  if (props.mode === 'rule') {
    bindStage0.value = []
    bindStage1.value = []
    bindStage2.value = []
    bindStage3.value = []
    bindResponseHeaders.value = []
    // 当前绑定预选：按策略类型分桶回填；mixed 不进可选桶（只读区另行展示，
    // 绑定引用了已删除策略时静默落出——保存即清理死绑定）。
    // TCP 规则的阶段 2/3 分区已置灰：旧数据残留的此类绑定不回填可写桶
    //（不可选状态下的预选值会被「保存」全量替换语义静默清掉——与后端同门清理一致）
    const tcpLocked = props.rule?.protocol === 'tcp'
    const boundIdSet = new Set((props.rule ? props.bindings[props.rule.caddy_id] : null)?.map((b) => b.policy_id) ?? [])
    // 分桶键 = 分区键 = 提交键，三者必须同一个 ref：原实现回填写 bindHuman、
    // 提交读 bindStage3（恒空），保存会静默解绑全部内容防护策略。
    const buckets: Record<'stage0' | 'stage1' | 'stage2' | 'stage3' | 'response_headers', typeof bindStage0> = { stage0: bindStage0, stage1: bindStage1, stage2: bindStage2, stage3: bindStage3, response_headers: bindResponseHeaders }
    for (const policy of props.policies) {
      const type = inferPolicyType(policy)
      if (type === 'mixed') continue
      if (tcpLocked && (type === 'stage2' || type === 'stage3' || type === 'response_headers')) continue
      if (boundIdSet.has(policy.id)) buckets[type].value.push(policy.id)
    }
    return
  }
  // 策略模式：预选 = 当前绑定该策略的规则
  const pid = props.policyId
  pickerSearch.value = ''
  pickerProtoFilter.value = 'http'
  pickerPage.value = 1
  pickerSelected.value = pid == null
    ? []
    : pickerCandidateRules.value
        .filter((rule) => (props.bindings[rule.caddy_id] || []).some((b) => b.policy_id === pid))
        .map((rule) => rule.caddy_id)
}

// 绑定写路径的并发口径（显式声明，避免被当作漏项）：
// - 规则侧 PUT /security/rules/:caddy_id/policies 与策略侧 bulk 端点都是
//   「整集替换 + 最后写入生效」，后端不接受乐观并发前置条件（规则编辑的
//   expected_updated_at 是另一条契约，绑定端点未实现）——多标签页/多管理员
//   同时改同一规则绑定时，后写覆盖前写且无冲突提示。
// - 单管理员主节点语境下可接受；若未来需要并发护栏，必须先在绑定端点引入
//   版本前置条件（409），前端再随请求携带打开时的版本，不能只在前端比对。
// 空白名单策略（ACL 开启、allow、生效条目为零）：allow 空集=恒拒，绑定到规则后
// 该规则拒绝所有请求。策略保存入口已有「会拒绝所有请求」确认，绑定入口此前零
// 提示——行内警示 + 提交确认，判定取后端摘要单源。
const emptyAllowSelected = computed(() => {
  // 只建成员集合（判「是否选中」），不参与提交序——提交序仍是 flattenBindingOrder 单源。
  const ids = new Set<number>()
  for (const selection of [bindStage0, bindStage1, bindStage2, bindStage3, bindResponseHeaders]) {
    for (const id of selection.value) ids.add(id)
  }
  return props.policies.filter((policy) => policy.acl_empty_allow === true && ids.has(policy.id))
})
const currentPolicyEmptyAllow = computed(() =>
  props.mode === 'policy' && (props.policies.find((policy) => policy.id === props.policyId)?.acl_empty_allow === true))
const confirmEmptyAllow = async (lead: string, names: string[]): Promise<boolean> => {
  try {
    await ElMessageBox.confirm(
      h('div', [
        h('div', lead),
        h('ul', { class: 'confirm-scope-list' }, names.map((name) => h('li', name))),
      ]),
      t('common.app.views.secBinding.emptyAllowTitle'),
      { confirmButtonText: t('common.app.views.secBinding.emptyAllowOk'), cancelButtonText: t('common.app.views.secBinding.cancel'), type: 'warning' },
    )
    return true
  } catch {
    return false
  }
}
// 清空全部策略的保存确认：规则模式的保存是按提交集全量替换，把四阶段分区全部
// 取消勾选后保存 = WAF / CC 防护 / 信任名单 / IP 访问控制整族对该规则失效。
// 披露形态同设计规范 §20 后果清单（.confirm-scope-lead / .confirm-scope-list
// 全局单源，逐条独立成行）；取消 = 不提交、弹框由 ElMessageBox 自行保持。
const confirmUnbindAll = async (rule: BindingEditorRule): Promise<boolean> => {
  try {
    await ElMessageBox.confirm(
      h('div', [
        h('p', { class: 'confirm-scope-lead' }, t('common.app.views.secBinding.unbindAllLead', { rule: rule.name })),
        h('ul', { class: 'confirm-scope-list' }, [
          t('common.app.views.secBinding.unbindAllLossWaf'),
          t('common.app.views.secBinding.unbindAllLossCc'),
          t('common.app.views.secBinding.unbindAllLossTrust'),
          t('app.security.policies.responseHeaders.unbindAllLoss'),
        ].map((item) => h('li', item))),
      ]),
      t('common.app.views.secBinding.unbindAllTitle'),
      { confirmButtonText: t('common.app.views.secBinding.unbindAllOk'), cancelButtonText: t('common.app.views.secBinding.cancel'), type: 'warning' },
    )
    return true
  } catch {
    return false
  }
}
const submit = async (): Promise<void> => {
  if (props.readonly) return
  if (props.mode === 'rule') {
    const rule = props.rule
    if (!rule) return
    if (ruleModeTotal.value > MAX_POLICIES_PER_RULE) {
      toast.warning(t('common.app.views.secBinding.ruleTotalExceeded', { max: MAX_POLICIES_PER_RULE, count: ruleModeTotal.value }))
      return
    }
    // 可用性变更披露：原本有绑定、本次清空全部选择 → 保存即整族解绑，先确认。
    if (needsUnbindAllConfirm(props.bindings[rule.caddy_id], ruleModeTotal.value) && !(await confirmUnbindAll(rule))) return
    if (emptyAllowSelected.value.length > 0) {
      const lead = t('common.app.views.secBinding.emptyAllowRuleLead', { rule: rule.name })
      if (!(await confirmEmptyAllow(lead, emptyAllowSelected.value.map((policy) => defaultPresetRowLabel(policy, 'name', t))))) return
    }
    const selectedResponsePolicy = props.policies.find((policy) => policy.id === bindResponseHeaders.value[0])
    if (selectedResponsePolicy && !responseHeadersBindingSupportsRule(selectedResponsePolicy, rule)) {
      toast.error(t('app.security.policies.responseHeaders.bindingHstsTls'))
      return
    }
    saving.value = true
    try {
      // mixed 不携带提交：后端按提交集全量替换绑定（携带 mixed 会被拒绝，不含
      // mixed 的提交会静默剥离）；存在已绑 mixed 时保存按钮已禁用，不会走到这里。
      // 提交序 = 基线执行序保留：PUT 语义是「提交序即执行序」，基线
      // （props.bindings rank 序）中仍被选中的成员按基线相对位次展平——用户在
      // 策略向导自定义的交错执行序不再被阶段聚集展平静默重置；新增成员锚定其
      // 阶段首个已绑基线成员之后（无锚点按阶段桶序尾插）；阶段 2 唯一门仍按
      // 界面可见首条切片。零改动保存 → 提交序与基线逐位一致（幂等）。
      // 响应经 showSaveResult 统一呈现：退化 200（DB 已提交
      // 但 Caddy 应用失败）带 message 后缀时必须常驻警告，原实现丢弃返回值。
      // 托管策略兜底并回（DS-SN-11）：全量替换不得丢掉场景页建立的绑定——按该策略
      // 的阶段并回对应桶，再展平（阶段归属决定执行序，并回后再展平与正常选择同形）。
      const boundIds = (props.bindings[rule.caddy_id] || []).map((b) => b.policy_id)
      const keepManaged = (stage: SecurityPolicyType, ids: number[]): number[] =>
        withManagedBound(
          props.policies.filter((policy) => policyTypeById.value.get(policy.id) === stage),
          boundIds,
          ids,
        )
      const res = await request.put<APIResponse>(`/security/rules/${encodeURIComponent(rule.caddy_id)}/policies`, {
        policy_ids: flattenBindingOrder(boundIds, [
          { stage: 'stage0', ids: keepManaged('stage0', bindStage0.value) },
          { stage: 'stage1', ids: keepManaged('stage1', bindStage1.value) },
          { stage: 'stage2', ids: bindStage2.value.slice(0, 1) },
          { stage: 'stage3', ids: keepManaged('stage3', bindStage3.value) },
          { stage: 'response_headers', ids: bindResponseHeaders.value.slice(0, 1) },
        ]),
      })
      showSaveResult(res, t('common.app.views.secBinding.savedToast'))
      emit('update:modelValue', false)
      emit('saved')
    } catch (error: unknown) {
      // 错误提示已由全局拦截器展示
      console.error('save rule bindings failed', error)
    } finally {
      saving.value = false
    }
    return
  }

  // 策略模式：全量重置该策略的绑定集——策略侧批量端点一次提交（
  // 原逐规则 PUT 规则侧全量端点，每条独立全链渲染，N 规则=N×~500ms；bulk
  // 单事务只增删本策略绑定行、不触碰兄弟绑定，语义与原循环一致，单渲染）。
  const pid = props.policyId
  if (pid == null) return
  const selected = new Set(pickerSelected.value)
  const toBind: string[] = []
  const toUnbind: string[] = []
  for (const rule of pickerCandidateRules.value) {
    const current = (props.bindings[rule.caddy_id] || []).map((b) => b.policy_id)
    const has = current.includes(pid)
    const want = selected.has(rule.caddy_id)
    if (has === want) continue
    if (want) toBind.push(rule.caddy_id)
    else toUnbind.push(rule.caddy_id)
  }
  if (currentResponsePolicy.value) {
    const conflicting = toBind.map((caddyId) => responseBindingConflictText(props.bindings[caddyId] || [])).filter((text) => text !== '')
    if (conflicting.length > 0) {
      toast.error(conflicting.join(t('app.security.policies.common.sepSemi')))
      return
    }
    const unsupported = toBind.some((caddyId) => {
      const rule = props.rules.find((item) => item.caddy_id === caddyId)
      return !!rule && !responseHeadersBindingSupportsRule(currentResponsePolicy.value!, rule)
    })
    if (unsupported) {
      toast.error(t('app.security.policies.responseHeaders.bindingHstsTls'))
      return
    }
  }
  if (toBind.length === 0 && toUnbind.length === 0) {
    toast.info(t('common.app.views.secBinding.noChanges'))
    emit('update:modelValue', false)
    return
  }
  if (currentPolicyEmptyAllow.value && toBind.length > 0) {
    const lead = t('common.app.views.secBinding.emptyAllowPolicyLead', { policy: props.policyName ?? '' })
    const names = toBind.map((id) => pickerCandidateRules.value.find((rule) => rule.caddy_id === id)?.name ?? id)
    if (!(await confirmEmptyAllow(lead, names))) return
  }
  saving.value = true
  try {
    // bulk 端点单次 bind+unbind 合计 ≤100——按方向分片提交（每片 ≤100
    // 天然满足合计上限）；端点幂等，部分失败后重试安全。
    // 逐片响应必须汇总后再呈现——原实现只保留末片，早先分片的退化
    // 200（DB 已提交但 Caddy 应用失败）被覆盖，常驻警告丢失。
    const responses: Array<APIResponse<unknown> | undefined> = []
    for (const ids of chunkForBulk(toBind, SECURITY_BULK_LIMITS.policyBindings)) {
      responses.push(await request.post<APIResponse>(`/security/policies/${pid}/bindings/bulk`, { bind: ids, unbind: [] }))
    }
    for (const ids of chunkForBulk(toUnbind, SECURITY_BULK_LIMITS.policyBindings)) {
      responses.push(await request.post<APIResponse>(`/security/policies/${pid}/bindings/bulk`, { bind: [], unbind: ids }))
    }
    showSaveResult(mergeBulkResults(responses), t('common.app.views.secBinding.updatedCount', { count: toBind.length + toUnbind.length }))
    emit('update:modelValue', false)
    emit('saved')
  } catch (error: unknown) {
    // 与规则侧对齐：原无 catch → 请求失败产生 unhandled
    // rejection（全局拦截器已 toast，这里仅记录并保持弹框可重试）
    console.error('save policy bindings failed', error)
  } finally {
    saving.value = false
  }
}
</script>

<style scoped>
.bind-stage-groups { display: flex; flex-direction: column; }
/* 分区说明块：块级、左对齐、彼此 4px（不再按 inline 并排导致重叠/缩进漂移）。 */
.bind-stage-note.form-hint-below,
.bind-stage-note.form-hint-inline {
  display: block;
  margin: var(--form-note-gap) 0 0;
  white-space: normal;
}
.bind-stage-note.is-warning.form-hint-below,
.bind-stage-note.is-warning.form-hint-inline { color: var(--warning); }
.bind-stage-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.bind-stage-count { font-size: var(--fs-note); color: var(--text-secondary); }
.bind-stage-head-meta { display: inline-flex; align-items: center; gap: 8px; margin-bottom: 12px; }
.bind-state-tag { margin-left: 8px; }

.picker-search { margin-bottom: 0; flex: 1; }
.picker-toolbar { display: flex; align-items: center; gap: 8px; margin-bottom: 12px; }
.picker-proto-filter { width: 104px; flex-shrink: 0; }
.picker-header { display: flex; align-items: center; gap: 12px; padding: 6px 4px; border-bottom: 1px solid var(--surface-hover); }
.picker-header-meta { font-size: var(--fs-note); color: var(--text-muted); }
.picker-list { max-height: min(380px, 50vh); overflow-y: auto; padding: 4px 0; }
.picker-rule-item { padding: 6px 4px; border-bottom: 1px dashed var(--surface-hover); }
.picker-rule-item:last-child { border-bottom: none; }
.picker-rule-main { display: flex; align-items: center; gap: 6px; }
.picker-rule-name { font-weight: 500; color: var(--text-primary); }
.picker-rule-meta { margin-left: 8px; font-size: var(--fs-note); color: var(--text-muted); }
.picker-cap-icon { color: var(--el-color-warning); }
.picker-rule-item :deep(.el-checkbox__label) { display: inline-flex; align-items: center; gap: 8px; }
.picker-proto-tag { margin: 0; flex-shrink: 0; }
.picker-rule-block { color: var(--warning); }
/* 明细行左边缘 = 上方协议标签的左边缘（复选框 14px + 标签内边距 8px = 22px；原 24px
   右偏 2px）。无已绑策略时只有一行「未绑定策略」文字，与标题行之间留出间距。 */
.picker-rule-detail { display: flex; align-items: center; flex-wrap: wrap; gap: 4px; margin: 2px 0 2px 24px; }
.picker-rule-detail.is-empty { margin-top: 8px; }
.picker-bind-group { display: inline-flex; align-items: center; gap: 4px; }
.picker-bind-stage { font-style: normal; font-size: var(--fs-note); color: var(--text-secondary); }
.picker-bind-none { font-size: var(--fs-note); color: var(--text-muted); }

.bind-editor-footer { display: flex; align-items: center; justify-content: space-between; }
.bind-total { font-size: var(--fs-body); color: var(--text-secondary); }
.bind-total.is-over { color: var(--el-color-danger); font-weight: 600; }
.bind-footer-buttons { display: flex; gap: 12px; }

.bind-stage-group--readonly { border-style: dashed; }
.bind-mixed-tags { display: flex; flex-wrap: wrap; gap: 6px; }
.readonly-banner { margin: 0 0 var(--sp-12); padding: var(--sp-8) var(--sp-12); background: var(--el-color-primary-light-9, var(--primary-bg)); color: var(--text-primary, var(--el-text-color-primary)); font-size: var(--fs-note); border-left: 2px solid var(--primary); }
.readonly-bound-list { list-style: none; margin: 0; padding: 0; max-height: 420px; overflow-y: auto; border: 1px solid var(--border-subtle); }
.readonly-bound-item { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-8); padding: var(--sp-8) var(--sp-12); border-bottom: 1px solid var(--border-subtle); }
.readonly-bound-item:last-child { border-bottom: none; }
.readonly-bound-item .picker-rule-meta { margin-left: 0; overflow-wrap: anywhere; }
.readonly-empty { margin-top: var(--sp-12); text-align: center; color: var(--text-secondary); }
</style>
