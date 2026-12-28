<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-rules-dialog" width="min(760px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="List" :title="t('app.security.scenarios.rules.dialogTitle', { name: scenarioNameLabel(scenarioKey) })" tone="primary" />
    </template>

    <!-- 左：规则组清单（上方固定规则组，下方扩展分类；复选框只启停、点行只选中查看，彻底解耦）。
         右：选中组规则；搜索非空时跨全部组（含未启用组）匹配，勾选未启用组的规则会开启所属组并提示。 -->
    <div class="scenario-rules-body">
      <div class="scenario-rules-groups">
        <div class="scenario-rules-col-title">{{ t('app.security.scenarios.rules.groupsColumn') }}</div>
        <div class="scenario-rules-groups-scroll">
          <div
            v-for="group in groups"
            :key="group.code"
            class="scenario-rules-group-row"
            :class="{ 'is-active': selectedGroupCode === group.code }"
            @click="selectedGroupCode = group.code"
          >
            <el-checkbox
              class="scenario-rules-group-check"
              :model-value="group.enabled"
              :aria-label="crsCategoryLabel(group.code)"
              @click.stop
              @change="setGroupEnabled(group, $event === true)"
            ></el-checkbox>
            <span class="scenario-rules-group-name">{{ crsCategoryLabel(group.code) }}</span>
            <span class="scenario-rules-group-count">{{ group.rules.length }}</span>
          </div>
          <div v-if="extraGroups.length > 0" class="scenario-rules-subheader">{{ t('app.security.scenarios.rules.extraGroupsSubheader') }}</div>
          <div
            v-for="group in extraGroups"
            :key="group.code"
            class="scenario-rules-group-row"
            :class="{ 'is-active': selectedGroupCode === group.code }"
            @click="selectedGroupCode = group.code"
          >
            <el-checkbox
              class="scenario-rules-group-check"
              :model-value="group.enabled"
              :aria-label="crsCategoryLabel(group.code)"
              @click.stop
              @change="setGroupEnabled(group, $event === true)"
            ></el-checkbox>
            <span class="scenario-rules-group-name">{{ crsCategoryLabel(group.code) }}</span>
            <span class="scenario-rules-group-count">{{ group.rules.length }}</span>
          </div>
        </div>
      </div>
      <div class="scenario-rules-list">
        <div class="scenario-rules-col-title scenario-rules-col-title-row">
          <span>{{ rightColumnTitle }}</span>
          <StatusTag v-if="selectedGroupDisabled && searchQuery.trim() === ''" tone="info" disable-transitions>{{ t('app.security.scenarios.rules.groupDisabledHint') }}</StatusTag>
        </div>
        <el-input v-model="searchQuery" size="small" clearable :placeholder="t('app.security.scenarios.rules.searchOrExcludePh')" :aria-label="t('app.security.scenarios.rules.searchOrExcludePh')" class="scenario-rules-search" />
        <div class="scenario-rules-list-scroll">
          <div v-if="loading" v-loading="true" class="scenario-rules-list-state"></div>
          <div v-else-if="displayedRules.length === 0" class="scenario-rules-list-state">{{ searchQuery.trim() !== '' ? t('app.security.scenarios.rules.noSearchResult') : t('app.security.scenarios.rules.empty') }}</div>
          <template v-else>
            <el-checkbox
              v-for="rule in displayedRules"
              :key="rule.id"
              class="scenario-rules-rule"
              :model-value="isRuleEffectiveOn(rule)"
              @change="onRuleToggle(rule, $event === true)"
            >
              <span class="scenario-rules-rule-id">{{ rule.id }}</span>
              <span class="scenario-rules-rule-msg" :title="rule.fullLabel">{{ rule.label }}</span>
              <span v-if="searchQuery.trim() !== ''" class="scenario-rules-rule-group">{{ rule.groupName }}</span>
            </el-checkbox>
          </template>
        </div>
      </div>
    </div>
    <FormNote block :text="t('app.security.scenarios.rules.noteDefaultAll')" />

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
      <el-button size="default" type="primary" @click="confirmRules">{{ t('app.security.scenarios.common.confirm') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 场景规则弹框（DS-SN-10 修订）：编辑在本地工作副本上进行，「确定」才 emit save-rules（DS-SN-3）。
// work.attack_types 始终代表本地勾选的固定组集合；attackTypesTouched / excludedCategoriesTouched 只控制
// confirm 是否把对应数组写回（未动保持 params 原值 = 继续跟档）。勾选未启用组的规则会自动开启所属组并提示。
import {computed, ref, watch, onMounted} from 'vue'
import { useI18n } from 'vue-i18n'
import { toast } from '@/utils/feedback'
import { List } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { crsCategoryLabel } from '@/utils/crsCategories.ts'
import { isInitRuleId } from '@/utils/crsGroups.ts'
import { cleanCrsRuleMsg } from '@/utils/crsRuleMsg.ts'
import { issueCrsIndexSession, useCrsRuleIndex } from '@/composables/useCrsRuleIndex.ts'
import { refreshCrsRuleMsgZh } from '@/utils/crsRuleMsg.ts'
onMounted(() => { void refreshCrsRuleMsgZh() })
import {
  SCENARIO_ATTACK_TYPE_CODES,
  addScenarioExcludedRuleIds,
  removeScenarioExcludedRuleId,
  scenarioNameLabel,
  scenarioExtraCategoryCodes,
  type ScenarioRuleParams,
} from './scenarioVocabulary.ts'

type RuleWork = { attack_types: string[]; excluded_rule_ids: string[]; excluded_categories: string[] }
interface ScenarioRuleToggleResult extends RuleWork { autoEnabledGroup: boolean }
interface ScenarioRuleDisplayItem { id: string; label: string; fullLabel: string; groupCode: string; groupName: string }
interface ScenarioRuleGroupItem { code: string; isExtra: boolean; enabled: boolean; rules: Array<{ id: string; label: string; fullLabel: string }> }

function buildInitialRulesWork(params: ScenarioRuleParams, levelDefaults: Record<string, unknown> | undefined, allFixedCodes: readonly string[]): RuleWork {
  const savedTypes = params.attack_types
  const recommendedTypes = levelDefaults?.attack_types
  const recommended = Array.isArray(recommendedTypes) && recommendedTypes.length > 0
    ? recommendedTypes.filter((code): code is string => typeof code === 'string')
    : []
  const initialTypes = Array.isArray(savedTypes) && savedTypes.length > 0
    ? savedTypes.filter((code): code is string => typeof code === 'string')
    : (recommended.length > 0 ? recommended : [...allFixedCodes])
  const levelExcluded = levelDefaults?.excluded_categories
  const excludedCategories = Array.isArray(params.excluded_categories)
    ? [...params.excluded_categories]
    : Array.isArray(levelExcluded)
      ? levelExcluded.filter((code): code is string => typeof code === 'string')
      : []
  return {
    attack_types: [...initialTypes],
    excluded_rule_ids: [...(params.excluded_rule_ids ?? [])],
    excluded_categories: excludedCategories,
  }
}

function applyScenarioGroupToggle(current: RuleWork, code: string, isExtra: boolean, on: boolean): RuleWork {
  if (isExtra) {
    const excludedCategories = on
      ? current.excluded_categories.filter((c) => c !== code)
      : (current.excluded_categories.includes(code) ? [...current.excluded_categories] : [...current.excluded_categories, code])
    return { attack_types: [...current.attack_types], excluded_rule_ids: [...current.excluded_rule_ids], excluded_categories: excludedCategories }
  }
  const attackTypes = on
    ? (current.attack_types.includes(code) ? [...current.attack_types] : [...current.attack_types, code])
    : current.attack_types.filter((c) => c !== code)
  return { attack_types: attackTypes, excluded_rule_ids: [...current.excluded_rule_ids], excluded_categories: [...current.excluded_categories] }
}

function applyScenarioRuleToggle(current: RuleWork, group: { code: string; isExtra: boolean; enabled: boolean }, ruleId: string, checked: boolean): ScenarioRuleToggleResult {
  if (!checked) {
    const excludedRuleIds = group.enabled ? addScenarioExcludedRuleIds(current.excluded_rule_ids, [ruleId]) : [...current.excluded_rule_ids]
    return { attack_types: [...current.attack_types], excluded_categories: [...current.excluded_categories], excluded_rule_ids: excludedRuleIds, autoEnabledGroup: false }
  }
  const excludedRuleIds = removeScenarioExcludedRuleId(current.excluded_rule_ids, ruleId)
  if (group.enabled) {
    return { attack_types: [...current.attack_types], excluded_categories: [...current.excluded_categories], excluded_rule_ids: excludedRuleIds, autoEnabledGroup: false }
  }
  if (group.isExtra) {
    return {
      attack_types: [...current.attack_types],
      excluded_categories: current.excluded_categories.filter((c) => c !== group.code),
      excluded_rule_ids: excludedRuleIds,
      autoEnabledGroup: true,
    }
  }
  return {
    attack_types: current.attack_types.includes(group.code) ? [...current.attack_types] : [...current.attack_types, group.code],
    excluded_categories: [...current.excluded_categories],
    excluded_rule_ids: excludedRuleIds,
    autoEnabledGroup: true,
  }
}

function filterRulesForDisplay(groupList: readonly ScenarioRuleGroupItem[], query: string, selectedCode: string, groupLabelOf: (code: string) => string): ScenarioRuleDisplayItem[] {
  const q = query.trim().toLowerCase()
  if (q !== '') {
    return groupList.flatMap((group) => {
      const groupName = groupLabelOf(group.code)
      return group.rules
        .filter((rule) => rule.id.toLowerCase().includes(q) || rule.label.toLowerCase().includes(q) || rule.fullLabel.toLowerCase().includes(q))
        .map((rule) => ({ id: rule.id, label: rule.label, fullLabel: rule.fullLabel, groupCode: group.code, groupName }))
    })
  }
  const selected = groupList.find((group) => group.code === selectedCode)
  if (!selected) return []
  const groupName = groupLabelOf(selected.code)
  return selected.rules.map((rule) => ({ id: rule.id, label: rule.label, fullLabel: rule.fullLabel, groupCode: selected.code, groupName }))
}

const props = defineProps<{
  visible: boolean
  scenarioKey: string
  params: ScenarioRuleParams
  /** 当前生效档（调用方传入；推荐启用组集从 levelDefaults 读取）。 */
  level?: string
  /** 当前档推荐参数 map，含 attack_types 推荐分类码数组。 */
  levelDefaults?: Record<string, unknown>
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  'save-rules': [params: ScenarioRuleParams]
}>()

const { t } = useI18n()
// 规则索引单例（与策略向导的规则组选择共用一份，首次打开时取一次）。
const directory = useCrsRuleIndex()
const index = directory.options

const work = ref<RuleWork>({ attack_types: [], excluded_rule_ids: [], excluded_categories: [] })
const attackTypesTouched = ref(false)
const excludedCategoriesTouched = ref(false)
const searchQuery = ref('')
const selectedGroupCode = ref('')

// 只展示有真实描述（msg）的检测规则：CRS 每个文件头部的 Paranoia Level 跳过控制规则（如 911011）无 msg，
// 不作为可单独排除的检测规则平铺（避免整列显示成分类同名）。
const hasRuleMsg = (id: string): boolean => cleanCrsRuleMsg(directory.byId.value.get(id)?.msg ?? '') !== ''
const listableRules = (code: string) => index.value.filter((rule) => rule.category === code && !isInitRuleId(rule.id) && hasRuleMsg(rule.id))

const groups = computed<ScenarioRuleGroupItem[]>(() =>
  SCENARIO_ATTACK_TYPE_CODES.map((code) => ({
    code,
    isExtra: false,
    rules: listableRules(code),
    enabled: work.value.attack_types.includes(code),
  })).filter((group) => group.rules.length > 0),
)
const extraGroups = computed<ScenarioRuleGroupItem[]>(() =>
  scenarioExtraCategoryCodes(index.value.map((r) => r.category)).map((code) => ({
    code,
    isExtra: true,
    rules: listableRules(code),
    enabled: !work.value.excluded_categories.includes(code),
  })).filter((group) => group.rules.length > 0),
)
const allGroups = computed<ScenarioRuleGroupItem[]>(() => [...groups.value, ...extraGroups.value])

const displayedRules = computed(() => filterRulesForDisplay(allGroups.value, searchQuery.value, selectedGroupCode.value, crsCategoryLabel))
const selectedGroupDisabled = computed(() => {
  const group = allGroups.value.find((item) => item.code === selectedGroupCode.value)
  return group !== undefined && !group.enabled
})
const rightColumnTitle = computed(() => {
  if (searchQuery.value.trim() !== '') return t('app.security.scenarios.rules.searchResultTitle', { n: displayedRules.value.length })
  const group = allGroups.value.find((item) => item.code === selectedGroupCode.value)
  return group ? `${crsCategoryLabel(group.code)} · ${group.rules.length}` : t('app.security.scenarios.rules.rulesColumn')
})

const isGroupWorkEnabled = (group: { code: string; isExtra: boolean }): boolean =>
  group.isExtra ? !work.value.excluded_categories.includes(group.code) : work.value.attack_types.includes(group.code)

const isRuleEffectiveOn = (rule: { id: string; groupCode: string }): boolean => {
  const group = allGroups.value.find((item) => item.code === rule.groupCode)
  return group !== undefined && isGroupWorkEnabled(group) && !work.value.excluded_rule_ids.includes(rule.id)
}

const loading = directory.loading
watch(
  () => props.visible,
  (open) => {
    if (!open) return
    work.value = buildInitialRulesWork(props.params, props.levelDefaults, SCENARIO_ATTACK_TYPE_CODES)
    attackTypesTouched.value = false
    excludedCategoriesTouched.value = false
    searchQuery.value = ''
    selectedGroupCode.value = allGroups.value[0]?.code ?? ''
    void directory.ensureForDialog(issueCrsIndexSession())
  },
  { immediate: true },
)

// 索引异步到位后，确保选中组仍指向真实存在的第一个组。
watch(allGroups, (list) => {
  if (!list.some((group) => group.code === selectedGroupCode.value)) selectedGroupCode.value = list[0]?.code ?? ''
})

const setGroupEnabled = (group: { code: string; isExtra: boolean }, on: boolean): void => {
  work.value = applyScenarioGroupToggle(work.value, group.code, group.isExtra, on)
  if (group.isExtra) excludedCategoriesTouched.value = true
  else attackTypesTouched.value = true
}

const onRuleToggle = (rule: { id: string; groupCode: string }, checked: boolean): void => {
  const group = allGroups.value.find((item) => item.code === rule.groupCode)
  if (!group) return
  const groupEnabled = isGroupWorkEnabled(group)
  if (!checked && !groupEnabled) return
  const next = applyScenarioRuleToggle(work.value, { code: group.code, isExtra: group.isExtra, enabled: groupEnabled }, rule.id, checked)
  work.value = { attack_types: next.attack_types, excluded_categories: next.excluded_categories, excluded_rule_ids: next.excluded_rule_ids }
  if (next.autoEnabledGroup) {
    if (group.isExtra) excludedCategoriesTouched.value = true
    else attackTypesTouched.value = true
    toast.info(t('app.security.scenarios.rules.groupAutoEnabledHint', { group: crsCategoryLabel(group.code) }))
  }
}

const confirmRules = (): void => {
  if (attackTypesTouched.value && work.value.attack_types.length === 0) {
    toast.warning(t('app.security.scenarios.rules.atLeastOneGroup'))
    return
  }
  const merged: ScenarioRuleParams & Record<string, unknown> = { ...(props.params), excluded_rule_ids: [...work.value.excluded_rule_ids] }
  if (attackTypesTouched.value) merged.attack_types = [...work.value.attack_types]
  if (excludedCategoriesTouched.value) merged.excluded_categories = [...work.value.excluded_categories]
  emit('save-rules', merged)
  emit('update:visible', false)
}
</script>

<style scoped>
.scenario-rules-body { display: grid; grid-template-columns: 240px minmax(0, 1fr); gap: var(--sp-16); margin-top: var(--sp-8); align-items: start; }
.scenario-rules-groups, .scenario-rules-list { display: flex; flex-direction: column; gap: var(--sp-4); min-width: 0; height: 460px; }
.scenario-rules-col-title { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); padding-bottom: var(--sp-4); margin-bottom: var(--sp-4); border-bottom: 1px solid var(--border); }
.scenario-rules-col-title-row { display: flex; align-items: center; justify-content: space-between; gap: var(--sp-8); }
.scenario-rules-groups-scroll, .scenario-rules-list-scroll { flex: 1; min-height: 0; overflow-y: auto; }
.scenario-rules-list-scroll { display: flex; flex-direction: column; gap: var(--sp-2); }
.scenario-rules-subheader { font-size: var(--fs-caption); color: var(--text-secondary); padding: var(--sp-4) var(--sp-8); }
.scenario-rules-group-row { display: flex; align-items: center; gap: var(--sp-8); padding: var(--sp-6) var(--sp-8); min-height: var(--control-h); cursor: pointer; border-radius: 0; }
.scenario-rules-group-row:hover { background: var(--surface-hover); }
.scenario-rules-group-row.is-active { background: var(--el-color-primary-light-9, var(--surface-hover)); }
.scenario-rules-group-check { flex: none; margin-right: 0; }
.scenario-rules-group-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.scenario-rules-group-count { color: var(--text-secondary); font-variant-numeric: tabular-nums; }
/* 规则行：去掉 .el-checkbox 默认的 margin-right（纵向列表每行多出 30px 会产生横向滚动条）。 */
.scenario-rules-rule { width: 100%; min-height: var(--control-h); height: auto; margin-right: 0; }
.scenario-rules-rule :deep(.el-checkbox__label) { display: flex; flex: 1; min-width: 0; align-items: baseline; gap: var(--sp-8); white-space: normal; }
.scenario-rules-rule-id { color: var(--text-primary); min-width: 64px; font-variant-numeric: tabular-nums; flex: none; }
.scenario-rules-rule-msg { color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; flex: 1 1 auto; }
.scenario-rules-rule-group { flex: none; font-size: var(--fs-caption); color: var(--text-secondary); }
.scenario-rules-list-state { min-height: 120px; }
.scenario-rules-search { margin-bottom: var(--sp-4); flex: none; }
</style>
