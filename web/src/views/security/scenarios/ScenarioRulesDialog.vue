<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-rules-dialog" width="min(760px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="List" :title="t('app.security.scenarios.rules.dialogTitle', { name: scenarioNameLabel(scenarioKey) })" tone="primary" />
    </template>

    <!-- 按规则 ID 排除：与场景设置里「回车添加、逐个移除」的多选下拉同款形态（输入规则 ID 回车加入，
         标签上的关闭即移除）；初始化规则不可排除（addScenarioExcludedRuleIds 拒收）。 -->
    <el-form label-position="left" label-width="auto" @submit.prevent>
      <el-form-item :label="t('app.security.scenarios.rules.excludeById')">
        <el-select
          v-model="excludedModel"
          class="scenario-rules-exclude-select"
          style="width: 100%"
          multiple
          filterable
          allow-create
          default-first-option
          :reserve-keyword="false"
          :placeholder="t('app.security.scenarios.rules.phExcludeById')"
        >
          <el-option v-for="rule in excludableOptions" :key="rule.id" :value="rule.id" :label="`${rule.id} — ${rule.label}`" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.rules.noteExcludeById')" />
      </el-form-item>
    </el-form>

    <!-- 左：规则组（复选，默认全选；关掉一组 = 该组全部规则不生效）。右：启用组的规则清单，每条可单独排除。 -->
    <div class="scenario-rules-body">
      <div class="scenario-rules-groups">
        <div class="scenario-rules-col-title">{{ t('app.security.scenarios.rules.groupsColumn') }}</div>
        <el-checkbox
          v-for="group in allGroups"
          :key="group.code"
          class="scenario-rules-group"
          :model-value="group.enabled"
          @change="setGroupEnabled(group.code, $event === true, group.isNew)"
        >
          <span class="scenario-rules-group-name">{{ crsCategoryLabel(group.code) }}</span>
          <span v-if="group.isNew" class="scenario-rules-new-badge">{{ t('app.security.scenarios.rules.newBadge') }}</span>
          <span class="scenario-rules-group-count">{{ group.rules.length }}</span>
        </el-checkbox>
      </div>
      <div class="scenario-rules-list">
        <div class="scenario-rules-col-title">{{ t('app.security.scenarios.rules.rulesColumn') }}</div>
        <el-input v-model="searchQuery" size="small" clearable :placeholder="t('app.security.scenarios.rules.searchPh')" :aria-label="t('app.security.scenarios.rules.searchPh')" class="scenario-rules-search" />
        <el-input v-model="searchQuery" size="small" clearable :placeholder="t('app.security.scenarios.rules.searchPh')" :aria-label="t('app.security.scenarios.rules.searchPh')" class="scenario-rules-search" />
        <div v-if="loading" v-loading="true" class="scenario-rules-list-state"></div>
        <div v-else-if="visibleRules.length === 0" class="scenario-rules-list-state">{{ t('app.security.scenarios.rules.empty') }}</div>
        <div v-else class="scenario-rules-list-scroll">
          <el-checkbox
            v-for="rule in visibleRules"
            :key="rule.id"
            class="scenario-rules-rule"
            :model-value="!work.excluded_rule_ids.includes(rule.id)"
            @change="setRuleExcluded(rule.id, $event !== true)"
          >
            <span class="scenario-rules-rule-id">{{ rule.id }}</span>
            <span class="scenario-rules-rule-msg" :title="rule.fullLabel">{{ rule.label }}</span>
          </el-checkbox>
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
// 场景规则弹框（DS-SN-10）：场景是主线，规则挂在场景下面。编辑在本地工作副本上进行，
// 「确定」才 emit 给页面写意图（DS-SN-3：不调写接口）。存储只记「关掉的组」与
// 「排除的规则 ID」——未出现在任何关闭清单里的组与规则自动视为选中。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { List } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import { crsCategoryLabel } from '@/utils/crsCategories.ts'
import { isInitRuleId } from '@/utils/crsGroups.ts'
import { issueCrsIndexSession, useCrsRuleIndex } from '@/composables/useCrsRuleIndex.ts'
import {
  SCENARIO_ATTACK_TYPE_CODES,
  addScenarioExcludedRuleIds,
  removeScenarioExcludedRuleId,
  scenarioNameLabel,
  scenarioExtraCategoryCodes,
  scenarioFilterVisibleRules,
  type ScenarioRuleParams,
} from './scenarioVocabulary.ts'

const props = defineProps<{
  visible: boolean
  scenarioKey: string
  params: ScenarioRuleParams
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  'save-rules': [params: ScenarioRuleParams]
}>()

const { t } = useI18n()
// 规则索引单例（与策略向导的规则组选择共用一份，首次打开时取一次）。
const directory = useCrsRuleIndex()
const index = directory.options

// 工作副本：attack_types 为空 = 全部启用（与后端同口径）；excluded_rule_ids = 单条排除。
// 弹框内两键恒为数组（意图里它们可缺省），编辑函数不用再处理 undefined。
type RuleWork = { attack_types: string[]; excluded_rule_ids: string[]; excluded_categories: string[] }
const work = ref<RuleWork>({ attack_types: [], excluded_rule_ids: [], excluded_categories: [] })
const searchQuery = ref('')

// 只展示请求方向评估组里的规则；初始化规则（901xxx）后端硬拒排除，不出现在清单里
// （与摘要计算 scenarioRuleSelection 同一口径）。
const groups = computed(() =>
  SCENARIO_ATTACK_TYPE_CODES.map((code) => {
    const rules = index.value.filter((rule) => rule.category === code && !isInitRuleId(rule.id))
    const enabled = work.value.attack_types.length === 0 || work.value.attack_types.includes(code)
    return { code, rules, enabled }
  }).filter((group) => group.rules.length > 0),
)
const extraGroups = computed(() =>
  scenarioExtraCategoryCodes(index.value.map((r) => r.category)).map((code) => {
    const rules = index.value.filter((rule) => rule.category === code && !isInitRuleId(rule.id))
    return { code, rules, enabled: !work.value.excluded_categories.includes(code), isNew: true }
  }).filter((group) => group.rules.length > 0),
)
const allGroups = computed(() => [...groups.value.map((g) => ({ ...g, isNew: false })), ...extraGroups.value])
const visibleRules = computed(() => scenarioFilterVisibleRules(allGroups.value.filter((group) => group.enabled).flatMap((group) => group.rules), searchQuery.value))
const loading = directory.loading
// 排除下拉的候选：全部可评估规则（含已被整组关掉的组里的规则——按 ID 排除不依赖组是否启用）。
const excludableOptions = computed(() => index.value.filter((rule) => !isInitRuleId(rule.id)))
// 下拉双向绑定：写入时经 addScenarioExcludedRuleIds 过滤（拒收初始化规则、去重）。
const excludedModel = computed<string[]>({
  get: () => work.value.excluded_rule_ids,
  set: (ids: string[]) => {
    work.value.excluded_rule_ids = addScenarioExcludedRuleIds([], ids)
  },
})

watch(
  () => props.visible,
  (open) => {
    if (!open) return
    work.value = { attack_types: [...(props.params.attack_types ?? [])], excluded_rule_ids: [...(props.params.excluded_rule_ids ?? [])], excluded_categories: [...(props.params.excluded_categories ?? [])] } satisfies RuleWork
    searchQuery.value = ''
    void directory.ensureForDialog(issueCrsIndexSession())
  },
  { immediate: true },
)

const setGroupEnabled = (code: string, on: boolean, isExtra = false): void => {
  if (isExtra) {
    work.value.excluded_categories = on ? work.value.excluded_categories.filter((c) => c !== code) : (work.value.excluded_categories.includes(code) ? work.value.excluded_categories : [...work.value.excluded_categories, code])
    return
  }
  const all = SCENARIO_ATTACK_TYPE_CODES
  // 存储只记启用的组；「全部启用」存空清单。从全选里关掉一组时，先把其余组显式写出来。
  const current = work.value.attack_types.length === 0 ? [...all] : [...work.value.attack_types]
  work.value.attack_types = on ? (current.includes(code) ? current : [...current, code]) : current.filter((c) => c !== code)
  // 全部又都启用 → 回到空清单（规则库新增的组才会自动视为选中）。
  if (work.value.attack_types.length === all.length) work.value.attack_types = []
}

const setRuleExcluded = (id: string, excluded: boolean): void => {
  work.value.excluded_rule_ids = excluded ? addScenarioExcludedRuleIds(work.value.excluded_rule_ids, [id]) : removeScenarioExcludedRuleId(work.value.excluded_rule_ids, id)
}

const confirmRules = (): void => {
  emit('save-rules', { attack_types: [...work.value.attack_types], excluded_rule_ids: [...work.value.excluded_rule_ids], excluded_categories: [...work.value.excluded_categories] })
  emit('update:visible', false)
}
</script>

<style scoped>
.scenario-rules-body { display: grid; grid-template-columns: 240px minmax(0, 1fr); gap: var(--sp-16); margin-top: var(--sp-8); align-items: start; }
.scenario-rules-groups, .scenario-rules-list { display: flex; flex-direction: column; gap: var(--sp-2); min-width: 0; }
.scenario-rules-col-title { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); padding-bottom: var(--sp-4); margin-bottom: var(--sp-4); border-bottom: 1px solid var(--border); }
/* 两栏各自限高滚动：规则组 15 行与规则 397 条都不会把底部说明顶出弹框。 */
.scenario-rules-groups { max-height: 420px; overflow-y: auto; }
.scenario-rules-list-scroll { max-height: 420px; overflow-y: auto; display: flex; flex-direction: column; gap: var(--sp-2); }
.scenario-rules-group { height: var(--control-h); }
.scenario-rules-group-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.scenario-rules-group-count { color: var(--text-secondary); margin-left: var(--sp-8); font-variant-numeric: tabular-nums; }
/* 规则行撑满右栏：复选框标签占满整行，ID 定宽、说明占余量并可截断（全文经 title 悬浮）。 */
/* 规则行：去掉 .el-checkbox 默认的 margin-right（给多选并排留的 30px；纵向列表里
 * 每行多出这一段就是右栏横向滚动条的来源，2026-12-28 实测 scrollWidth−clientWidth=30）。 */
.scenario-rules-rule { width: 100%; min-height: var(--control-h); height: auto; margin-right: 0; }
.scenario-rules-rule :deep(.el-checkbox__label) { display: flex; flex: 1; min-width: 0; align-items: baseline; gap: var(--sp-8); white-space: normal; }
.scenario-rules-rule-id { color: var(--text-primary); min-width: 64px; font-variant-numeric: tabular-nums; flex: none; }
/* 描述列撑满 ID 之后的余量（flex:1）；只给 label 设 flex 时本列会按内容收缩、右栏整片留白。 */
.scenario-rules-rule-msg { color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; flex: 1 1 auto; }
.scenario-rules-list-state { min-height: 120px; }
.scenario-rules-search { margin-bottom: var(--sp-4); }
.scenario-rules-new-badge { flex: none; font-size: var(--fs-caption); color: var(--text-secondary); border: 1px solid var(--el-border-color-lighter); padding: 0 var(--sp-4); margin-left: var(--sp-4); }
.scenario-rules-search { margin-bottom: var(--sp-4); }
.scenario-rules-new-badge { flex: none; font-size: var(--fs-caption); color: var(--text-secondary); border: 1px solid var(--el-border-color-lighter); padding: 0 var(--sp-4); margin-left: var(--sp-4); }
</style>
