<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-rule-packs-dialog" width="min(1040px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="Umbrella" :title="t('app.security.scenarios.rulePacks.dialogTitle', { name: scenarioNameLabel(scenarioKey) })" tone="primary" />
    </template>

    <!-- 左：规则库（复选，默认全选；关掉一个库 = 该库全部规则不生效）。右：选中库的规则清单，每条可单独排除。
         规则的类型由所属的库决定（商业 WAF 规则集 = 普通 WAF 规则，虚拟补丁库 = 虚拟补丁），不另设字段。 -->
    <div class="scenario-rules-body">
      <div class="scenario-rules-groups">
        <div class="scenario-rules-col-title">{{ t('app.security.scenarios.rulePacks.packsColumn') }}</div>
        <el-checkbox
          v-for="entry in orderedPacks"
          :key="entry.pack.pack_id"
          class="scenario-rules-group"
          :model-value="entry.enabled"
          @change="setPackEnabled(entry.pack.pack_id, $event === true)"
        >
          <span class="scenario-rules-group-name" :title="packTitle(entry.pack)">{{ packTitle(entry.pack) }}</span>
          <span class="scenario-rules-group-count">{{ entry.pack.rules.length }}</span>
        </el-checkbox>
      </div>
      <div class="scenario-rules-list">
        <div class="scenario-rules-col-title">{{ t('app.security.scenarios.rulePacks.rulesColumn') }}</div>
        <div v-if="visibleRules.length === 0" class="scenario-rules-list-state">{{ t('app.security.scenarios.rules.empty') }}</div>
        <div v-else class="scenario-rules-list-scroll">
          <div v-for="entry in enabledPacks" :key="entry.pack.pack_id" class="scenario-rules-pack-block">
            <div class="scenario-rules-pack-head">{{ packTitle(entry.pack) }}</div>
            <el-checkbox
              v-for="rule in entry.rules"
              :key="rule.rule_id"
              class="scenario-rules-rule"
              :model-value="!entry.excludedRuleIds.includes(rule.rule_id)"
              @change="setRuleExcluded(entry.pack.pack_id, rule.rule_id, $event !== true)"
            >
              <span class="scenario-rules-rule-id">{{ rule.rule_id }}</span>
              <StatusTag :tone="ruleSeverityTone(rule.severity)" disable-transitions>{{ severityLabel(rule.severity) }}</StatusTag>
              <span class="scenario-rules-rule-msg" :title="ruleTitle(rule)">{{ ruleTitle(rule) }}</span>
              <span v-if="rule.cve_ids.length > 0" class="scenario-rules-rule-cve">{{ rule.cve_ids.join(' ') }}</span>
            </el-checkbox>
          </div>
        </div>
      </div>
    </div>
    <FormNote block :text="t('app.security.scenarios.rulePacks.noteDefaultAll')" />

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
      <el-button size="default" type="primary" @click="confirmRules">{{ t('app.security.scenarios.common.confirm') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 虚拟补丁规则弹框（DS-SN-15）：左侧规则库、右侧选中库的规则清单。编辑在本地工作副本上
// 进行，「确定」才 emit 给页面写意图（不调写接口）。存储只记「关掉的库」与「按库排除的
// 规则 ID」——未出现在关闭清单里的库与规则自动视为选中（规则库升级新增的规则同样生效）。
// 只展示透明元数据（标题、严重程度、CVE 编号），不显示规则正文。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Umbrella } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { ruleSeverityTone } from '@/utils/statusTone'
import {
  scenarioNameLabel,
  scenarioRulePackSelection,
  scenarioRulePackParamsFromSelection,
  type ScenarioRulePackLike,
  type ScenarioRulePackRuleLike,
  type ScenarioRulePackSelection,
} from './scenarioVocabulary.ts'

const props = defineProps<{
  visible: boolean
  scenarioKey: string
  /** 意图里该场景的参数（只记关掉的；缺省 = 全选）。 */
  params: unknown
  /** 节点已安装的规则库目录（来自 /license 的 rule_packs）。 */
  catalog: readonly ScenarioRulePackLike[]
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  'save-rules': [params: { disabled_packs: string[]; excluded_rules: Record<string, string[]> }]
}>()

const { t, locale } = useI18n()
const en = computed(() => locale.value === 'en')

const work = ref<ScenarioRulePackSelection>({ packs: [] })

const orderedPacks = computed(() => work.value.packs)
const enabledPacks = computed(() => work.value.packs.filter((p) => p.enabled))
const visibleRules = computed(() => enabledPacks.value.flatMap((p) => p.rules))

const packTitle = (pack: ScenarioRulePackLike): string => (en.value ? pack.name_en : pack.name_zh)
const ruleTitle = (rule: ScenarioRulePackRuleLike): string => (en.value ? rule.name_en : rule.name_zh)
const severityLabel = (severity: string): string => t(`app.security.scenarios.rulePacks.severity.${severity || 'low'}`)

watch(
  () => props.visible,
  (open) => {
    if (!open) return
    work.value = scenarioRulePackSelection(props.params, props.catalog)
  },
  { immediate: true },
)

const setPackEnabled = (packId: string, on: boolean): void => {
  const entry = work.value.packs.find((p) => p.pack.pack_id === packId)
  if (entry) entry.enabled = on
}

const setRuleExcluded = (packId: string, ruleId: string, excluded: boolean): void => {
  const entry = work.value.packs.find((p) => p.pack.pack_id === packId)
  if (!entry) return
  entry.excludedRuleIds = excluded ? [...new Set([...entry.excludedRuleIds, ruleId])] : entry.excludedRuleIds.filter((id) => id !== ruleId)
}

const confirmRules = (): void => {
  emit('save-rules', scenarioRulePackParamsFromSelection(work.value))
  emit('update:visible', false)
}
</script>

<style scoped>
.scenario-rules-body { display: grid; grid-template-columns: 280px minmax(0, 1fr); gap: var(--sp-16); margin-top: var(--sp-8); align-items: start; }
.scenario-rules-groups, .scenario-rules-list { display: flex; flex-direction: column; gap: var(--sp-2); min-width: 0; }
.scenario-rules-col-title { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); padding-bottom: var(--sp-4); margin-bottom: var(--sp-4); border-bottom: 1px solid var(--border); }
.scenario-rules-groups { max-height: 420px; overflow-y: auto; }
.scenario-rules-group { height: var(--control-h); }
.scenario-rules-group-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.scenario-rules-group-count { color: var(--text-secondary); margin-left: var(--sp-8); font-variant-numeric: tabular-nums; }
.scenario-rules-list-scroll { max-height: 420px; overflow-y: auto; display: flex; flex-direction: column; gap: var(--sp-12); }
.scenario-rules-pack-block { display: flex; flex-direction: column; gap: var(--sp-2); }
.scenario-rules-pack-head { font-size: var(--fs-note); font-weight: 600; color: var(--text-secondary); }
.scenario-rules-rule { width: 100%; min-height: var(--control-h); height: auto; }
.scenario-rules-rule :deep(.el-checkbox__label) { display: flex; flex: 1; min-width: 0; align-items: baseline; gap: var(--sp-8); white-space: normal; }
.scenario-rules-rule-id { color: var(--text-primary); min-width: 56px; font-variant-numeric: tabular-nums; flex: none; }
.scenario-rules-rule-msg { color: var(--text-secondary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; min-width: 0; }
.scenario-rules-rule-cve { color: var(--text-secondary); font-variant-numeric: tabular-nums; flex: none; }
.scenario-rules-list-state { min-height: 120px; }
</style>
