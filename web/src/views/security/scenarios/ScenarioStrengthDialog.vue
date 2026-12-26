<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-strength-dialog" width="min(960px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <!-- 已有微调时标题显示「自定义（基于 X 档）」，不再显示档位名（DS-SN-4）。 -->
      <DialogHeader :icon="Odometer" :title="dialogTitle" tone="primary" />
    </template>

    <!-- 五张档位卡横排（可选卡片，非按钮语义；DS-BT-9 登记白名单）。
         选档 = 整组回填并清除微调；已有微调先经确认弹框（DS-KE）。 -->
    <div class="strength-level-row">
      <button
        v-for="level in levels"
        :key="level.level"
        type="button"
        class="strength-level-card"
        :class="{ active: level.level === workLevel }"
        @click="chooseLevel(level.level)"
      >
        <span class="strength-level-name">
          {{ strengthLevelLabel(level.level) }}
          <span v-if="level.level === workLevel && !hasOverrides" class="strength-level-current">{{ t('app.security.scenarios.strength.currentLevel') }}</span>
        </span>
        <span class="strength-level-desc">{{ t(`app.security.scenarios.strength.levelDesc.${level.level}`) }}</span>
      </button>
    </div>

    <!-- 参数对照表：行 = 参数，列 = 五档，当前档高亮；可数值参数在当前档列内微调。 -->
    <el-table class="ds-table strength-param-table" :data="rows" stripe :cell-class-name="cellClass">
      <el-table-column prop="label" :label="t('app.security.scenarios.strength.paramColumn')" width="150" />
      <el-table-column
        v-for="level in levels"
        :key="level.level"
        :label="strengthLevelLabel(level.level)"
        :property="level.level"
        width="140"
      >
        <template #default="{ row }">
          <el-input-number
            v-if="isEditableRow(row as EditableRow) && (row as EditableRow).level === workLevel"
            :model-value="effectiveValue(row as EditableRow)"
            :min="(row as EditableRow).min"
            :max="(row as EditableRow).max"
            :step="(row as EditableRow).step"
            :value-on-clear="row.min"
            controls-position="right"
            size="small"
            :aria-label="(row as EditableRow).label"
            @update:model-value="setOverride(row as EditableRow, $event)"
          />
          <span v-else :class="{ 'strength-cell-current': (row as EditableRow).level === workLevel }">{{ cellText(row as EditableRow, level) }}</span>
        </template>
      </el-table-column>
    </el-table>
    <FormNote block :text="t('app.security.scenarios.strength.overrideNote')" />

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
      <el-button size="default" type="primary" @click="confirmStrength">{{ t('app.security.scenarios.common.confirm') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 强度弹框（DS-SN-4）：编辑在本地工作副本上进行，「确定」才写回页面意图；
// 取消丢弃。不可数值参数只随档位变化，不出微调控件。
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessageBox } from 'element-plus'
import { Odometer } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import { STRENGTH_PARAM_ROWS, strengthCellText, strengthLevelLabel, type StrengthParamRow } from './scenarioVocabulary.ts'
import type { SecurityScenarioStrengthLevel } from '@/api/securityScenarios'

interface EditableRow extends StrengthParamRow {
  level: string
  label: string
}

const props = defineProps<{
  visible: boolean
  levels: SecurityScenarioStrengthLevel[]
  level: string
  overrides: Record<string, number>
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  save: [level: string, overrides: Record<string, number>]
}>()

const { t } = useI18n()

const workLevel = ref(props.level)
const workOverrides = ref<Record<string, number>>({})

watch(
  () => props.visible,
  (open) => {
    if (!open) return
    workLevel.value = props.level
    workOverrides.value = { ...props.overrides }
  },
)

const rows = computed<EditableRow[]>(() =>
  STRENGTH_PARAM_ROWS.map((row) => ({ ...row, level: workLevel.value, label: t(row.labelKey) })),
)

const hasOverrides = computed(() => Object.keys(workOverrides.value).length > 0)

const dialogTitle = computed(() =>
  hasOverrides.value
    ? t('app.security.scenarios.strength.customizedTitle', { level: strengthLevelLabel(workLevel.value) })
    : strengthLevelLabel(workLevel.value),
)

/** 行数据里当前基准档的参数原值（对照表其它列的展示口径）。 */
const levelByKey = (level: string): Partial<SecurityScenarioStrengthLevel> => props.levels.find((entry) => entry.level === level) ?? {}

const isEditableRow = (row: EditableRow): boolean => row.overrideKey !== null

const cellText = (row: EditableRow, level: SecurityScenarioStrengthLevel): string => strengthCellText(row, level)

/** 微调生效值：覆盖键存在取覆盖值，否则取当前档原值。 */
const effectiveValue = (row: EditableRow): number => {
  const override = row.overrideKey === null ? undefined : workOverrides.value[row.overrideKey]
  if (typeof override === 'number') return override
  const base = row.overrideKey === null ? undefined : (levelByKey(workLevel.value) as Record<string, unknown>)[row.overrideKey]
  return typeof base === 'number' ? base : 0
}

const setOverride = (row: EditableRow, value: number | undefined): void => {
  if (row.overrideKey === null || typeof value !== 'number' || !Number.isFinite(value)) return
  const base = (levelByKey(workLevel.value) as Record<string, unknown>)[row.overrideKey]
  if (typeof base === 'number' && base === value) delete workOverrides.value[row.overrideKey]
  else workOverrides.value[row.overrideKey] = value
}

const cellClass = ({ column }: { row: unknown; rowIndex: number; column: { property?: string }; columnIndex: number }): string =>
  column.property === workLevel.value ? 'is-current-level' : ''

/** 点另一档：已有微调先确认（DS-KE），确认 = 丢弃微调并切档（整组回填）。 */
const chooseLevel = async (level: string): Promise<void> => {
  if (level === workLevel.value) return
  if (hasOverrides.value) {
    try {
      await ElMessageBox.confirm(
        t('app.security.scenarios.strength.switchConfirmText', { level: strengthLevelLabel(level) }),
        t('app.security.scenarios.strength.switchConfirmTitle'),
        { type: 'warning', confirmButtonText: t('app.security.scenarios.common.confirm'), cancelButtonText: t('app.security.scenarios.common.cancel') },
      )
    } catch {
      return
    }
  }
  workLevel.value = level
  workOverrides.value = {}
}

const confirmStrength = (): void => {
  emit('save', workLevel.value, { ...workOverrides.value })
  emit('update:visible', false)
}
</script>

<style scoped>
.strength-level-row { display: flex; gap: var(--sp-8); align-items: stretch; margin-bottom: var(--sp-12); }
.strength-level-card {
  flex: 1 1 0;
  min-width: 0;
  display: flex;
  flex-direction: column;
  gap: var(--sp-4);
  align-items: flex-start;
  text-align: left;
  padding: var(--sp-8) var(--sp-12);
  border: 1px solid var(--border);
  background: var(--surface-card);
  cursor: pointer;
}
.strength-level-card.active { border-color: var(--primary); background: var(--primary-bg); }
.strength-level-name { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); display: flex; align-items: center; gap: var(--sp-4); }
.strength-level-current { font-size: var(--fs-caption); font-weight: 400; color: var(--primary); }
.strength-level-desc { font-size: var(--fs-caption); line-height: 1.35; color: var(--text-secondary); }
/* 当前档整列高亮；数值微调控件不改变行高（DS-TB-14，small=24）。 */
.strength-param-table :deep(.is-current-level) { background: var(--primary-bg); }
.strength-param-table :deep(.el-input-number--small) { width: 120px; }
</style>
