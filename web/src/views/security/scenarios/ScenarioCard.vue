<template>
  <el-card class="ds-card scenario-card" shadow="always">
    <div class="scenario-card-head">
      <!-- 主开关只改本地意图（DS-SN-3：拨动不直接生效）；只读节点禁用。 -->
      <el-switch :model-value="enabled" :disabled="busy || !canWrite" :aria-label="name" @update:model-value="onToggle" />
      <span class="scenario-card-name">{{ name }}</span>
      <!-- 状态标签只读后端按绑定事实推导的 scenarios[]（DS-SN-2/3）；
           已自定义（warning）叠加在启用态标签上。 -->
      <span class="scenario-card-tags">
        <StatusTag :tone="boolTone(state?.enabled)" disable-transitions>{{ state?.enabled ? t('app.security.scenarios.card.statusEnabled') : t('app.security.scenarios.card.statusDisabled') }}</StatusTag>
        <StatusTag v-if="state?.customized" tone="warning" disable-transitions>{{ t('app.security.scenarios.card.statusCustomized') }}</StatusTag>
      </span>
    </div>
    <p class="scenario-card-desc">{{ desc }}</p>
    <div class="scenario-card-foot">
      <!-- 「设置」只在该场景有设置项时出现（DS-SN-2：不渲染占位按钮）。 -->
      <el-button v-if="entry.settings.length > 0" size="small" :disabled="busy || !canWrite" @click="emit('open-settings')">
        {{ t('app.security.scenarios.card.settings') }}
      </el-button>
      <!-- 「更多」每张卡恒在（DS-SN-2）：允许自定义 = 可勾选菜单项；恢复标准仅在已自定义时出现。 -->
      <el-dropdown trigger="click" placement="bottom-end" :popper-options="popperViewportSafe" @command="onMenuCommand">
        <el-button size="small" :disabled="busy">
          {{ t('app.security.scenarios.card.more') }}
          <el-icon class="scenario-card-more-icon"><ArrowDown /></el-icon>
        </el-button>
        <template #dropdown>
          <el-dropdown-menu>
            <el-dropdown-item command="customize" :disabled="!canWrite">
              <el-icon v-if="customizeAllowed" class="scenario-card-check"><Check /></el-icon>
              <span v-else class="scenario-card-check-slot" aria-hidden="true"></span>
              {{ t('app.security.scenarios.card.allowCustomize') }}
            </el-dropdown-item>
            <el-dropdown-item v-if="state?.customized" command="reset" :disabled="!canWrite">
              <span class="scenario-card-check-slot" aria-hidden="true"></span>
              {{ t('app.security.scenarios.card.restoreStandard') }}
            </el-dropdown-item>
          </el-dropdown-menu>
        </template>
      </el-dropdown>
    </div>
  </el-card>
</template>

<script setup lang="ts">
// 场景卡（DS-SN-2）：开关 + 场景名 + 一句说明 + 状态标签 + 操作。卡上不出现
// 阈值、规则条数等强度信息；所有动作只 emit 给页面（写 intent / 调恢复标准接口）。
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { ArrowDown, Check } from '@element-plus/icons-vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { boolTone } from '@/utils/statusTone'
import { popperViewportSafe } from '@/utils/popper'
import { scenarioNameLabel } from './scenarioVocabulary.ts'
import type { SecurityScenarioCatalogEntry, SecurityScenarioState } from '@/api/securityScenarios'

const props = defineProps<{
  entry: SecurityScenarioCatalogEntry
  state?: SecurityScenarioState
  enabled: boolean
  customizeAllowed: boolean
  busy: boolean
  canWrite: boolean
}>()

const emit = defineEmits<{
  toggle: [on: boolean]
  'open-settings': []
  'toggle-customize': []
  reset: []
}>()

const { t } = useI18n()

const name = computed(() => scenarioNameLabel(props.entry.key))

const desc = computed(() => {
  const key = `app.security.scenarios.desc.${props.entry.key}`
  const text = t(key)
  // 词条未覆盖的场景键（后端新增而词条未跟上）不渲染裸键，留空说明行。
  return text === key ? '' : text
})

const onToggle = (on: string | number | boolean): void => {
  emit('toggle', on === true)
}

const onMenuCommand = (command: string | number | object): void => {
  if (command === 'customize') emit('toggle-customize')
  else if (command === 'reset') emit('reset')
}
</script>

<style scoped>
/* 卡内布局：头行（开关+名+状态）、说明、底部操作；同排卡片等高（DS-C-6）
   由页面栅格 stretch + 本卡 height:100% + 操作行置底实现。 */
.scenario-card { height: 100%; }
.scenario-card :deep(.el-card__body) {
  display: flex;
  flex-direction: column;
  gap: var(--sp-8);
  height: 100%;
}
.scenario-card-head { display: flex; align-items: center; gap: var(--sp-8); min-width: 0; }
.scenario-card-name { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); min-width: 0; }
.scenario-card-tags { display: inline-flex; gap: var(--sp-4); margin-left: auto; flex: none; }
.scenario-card-desc { margin: 0; font-size: var(--fs-body); line-height: var(--lh-snug); color: var(--text-secondary); }
.scenario-card-foot { margin-top: auto; display: flex; justify-content: flex-end; align-items: center; gap: var(--sp-8); }
.scenario-card-more-icon { margin-left: var(--sp-4); }
/* 菜单项勾选标记占位：未勾选项留同宽空位，两行菜单文字左缘对齐。 */
.scenario-card-check-slot { display: inline-block; width: 14px; }
.scenario-card-check { width: 14px; margin-right: 0; }
</style>
