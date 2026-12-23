<template>
  <!-- 备份计划表单：「备份与还原」的本地与云端两个页签共用这一份（DS-IM-11）。
       字段、控件与说明全部同源；云端只覆写开关行的说明、保留份数的说明。
       开关行标签两个页签同词、不开放覆写：label-width="auto" 的标签列随最长标签变化，
       覆写会让两个页签的控件列错位。 -->
  <!-- 保存/读取在途整体冻结（DS-IM-11）：表单级 :disabled 覆盖开关/频率/日期/
       时间/保留份数；分类 chip 是原生 button、全选/全不选是 el-button，不随表单级
       disabled 级联——各自 :disabled 并在 toggleSection 函数体复查在途门。 -->
  <el-form label-position="left" label-width="auto" class="backup-plan-form" :disabled="planFrozen">
    <el-form-item :label="t('app.settings.basic.autoBackup.enable')">
      <el-switch v-model="plan.enabled" :disabled="disabled" />
      <FormNote :text="enableHint" />
    </el-form-item>
    <el-form-item :label="t('app.settings.basic.autoBackup.frequency')" :for="`${uid}-frequency`">
      <input :id="`${uid}-frequency`" type="text" aria-hidden="true" tabindex="-1" autocomplete="off" style="display: none">
      <el-radio-group v-model="plan.frequency" :aria-label="t('app.settings.basic.autoBackup.frequency')">
        <el-radio value="daily">{{ t('app.settings.basic.autoBackup.daily') }}</el-radio>
        <el-radio value="weekly">{{ t('app.settings.basic.autoBackup.weekly') }}</el-radio>
        <el-radio value="monthly">{{ t('app.settings.basic.autoBackup.monthly') }}</el-radio>
      </el-radio-group>
      <el-select v-if="plan.frequency === 'weekly'" v-model="plan.day" size="small" style="width: 160px; margin-left: 12px">
        <el-option v-for="(label, idx) in weekdays" :key="label" :value="idx + 1" :label="label" />
      </el-select>
      <el-select v-else-if="plan.frequency === 'monthly'" v-model="plan.day" size="small" style="width: 160px; margin-left: 12px">
        <el-option v-for="d in 28" :key="d" :value="d" :label="t('app.settings.basic.autoBackup.dayLabel', { day: d })" />
      </el-select>
    </el-form-item>
    <el-form-item :label="t('app.settings.basic.autoBackup.time')">
      <el-time-select v-model="plan.time" start="00:00" end="23:30" step="00:30" style="width: 120px" />
      <FormNote :text="t('app.settings.basic.autoBackup.timeHint')" />
    </el-form-item>
    <el-form-item :label="t('app.settings.basic.autoBackup.keep')">
      <el-input-number v-model="plan.keep" :min="1" :max="keepMax" controls-position="right" style="width: 160px" />
      <FormNote :text="keepHint" />
    </el-form-item>
    <el-form-item :label="t('app.settings.basic.autoBackup.scope')" :for="`${uid}-scope`">
      <input :id="`${uid}-scope`" type="text" aria-hidden="true" tabindex="-1" autocomplete="off" style="display: none">
      <div class="section-chips backup-plan-chips">
        <button
          v-for="sec in BACKUP_SECTIONS" :key="sec.key"
          type="button" class="section-chip"
          :class="{ 'is-active': sections.includes(sec.key), 'is-disabled': planFrozen }"
          :disabled="planFrozen"
          @click="toggleSection(sec.key)"
        >{{ sec.label }}</button>
      </div>
      <div class="backup-plan-chips-actions">
        <el-button size="small" plain :disabled="planFrozen" @click="sections = []">{{ t('app.settings.basic.export.noneBtn') }}</el-button>
        <el-button size="small" plain :disabled="planFrozen" @click="sections = BACKUP_SECTIONS.map((s) => s.key)">{{ t('app.settings.basic.export.allBtn') }}</el-button>
        <FormNote :text="t('app.settings.basic.autoBackup.scopeHint')" />
      </div>
    </el-form-item>
  </el-form>
</template>

<script setup lang="ts">
import { computed, useId, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import FormNote from '@/components/common/FormNote.vue'
import type { BackupPlan } from '@/types/backup'
import { BACKUP_SECTIONS } from '@/utils/backupSections'

defineOptions({ name: 'BackupPlanForm' })

const props = withDefaults(defineProps<{
  /** 开关行的说明：云端页签覆写，本地用自动备份词条。 */
  enableHint?: string
  /** 保留份数的说明：云端与自动备份的清理口径不同。 */
  keepHint?: string
  /** 保留份数上限：云端 90（与用户端共同的硬上限，超出按最旧优先滚动覆盖），本地 30。 */
  keepMax?: number
  disabled?: boolean
  /** 保存/读取在途冻结（DS-IM-11）：保存以提交时快照回填已保存范围，在途不得编辑。 */
  saving?: boolean
}>(), {
  enableHint: undefined,
  keepHint: undefined,
  keepMax: 30,
  disabled: false,
  saving: false,
})

/** 计划与备份范围都直接写宿主的状态：两个页签各自绑定自己的设置，表单不另存一份。 */
const plan = defineModel<BackupPlan>('plan', { required: true })
const sections = defineModel<string[]>('sections', { required: true })

const { t } = useI18n()
const uid = useId()

const enableHint = computed(() => props.enableHint ?? t('app.settings.basic.autoBackup.enableHint'))
const keepHint = computed(() => props.keepHint ?? t('app.settings.basic.autoBackup.keepHint'))

// 冻结口径与写表单「保存中冻结」同族（formFrozen = 只读门 || 在途）：props.disabled
// 是宿主的节点/只读门，saving 是保存/读取在途。
const planFrozen = computed(() => props.disabled || props.saving)

const weekdays = computed(() => [
  t('app.settings.basic.autoBackup.mon'), t('app.settings.basic.autoBackup.tue'), t('app.settings.basic.autoBackup.wed'),
  t('app.settings.basic.autoBackup.thu'), t('app.settings.basic.autoBackup.fri'), t('app.settings.basic.autoBackup.sat'), t('app.settings.basic.autoBackup.sun'),
])

// 频率切换后日期收敛到新频率的区间（每周 1–7、每月 1–28）。
watch(() => plan.value.frequency, (frequency) => {
  const high = frequency === 'weekly' ? 7 : 28
  plan.value.day = Math.min(Math.max(1, plan.value.day), high)
})

const toggleSection = (key: string): void => {
  // 函数级在途门：chip 是原生 button，冻结不能只靠 disabled 属性。
  if (planFrozen.value) return
  sections.value = sections.value.includes(key)
    ? sections.value.filter((k) => k !== key)
    : [...sections.value, key]
}
</script>

<style scoped>
.backup-plan-form { padding: 4px 0; }
.backup-plan-form :deep(.el-form-item) { margin-bottom: 16px; }
.backup-plan-chips { flex-wrap: wrap; }
/* 全选 / 全不选与提示换行置于分类选项下方，左对齐（el-form-item__content 是 flex 行，
   flex-basis: 100% 强制换行；2026-09-19 用户样式裁定） */
.backup-plan-chips-actions { flex-basis: 100%; display: flex; align-items: center; gap: 8px; margin-top: 8px; }
.backup-plan-chips-actions .el-button + .el-button { margin-left: 0; }
/* 间距单源（§27.33）：容器已有 gap，行内说明不再叠 margin-left。 */
.backup-plan-chips-actions > .form-hint-inline { margin-left: 0; }
</style>
