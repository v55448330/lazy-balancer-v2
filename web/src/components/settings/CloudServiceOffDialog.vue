<template>
  <!-- 关闭云服务的确认弹框（DS-DG-17）：按本节点实际情况列出受影响项、当前状态与后果，只发确认事件；
       开关的唯一写点仍在宿主（BasicSettings）。顶部说明走弹框副标题，后果走字段行内说明。 -->
  <el-dialog
    :model-value="visible"
    class="dlg-form"
    width="min(640px, 94vw)"
    :close-on-click-modal="false"
    @update:model-value="(value: boolean) => emit('update:visible', value)"
  >
    <template #header>
      <DialogHeader :icon="Connection" :title="t('app.settings.cloudOff.title')" :subtitle="t('app.settings.cloudOff.intro')" />
    </template>
    <el-form label-position="left" label-width="auto" @submit.prevent>
      <el-form-item v-for="item in items" :key="item.key" :label="item.name">
        <StatusTag :tone="boolTone(item.active)">{{ item.state }}</StatusTag>
        <FormNote :text="item.effect" hint-layout="below" />
      </el-form-item>
    </el-form>
    <FormNote block>
      <p>{{ t('app.settings.cloudOff.licenseNote') }}</p>
    </FormNote>
    <template #footer>
      <el-button size="default" :disabled="busy" @click="emit('update:visible', false)">
        {{ t('app.settings.basic.actions.cancel') }}
      </el-button>
      <el-button size="default" type="danger" :loading="busy" @click="emit('confirm')">
        {{ t('app.settings.cloudOff.confirmBtn') }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { useI18n } from 'vue-i18n'
import { Connection } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import type { CloudOffImpactItem } from '@/types/license'
import { boolTone } from '@/utils/statusTone'

defineOptions({ name: 'CloudServiceOffDialog' })

defineProps<{
  visible: boolean
  busy?: boolean
  /** 受影响项：名称、后果与当前状态由宿主按 /license 快照算好。 */
  items: CloudOffImpactItem[]
}>()

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'confirm'): void
}>()

const { t } = useI18n()
</script>
