<template>
  <!-- 云服务隐私确认与威胁数据共享确认刻意分离；组件只发确认事件，不写开关。 -->
  <el-dialog
    :model-value="visible"
    class="dlg-form"
    width="min(760px, 94vw)"
    :close-on-click-modal="false"
    @update:model-value="(value: boolean) => emit('update:visible', value)"
    @closed="onClosed"
  >
    <template #header>
      <DialogHeader :icon="Connection" :title="t('app.settings.cloudConsent.title')" />
    </template>
    <p class="consent-intro">{{ t('app.settings.cloudConsent.intro') }}</p>
    <ul class="consent-bullets">
      <li>{{ t('app.settings.cloudConsent.bulletIdentity') }}</li>
      <li>{{ t('app.settings.cloudConsent.bulletTelemetry') }}</li>
      <li>{{ t('app.settings.cloudConsent.bulletBackup') }}</li>
      <li>{{ t('app.settings.cloudConsent.bulletPurpose') }}</li>
      <li>{{ t('app.settings.cloudConsent.bulletSecurity') }}</li>
      <li>{{ t('app.settings.cloudConsent.bulletWithdraw') }}</li>
    </ul>
    <el-checkbox v-if="!view" v-model="ackChecked" class="consent-ack" :disabled="busy">
      {{ t('app.settings.cloudConsent.ack', { version: textVersion }) }}
    </el-checkbox>
    <template #footer>
      <el-button size="default" :disabled="busy" @click="emit('update:visible', false)">
        {{ view ? t('app.settings.cloudConsent.viewClose') : t('app.settings.basic.actions.cancel') }}
      </el-button>
      <el-button
        v-if="!view"
        size="default"
        type="primary"
        :loading="busy"
        :disabled="!ackChecked"
        @click="emit('confirm')"
      >
        {{ t('app.settings.cloudConsent.agreeBtn') }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Connection } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'

defineOptions({ name: 'CloudConsentDialog' })

const props = defineProps<{
  visible: boolean
  /** view = 只读查看隐私文本，不渲染确认框与开启按钮。 */
  view?: boolean
  busy?: boolean
  /** GET /license/cloud-consent 的 text_version。 */
  textVersion: string
}>()

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'confirm'): void
}>()

const { t } = useI18n()
const ackChecked = ref(false)

watch(() => props.visible, (value) => {
  if (value) ackChecked.value = false
})

const onClosed = (): void => {
  ackChecked.value = false
}
</script>

<style scoped>
.consent-intro {
  margin: 0 0 8px;
  font-size: 13px;
  line-height: 1.8;
  color: var(--text-primary);
}
.consent-bullets {
  margin: 0 0 8px;
  padding-left: 20px;
  font-size: 13px;
  line-height: 1.8;
  color: var(--text-secondary);
}
.consent-bullets li + li {
  margin-top: 4px;
}
.consent-ack {
  display: flex;
  align-items: flex-start;
}
</style>
