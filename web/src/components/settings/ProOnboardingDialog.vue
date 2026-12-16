<template>
  <el-dialog
    :model-value="visible"
    width="min(640px, 94vw)"
    class="dlg-form"
    :close-on-click-modal="false"
    :close-on-press-escape="!busy"
    :show-close="!busy"
    @update:model-value="onVisibilityChange"
  >
    <template #header>
      <DialogHeader :icon="Connection" :title="t('app.settings.proOnboarding.title')" :subtitle="t('app.settings.proOnboarding.subtitle')" />
    </template>
    <FormNote block>
      <p>{{ t('app.settings.proOnboarding.intro') }}</p>
      <p>{{ t('app.settings.proOnboarding.privacyNote') }}</p>
    </FormNote>
    <el-form label-position="left" label-width="auto" @submit.prevent>
      <el-form-item :label="t('app.settings.proOnboarding.cloudLabel')">
        <el-switch v-model="cloudSelected" :disabled="busy" :aria-label="t('app.settings.proOnboarding.cloudLabel')" />
        <FormNote block scope="field"><p>{{ t('app.settings.proOnboarding.cloudHint') }}</p></FormNote>
      </el-form-item>
      <el-form-item :label="t('app.settings.proOnboarding.crowdLabel')">
        <el-switch v-model="crowdSelected" :disabled="busy" :aria-label="t('app.settings.proOnboarding.crowdLabel')" />
        <FormNote block scope="field"><p>{{ t('app.settings.proOnboarding.crowdHint') }}</p></FormNote>
      </el-form-item>
    </el-form>
    <template #footer>
      <el-button size="default" :disabled="busy" @click="dismiss">{{ t('app.settings.proOnboarding.dismiss') }}</el-button>
      <el-button size="default" type="primary" :loading="busy" @click="emit('confirm', { cloud: cloudSelected, crowd: crowdSelected })">
        {{ t('app.settings.proOnboarding.confirm') }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Connection } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'

defineOptions({ name: 'ProOnboardingDialog' })

const props = defineProps<{
  visible: boolean
  busy?: boolean
}>()

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'confirm', choices: { cloud: boolean; crowd: boolean }): void
  (e: 'dismiss'): void
}>()

const { t } = useI18n()
const cloudSelected = ref(false)
const crowdSelected = ref(false)

watch(() => props.visible, (visible) => {
  if (!visible) return
  cloudSelected.value = false
  crowdSelected.value = false
})

const dismiss = (): void => {
  if (props.busy) return
  emit('update:visible', false)
  emit('dismiss')
}

const onVisibilityChange = (visible: boolean): void => {
  if (visible) emit('update:visible', true)
  else dismiss()
}
</script>
