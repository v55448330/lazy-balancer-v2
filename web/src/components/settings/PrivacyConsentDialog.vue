<template>
  <!-- 隐私确认弹框的共享载体（云服务 / 威胁数据共享）：正文是「要点 + 字段明细」——
       每条要点只有小标题和一两句摘要，字段名与补充说明默认收起，长文不再堆成整段。
       组件只发确认事件，不写任何开关；view 模式只读。 -->
  <el-dialog
    :model-value="visible"
    class="dlg-form privacy-consent-dialog"
    width="min(760px, 94vw)"
    :close-on-click-modal="false"
    @update:model-value="(value: boolean) => emit('update:visible', value)"
    @closed="onClosed"
  >
    <template #header>
      <DialogHeader :icon="Connection" :title="t(`${scope}.title`)" />
    </template>
    <p class="privacy-intro">{{ t(updated ? `${scope}.introUpdated` : `${scope}.intro`) }}</p>
    <dl class="privacy-points">
      <div v-for="item in items" :key="item.id" class="privacy-point">
        <dt class="privacy-point-title">{{ item.title }}</dt>
        <dd class="privacy-point-text">{{ item.summary }}</dd>
      </div>
    </dl>
    <el-button
      link
      type="primary"
      size="small"
      class="privacy-details-toggle"
      :aria-expanded="detailsOpen ? 'true' : 'false'"
      @click="detailsOpen = !detailsOpen"
    >{{ t(detailsOpen ? 'app.settings.privacyConsent.hideDetails' : 'app.settings.privacyConsent.showDetails') }}</el-button>
    <el-collapse-transition>
      <div v-if="detailsOpen" class="privacy-details">
        <section v-for="item in detailedItems" :key="item.id" class="privacy-detail">
          <div class="privacy-detail-title">{{ item.title }}</div>
          <p v-if="item.detail" class="privacy-detail-text">{{ item.detail }}</p>
          <div v-if="item.fields.length" class="privacy-fields">
            <code v-for="field in item.fields" :key="field" class="privacy-field">{{ field }}</code>
          </div>
        </section>
      </div>
    </el-collapse-transition>
    <el-checkbox v-if="!view" v-model="ackChecked" class="consent-ack" :disabled="busy">
      {{ t(`${scope}.ack`, { version: textVersion }) }}
    </el-checkbox>
    <template #footer>
      <el-button size="default" :disabled="busy" @click="emit('update:visible', false)">
        {{ view ? t(`${scope}.viewClose`) : t('app.settings.basic.actions.cancel') }}
      </el-button>
      <el-button
        v-if="!view"
        size="default"
        type="primary"
        :loading="busy"
        :disabled="!ackChecked"
        @click="emit('confirm')"
      >
        {{ t(`${scope}.agreeBtn`) }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Connection } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'

defineOptions({ name: 'PrivacyConsentDialog' })

const props = withDefaults(defineProps<{
  visible: boolean
  /** 词条域（如 app.settings.cloudConsent）：title / intro / items / ack / agreeBtn / viewClose。 */
  scope: string
  /** view = 只读查看文本，不渲染勾选与同意按钮。 */
  view?: boolean
  busy?: boolean
  /** 当前文本版本（同意确认随请求上报）。 */
  textVersion: string
  /** 文本已实质性更新：引言换成「隐私说明已更新，请重新确认」（词条键 introUpdated）。 */
  updated?: boolean
  /** 个别要点词条的参数，按要点 id 分组。 */
  itemParams?: Record<string, Record<string, unknown>>
}>(), {
  view: false,
  busy: false,
  updated: false,
  itemParams: () => ({}),
})

const emit = defineEmits<{
  (e: 'update:visible', value: boolean): void
  (e: 'confirm'): void
}>()

const { t, tm } = useI18n()
const ackChecked = ref(false)
const detailsOpen = ref(false)

interface ConsentItem {
  id: string
  title: string
  summary: string
  detail: string
  /** 字段名清单（词条里是逗号分隔的一个字符串）。 */
  fields: string[]
}

// 要点顺序与 id 取自词条（items 的键顺序）；fields 缺省为空串。
const items = computed<ConsentItem[]>(() => {
  const raw = tm(`${props.scope}.items`)
  const ids = raw && typeof raw === 'object' ? Object.keys(raw) : []
  return ids.map((id) => {
    const params = props.itemParams[id] ?? {}
    // tm 的返回类型不区分字符串与结构，这里按词条契约当字符串读（缺省为空串）。
    const fields = String(tm(`${props.scope}.items.${id}.fields`) ?? '')
    return {
      id,
      title: t(`${props.scope}.items.${id}.title`),
      summary: t(`${props.scope}.items.${id}.summary`, params),
      detail: t(`${props.scope}.items.${id}.detail`, params),
      fields: fields.split(/,\s*/).filter(Boolean),
    }
  })
})
// 字段明细只列有内容可展开的要点。
const detailedItems = computed(() => items.value.filter((item) => item.detail || item.fields.length))

watch(() => props.visible, (value) => {
  if (value) ackChecked.value = false
})

const onClosed = (): void => {
  ackChecked.value = false
  detailsOpen.value = false
}
</script>

<style scoped>
.privacy-intro {
  margin: 0 0 var(--sp-12);
  font-size: var(--fs-body);
  line-height: 1.7;
  color: var(--text-primary);
}
/* 要点两列铺排：小标题 + 一两句摘要，长文拆成可扫读的块。 */
.privacy-points {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--sp-8);
  margin: 0 0 var(--sp-8);
}
.privacy-point {
  min-width: 0;
  padding: var(--sp-12);
  background: var(--surface-note);
  border: 1px solid var(--border);
}
.privacy-point-title {
  margin: 0 0 var(--sp-4);
  font-size: var(--fs-body);
  font-weight: 600;
  line-height: 1.5;
  color: var(--text-primary);
}
.privacy-point-text {
  margin: 0;
  font-size: var(--fs-body);
  line-height: 1.7;
  color: var(--text-secondary);
}
.privacy-details {
  margin-top: var(--sp-12);
  padding-top: var(--sp-12);
  border-top: 1px solid var(--border);
}
.privacy-detail + .privacy-detail {
  margin-top: var(--sp-12);
}
.privacy-detail-title {
  font-size: var(--fs-body);
  font-weight: 600;
  line-height: 1.5;
  color: var(--text-primary);
}
.privacy-detail-text {
  margin: var(--sp-4) 0 0;
  font-size: var(--fs-body);
  line-height: 1.7;
  color: var(--text-secondary);
}
/* 字段名用等宽标签排布：一眼能数清有哪些字段，不再埋在句子中间。 */
.privacy-fields {
  display: flex;
  flex-wrap: wrap;
  gap: var(--sp-4);
  margin-top: var(--sp-4);
}
.privacy-field {
  padding: 0 var(--sp-6);
  font-family: 'SF Mono', 'Monaco', 'Menlo', monospace;
  font-size: var(--fs-note);
  line-height: 20px;
  color: var(--text-regular);
  background: var(--surface-hover);
  border: 1px solid var(--border);
}
.consent-ack {
  display: flex;
  align-items: flex-start;
  margin-top: var(--sp-12);
}

@media (max-width: 720px) {
  .privacy-points { grid-template-columns: minmax(0, 1fr); }
}
</style>
