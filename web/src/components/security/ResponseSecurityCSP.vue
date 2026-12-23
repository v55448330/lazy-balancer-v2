<template>
  <div class="response-security-csp" data-testid="response-security-csp-editor">
    <el-form-item :label="t('app.security.policies.responseSecurityCSP.modeLabel')">
      <el-switch
        :model-value="managed"
        :disabled="disabled"
        :aria-label="t('app.security.policies.responseSecurityCSP.modeLabel')"
        @change="onManagedChange"
      />
      <!-- 说明块：先说本步骤的作用范围，再说当前模式的含义；未管理时只有后一句。 -->
      <FormNote block scope="field">
        <template v-if="managed">
          <p>{{ t('app.security.policies.responseHeaders.contentScopeNote') }}</p>
          <p>{{ modeNote }}</p>
        </template>
        <p v-else>{{ modeNote }}</p>
      </FormNote>
    </el-form-item>

    <!-- 未管理时只显示管理模式一行：以下配置全部受 managed 控制 -->
    <template v-if="managed">
      <!-- 执行方式独立成行：与开关同排时单选组紧贴开关右缘（实测无间距）。 -->
      <el-form-item :label="t('app.security.policies.responseSecurityCSP.enforceLabel')">
        <el-radio-group
          :model-value="response_headers_csp_mode"
          :disabled="disabled"
          :aria-label="t('app.security.policies.responseSecurityCSP.enforceLabel')"
          @change="onModeChange"
        >
          <el-radio value="report-only">{{ t('app.security.policies.responseSecurityCSP.modeReportOnly') }}</el-radio>
          <el-radio value="enforce">{{ t('app.security.policies.responseSecurityCSP.modeEnforce') }}</el-radio>
        </el-radio-group>
      </el-form-item>

      <el-form-item :label="t('app.security.policies.responseSecurityCSP.editorLabel')">
        <el-radio-group
          :model-value="advanced ? 'advanced' : 'guided'"
          :disabled="disabled"
          :aria-label="t('app.security.policies.responseSecurityCSP.editorLabel')"
          @change="onEditorModeChange"
        >
          <el-radio value="guided">{{ t('app.security.policies.responseSecurityCSP.guided') }}</el-radio>
          <el-radio value="advanced">{{ t('app.security.policies.responseSecurityCSP.advanced') }}</el-radio>
        </el-radio-group>
      </el-form-item>

      <!-- 引导配置整块在「高级文本」下保持挂载、只是不占位（.is-stealth）：
           label-width="auto" 的标签列取已挂载标签的最大宽度，整块卸载会让标签列在两种
           配置方式之间变宽变窄，表单缩进随之跳动。隐藏块不可见、不可聚焦、不参与点击。 -->
      <div class="csp-keep-mounted" :class="{ 'is-stealth': advanced }" :aria-hidden="advanced ? 'true' : undefined">
        <el-form-item :label="t('app.security.policies.responseSecurityCSP.templateLabel')">
          <el-select
            :model-value="response_headers_csp_template"
            :disabled="disabled"
            :aria-label="t('app.security.policies.responseSecurityCSP.templateLabel')"
            @change="onTemplateChange"
          >
            <el-option value="general" :label="t('app.security.policies.responseSecurityCSP.templateGeneral')" />
            <el-option value="static" :label="t('app.security.policies.responseSecurityCSP.templateStatic')" />
            <el-option value="api" :label="t('app.security.policies.responseSecurityCSP.templateAPI')" />
          </el-select>
          <FormNote block scope="field">
            <p>{{ templateNote }}</p>
            <p>{{ t('app.security.policies.responseSecurityCSP.guidedNote') }}</p>
          </FormNote>
        </el-form-item>

        <!-- 来源类字段在 API 模板下同样保持挂载：标签列不随模板变化。 -->
        <div class="csp-keep-mounted" :class="{ 'is-stealth': apiTemplate }" :aria-hidden="apiTemplate ? 'true' : undefined">
          <el-form-item :label="t('app.security.policies.responseSecurityCSP.selfLabel')">
            <div>
              <el-checkbox
                v-for="option in selfOptions"
                :key="option.key"
                :model-value="guidedConfig[option.key].includes('self')"
                :disabled="disabled"
                @change="onSourceToggle(option.key, 'self', $event)"
              >{{ t(`app.security.policies.responseSecurityCSP.${option.labelKey}`) }}</el-checkbox>
            </div>
          </el-form-item>

          <el-form-item :label="t('app.security.policies.responseSecurityCSP.inlineLabel')">
            <el-checkbox
              :model-value="guidedConfig.scriptSrc.includes('unsafe-inline')"
              :disabled="disabled"
              @change="onSourceToggle('scriptSrc', 'unsafe-inline', $event)"
            >{{ t('app.security.policies.responseSecurityCSP.inlineScript') }}</el-checkbox>
            <el-checkbox
              :model-value="guidedConfig.styleSrc.includes('unsafe-inline')"
              :disabled="disabled"
              @change="onSourceToggle('styleSrc', 'unsafe-inline', $event)"
            >{{ t('app.security.policies.responseSecurityCSP.inlineStyle') }}</el-checkbox>
            <FormNote block scope="field" :text="t('app.security.policies.responseSecurityCSP.inlineNote')" />
          </el-form-item>

          <el-form-item :label="t('app.security.policies.responseSecurityCSP.scriptSourcesLabel')">
            <el-select
              :model-value="trustedSources('scriptSrc')"
              multiple
              filterable
              allow-create
              default-first-option
              :reserve-keyword="false"
              :disabled="disabled"
              :placeholder="t('app.security.policies.responseSecurityCSP.trustedSourcePlaceholder')"
              @change="onTrustedSources('scriptSrc', $event)"
            />
          </el-form-item>
          <el-form-item :label="t('app.security.policies.responseSecurityCSP.styleSourcesLabel')">
            <el-select
              :model-value="trustedSources('styleSrc')"
              multiple
              filterable
              allow-create
              default-first-option
              :reserve-keyword="false"
              :disabled="disabled"
              :placeholder="t('app.security.policies.responseSecurityCSP.trustedSourcePlaceholder')"
              @change="onTrustedSources('styleSrc', $event)"
            />
            <FormNote :text="t('app.security.policies.responseSecurityCSP.trustedSourceNote')" />
          </el-form-item>
          <el-form-item :label="t('app.security.policies.responseSecurityCSP.connectSourcesLabel')">
            <el-select
              :model-value="trustedSources('connectSrc')"
              multiple
              filterable
              allow-create
              default-first-option
              :reserve-keyword="false"
              :disabled="disabled"
              :placeholder="t('app.security.policies.responseSecurityCSP.trustedSourcePlaceholder')"
              @change="onTrustedSources('connectSrc', $event)"
            />
          </el-form-item>

          <el-form-item :label="t('app.security.policies.responseSecurityCSP.websocketLabel')">
            <el-checkbox
              :model-value="!guidedConfig.connectSrc.includes('wss')"
              :disabled="disabled"
              @change="(value: string | number | boolean) => onSourceToggle('connectSrc', 'wss', value !== true)"
            >{{ t('app.security.policies.responseSecurityCSP.websocketDisable') }}</el-checkbox>
            <FormNote :text="t('app.security.policies.responseSecurityCSP.websocketDisableNote')" />
          </el-form-item>
          <el-form-item :label="t('app.security.policies.responseSecurityCSP.dataLabel')">
            <el-checkbox
              :model-value="guidedConfig.imgSrc.includes('data')"
              :disabled="disabled"
              @change="onSourceToggle('imgSrc', 'data', $event)"
            >{{ t('app.security.policies.responseSecurityCSP.allow') }}</el-checkbox>
          </el-form-item>
          <el-form-item :label="t('app.security.policies.responseSecurityCSP.blobLabel')">
            <el-checkbox
              :model-value="guidedConfig.imgSrc.includes('blob')"
              :disabled="disabled"
              @change="onSourceToggle('imgSrc', 'blob', $event)"
            >{{ t('app.security.policies.responseSecurityCSP.allow') }}</el-checkbox>
            <FormNote :text="t('app.security.policies.responseSecurityCSP.transportNote')" />
          </el-form-item>
        </div>

        <el-form-item :label="t('app.security.policies.responseSecurityCSP.frameLabel')">
          <el-radio-group
            :model-value="guidedConfig.frameAncestors"
            :disabled="disabled"
            :aria-label="t('app.security.policies.responseSecurityCSP.frameLabel')"
            @change="onFrameModeChange"
          >
            <el-radio value="same-origin">{{ t('app.security.policies.responseSecurityCSP.frameSameOrigin') }}</el-radio>
            <el-radio value="custom">{{ t('app.security.policies.responseSecurityCSP.frameCustom') }}</el-radio>
            <el-radio value="none">{{ t('app.security.policies.responseSecurityCSP.frameNone') }}</el-radio>
          </el-radio-group>
          <FormNote block scope="field" :text="t('app.security.policies.responseSecurityCSP.frameNote')" />
        </el-form-item>
        <el-form-item
          v-if="guidedConfig.frameAncestors === 'custom'"
          :label="t('app.security.policies.responseSecurityCSP.frameSourceLabel')"
        >
          <el-select
            :model-value="guidedConfig.frameAncestorSources"
            multiple
            filterable
            allow-create
            default-first-option
            :reserve-keyword="false"
            :disabled="disabled"
            :placeholder="t('app.security.policies.responseSecurityCSP.frameSourcePlaceholder')"
            @change="onFrameSourcesChange"
          />
        </el-form-item>
      </div>

      <el-form-item :label="t(advanced ? 'app.security.policies.responseSecurityCSP.advancedLabel' : 'app.security.policies.responseSecurityCSP.previewLabel')">
        <CodeEditor
          :model-value="response_headers_csp_value"
          language="plaintext"
          height="240px"
          :readonly="disabled || !advanced"
          :aria-label="t(advanced ? 'app.security.policies.responseSecurityCSP.advancedLabel' : 'app.security.policies.responseSecurityCSP.previewLabel')"
          @update:model-value="onAdvancedValue"
        />
        <FormNote
          block
          scope="field"
          :text="t(advanced ? 'app.security.policies.responseSecurityCSP.advancedNote' : 'app.security.policies.responseSecurityCSP.guidedNote')"
        />
      </el-form-item>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import CodeEditor from '@/components/CodeEditor.vue'
import FormNote from '@/components/common/FormNote.vue'
import { toast } from '@/utils/feedback'
import {
  buildResponseSecurityCSPValue,
  defaultResponseSecurityCSPConfig,
  isResponseSecurityCSPSourceList,
  parseResponseSecurityCSPConfig,
  responseSecurityCSPXFrameGuidance,
  serializeResponseSecurityCSPConfig,
  setResponseSecurityCSPSource,
  type GuidedResponseSecurityCSPTemplate,
  type ResponseSecurityCSPConfig,
  type ResponseSecurityCSPMode,
  type ResponseSecurityCSPSourceKey,
  type ResponseSecurityCSPTemplate,
} from '@/utils/responseSecurityCSP'

const props = withDefaults(defineProps<{
  response_headers_csp_mode?: ResponseSecurityCSPMode
  response_headers_csp_value?: string
  response_headers_csp_template?: ResponseSecurityCSPTemplate
  response_headers_csp_config?: string
  disabled?: boolean
}>(), {
  response_headers_csp_mode: 'off',
  response_headers_csp_value: '',
  response_headers_csp_template: 'custom',
  response_headers_csp_config: '{}',
  disabled: false,
})

const emit = defineEmits<{
  'update:response_headers_csp_mode': [value: ResponseSecurityCSPMode]
  'update:response_headers_csp_value': [value: string]
  'update:response_headers_csp_template': [value: ResponseSecurityCSPTemplate]
  'update:response_headers_csp_config': [value: string]
  'frame-ancestors-guidance': [value: 'SAMEORIGIN' | 'DENY' | 'off']
}>()

const { t } = useI18n()
// 是否管理 CSP：未管理时整段配置不渲染（关闭后不得残留配置行）。
const managed = computed(() => props.response_headers_csp_mode !== 'off')
const advanced = computed(() => props.response_headers_csp_template === 'custom')
const guidedTemplate = computed<GuidedResponseSecurityCSPTemplate>(() =>
  advanced.value ? 'general' : props.response_headers_csp_template as GuidedResponseSecurityCSPTemplate)
// API 模板不加载文档资源：来源类字段对它没有意义，只是隐藏而不是卸载（标签列保持不变）。
const apiTemplate = computed(() => !advanced.value && props.response_headers_csp_template === 'api')
const guidedConfig = computed(() => parseResponseSecurityCSPConfig(
  props.response_headers_csp_config,
  guidedTemplate.value,
))
const modeNote = computed(() => {
  if (props.response_headers_csp_mode === 'off') return t('app.security.policies.responseSecurityCSP.offNote')
  if (props.response_headers_csp_mode === 'report-only') return t('app.security.policies.responseSecurityCSP.reportNote')
  return t('app.security.policies.responseSecurityCSP.enforceNote')
})
const templateNote = computed(() => {
  const key = guidedTemplate.value === 'general'
    ? 'generalDescription'
    : guidedTemplate.value === 'static' ? 'staticDescription' : 'apiDescription'
  return t(`app.security.policies.responseSecurityCSP.${key}`)
})

const selfOptions = [
  { key: 'defaultSrc', labelKey: 'selfDefault' },
  { key: 'scriptSrc', labelKey: 'selfScript' },
  { key: 'styleSrc', labelKey: 'selfStyle' },
  { key: 'imgSrc', labelKey: 'selfImage' },
  { key: 'fontSrc', labelKey: 'selfFont' },
  { key: 'connectSrc', labelKey: 'selfConnect' },
] as const
const patchConfig = (patch: Partial<ResponseSecurityCSPConfig>): ResponseSecurityCSPConfig | null => {
  if (advanced.value) return null
  const config = { ...guidedConfig.value, ...patch }
  emit('update:response_headers_csp_config', serializeResponseSecurityCSPConfig(config))
  emit('update:response_headers_csp_value', buildResponseSecurityCSPValue(
    guidedTemplate.value,
    config,
    props.response_headers_csp_value,
  ))
  return config
}

const selectTemplate = (template: GuidedResponseSecurityCSPTemplate): void => {
  const config = defaultResponseSecurityCSPConfig(template)
  emit('update:response_headers_csp_template', template)
  emit('update:response_headers_csp_config', serializeResponseSecurityCSPConfig(config))
  emit('update:response_headers_csp_value', buildResponseSecurityCSPValue(
    template,
    config,
    props.response_headers_csp_value,
  ))
  emit('frame-ancestors-guidance', responseSecurityCSPXFrameGuidance(config))
}

const onManagedChange = (value: string | number | boolean): void => {
  emit('update:response_headers_csp_mode', value === true ? 'report-only' : 'off')
}
const onModeChange = (value: string | number | boolean | undefined): void => {
  if (value === 'report-only' || value === 'enforce') emit('update:response_headers_csp_mode', value)
}
const onEditorModeChange = (value: string | number | boolean | undefined): void => {
  if (value === 'advanced') emit('update:response_headers_csp_template', 'custom')
  else if (value === 'guided' && advanced.value) selectTemplate('general')
}
const onTemplateChange = (value: unknown): void => {
  if (value === 'general' || value === 'static' || value === 'api') selectTemplate(value)
}
const onSourceToggle = (
  key: ResponseSecurityCSPSourceKey,
  source: 'self' | 'unsafe-inline' | 'wss' | 'data' | 'blob',
  value: string | number | boolean,
): void => {
  patchConfig(setResponseSecurityCSPSource(guidedConfig.value, key, source, value === true))
}

const semanticSources = new Set(['self', 'none', 'unsafe-inline', 'unsafe-eval', 'unsafe-hashes', 'strict-dynamic', 'report-sample', 'wss', 'data', 'blob'])
const trustedSources = (key: ResponseSecurityCSPSourceKey): string[] =>
  guidedConfig.value[key].filter((source) => !semanticSources.has(source))
const onTrustedSources = (key: ResponseSecurityCSPSourceKey, value: unknown): void => {
  if (!isResponseSecurityCSPSourceList(value)) {
    toast.error(t('app.security.policies.responseSecurityCSP.invalidSource'))
    return
  }
  patchConfig({ [key]: [...guidedConfig.value[key].filter((source) => semanticSources.has(source)), ...value] })
}
const onFrameModeChange = (value: string | number | boolean | undefined): void => {
  if (value !== 'same-origin' && value !== 'custom' && value !== 'none') return
  const config = patchConfig({ frameAncestors: value })
  if (config) emit('frame-ancestors-guidance', responseSecurityCSPXFrameGuidance(config))
}
const onFrameSourcesChange = (value: unknown): void => {
  if (!isResponseSecurityCSPSourceList(value)) {
    toast.error(t('app.security.policies.responseSecurityCSP.invalidSource'))
    return
  }
  const config = patchConfig({ frameAncestors: 'custom', frameAncestorSources: value })
  if (config) emit('frame-ancestors-guidance', responseSecurityCSPXFrameGuidance(config))
}
const onAdvancedValue = (value: string): void => {
  if (advanced.value) emit('update:response_headers_csp_value', value)
}

// 存量旧「禁用 WebSocket」CSP 的加载映射归父组件表单装配处（对话框快照之前，
// 见 SecurityPolicies.vue 编辑装载）：本组件不做程序化改写——挂载期 emit 会让
// 「未保存更改」快照误判脏（用户未改任何字段关闭也弹确认），只读/禁用态同样
// 不得被改写。本组件只按（已归一的）父值渲染预览；引导态编辑再生成新形态。
</script>

<style scoped>
/* 隐藏但保持挂载的块脱离文档流且不可见；标签仍参与 label-width="auto" 的列宽计算。
   根元素建立定位包含块，隐藏块不会跑到步骤之外。 */
.response-security-csp { position: relative; }
.csp-keep-mounted.is-stealth {
  position: absolute;
  width: 100%;
  visibility: hidden;
  pointer-events: none;
}
</style>
