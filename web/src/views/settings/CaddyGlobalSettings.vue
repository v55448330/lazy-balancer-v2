<template>
  <SectionCard :class="$attrs.class" :title="t('app.settings.caddy.title')">
    <template #icon><el-icon><Setting /></el-icon></template>

    <!-- 页级设置卡内容栅格（§27.29.6）：说明较长的表单用 --notes 档，保证说明与控件
         同一行、不被压成窄柱；分区标题横跨整行并作为功能区域分隔线。 -->
    <el-form label-position="left" label-width="auto" :model="settings" class="caddy-form page-form settings-grid settings-grid--notes" :disabled="formFrozen">
      <DialogSectionHeader :title="t('app.settings.caddy.log.title')" />
      <el-form-item :label="t('app.settings.caddy.log.level')">
        <el-select v-model="settings.caddy_log_level" :disabled="formFrozen" style="width: var(--form-control-w-short)">
          <el-option label="debug" value="debug" />
          <el-option label="info" value="info" />
          <el-option label="warn" value="warn" />
          <el-option label="error" value="error" />
        </el-select>
        <FormNote :text="t('app.settings.caddy.log.levelHint')" />
      </el-form-item>
      <el-form-item :label="t('app.settings.caddy.log.size')">
        <el-input-number v-model="settings.caddy_log_size_mb" :disabled="formFrozen" :min="100" :max="10240" controls-position="right" class="number-input" />
        <FormNote :text="t('app.settings.caddy.log.sizeHint')" />
      </el-form-item>
      <el-form-item :label="t('app.settings.caddy.log.title')" for="caddy-log-view-static">
        <input type="text" id="caddy-log-view-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
        <el-button size="small" :icon="View" @click="openLogDialog">{{ t('app.settings.caddy.log.viewBtn') }}</el-button>
        <!-- 运行日志行的配置说明（2026-11-26 约定）：右侧空间足够，行内右置；
             旧实现是下置整宽块，白占一行高度。 -->
        <FormNote :text="t('app.settings.caddy.log.viewDesc')" />
      </el-form-item>

      <DialogSectionHeader :title="t('app.settings.caddy.timeout.title')" />
      <el-form-item :label="t('app.settings.caddy.timeout.bodySize')">
        <el-input-number v-model="settings.request_body_max_size_mb" :disabled="formFrozen" :min="1" :max="1024" controls-position="right" class="number-input" />
        <FormNote :text="t('app.settings.caddy.timeout.bodySizeHint')" />
      </el-form-item>
      <el-form-item :label="t('app.settings.caddy.timeout.read')">
        <el-input-number v-model="settings.http_read_timeout" :disabled="formFrozen" :min="1" controls-position="right" class="number-input" />
        <FormNote :text="t('app.settings.caddy.timeout.readHint')" />
      </el-form-item>
      <el-form-item :label="t('app.settings.caddy.timeout.write')">
        <el-input-number v-model="settings.http_write_timeout" :disabled="formFrozen" :min="1" controls-position="right" class="number-input" />
        <FormNote :text="t('app.settings.caddy.timeout.writeHint')" />
      </el-form-item>
      <el-form-item :label="t('app.settings.caddy.timeout.idle')">
        <el-input-number v-model="settings.http_idle_timeout" :disabled="formFrozen" :min="1" controls-position="right" class="number-input" />
        <FormNote :text="t('app.settings.caddy.timeout.idleHint')" />
      </el-form-item>
      <el-form-item :label="t('app.settings.caddy.timeout.upstreamKeepalive')">
        <el-input-number v-model="settings.upstream_keepalive_timeout" :disabled="formFrozen" :min="0" controls-position="right" class="number-input" />
        <FormNote :text="t('app.settings.caddy.timeout.upstreamKeepaliveHint')" />
      </el-form-item>

      <DialogSectionHeader :title="t('app.settings.caddy.proxy.title')" />
      <ProxyTimeoutFields :value="settings" :inherit-label="t('app.settings.caddy.proxy.caddyDefault')" :disabled="formFrozen" show-suggested @update="updateProxyTimeout" />

      <DialogSectionHeader :title="t('app.settings.caddy.accessLog.title')" />
      <el-form-item :label="t('app.settings.caddy.accessLog.customFormat')">
        <el-switch v-model="settings.access_log_json" :disabled="formFrozen" :active-text="t('app.settings.caddy.accessLog.customJson')" inactive-text="Caddy JSON" @change="onAccessLogJsonToggle" />
        <FormNote block scope="field"><p>{{ t('app.settings.caddy.accessLog.customJsonHint') }}</p></FormNote>
      </el-form-item>
      <el-form-item v-if="settings.access_log_json" :label="t('app.settings.caddy.accessLog.format')">
        <div class="format-field">
          <el-input
            v-model="settings.access_log_format"
            type="textarea"
            :rows="6"
            maxlength="16384"
            show-word-limit
            :disabled="formFrozen"
            :placeholder="t('app.settings.caddy.accessLog.mappingPlaceholder')"
          />
          <!-- 实时两道门（后端 validateAccessLogFormatSize 同口径）：textarea 的
               maxlength 按字符计且无行数门，超限要到保存才 400——字节/行数在
               行内即时计数，超限标红（语义见下方 mappingLimitHint 说明块） -->
          <div class="format-usage" :class="{ 'is-over': accessLogFormatOverLimit }">{{ accessLogFormatUsage.bytes }} / 16384 · {{ accessLogFormatUsage.lines }} / 200</div>
          <el-button link type="primary" size="small" :disabled="formFrozen" @click="settings.access_log_format = DEFAULT_ACCESS_LOG_FORMAT">{{ t('app.settings.caddy.accessLog.resetFormatBtn') }}</el-button>
          <!-- 两段说明块（每分区最多一条，段内分段）：上限口径 + 映射语法参考 -->
          <FormNote block scope="field">
            <p>{{ t('app.settings.caddy.accessLog.mappingLimitHint') }}</p>
            <p>
              <!-- 上限与后端写侧门同源（internal/handlers/caddy.go：16KiB / 200 行，按 UTF-8 字节计） -->
              {{ t('app.settings.caddy.accessLog.mappingRuleIntro') }} <code>request&gt;remote_ip -&gt; src</code> {{ t('app.settings.caddy.accessLog.orDeleteField') }} <code>request&gt;headers -&gt; delete</code>。
              {{ t('app.settings.caddy.accessLog.alwaysDelPrefix') }}<code>request&gt;headers&gt;X-Api-Key</code>{{ t('app.settings.caddy.accessLog.alwaysDelSuffix') }}
              {{ t('app.settings.caddy.accessLog.availableFields') }}<code>request&gt;remote_ip</code> <code>request&gt;client_ip</code> <code>request&gt;method</code> <code>request&gt;host</code> <code>request&gt;uri</code> <code>request&gt;proto</code> <code>request&gt;headers&gt;User-Agent</code> <code>status</code> <code>size</code> <code>duration</code> <code>bytes_read</code> <code>user_id</code> <code>ts</code> <code>resp_headers</code> <code>request&gt;tls</code>。
              {{ t('app.settings.caddy.accessLog.caddyDocsLabel') }}<a href="https://caddyserver.com/docs/json/apps/http/servers/logs/" target="_blank" rel="noopener noreferrer">{{ t('app.settings.caddy.accessLog.fieldDocsLink') }}</a>
            </p>
          </FormNote>
        </div>
      </el-form-item>
      <div class="form-actions">
        <el-button size="default" type="primary" :loading="saving" :disabled="isReadOnly || !props.configLoaded" @click="handleSave">{{ t('app.settings.caddy.actions.save') }}</el-button>
        <el-button size="default" type="warning" :loading="reloading" :disabled="formFrozen || reloading" @click="handleReloadCaddy">{{ t('app.settings.caddy.actions.reloadCaddy') }}</el-button>
      </div>
    </el-form>
  </SectionCard>

  <el-dialog
    v-model="logDialogVisible"
    width="min(960px, 94vw)"
    class="log-dialog dlg-form"
    destroy-on-close
    @opened="onLogDialogOpened"
    @close="onLogDialogClosed"
>
    <template #header>
      <DialogHeader :icon="Tickets" :title="t('app.settings.caddy.viewer.title')" :subtitle="t('app.settings.caddy.viewer.subtitle')" />
    </template>
    <el-tabs v-model="activeLogTab" @tab-change="onLogTabChange">
      <el-tab-pane :label="t('app.settings.caddy.viewer.tabRuntime')" name="runtime" />
      <el-tab-pane label="TLS" name="tls" />
      <el-tab-pane :label="t('app.settings.caddy.viewer.tabHttp')" name="server" />
      <el-tab-pane :label="t('app.settings.caddy.viewer.tabProxy')" name="proxy" />
    </el-tabs>
    <div class="log-toolbar">
      <el-switch v-model="autoRefresh" :active-text="t('app.settings.caddy.viewer.autoRefresh')" />
      <LogToolbarActions :text="logContent" :paused="!autoRefresh" @update:paused="autoRefresh = !$event" />
      <el-text v-if="caddyLogError" type="danger" size="small">{{ t('app.settings.caddy.viewer.loadFail') }}</el-text>
      <el-button type="primary" :loading="logLoading" size="small" @click="refreshLogs">
        <el-icon><RefreshRight /></el-icon>{{ t('app.settings.caddy.viewer.refreshBtn') }}
      </el-button>
    </div>
    <div ref="logContainerRef" class="log-viewer" v-html="logHtml" />
    <template #footer>
      <div style="display: flex; align-items: center;">
        <LogStorageBar :key="activeLogTab" :log-key="caddyTabLogKey" style="margin-right: auto" />
        <el-button size="default" @click="logDialogVisible = false">{{ t('app.settings.caddy.viewer.closeBtn') }}</el-button>
      </div>
    </template>
  </el-dialog>

</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessageBox } from 'element-plus'
import { RefreshRight, Setting, Tickets, View } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import LogToolbarActions from '@/components/common/LogToolbarActions.vue'
import LogStorageBar from '@/components/LogStorageBar.vue'
import { useAuthStore } from '@/stores/auth'
import { useLogTailPolling } from '@/composables/useLogTailPolling'
import { useSettingsFormTracker } from '@/composables/useSettingsDraft'
import { ansiToHtml } from '@/utils/ansi'
import { request, mfaAwareSuccess } from '@/utils/api'
import { isConfigUnchanged } from '@/utils/saveResult'
import { accessLogFormatOnToggle, DEFAULT_ACCESS_LOG_FORMAT } from '@/utils/caddyDefaults'
import { buildCaddyConfigPayload } from '@/utils/caddyConfigPayload'
import { numberOr } from '@/utils/configValues'
import type { ProxyTimeoutConfig } from '@/types'
import ProxyTimeoutFields from '@/components/rules/ProxyTimeoutFields.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import { toast } from '@/utils/feedback'

defineOptions({ inheritAttrs: false })

const { t } = useI18n()

type CaddySettingsConfig = ProxyTimeoutConfig & {
  caddy_log_level: string
  caddy_log_size_mb: number
  request_body_max_size_mb: number
  http_read_timeout: number
  http_write_timeout: number
  http_idle_timeout: number
  upstream_keepalive_timeout: number
  access_log_json: boolean
  access_log_format: string
}

type ConfigPreviewResponse = {
  readonly data?: {
    readonly changed: boolean
    readonly section: string
    readonly changes: readonly string[]
  }
}

// 设置页保存键集（子集 ⊆ 后端 config_changes.go 的 caddy 键集合）：受信代理五键
// 与 Server Tokens 键的管理已并入安全场景，不再从本页发出——键集若保留，
// 本页保存其它项时会以共享模型值覆盖场景写入的受信代理配置。
const CADDY_CONFIG_KEYS = [
  'caddy_log_level',
  'caddy_log_size_mb',
  'request_body_max_size_mb',
  'http_read_timeout',
  'http_write_timeout',
  'http_idle_timeout',
  'upstream_keepalive_timeout',
  'access_log_json',
  'access_log_format',
  'proxy_dial_timeout',
  'proxy_response_header_timeout',
  'proxy_read_timeout',
  'proxy_write_timeout',
  'proxy_stream_timeout',
  'proxy_flush_interval',
  'proxy_stream_close_delay',
] as const satisfies readonly (keyof CaddySettingsConfig)[]

type CaddyLogsResponse = {
  readonly data?: { readonly content?: string }
}

const settings = defineModel<CaddySettingsConfig>('settings', { required: true })
// 父级 /config 加载完成前禁止保存：表单此刻仍是默认值——与 BasicSettings 同门
// （同族缺口：设置类表单均需此门）。
const props = defineProps<{
  configLoaded: boolean
  /** 父级在保存成功后回填 /config；必须 await 完成再解冻表单。 */
  onSave: () => void | Promise<void>
  /** 父级每成功回填一次本卡字段即自增：用于刷新「已保存」基线快照。 */
  revision?: number
}>()
const authStore = useAuthStore()
const isReadOnly = computed(() => authStore.readOnlyReason !== null)
const saving = ref(false)
// 保存中冻结整卡表单：Caddy 应用可达数秒，成功由父级回填整卡——在途编辑会被
// 静默覆盖（口径与 BasicSettings/策略向导一致）。
const formFrozen = computed(() => isReadOnly.value || saving.value)

// 服务端已保存的访问日志格式基线：开关关闭动作会把可见 access_log_format 清成空串，
// 关闭清空语义必须按这份已保存基线判定（handleSave 传基线、显示草稿只管编辑器回填）。
const savedAccessLogFormat = ref('')
const syncSavedAccessLogFormat = (): void => {
  savedAccessLogFormat.value = settings.value.access_log_format ?? ''
}

const onAccessLogJsonToggle = (enabled: string | number | boolean): void => {
  if (formFrozen.value) return
  settings.value.access_log_format = accessLogFormatOnToggle(enabled === true)
}

// 访问日志格式规模门（前端镜像，后端单源 internal/handlers/caddy.go
// validateAccessLogFormatSize）：UTF-8 字节数 ≤ 16384、行数 ≤ 200。
// 行数口径照抄后端：非空白 = 去尾随换行后按换行计数 + 1；空白 = 纯换行计数（0 折 1），
// 纯空格/纯换行超限同样拦。字节数按 UTF-8 计——中文映射键一处即 3 字节，
// maxlength（字符）挡不住字节超限；超限行内标红，保存门仍以后端为准。
const ACCESS_LOG_FORMAT_MAX_BYTES = 16 * 1024
const ACCESS_LOG_FORMAT_MAX_LINES = 200
const accessLogFormatUsage = computed(() => {
  const format = settings.value.access_log_format
  const bytes = new TextEncoder().encode(format).length
  const lines = format.trim() === ''
    ? Math.max((format.match(/\n/g) ?? []).length, 1)
    : format.replace(/\n+$/, '').split('\n').length
  return { bytes, lines }
})
const accessLogFormatOverLimit = computed(() =>
  accessLogFormatUsage.value.bytes > ACCESS_LOG_FORMAT_MAX_BYTES || accessLogFormatUsage.value.lines > ACCESS_LOG_FORMAT_MAX_LINES,
)

// —— 未保存改动判定（侧栏切页与 beforeunload 守卫共读） ——
// 表单值全部落在父级共享 settings；基线=最近一次服务端确认值，由父级回填
// 版本（revision）驱动，重挂载时 initSaved 不覆盖既有基线。
const formTracker = useSettingsFormTracker('caddy')
const formSnapshot = (): string => JSON.stringify(CADDY_CONFIG_KEYS.map((key) => settings.value[key]))
const dirty = computed(() => formTracker.isDirty(formSnapshot()))
watch(dirty, (value) => formTracker.setDirty(value), { immediate: true })
watch(() => props.revision, () => {
  formTracker.markSaved(formSnapshot())
  syncSavedAccessLogFormat()
})
watch(() => props.configLoaded, (loaded) => {
  if (loaded) syncSavedAccessLogFormat()
})
onMounted(() => {
  if (props.configLoaded) {
    formTracker.initSaved(formSnapshot())
    syncSavedAccessLogFormat()
  }
})
defineExpose({ dirty })

const reloading = ref(false)
const logDialogVisible = ref(false)
const logContent = ref('')
// 分通道统计:tab 切换时 LogStorageBar 随之切到对应通道的独立统计
const caddyTabLogKey = computed(() => ({
  runtime: 'caddy_runtime',
  tls: 'caddy_tls',
  server: 'caddy_server',
  proxy: 'caddy_proxy',
} as Record<string, string>)[activeLogTab.value] ?? 'caddy_runtime')

const activeLogTab = ref('runtime')
const logHtml = computed(() => ansiToHtml(logContent.value))
const autoRefresh = ref(true)
const logContainerRef = ref<HTMLElement | null>(null)
// 日志端点失败必须显性化：原实现只写 console，查看器继续渲染上一次内容/空白，
// 排障最需要日志的时刻给出「没有日志」的错误结论（与运行日志同口径）。
const caddyLogError = ref(false)

// 日志尾轮询收敛 useLogTailPolling 单源（补上原缺的后台标签页暂停；
// tab 切换/关闭的迟到响应守卫由 composable 序号 + fetch 内目标校验双层保证）。
const logTail = useLogTailPolling({
  interval: 2000,
  content: logContent,
  container: logContainerRef,
  isActive: () => logDialogVisible.value,
  fetch: async () => {
    const targetTab = activeLogTab.value
    const response = await request.get<CaddyLogsResponse>('/caddy/logs', { params: { type: targetTab }, silent: true })
    caddyLogError.value = false
    if (!logDialogVisible.value || activeLogTab.value !== targetTab) return null
    return response.data?.content || ''
  },
  onError: (error) => {
    caddyLogError.value = true
    console.error('Failed to fetch caddy logs:', error)
  },
})
const logLoading = logTail.loading
const refreshLogs = async (): Promise<void> => logTail.refresh()

const updateProxyTimeout = (field: keyof ProxyTimeoutConfig, value: number): void => {
  settings.value[field] = value
}

const handleSave = async (): Promise<void> => {
  // 配置未加载完成时表单为默认值——保存即整体覆盖真实配置
  if (!props.configLoaded) {
    toast.warning(t('app.settings.caddy.messages.configNotLoaded'))
    return
  }
  if (isReadOnly.value || saving.value) return
  saving.value = true
  try {
    // 显式白名单：settings 是与 BasicSettings 共享的同一对象，全量展开会把
    // 兄弟卡片未保存的编辑（basic 键）连带提交；只发 caddy 键。
    // 载荷组装单源：关闭自定义 JSON 时剔除格式键（后端跨字段门会以 400 拒绝
    // 「json=false + 非空格式」，而清空入口又随开关隐藏）。
    const { payload: caddyPayload, accessLogFormatCleared } = buildCaddyConfigPayload(settings.value, CADDY_CONFIG_KEYS, savedAccessLogFormat.value)
    // el-input-number 清空回写 null，而后端 *int 把 null 当「未提供」静默跳过，
    // 界面仍提示保存成功。与 ProxyTimeoutFields 的 `value ?? 0` 同口径归一，
    // 请求体不得携带 null。
    const payload = {
      ...caddyPayload,
      caddy_log_size_mb: numberOr(settings.value.caddy_log_size_mb, 0),
      request_body_max_size_mb: numberOr(settings.value.request_body_max_size_mb, 0),
      http_read_timeout: numberOr(settings.value.http_read_timeout, 0),
      http_write_timeout: numberOr(settings.value.http_write_timeout, 0),
      http_idle_timeout: numberOr(settings.value.http_idle_timeout, 0),
      upstream_keepalive_timeout: numberOr(settings.value.upstream_keepalive_timeout, 0),
      proxy_dial_timeout: numberOr(settings.value.proxy_dial_timeout, 0),
      proxy_response_header_timeout: numberOr(settings.value.proxy_response_header_timeout, 0),
      proxy_read_timeout: numberOr(settings.value.proxy_read_timeout, 0),
      proxy_write_timeout: numberOr(settings.value.proxy_write_timeout, 0),
      proxy_stream_timeout: numberOr(settings.value.proxy_stream_timeout, 0),
      proxy_flush_interval: numberOr(settings.value.proxy_flush_interval, 0),
      proxy_stream_close_delay: numberOr(settings.value.proxy_stream_close_delay, 0),
      source: 'caddy',
    }
    const preview = await request.post<ConfigPreviewResponse>('/config/preview', payload)
    const changed = preview.data?.changed ?? false
    if (changed) {
      const changes = preview.data?.changes?.length ? preview.data.changes.join('；') : t('app.settings.caddy.messages.configChanged')
      // 清空语义必须在确认框显性告知（载荷已剔除该键，用户此后无处可查）
      const clearedNote = accessLogFormatCleared ? t('app.settings.caddy.messages.customJsonCleared') : ''
      await ElMessageBox.confirm(`${changes}${clearedNote}`, t('app.settings.caddy.messages.confirmSaveSection', { section: preview.data?.section || t('app.settings.caddy.messages.caddyConfig') }), {
        confirmButtonText: t('app.settings.caddy.actions.confirm'), cancelButtonText: t('app.settings.caddy.actions.cancel'), type: 'warning',
      })
    }
    const saved = await request.put('/config', payload)
    // 后端区分「配置已更新并应用」（Caddy 已重载）与「配置已更新」（仅落库/
    // 无需重载）：固定「保存成功」词条会把两者说成同一件事。
    const savedMessage = saved.message || ''
    // 诚实提示（v2.3.2 用户反馈）：无变化时不得谎报「保存成功」。
    // 判定：预览未变更（!changed）或后端语义键=caddy.configUnchanged（语言无关；原按
    // t(noChanges) 前缀比较，en 下与后端 en 文案虽同源但耦合译文、zh 下亦然——
    // 语义键是稳定判据）。
    if (!changed || isConfigUnchanged(saved as unknown as { message?: string; messageKey?: string })) {
      toast.info(t('app.settings.caddy.messages.noChanges'))
    } else {
      mfaAwareSuccess(savedMessage || t('app.settings.caddy.messages.saved'))
    }
    // 等待父级回填后再由 finally 解冻，避免迟到的 /config 覆盖在途编辑；
    // onSave 为必填回调（Settings.vue 三卡统一接线）。
    await props.onSave()
    savedAccessLogFormat.value = 'access_log_format' in payload ? String(payload.access_log_format ?? '') : ''
  } catch (error: unknown) {
    if (error === 'cancel' || error === 'close') return
    // Error toast is already shown by the global axios interceptor.
    console.error('Failed to save Caddy global settings:', error)
  } finally {
    saving.value = false
  }
}

const handleReloadCaddy = async (): Promise<void> => {
  if (isReadOnly.value || reloading.value) return
  try {
    await ElMessageBox.confirm(t('app.settings.caddy.confirm.reloadText'), t('app.settings.caddy.confirm.reloadTitle'), {
      confirmButtonText: t('app.settings.caddy.actions.confirm'), cancelButtonText: t('app.settings.caddy.actions.cancel'), type: 'warning',
    })
  } catch (error: unknown) {
    // 确认门在任何 reject 形态下都必须中止——原实现对非 cancel/close
    // 异常仅 console 后继续执行 /config/reload（与 ClusterSettings.confirmAction
    // / FreeCertificates 的 return 口径不一致）。
    if (error !== 'cancel' && error !== 'close') console.error('Unexpected MessageBox rejection:', error)
    return
  }
  if (reloading.value) return
  reloading.value = true
  try {
    await request.post('/config/reload')
    mfaAwareSuccess(t('app.settings.caddy.messages.reloaded'))
  } catch (error: unknown) {
    console.error('Failed to reload Caddy:', error)
  } finally {
    reloading.value = false
  }
}

const openLogDialog = (): void => { logDialogVisible.value = true }
const onLogDialogOpened = (): void => {
  caddyLogError.value = false
  if (autoRefresh.value) logTail.start()
  else void logTail.refresh()
}
const onLogDialogClosed = (): void => { logTail.stop(); logContent.value = ''; caddyLogError.value = false }
const onLogTabChange = (): void => { logTail.invalidate(); logContent.value = ''; void logTail.refresh() }

watch(autoRefresh, (enabled) => {
  if (!logDialogVisible.value) return
  if (enabled) logTail.start()
  else logTail.stop()
})

onUnmounted(() => logTail.stop())
</script>

<style scoped>
.caddy-form { width: 100%; }
.number-input { width: var(--form-control-w-short); } /* 数字输入统一 160（§27.35；旧 120 与其它页 160 不一致） */
.format-field { width: 100%; min-width: 0; }
/* 格式规模实时计数：默认弱化展示，超限转警示色（令牌 --danger） */
.format-usage { font-size: var(--fs-note); line-height: 1; color: var(--text-secondary); font-variant-numeric: tabular-nums; }
.format-usage.is-over { color: var(--danger); font-weight: 600; }
/* 说明块内的文档链接随正文（.form-note-block 已把 el-link 归一到 inherit；
   原生 a 同口径）。 */
.form-note-block a { color: var(--primary); text-decoration: none; }
.form-note-block a:hover { text-decoration: underline; }
.form-actions { display: flex; justify-content: flex-end; gap: 12px; margin-top: 20px; padding-top: 16px; border-top: 1px solid var(--border); }
/* .log-toolbar / .log-viewer 已收敛 main.css（DS-LG 单源）。 */


</style>
