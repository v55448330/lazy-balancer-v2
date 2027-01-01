<template>
  <!-- v2.3.0 OIDC 认证集成:受控弹框(入口在用户列表卡头) -->
  <el-dialog :model-value="modelValue" width="min(760px, 94vw)" :close-on-click-modal="false" :close-on-press-escape="!saving" :show-close="!saving"
    destroy-on-close append-to-body class="oidc-dialog dlg-form" @update:model-value="emit('update:modelValue', $event)">
    <template #header>
      <DialogHeader :icon="Connection" :title="t('app.settings.oidc.title')"
        :subtitle="loadFailed ? t('app.settings.oidc.subtitleLoadFailed') : configured ? (enabled ? t('app.settings.oidc.subtitleEnabled') : t('app.settings.oidc.subtitleDisabled')) : t('app.settings.oidc.subtitleUnconfigured')" />
    </template>
    <!-- 读取失败显性化（此前静默呈现上一轮残留状态或空白表单）-->
    <el-alert v-if="loadFailed" type="error" :closable="false" show-icon class="mb12"
      :title="t('app.settings.oidc.loadFailBannerTitle')" />
    <FormNote v-else-if="!configured" block class="mb12"><p>{{ t('app.settings.oidc.unconfiguredNote') }}</p></FormNote>
    <el-alert v-else-if="enabled" type="success" :closable="false" class="mb12"
      :title="t('app.settings.oidc.enabledBanner', { name: displayName || 'OIDC' })" />
    <!-- 专业版能力门：授权不含 OIDC 时后端对开启保存/测试一律 403——界面显性提示并禁用
         这两个入口；停用保存与删除配置不受限（关闭既有配置永远允许）。 -->
    <el-alert v-if="!proFeature" type="info" :closable="false" show-icon class="mb12"
      :title="t('app.settings.oidc.proRequiredBanner')" />

    <!-- 只读（从节点/非管理员）时整表单禁用：footer 按钮禁用是双保险而非唯一面，
         与 FreeCertificates/BasicSettings 的整表单 :disabled 口径一致。
         保存中同样冻结（formFrozen）：保存成功会关弹框，在途编辑静默丢失。 -->
    <!-- 启用开关在表单之外：关闭时整表单禁用并清空（表单内的开关会跟着一起禁用，
         用户就再也打不开了）。未启用的保存 = 整份清空（约定 2026-12-25：
         只有启用才会保存配置）。 -->
    <!-- 变量挂在 .oidc-body（本模板的原生节点，带 scope 属性）：el-dialog 的根节点在 teleport
         之后不带本组件的 scope 属性，写在其 class 上的变量匹配不到。 -->
    <div class="oidc-body">
    <FormRow :label="t('app.settings.oidc.enableLabel')" label-width="144px" width="full" class="mb12 oidc-enable-row"
      :hint="form.enabled ? '' : t('app.settings.oidc.enableHint')">
      <el-switch v-model="form.enabled" :disabled="formFrozen || loadFailed" @change="onEnabledChange" />
    </FormRow>
    <el-form :disabled="formFrozen || !form.enabled">
    <!-- ① 服务地址 -->
    <div class="oidc-step">
      <div class="oidc-step-badge">1</div>
      <div class="oidc-step-body">
      <div class="step-title">{{ t('app.settings.oidc.steps.issuer') }}</div>
      <el-input v-model="form.issuer" :placeholder="t('app.settings.oidc.steps.issuerPlaceholder')" clearable @blur="probeOnBlur">
        <template #suffix>
          <el-icon v-if="probe.ok" color="var(--success)"><CircleCheckFilled /></el-icon>
          <el-icon v-else-if="probe.checked && !probe.ok" color="var(--danger)"><CircleCloseFilled /></el-icon>
        </template>
      </el-input>
      <div v-if="probe.ok" class="probe-ok">
        {{ t('app.settings.oidc.probe.ok', { name: probe.providerName }) }}
        <template v-if="probe.credentialsChecked === true">{{ t('app.settings.oidc.probe.credChecked') }}</template>
        <template v-else-if="probe.credentialsChecked === false && (form.clientId || hasSecret)">{{ t('app.settings.oidc.probe.credUnchecked') }}</template>
      </div>
      <div v-else-if="probe.checked && !probe.ok && probe.error" class="probe-err">{{ probe.error }}</div>
      </div>
    </div>

    <!-- ② 提供商后台登记信息（前置引导） -->
    <div class="oidc-step">
      <div class="oidc-step-badge">2</div>
      <div class="oidc-step-body">
      <div class="step-title">{{ t('app.settings.oidc.steps.createApp') }}</div>
      <div class="dialog-panel reg-info">
          <!-- 两行样式(2026-09-19 约定):第一行=回调地址(节点名)标题,
               第二行=地址+复制按钮——防节点名过长时行内挤压换行错位 -->
          <div v-for="node in callbackNodes" :key="node.url" class="reg-row">
            <div class="reg-label">{{ node.label }}</div>
            <div class="reg-value-row">
              <code class="reg-value">{{ node.url }}</code>
              <el-button size="small" link type="primary" @click="copy(node.url)">{{ t('app.settings.oidc.copyBtn') }}</el-button>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- ③ 应用凭证 -->
    <div class="oidc-step">
      <div class="oidc-step-badge">3</div>
      <div class="oidc-step-body">
      <div class="step-title">{{ t('app.settings.oidc.steps.credentials') }}</div>
      <div class="cred-form">
        <FormRow label="Client ID" label-width="144px" width="full">
          <el-input v-model="form.clientId" :placeholder="t('app.settings.oidc.clientIdPlaceholder')" clearable />
        </FormRow>
        <FormRow label="Client Secret" label-width="144px" width="full">
          <el-input v-model="form.clientSecret" type="password" show-password
            :placeholder="hasSecret ? t('app.settings.oidc.clientSecretSavedPlaceholder') : t('app.settings.oidc.clientSecretPlaceholder')" />
        </FormRow>
        <FormRow :label="t('app.settings.oidc.displayNameLabel')" label-width="144px" width="full">
          <el-input v-model="form.displayName" :placeholder="t('app.settings.oidc.displayNamePlaceholder')" maxlength="30" />
        </FormRow>
      </div>
      </div>
    </div>

    <!-- ④ 登录限制：谁能登录。允许全体 = 对 IdP 全体可认证用户开放（含证书私钥，
         已约定设计）；关闭允许全体后至少填一项允许或拒绝名单，两者不能并存。
         新登录的 OIDC 用户一律建为待启用，由管理员启用并分配角色后方可登录。 -->
    <div class="oidc-step">
      <div class="oidc-step-badge">4</div>
      <div class="oidc-step-body">
      <div class="step-title">{{ t('app.settings.oidc.steps.loginRestriction') }}</div>
      <div class="cred-form">
        <FormRow :label="t('common.app.oidcLoginRestriction.label.allowAll')" label-width="144px" width="full">
          <el-switch v-model="form.allowAllUsers" />
        </FormRow>
        <template v-if="!form.allowAllUsers">
          <FormRow v-for="field in restrictionFields" :key="field" :label="t(`common.app.oidcLoginRestriction.label.${field}`)" label-width="144px" width="full"
            :hint="t(`app.settings.oidc.restrictionHint.${field}`)">
            <el-input v-model="form[field]" :placeholder="t(`app.settings.oidc.restrictionPlaceholder.${field}`)" :maxlength="allowListMaxChars" clearable />
          </FormRow>
          <!-- 预算口径六项共用：主语是整组规则，按 §27.29.1 属分区级（section，默认档），放在字段之后，
               左缘与分区标题同缘；只在分区级出现一次（§27.36.1）。 -->
          <FormNote block>{{ t('app.settings.oidc.restrictionBudget', { max: OIDC_ALLOW_LIST_MAX_ENTRIES, chars: OIDC_ALLOW_LIST_ENTRY_MAX_CHARS }) }}</FormNote>
        </template>
      </div>
      </div>
    </div>
    </el-form>
    </div>

    <el-alert v-if="lastTest" :type="lastTest.ok ? 'success' : 'error'" :closable="false" class="mt8"
      :title="lastTest.ok
          ? t('app.settings.oidc.testOk', { name: lastTest.providerName ?? '', cred: lastTest.credentialsChecked ? t('app.settings.oidc.probe.credChecked') : '' })
          : t('app.settings.oidc.testFail', { error: lastTest.error ?? t('app.settings.oidc.probe.unknownError') })" />

    <template #footer>
      <!-- §26-3：辅助动作（连接测试）在左，右侧「暂停 / 删除 / 主操作」 -->
      <div class="dialog-footer">
        <el-button size="default" class="footer-aux" :loading="testing" :disabled="isReadOnly || saving || !proFeature" @click="test">{{ t('app.settings.oidc.testBtn') }}</el-button>
        <el-button size="default" v-if="configured" plain type="danger" :disabled="saving || isReadOnly" @click="remove">{{ t('app.settings.oidc.deleteBtn') }}</el-button>
        <el-button size="default" type="primary" :loading="saving" :disabled="isReadOnly || (!proFeature && form.enabled)" @click="save">{{ enabled ? t('app.settings.oidc.updateBtn') : t('app.settings.oidc.saveEnableBtn') }}</el-button>
      </div>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessageBox } from 'element-plus'
import { CircleCheckFilled, CircleCloseFilled, Connection } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import FormRow from '@/components/common/FormRow.vue'
import { request, mfaAwareSuccess, ApiRequestError } from '@/utils/api'
import { copyText } from '@/utils/copy'
import { useAuthStore } from '@/stores/auth'
import { OIDC_ALLOW_LIST_ENTRY_MAX_CHARS, OIDC_ALLOW_LIST_MAX_ENTRIES } from '@/utils/oidcAllowList'
import {
  OIDC_RESTRICTION_FIELDS, OIDC_RESTRICTION_KEYS, buildOidcLoginRestriction, restrictionText, typeOidcLoginRestriction,
  type OidcRestrictionField, type OidcRestrictionInput,
} from '@/utils/oidcLoginRestriction'
import { createOidcProbeGuard, isOidcProbeFresh, oidcProbeKey } from '@/utils/oidcProbe'
import { createLatestReadSession, runExclusive } from '@/utils/viewAsyncState'
import type { OidcProbeToken, OidcProbeValues } from '@/utils/oidcProbe'
import { toast } from '@/utils/feedback'

const { t } = useI18n()

const authStore = useAuthStore()
const isReadOnly = computed(() => authStore.readOnlyReason !== null)

// GET /settings/oidc 的响应体（后端恒回非 null 数组；allow_all_users 缺省视为允许全体）。
interface OidcSettingsResponse {
  enabled?: boolean
  issuer?: string
  client_id?: string
  display_name?: string
  has_secret?: boolean
  pro_feature_available?: boolean
  allow_all_users?: boolean
  allowed_emails?: string[] | null
  allowed_email_domains?: string[] | null
  allowed_groups?: string[] | null
  denied_emails?: string[] | null
  denied_email_domains?: string[] | null
  denied_groups?: string[] | null
}

const props = defineProps<{ modelValue: boolean }>()
const emit = defineEmits<{ (e: 'update:modelValue', v: boolean): void; (e: 'status', st: { enabled: boolean; configured: boolean }): void }>()

const restrictionFields = OIDC_RESTRICTION_FIELDS as readonly OidcRestrictionField[]
const emptyRestrictionText = (): Record<OidcRestrictionField, string> => ({
  allowedEmails: '', allowedEmailDomains: '', allowedGroups: '', deniedEmails: '', deniedEmailDomains: '', deniedGroups: '',
})

const form = reactive({
  // 启用开关（表单外）：关闭 = 整表单禁用并清空；保存恒启用。
  enabled: false,
  issuer: '',
  clientId: '',
  clientSecret: '',
  displayName: '',
  allowAllUsers: true,
  // 登录限制名单以「分隔文本」编辑，保存时解析为数组——
  // 契约：PUT 携带数组（[]=清除）。解析/校验单源 utils/oidcLoginRestriction。
  ...emptyRestrictionText(),
})

// 读取失败 / 未配置 / 清空后的表单基线。
const resetForm = (): void => {
  form.issuer = ''
  form.clientId = ''
  form.clientSecret = ''
  form.displayName = ''
  form.allowAllUsers = true
  Object.assign(form, emptyRestrictionText())
}

const restrictionInput = (): OidcRestrictionInput => ({
  allowAllUsers: form.allowAllUsers,
  ...Object.fromEntries(restrictionFields.map((field) => [field, form[field]])) as Record<OidcRestrictionField, string>,
})


// 关闭启用开关即清空表单（约定：未启用 OIDC 就清空填写的表单和配置）。
// 已有配置时先确认——关闭开关本身不发请求，清空发生在保存。
const onEnabledChange = async (on: string | number | boolean): Promise<void> => {
  if (on) return
  if (!configured.value) { resetForm(); return }
  try {
    await ElMessageBox.confirm(t('app.settings.oidc.messages.disableFormConfirm'), t('app.settings.oidc.enableLabel'), { type: 'warning' })
    resetForm()
    invalidateProbe()
  } catch {
    form.enabled = true
  }
}

const enabled = ref(false)
const proFeature = ref(true)
const displayName = ref('')
const hasFetchedConfig = ref(false)
const configured = computed(() => form.issuer !== '' || hasFetchedConfig.value)
const hasSecret = ref(false)
const probe = reactive<{ ok: boolean; checked: boolean; key?: string; error?: string; providerName?: string; credentialsChecked?: boolean }>({ ok: false, checked: false })
const lastTest = ref<{ ok: boolean; providerName?: string; error?: string; credentialsChecked?: boolean } | null>(null)
const testing = ref(false)
const saving = ref(false)
// 保存中冻结整表单（与设置卡同口径）：保存成功即关弹框，在途编辑无处落账。
const formFrozen = computed(() => isReadOnly.value || saving.value)

const CALLBACK_PATH = '/api/v1/auth/oidc/callback'
const callbackUrl = computed(() => `${window.location.origin}${CALLBACK_PATH}`)
// 从节点清单(GET /cluster/nodes,主节点才返回;单机/失败=空,静默降级只显示本节点)
const slaveOrigins = ref<{ label: string; url: string }[]>([])
const callbackNodes = computed(() => [
  { label: t('app.settings.oidc.callbackLocal'), url: callbackUrl.value },
  ...slaveOrigins.value,
])

// 名单输入框的粗粒度闸：100 条 ×（128 字符 + 分隔符）。精确口径是
// typeOidcLoginRestriction 的「条目数 / 单条字符数」校验，这里只防一次误粘贴就把
// 载荷撑到几十 KB（保存侧仍会被后端 400 拦住，但那时已白跑一次探测）。
const allowListMaxChars = OIDC_ALLOW_LIST_MAX_ENTRIES * (OIDC_ALLOW_LIST_ENTRY_MAX_CHARS + 1)

const probeGuard = createOidcProbeGuard()
const currentProbeValues = (): OidcProbeValues => ({
  issuer: form.issuer,
  clientId: form.clientId,
  clientSecret: form.clientSecret,
})
const invalidateProbe = (): void => {
  probeGuard.invalidate()
  probe.ok = false
  probe.checked = false
  probe.key = undefined
  probe.error = undefined
  probe.providerName = undefined
  probe.credentialsChecked = undefined
  lastTest.value = null
}

const loadSlaves = async () => {
  try {
    // silent:从节点 403(仅主节点)不弹全局 toast——回调清单静默降级为本节点
    // (2026-09-18 约定:从节点只保留只读标记,不出现「仅允许在主节点执行」提示)
    const res = await request.get<{ data?: { name?: string; ip_address?: string; port?: number; protocol?: string; access_url?: string; is_approved?: boolean }[] }>('/cluster/nodes', { silent: true })
    slaveOrigins.value = (res.data || [])
      .filter(n => n.is_approved)
      .map(n => {
        const base = n.access_url?.trim() || `${n.protocol || 'http'}://${n.ip_address}:${n.port}`
        const trimmed = base.replace(/\/+$/, '')
        return { label: t('app.settings.oidc.callbackNode', { name: n.name || n.ip_address }), url: `${trimmed}${CALLBACK_PATH}` }
      })
  } catch { /* 单机部署或非主节点——只显示本节点 */ }
}
// 弹框打开时才拉取(懒加载),且每次重开刷新——挂载即拉会令
// Users 页每次访问多发 2 请求(从节点 /cluster/nodes 必 403 白跑),重开
// 不刷新会让陈旧 probe.ok 绕过重测直接保存(多人管理脏写)。
watch(() => props.modelValue, (open) => {
  invalidateProbe()
  if (open) { void loadSlaves(); void load() }
})

const notify = () => emit('status', { enabled: enabled.value, configured: configured.value })

// 读取失败不得沿用上一轮残留状态（二次打开弹框 GET 失败时仍显示
// 「已启用/删除配置」，父级标签也被回填旧值）。catch 清空为未配置态
// 并显性提示；保存门同时拦截，避免用户以「空表单」覆盖现有配置。
const loadFailed = ref(false)
// 读取回填只接受最新一轮请求；成功、失败与父级通知共用同一会话乱序门。
const readSession = createLatestReadSession()
const load = async () => {
  await readSession.run(
    // silent——非管理员打开入口时 403 不弹全局 toast(入口按角色收口)
    (signal) => request.get<{ data?: OidcSettingsResponse }>('/settings/oidc', { silent: true, signal }),
    {
      onStart: () => {
        invalidateProbe()
        loadFailed.value = false
      },
      onSuccess: (res) => {
        if (res.data) {
          enabled.value = !!res.data.enabled
          // 专业版能力（后端按授权特性位下发；缺省视为具备——旧后端无此字段）。
          proFeature.value = res.data.pro_feature_available !== false
          displayName.value = res.data.display_name || ''
          hasSecret.value = !!res.data.has_secret
          form.enabled = enabled.value
          form.issuer = res.data.issuer || ''
          form.clientId = res.data.client_id || ''
          form.displayName = res.data.display_name || ''
          form.allowAllUsers = res.data.allow_all_users !== false
          for (const field of restrictionFields) form[field] = restrictionText(res.data[OIDC_RESTRICTION_KEYS[field]])
          hasFetchedConfig.value = !!res.data.issuer
          form.clientSecret = ''
          // load 开始已推进探测世代；响应回填的字段 watcher 会再次失效旧快照。
        }
      },
      onError: () => {
        // 未配置/无权限/网络失败：一律回到「未配置」可见态（fail-visible）
        enabled.value = false
        displayName.value = ''
        hasSecret.value = false
        form.enabled = false
        resetForm()
        hasFetchedConfig.value = false
        lastTest.value = null
        loadFailed.value = true
      },
      onFinally: notify,
    },
  )
}

let probeInFlight: { token: OidcProbeToken; promise: Promise<boolean> } | null = null

const runProbe = async (): Promise<boolean> => {
  const values = currentProbeValues()
  const token = probeGuard.token(values)
  // 仅复用仍是当前世代且快照相同的在途探测；输入变化/关闭/load 后必须新测。
  if (probeInFlight && probeGuard.isCurrent(probeInFlight.token, values)) return probeInFlight.promise
  const promise = doRunProbe(values, token)
  probeInFlight = { token, promise }
  testing.value = true
  try { return await promise } finally {
    if (probeInFlight?.promise === promise) {
      probeInFlight = null
      testing.value = false
    }
  }
}

const doRunProbe = async (values: OidcProbeValues, token: OidcProbeToken): Promise<boolean> => {
  const issuer = values.issuer.trim()
  if (!issuer) { probe.checked = true; probe.ok = false; probe.error = t('app.settings.oidc.probe.needIssuer'); return false }
  if (!/^https?:\/\//.test(issuer)) { probe.checked = true; probe.ok = false; probe.error = t('app.settings.oidc.probe.issuerUrl'); return false }
  try {
    const body: Record<string, string> = { issuer }
    if (values.clientId.trim()) body.client_id = values.clientId.trim()
    if (values.clientSecret) body.client_secret = values.clientSecret
    const res = await request.post<{ data?: { ok: boolean; error?: string; provider_name?: string; credentials_checked?: boolean } }>('/settings/oidc/test', body, { silent: true })
    if (!probeGuard.isCurrent(token, currentProbeValues())) return false
    probe.checked = true
    probe.key = token.key
    probe.ok = !!res.data?.ok
    probe.error = res.data?.error
    probe.providerName = res.data?.provider_name
    probe.credentialsChecked = res.data?.credentials_checked
    return probe.ok
  } catch (err) {
    if (!probeGuard.isCurrent(token, currentProbeValues())) return false
    probe.checked = true
    probe.key = token.key
    probe.ok = false
    probe.error = err instanceof ApiRequestError && err.message ? err.message : t('app.settings.oidc.probe.requestFail')
    return false
  }
}

// 已通过且表单值未变时直接复用结果——原每次失焦都触发一次 discovery+
// JWKS（+ 可选凭证校验）外部请求，字段间来回切换会重复打 IdP。
const probeOnBlur = () => {
  if (!form.issuer.trim() && !probe.checked) return
  if (isOidcProbeFresh(probe, currentProbeValues())) return
  void runProbe()
}

// 任一凭证/地址字段变动→探测结果与上次测试立即失效(表单值≠已测值)
watch(() => [form.issuer, form.clientId, form.clientSecret], () => {
  invalidateProbe()
})

const test = async () => {
  const token = probeGuard.token(currentProbeValues())
  const ok = await runProbe()
  if (!probeGuard.isCurrent(token, currentProbeValues())) return
  lastTest.value = ok
    ? { ok: true, providerName: probe.providerName, credentialsChecked: probe.credentialsChecked }
    : { ok: false, error: probe.error || t('app.settings.oidc.probe.unknownError') }
}

const save = async () => {
  // 函数级守卫 + 读取未成功时禁止保存（空表单会覆盖现有配置）
  if (isReadOnly.value || saving.value) return
  if (loadFailed.value) { toast.warning(t('app.settings.oidc.messages.loadFailRetry')); return }
  // 关闭启用开关后保存 = 清空并停用（后端：未启用的保存把配置整份清空）。
  // 不需要探测，也不要求凭证齐全。
  if (!form.enabled) {
    if (!configured.value) { emit('update:modelValue', false); return }
    // 占位先于确认（与 remove 同形态）：确认悬挂期与请求期共用 saving 这一个在途位，
    // 取消即释放。停用是局部 PUT，只带 enabled——不带名单键（缺省=不动）。
    await runExclusive(() => saving.value, (locked) => { saving.value = locked }, async () => {
      try {
        await ElMessageBox.confirm(t('app.settings.oidc.messages.disableConfirm'), t('app.settings.oidc.messages.disableTitle'), { type: 'warning' })
      } catch { return }
      try {
        await request.put('/settings/oidc', { enabled: false })
        mfaAwareSuccess(t('app.settings.oidc.messages.disabled'))
        await load()
        emit('update:modelValue', false)
      } catch { /* 拦截器已提示 */ }
    })
    return
  }
  if (!form.issuer.trim()) { toast.warning(t('app.settings.oidc.messages.needIssuer')); return }
  if (!form.clientId.trim()) { toast.warning(t('app.settings.oidc.messages.needClientId')); return }
  if (!hasSecret.value && !form.clientSecret) { toast.warning(t('app.settings.oidc.messages.needClientSecret')); return }
  // 登录限制本地先拦（互斥 / 条目形态 / 预算）：保存门要先跑一次 discovery 探测，
  // 非法输入不该先花那几秒再吃后端 400（后端同样校验，这里只是把反馈提前）。
  const restriction = typeOidcLoginRestriction(restrictionInput())
  if (!restriction.ok) { const restrictionError = restriction.error; toast.warning(restrictionError); return }
  // 在途门须先于探测与二次确认置位——discovery 常 0.2–2s，这段窗口内
  // 按钮 loading 缺席会让连点叠出两个确认框与两条 PUT。
  saving.value = true
  try {
    // 保存门:以「当前表单值」测试通过才允许保存——防止改了凭证未测就落库
    if (!isOidcProbeFresh(probe, currentProbeValues())) {
      const ok = await runProbe()
      if (!ok) { toast.warning(t('app.settings.oidc.messages.testBeforeSave')); return }
    }
    if (configured.value) {
      try {
        await ElMessageBox.confirm(
          enabled.value ? t('app.settings.oidc.messages.confirmUpdateTitle') : t('app.settings.oidc.messages.confirmSaveEnableTitle'),
          enabled.value ? t('app.settings.oidc.updateBtn') : t('app.settings.oidc.saveEnableBtn'),
          { type: 'warning' },
        )
      } catch { return }
    }
    if (!probe.ok || probe.key !== oidcProbeKey(currentProbeValues())) {
      toast.warning(t('app.settings.oidc.messages.changedRetest'))
      return
    }
    const payload: Record<string, unknown> = {
      issuer: form.issuer,
      client_id: form.clientId,
      enabled: true,
      display_name: form.displayName,
      // 整表保存始终携带全部登录限制键（[]=清除）。
      ...buildOidcLoginRestriction(restriction.value),
    }
    if (form.clientSecret) payload.client_secret = form.clientSecret
    await request.put('/settings/oidc', payload)
    await load()
    form.clientSecret = '' // 已保存,清空避免下次测试误带旧输入
    // load() 已回填最新启用态,按回填值提示(修复保存后恒走启用分支的死文案)
    mfaAwareSuccess(enabled.value ? t('app.settings.oidc.messages.enabledDone') : t('app.settings.oidc.messages.updatedDone'))
    emit('update:modelValue', false) // 成功即关闭;失败留在弹框由拦截器报错
  } catch { /* 拦截器已提示 */ } finally {
    saving.value = false
  }
}

const remove = async () => {
  if (isReadOnly.value || saving.value || loadFailed.value) return
  await runExclusive(() => saving.value, (locked) => { saving.value = locked }, async () => {
    try {
      await ElMessageBox.confirm(t('app.settings.oidc.messages.deleteConfirm'), t('app.settings.oidc.messages.deleteTitle'), { type: 'warning' })
    } catch { return }
    let message = t('app.settings.oidc.messages.deleted')
    try {
      const res = await request.delete<{ message?: string }>('/settings/oidc')
      message = res.message || message
    } catch { /* 拦截器已提示 */ return }
    mfaAwareSuccess(message)
    resetForm()
    probe.checked = false; probe.ok = false; lastTest.value = null
    hasFetchedConfig.value = false
    await load()
  })
}

const copy = async (text: string) => {
  // 复用 utils/copy 的 copyText（clipboard API + textarea 降级双通道，与全站一致）。
  if (await copyText(text)) {
    toast.success(t('app.settings.oidc.messages.copied'))
    return
  }
  toast.error(t('app.settings.oidc.messages.copyFail'))
}
</script>

<style scoped>
.mb12 { margin-bottom: 12px; }
/* 步骤卡片的向内结构收成变量：边框 / 内边距 / 徽标 / 徽标与正文的间距。卡片内的字段左缘 =
   --step-border + --step-pad + --step-badge + --step-gap；启用开关行在卡片之外，用同一个表达式
   内缩，使它的标签与下面四步卡片的字段标签左缘对齐（2026-12-25 实测偏差 49px）。改徽标或
   内边距时开关行自动跟随。 */
.oidc-body {
  --step-border: 1px;
  --step-pad: 12px;
  --step-badge: 24px;
  --step-gap: 12px;
  --step-inset: calc(var(--step-border) + var(--step-pad) + var(--step-badge) + var(--step-gap));
}
.oidc-enable-row { padding-left: var(--step-inset); }
.oidc-step {
  display: flex; gap: var(--step-gap);
  border: var(--step-border) solid var(--el-border-color-lighter); border-radius: 0;
  padding: var(--step-pad); margin-bottom: 16px;
  background: var(--el-fill-color-blank);
}
.oidc-step-badge {
  width: var(--step-badge); height: var(--step-badge); border-radius: 0; flex-shrink: 0;
  display: flex; align-items: center; justify-content: center;
  background: var(--el-color-primary); color: var(--surface-card);
  font-size: var(--fs-body); font-weight: 600;
}
.oidc-step-body { flex: 1; min-width: 0; padding-right: 32px; }
.step-title { font-size: var(--fs-body); font-weight: 600; margin-bottom: 6px; }
.cred-form { display: flex; flex-direction: column; gap: 16px; margin-top: 4px; }
.probe-ok { margin-top: 6px; font-size: var(--fs-note); color: var(--el-color-success); }
.probe-err { margin-top: 6px; font-size: var(--fs-note); color: var(--el-color-danger); }
.reg-info { margin-top: 4px; }
.reg-row { display: flex; flex-direction: column; gap: 2px; padding: 6px 0; }
.reg-row + .reg-row { border-top: 1px dashed var(--el-border-color-lighter); }
.reg-label { font-size: var(--fs-note); color: var(--el-text-color-secondary); word-break: break-all; }
.reg-value-row { display: flex; align-items: center; gap: 8px; min-width: 0; }
.reg-value { font-family: ui-monospace, Menlo, monospace; font-size: var(--fs-note); color: var(--el-color-primary); word-break: break-all; min-width: 0; }
.mt8 { margin-top: 8px; }
.dialog-footer { display: flex; gap: 8px; justify-content: flex-end; flex-wrap: wrap; }
.footer-aux { margin-right: auto; }
</style>
