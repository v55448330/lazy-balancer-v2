<template>
  <div class="panel-tls-fragment">
          <el-form-item :label="t('app.settings.basic.tls.forceLabel')">
            <el-switch v-model="adminTls.enabled" :disabled="formFrozen || !adminTlsLoaded || sceneEnabled === false" @change="onAdminTlsToggle" />
            <el-text v-if="sceneEnabled === false" type="info" size="small" style="margin-left: 8px">{{ t('app.settings.basic.tls.sceneControlledOff') }}</el-text>
            <el-button v-if="adminTls.enabled" size="small" style="margin-left: 8px;" :disabled="formFrozen" @click="openAdminTlsDialog">{{ t('app.settings.basic.tls.configBtn') }}</el-button>
            <!-- 降级读优先于暂存/失败提示：开关当前显示的是后端降级值，
                 用户必须先知道「不可信」再考虑其它动作（重试走同一读路径）。 -->
            <template v-if="adminTlsUnavailable">
              <el-text type="danger" size="small" style="margin-left: 8px">{{ t('app.settings.basic.tls.readFailUntrusted') }}</el-text>
              <AccessibleLink type="primary" underline="never" size="small" style="margin-left: 6px" @click="retryLoadAdminTls">{{ t('app.settings.basic.actions.retry') }}</AccessibleLink>
            </template>
            <el-text v-else-if="adminTlsDirty" type="warning" size="small" style="margin-left: 8px">{{ t('app.settings.basic.tls.stagedNote') }}</el-text>
            <!-- 读取失败显性化 + 重试（与 githubProxyLoaded 的提示同口径）-->
            <template v-else-if="adminTlsLoadFailed">
              <el-text type="danger" size="small" style="margin-left: 8px">{{ t('app.settings.basic.tls.readFailUnavailable') }}</el-text>
              <AccessibleLink type="primary" underline="never" size="small" style="margin-left: 6px" @click="retryLoadAdminTls">{{ t('app.settings.basic.actions.retry') }}</AccessibleLink>
            </template>
            <FormNote v-else :text="t('app.settings.basic.tls.forceHint')" />
            <!-- 库内证书不可读（fail-visible）：后端以 cert_info_error 显式申报，
                 页面必须消费——否则损坏证书与「未配置证书」在界面上无法区分。 -->
            <div v-if="adminTlsCertBroken" class="info-note-bar">
              <el-text type="danger" size="small" class="info-note-desc">
                {{ t('app.settings.basic.tls.certUnreadable', { error: adminTlsCertError }) }}
              </el-text>
            </div>
          </el-form-item>
    <el-dialog v-model="adminTlsDialogVisible" class="dlg-form" width="min(640px, 94vw)" destroy-on-close @closed="onAdminTlsDialogClose">
      <template #header>
        <DialogHeader :icon="Lock" :title="t('app.settings.basic.tls.title')"
          :subtitle="t('app.settings.basic.tls.subtitle')" />
      </template>
      <!-- 标签英文「Certificate source」18 字符，超 14 → 144 档（§26-6） -->
      <el-form label-position="left" label-width="auto">
        <el-form-item :label="t('app.settings.basic.tls.source')" for="radio---4">
          <input type="text" id="radio---4" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
          <el-radio-group v-model="adminTlsForm.mode" :aria-label="t('app.settings.basic.tls.source')">
            <el-radio value="selfsigned">{{ t('app.settings.basic.tls.selfsigned') }}</el-radio>
            <el-radio value="upload">{{ t('app.settings.basic.tls.upload') }}</el-radio>
          </el-radio-group>
        </el-form-item>
        <template v-if="adminTlsForm.mode === 'upload'">
          <div v-if="adminTlsReuseSaved" class="info-note-bar"><span class="info-note-desc">{{ t('app.settings.basic.tls.reuseSaved') }}</span></div>
          <el-form-item :label="t('app.settings.basic.tls.certFile')" for="tls-cert-file-static">
            <input type="text" id="tls-cert-file-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <div class="tls-file-field">
              <el-button size="small" @click="pickTlsFile('cert')">{{ t('app.settings.basic.tls.chooseFile') }}</el-button>
              <span class="tls-file-name" :class="{ 'is-empty': !adminTlsForm.certFile }">{{ adminTlsForm.certFile?.name ?? t('app.settings.basic.tls.noCertFile') }}</span>
            </div>
          </el-form-item>
          <el-form-item :label="t('app.settings.basic.tls.keyFile')" for="tls-key-file-static">
            <input type="text" id="tls-key-file-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <div class="tls-file-field">
              <el-button size="small" @click="pickTlsFile('key')">{{ t('app.settings.basic.tls.chooseFile') }}</el-button>
              <span class="tls-file-name" :class="{ 'is-empty': !adminTlsForm.keyFile }">{{ adminTlsForm.keyFile?.name ?? t('app.settings.basic.tls.noKeyFile') }}</span>
            </div>
          </el-form-item>
          <el-form-item v-if="adminTlsForm.inspecting" label=" " for="tls-parsing-static">
            <input type="text" id="tls-parsing-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
            <el-text type="info" size="small">{{ t('app.settings.basic.tls.parsing') }}</el-text>
          </el-form-item>
          <!-- 失败原因必须常驻弹框内（toast 一闪而过；「确定」变灰需可解释） -->
          <div v-if="adminTlsForm.inspectError && !adminTlsForm.inspecting" class="info-note-bar">
            <el-text type="danger" size="small" class="info-note-desc">{{ adminTlsForm.inspectError }}</el-text>
          </div>
          <FormNote v-else-if="adminTlsMissingPairHint && !adminTlsForm.inspecting" block tone="warning"><p>{{ adminTlsMissingPairHint }}</p></FormNote>
          <template v-if="adminTlsForm.certInfo">
            <el-form-item label=" " for="tls-cert-info-static">
              <input type="text" id="tls-cert-info-static" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
              <div class="dialog-panel tls-cert-info">
                <DialogSectionHeader :title="t('app.settings.basic.tls.details')" />
                <div class="tls-cert-info-row"><span class="tls-cert-info-label">{{ t('app.settings.basic.tls.domain') }}</span><span>{{ adminTlsForm.certInfo.domain }}</span></div>
                <div class="tls-cert-info-row"><span class="tls-cert-info-label">{{ t('app.settings.basic.tls.issuer') }}</span><span>{{ adminTlsForm.certInfo.issuer }}</span></div>
                <div class="tls-cert-info-row"><span class="tls-cert-info-label">{{ t('app.settings.basic.tls.expiry') }}</span><span :class="{ 'is-expired': adminTlsForm.certInfo.days_left <= 0 }">{{ adminTlsForm.certInfo.not_after }}{{ t('app.settings.basic.tls.daysLeft', { days: adminTlsForm.certInfo.days_left }) }}</span></div>
              </div>
            </el-form-item>
          </template>
        </template>
        <FormNote v-if="adminTlsForm.mode === 'selfsigned'" block><p>{{ t('app.settings.basic.tls.selfsignedNote') }}</p></FormNote>
      </el-form>
      <template #footer>
        <el-button size="default" @click="adminTlsDialogVisible = false">{{ t('app.settings.basic.actions.cancel') }}</el-button>
        <el-button size="default" type="primary" :disabled="adminTlsConfirmBlocked" @click="confirmAdminTls">{{ t('app.settings.basic.actions.confirm') }}</el-button>
      </template>
    </el-dialog>
  <!-- 隐藏文件选择器：置于弹框外，由「选择文件」按钮代理触发 -->
  <input ref="tlsCertFileInput" type="file" accept=".crt,.pem,.cer" style="display: none" @change="(e) => onTlsFile(e, 'cert')" />
    <input ref="tlsKeyFileInput" type="file" accept=".key,.pem" style="display: none" @change="(e) => onTlsFile(e, 'key')" />
  </div>
</template>

<script setup lang="ts">
import { computed, h, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { request } from '@/utils/api'
import { useAuthStore } from '@/stores/auth'
import FormNote from '@/components/common/FormNote.vue'
import { ElMessageBox } from 'element-plus'
import { useSettingsDraft, type AdminTlsCertInfo } from '@/composables/useSettingsDraft'
import { adminTlsConfirmDisabled, adminTlsPendingChange, adminTlsReusesSavedCert, adminTlsSendsStagedCert } from '@/utils/adminTlsGate'
import { Lock } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import { toast } from '@/utils/feedback'

// 管理后台保护场景设置弹框内嵌：面板 HTTPS（强制 HTTPS）开关与证书配置。
// 功能受管理后台保护场景开关控制：场景未开启时开关禁用且不写库，场景关闭并应用后由后端强制关闭 admin_tls_enabled。
const props = withDefaults(defineProps<{ sceneEnabled?: boolean }>(), { sceneEnabled: undefined })
const { t } = useI18n()
const authStore = useAuthStore()
const isReadOnly = computed(() => authStore.readOnlyReason !== null)
const saving = ref(false)
const formFrozen = computed(() => isReadOnly.value || saving.value)

const {
  adminTls,
  adminTlsSaved,
  adminTlsHasCert,
  adminTlsCertError,
  adminTlsUnavailable,
  stagedAdminTlsCert,
} = useSettingsDraft()

interface AdminTlsForm {
  mode: string
  certFile: File | null
  keyFile: File | null
  certInfo: AdminTlsCertInfo | null
  inspecting: boolean
  // /admin-tls/inspect 失败原因：弹框内必须可见（原实现只靠瞬态 toast，
  // 弹框只剩文件名 + 灰掉的「确定」，解析中/解析失败/配对缺失无法区分）
  inspectError: string
}

// 证书弹框表单（文件选择/校验）是临时态：随弹框关闭销毁，不随分页切换保留；
// 已确认的暂存材料（stagedAdminTlsCert）在设置草稿里存活。
const adminTlsForm = ref<AdminTlsForm>({ mode: 'selfsigned', certFile: null, keyFile: null, certInfo: null, inspecting: false, inspectError: '' })
const adminTlsDialogVisible = ref(false)
// 隐藏文件选择器代理（弹框 destroy-on-close，input 置于弹框外）
const tlsCertFileInput = ref<HTMLInputElement | null>(null)
const tlsKeyFileInput = ref<HTMLInputElement | null>(null)
const pickTlsFile = (kind: 'cert' | 'key'): void => {
  ;(kind === 'cert' ? tlsCertFileInput.value : tlsKeyFileInput.value)?.click()
}

// 存量 upload 证书损坏（含带外改库/旧版本导入形态）：以已保存的 mode 判定，
// 不受弹框内未提交的切换影响。
const adminTlsCertBroken = computed(() => adminTlsSaved.value.mode === 'upload' && adminTlsCertError.value !== '')
// 确认门判据单源 utils/adminTlsGate：已保存的上传证书可沿用（后端在未携带
// cert_file/key_file 时保留库内材料），保存成功后 staged 证书清空不得导致
// 「关闭强制加密 → 再开启」必须重传文件。
const adminTlsStoredCertState = computed(() => ({
  savedMode: adminTlsSaved.value.mode,
  hasSavedCert: adminTlsHasCert.value,
  certError: adminTlsCertError.value,
}))
const adminTlsReuseSaved = computed(() => adminTlsReusesSavedCert(adminTlsStoredCertState.value, adminTlsForm.value))
// 只选了一半材料时给出可见原因：inspecting 只在两个文件齐备时启动，缺一个时
// 弹框原本只有文件名 + 灰掉的「确定」，用户无法区分「还没选全」与「解析失败」。
const adminTlsMissingPairHint = computed(() => {
  if (adminTlsForm.value.mode !== 'upload') return ''
  const hasCert = adminTlsForm.value.certFile !== null
  const hasKey = adminTlsForm.value.keyFile !== null
  if (hasCert === hasKey) return ''
  return hasCert ? t('app.settings.basic.tls.needKeyFirst') : t('app.settings.basic.tls.needCertFirst')
})
const adminTlsConfirmBlocked = computed(() => adminTlsConfirmDisabled(adminTlsStoredCertState.value, adminTlsForm.value))
// 待提交判据单源 utils/adminTlsGate：暂存证书与 enabled 解耦（禁用态同样算
// 变更），否则关掉开关后材料既不提交也不提示，界面却回「保存成功」。
const adminTlsDirty = computed(() => adminTlsPendingChange({
  enabled: adminTls.value.enabled,
  mode: adminTls.value.mode,
  savedEnabled: adminTlsSaved.value.enabled,
  savedMode: adminTlsSaved.value.mode,
  hasStagedCert: stagedAdminTlsCert.value !== null,
}))

// /admin-tls 读取失败不再静默吞错——开关禁用直到加载成功，
// 避免长期以默认关闭态误导「HTTPS 已关闭」。
const adminTlsLoaded = ref(false)
// 读取失败必须显性化——原仅 console.warn，
// 开关永久灰置且页面不解释（用户只能整页刷新碰运气）。内联错误 + 重试入口。
const adminTlsLoadFailed = ref(false)
const loadAdminTls = async () => {
  adminTlsLoadFailed.value = false
  adminTlsUnavailable.value = false
  try {
    const res = await request.get('/admin-tls')
    if (res.data) {
      const saved = { enabled: res.data.enabled, mode: res.data.mode || 'selfsigned' }
      // 暂存判定必须在写入新 saved 之前取：写入后 adminTls 与 saved 的差异会把
      // 「服务端状态刚变化」误判成「用户暂存」（首次进入且服务端已启用时开关
      // 会错显关闭）。有暂存时保留用户的编辑与暂存证书，无暂存时以服务端为准
      // （暂存证书只在保存成功后清空）。
      const wasStaged = adminTlsDirty.value
      adminTlsSaved.value = saved
      if (!wasStaged) adminTls.value = { ...saved }
      // 后端降级读（config_unavailable）：enabled/mode 是「未启用/自签名」的
      // 降级值而非真实状态。此时不得视为加载成功（开关保持禁用），证书派生
      // 态也不据此刷新——降级载荷不含可信的证书信息。
      adminTlsUnavailable.value = res.data.config_unavailable === true
      adminTlsLoaded.value = !adminTlsUnavailable.value
      if (!adminTlsUnavailable.value) {
        adminTlsHasCert.value = res.data.cert_info != null || saved.mode === 'selfsigned'
        adminTlsCertError.value = res.data.cert_info_error || ''
      }
    }
  } catch {
    // 第二次及以后的读取失败同样必须使已加载态失效：否则开关保持可编辑，
    // 而下方文案却声明「开关暂不可用」，界面自相矛盾。
    adminTlsLoaded.value = false
    adminTlsLoadFailed.value = true
    console.warn('管理 TLS 配置读取失败，强制加密开关暂不可用')
  }
}
const retryLoadAdminTls = (): void => { void loadAdminTls() }

const openAdminTlsDialog = () => {
  // 上传/校验走 admin-tls/inspect（后端写语义端点，非只读豁免）
  if (isReadOnly.value) return
  adminTlsForm.value = {
    mode: adminTls.value.mode === 'upload' ? 'upload' : 'selfsigned',
    certFile: stagedAdminTlsCert.value?.certFile ?? null,
    keyFile: stagedAdminTlsCert.value?.keyFile ?? null,
    certInfo: stagedAdminTlsCert.value?.certInfo ?? null,
    inspecting: false,
    inspectError: '',
  }
  adminTlsDialogVisible.value = true
}

const onAdminTlsDialogClose = () => {
  tlsInspectSeq++
  adminTlsForm.value = { mode: 'selfsigned', certFile: null, keyFile: null, certInfo: null, inspecting: false, inspectError: '' }
  // 由开关触发的弹窗若未点「确定」就关闭，开关回退到已保存状态
  if (tlsDialogFromToggle) {
    tlsDialogFromToggle = false
    adminTls.value.enabled = adminTlsSaved.value.enabled
  }
}

// 开关仅暂存，实际生效由底部「保存」统一提交（含关闭操作）
let tlsDialogFromToggle = false
const onAdminTlsToggle = (val: string | number | boolean) => {
  if (val) {
    tlsDialogFromToggle = true
    openAdminTlsDialog()
  }
}

const formDataOf = (fields: Record<string, string>): FormData => {
  const fd = new FormData()
  for (const [k, v] of Object.entries(fields)) fd.append(k, v)
  return fd
}

let tlsInspectSeq = 0
let tlsProtocolFallbackTimer: ReturnType<typeof setTimeout> | null = null
let disposed = false

// 组件卸载收尾引用上述 tls 态与 disposed，故置于声明之后
// （原位于 appLogTimer watch 附近、引用其后声明的 let——当前安全但形态脆弱）。
onUnmounted(() => {
  disposed = true
  if (tlsProtocolFallbackTimer) clearTimeout(tlsProtocolFallbackTimer)
  tlsProtocolFallbackTimer = null
})

const onTlsFile = async (e: Event, kind: 'cert' | 'key') => {
  const input = e.target as HTMLInputElement
  const file = input.files?.[0]
  // 读完即复位（与导入选择器同口径）——否则再次选择同一路径/同名文件
  // 不触发 change，换盘内容或重试同一证书时弹框停在旧状态。
  input.value = ''
  if (!file) return
  if (kind === 'cert') adminTlsForm.value.certFile = file
  else adminTlsForm.value.keyFile = file
  adminTlsForm.value.certInfo = null
  adminTlsForm.value.inspectError = ''
  if (adminTlsForm.value.certFile && adminTlsForm.value.keyFile) {
    const seq = ++tlsInspectSeq
    adminTlsForm.value.inspecting = true
    try {
      const fd = new FormData()
      fd.append('cert_file', adminTlsForm.value.certFile)
      fd.append('key_file', adminTlsForm.value.keyFile)
      const res = await request.post<{ data?: AdminTlsCertInfo }>('/admin-tls/inspect', fd)
      if (seq === tlsInspectSeq) {
        adminTlsForm.value.certInfo = res.data ?? null
        // 解析成功但无证书信息：同样要给出可见原因，避免「确定」无声变灰
        adminTlsForm.value.inspectError = adminTlsForm.value.certInfo ? '' : t('app.settings.basic.tls.parseEmpty')
      }
    } catch {
      if (seq === tlsInspectSeq) {
        adminTlsForm.value.certInfo = null
        // 具体原因（不匹配/损坏）由后端 message 经全局拦截器 toast 呈现；此处给出
        // 弹框内常驻解释 +「重新选择」动作，用户不必依赖一闪而过的 toast 试错。
        adminTlsForm.value.inspectError = t('app.settings.basic.tls.parseFail')
      }
    } finally {
      if (seq === tlsInspectSeq) {
        adminTlsForm.value.inspecting = false
      }
    }
  }
}

const notifyTlsRestarting = (toHttps: boolean) => {
  const target = `${toHttps ? 'https' : 'http'}://${location.host}/`
  // 不盲跳：新进程 HTTPS listener 在完整启动序列后才 bind，固定延时跳转必中连接拒绝窗口
  // 停留当前页，弹窗给出可点击的目标链接，由用户就绪后自行访问。
  // 用 h() 组合而非危险 HTML 字符串：本文件其余多行提示（还原完成/失败披露/
  // 导入完成）同范式，HTML 字符串汇点会把未来并入的节点名/后端 message 变成
  // 注入面（且 ESLint 不拦）。
  ElMessageBox.alert(
    h('div', [
      t('app.settings.basic.restart.savedRestarting'),
      h('a', { href: target, target: '_blank', rel: 'noopener noreferrer', style: 'word-break: break-all;' }, target),
    ]),
    t('app.settings.basic.restart.restarting'),
    {
      confirmButtonText: t('app.settings.basic.actions.gotIt'),
      type: 'success',
      showClose: false,
      closeOnClickModal: false,
      closeOnPressEscape: false,
    },
  )
    .catch((err) => { console.error('TLS restart notification failed:', err) })
  if (tlsProtocolFallbackTimer) clearTimeout(tlsProtocolFallbackTimer)
  // 兜底提醒（不导航）：无论是否已关闭弹窗，15s 后提示一次手动访问新地址
  tlsProtocolFallbackTimer = setTimeout(() => {
    // 实现明确「不盲跳」（见上），文案不得再承诺自动跳转
    if (!disposed) toast.warning(t('app.settings.basic.restart.manualUrl', { target }))
  }, 15000)
}

// 弹窗「确定」仅暂存证书选择，不发请求；随底部「保存」统一提交
const confirmAdminTls = () => {
  if (adminTlsConfirmBlocked.value) return
  const { mode, certFile, keyFile, certInfo } = adminTlsForm.value
  tlsDialogFromToggle = false
  adminTls.value.mode = mode
  // 沿用库内证书时保持 null：保存载荷只发 enabled+mode，证书材料由后端保留
  stagedAdminTlsCert.value = mode === 'upload' && certFile && keyFile && certInfo
    ? { certFile, keyFile, certInfo }
    : null
  adminTlsDialogVisible.value = false
}

loadAdminTls()
// 草稿身份复位后，派生读态也必须换到新账号；null 中间态无需发未认证请求。
watch(() => authStore.user?.id, (userId, previousUserId) => {
  if (userId != null && userId !== previousUserId) void loadAdminTls()
})

const saveIfDirty = async (): Promise<boolean> => {
  if (props.sceneEnabled === false) return true
  if (isReadOnly.value) return true
  if (saving.value) return false
  // 读取未成功或后端声明降级（config_unavailable）时开关状态不可信：无暂存改动则不动
  // /admin-tls，有暂存改动则拒绝静默丢弃并提示不可信原因。
  if (!adminTlsLoaded.value || adminTlsUnavailable.value) {
    if (adminTlsDirty.value || stagedAdminTlsCert.value) {
      toast.warning(t('app.settings.basic.tls.readFailUntrusted'))
      return false
    }
    return true
  }
  const tlsPending = adminTlsDirty.value
  const tlsStaged = adminTlsSendsStagedCert({ mode: adminTls.value.mode, hasStagedCert: stagedAdminTlsCert.value !== null })
  if (tlsPending && adminTls.value.enabled && adminTls.value.mode === 'upload' && !stagedAdminTlsCert.value && !adminTlsHasCert.value) {
    toast.warning(t('app.settings.basic.messages.tlsUploadRequired'))
    openAdminTlsDialog()
    return false
  }
  saving.value = true
  try {
    if (tlsPending) {
      try {
        const fd = formDataOf({ enabled: String(adminTls.value.enabled), mode: adminTls.value.mode })
        const staged = stagedAdminTlsCert.value
        if (tlsStaged && staged) {
          fd.append('cert_file', staged.certFile)
          fd.append('key_file', staged.keyFile)
        }
        // silent：失败文案由本段自报（全局「保存失败」会被读成整单未生效）
        await request.put('/admin-tls', fd, { silent: true })
        // 成功态以读路径回填（唯一真相）：后端新证书可解析时不再下发
        // cert_info_error，损坏横幅与「可复用已保存证书」确认门随之复位。
        // 手工补丁 saved/hasCert 会残留旧 error——修好证书后仍报「坏」，
        // 且确认门被旧 error 灰置到整页刷新。
        adminTlsSaved.value = { ...adminTls.value }
        stagedAdminTlsCert.value = null
        await loadAdminTls()
        notifyTlsRestarting(adminTls.value.enabled)
        return true
      } catch (tlsError) {
        // 部分成功必须显性披露：基础键已落库，证书与重启语义未生效
        console.error('Failed to save admin TLS config:', tlsError)
        const reason = tlsError instanceof Error && tlsError.message ? tlsError.message : t('app.settings.basic.messages.unknownError')
        toast.error(t('app.settings.basic.messages.tlsSaveFail', { reason }))
        return false
      }
    } else {
      return true
    }
  } finally {
    saving.value = false
  }
}

defineExpose({
  saveIfDirty,
  currentDesiredEnabled: (): boolean => adminTls.value.enabled,
  tlsStateTrusted: (): boolean => adminTlsLoaded.value && !adminTlsUnavailable.value,
})
</script>

<style scoped>
.panel-tls-fragment { display: contents; }
.tls-file-field { display: flex; align-items: center; gap: 12px; width: 100%; }
.tls-file-name { font-size: var(--fs-note); color: var(--text-regular); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.tls-file-name.is-empty { color: var(--text-muted); }
.tls-cert-info { display: flex; flex-direction: column; gap: 2px; width: 100%; font-size: var(--fs-note); line-height: 1.8; }
.tls-cert-info-row { display: flex; gap: 8px; }
.tls-cert-info-label { flex: 0 0 60px; color: var(--text-secondary); }
.tls-cert-info-row .is-expired { color: var(--el-color-danger); font-weight: 600; }
</style>
