<template>
  <div class="login-container">
    <!-- 装饰背景：静态网格 + 网格交点上错峰呼吸的小点。两层都在卡片之下，不拦截点击、不进无障碍树；
         纯 CSS 动画、只动透明度；系统开了「减弱动态效果」时停成静态（DS-AU-9）。 -->
    <div class="login-grid" aria-hidden="true"></div>
    <div class="login-nodes" aria-hidden="true">
      <i v-for="node in LOGIN_NODES" :key="`${node.column}:${node.row}`" :style="{ gridColumn: node.column, gridRow: node.row, animationDelay: node.delay }" />
    </div>
    <!-- 语言切换放在卡片之外：卡片整体处于初始化探测的加载态，内部再分
         首次初始化 / MFA / 登录三形态——同级节点在探测期与三种形态下都可用。 -->
    <div class="login-locale">
      <LanguageSwitcher />
    </div>
    <el-card class="login-card" v-loading="checkingSetup" :element-loading-text="t('common.app.login.checkingStatus')">
      <div class="login-header">
        <div class="logo-wrapper">
          <AppLogo :size="64" />
        </div>
        <h1 class="login-title">
          {{ appName }} <span class="v2-badge">V2</span>
        </h1>
        <p class="login-subtitle">{{ t('common.app.login.subtitle') }}</p>
      </div>

      <template v-if="!checkingSetup">
        <el-form v-if="setupMode" ref="setupFormRef" :model="setupForm" :rules="setupRules" @submit.prevent="handleSetup" class="login-form">
          <div class="info-note-bar"><span class="info-note-desc">{{ t('common.app.login.setupNote') }}</span></div>
          <el-form-item prop="username">
            <el-input v-model="setupForm.username" name="username" autocomplete="username" :placeholder="t('common.app.login.adminUsernamePlaceholder')" size="large" :prefix-icon="User" maxlength="50" clearable />
          </el-form-item>
          <el-form-item prop="display_name">
            <el-input v-model="setupForm.display_name" :placeholder="t('common.app.login.displayNamePlaceholder')" size="large" :prefix-icon="Postcard" maxlength="50" clearable />
          </el-form-item>
          <el-form-item prop="password">
            <el-input v-model="setupForm.password" type="password" name="new-password" autocomplete="new-password" :placeholder="t('common.app.login.passwordPlaceholder')" size="large" :prefix-icon="Lock" maxlength="24" show-password />
          </el-form-item>
          <el-form-item prop="confirm">
            <el-input v-model="setupForm.confirm" type="password" name="new-password-confirm" autocomplete="new-password-confirm" :placeholder="t('common.app.login.confirmPasswordPlaceholder')" size="large" :prefix-icon="Lock" maxlength="24" show-password />
          </el-form-item>
          <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" class="login-error" />
          <el-form-item>
            <el-button type="primary" native-type="submit" :loading="loading" size="large" class="login-btn">
              {{ loading ? t('common.app.login.creating') : t('common.app.login.createAndSignIn') }}
            </el-button>
          </el-form-item>
        </el-form>

        <el-form v-else-if="mfaStage" @submit.prevent="handleMfaVerify" class="login-form">
          <div class="mfa-step-title">{{ t('common.app.login.mfaTitle') }}</div>
          <el-form-item v-if="!mfaUseRecovery">
            <el-input-otp
              ref="mfaOtpRef"
              v-model="mfaCode"
              :length="6"
              inputmode="numeric"
              :validator="isOtpDigitChar"
              class="mfa-otp"
              @finish="handleMfaVerify"
            />
          </el-form-item>
          <el-form-item v-else>
            <el-input
              v-model="mfaCode"
              :placeholder="t('common.app.login.recoveryCodePlaceholder')"
              size="large"
              :prefix-icon="Key"
              maxlength="200"
              autofocus
              @input="mfaCode = normalizeMfaCodeInput(mfaCode)"
            />
          </el-form-item>
          <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" class="login-error" />
          <el-form-item>
            <el-button type="primary" native-type="submit" :loading="loading" size="large" class="login-btn">
              {{ loading ? t('common.app.login.verifying') : t('common.app.login.verify') }}
            </el-button>
          </el-form-item>
          <div class="mfa-switch">
            <AccessibleLink type="primary" underline="never" @click="mfaUseRecovery = !mfaUseRecovery; mfaCode = ''">
              {{ mfaUseRecovery ? t('common.app.login.useAuthCode') : t('common.app.login.useRecoveryCode') }}
            </AccessibleLink>
            <AccessibleLink type="info" underline="never" @click="resetToPasswordStep">{{ t('common.app.login.backToSignIn') }}</AccessibleLink>
          </div>
        </el-form>

        <template v-else>
          <div v-if="oidcStatusError" class="oidc-status-error">
            <el-alert :title="oidcStatusError" type="error" show-icon :closable="false" class="login-error" />
            <el-button size="default" link type="primary" :loading="oidcStatusLoading" @click="loadOidcStatus">{{ t('common.app.login.retry') }}</el-button>
          </div>
          <!-- v2.3.0 OIDC:品牌主按钮;本地账号次级入口,可双向切换 -->
          <div v-if="oidcEnabled && !showLocalForm" class="oidc-login">
            <button class="oidc-sso-btn" :disabled="oidcRedirecting" @click="goOIDCLogin">
              <span class="oidc-sso-title">{{ t('common.app.login.ssoWith', { name: oidcDisplayName }) }}</span>
              <span class="oidc-sso-sub">{{ t('common.app.login.ssoSubtitle') }}</span>
            </button>
            <div class="login-alt-divider"><span>{{ t('common.app.login.or') }}</span></div>
            <el-button link size="default" class="local-toggle" :icon="User" @click="showLocalForm = true">{{ t('common.app.login.useLocalAccount') }}</el-button>
          </div>
          <template v-else>
          <el-form v-show="!oidcEnabled || showLocalForm" ref="formRef" :model="form" :rules="rules" @submit.prevent="handleLogin" class="login-form">
          <el-form-item prop="username">
            <el-input
              v-model="form.username"
              name="username"
              autocomplete="username"
              :placeholder="t('common.app.login.enterUsername')"
              size="large"
              :prefix-icon="User"
              clearable
            />
          </el-form-item>

          <el-form-item prop="password">
            <el-input
              v-model="form.password"
              type="password"
              name="password"
              autocomplete="current-password"
              :placeholder="t('common.app.login.enterPassword')"
              size="large"
              :prefix-icon="Lock"
              maxlength="72"
              show-password
            />
          </el-form-item>

          <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" class="login-error" />

          <el-form-item>
            <el-button
              type="primary"
              native-type="submit"
              :loading="loading"
              size="large"
              class="login-btn"
>
              {{ loading ? t('common.app.login.signingIn') : t('common.app.login.signIn') }}
            </el-button>
          </el-form-item>
          </el-form>
            <div v-if="oidcEnabled" class="back-to-oidc">
              <el-button link size="small" @click="showLocalForm = false">
                <el-icon><ArrowLeft /></el-icon>
                {{ t('common.app.login.backToSso', { name: oidcDisplayName }) }}
              </el-button>
            </div>
          </template>
        </template>
      </template>


      <div class="login-footer">
        <span class="version">{{ t('common.app.login.version', { version: appVersion }) }}</span>
      </div>
    </el-card>
  </div>
</template>

<script setup lang="ts">
import { nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue'

import { useAuthStore } from '@/stores/auth'
import { ApiRequestError, normalizeMfaCodeInput, request } from '@/utils/api'
import { User, Lock, Postcard, Key, ArrowLeft } from '@element-plus/icons-vue'
import LanguageSwitcher from '@/components/LanguageSwitcher.vue'
import AppLogo from '@/components/AppLogo.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import { appName, appVersion } from '@/utils/branding'
import { validatePassword, validateUsername } from '@/utils/credentials'
import { OIDC_APP_NONCE_KEY, createOidcAppNonce, withOidcAppNonce } from '@/utils/oidcCallback'
import { useI18n } from 'vue-i18n'
import type { FormInstance, FormRules, InputOtpInstance } from 'element-plus'
import { toast } from '@/utils/feedback'

interface SetupStatusResponse {
  code: number
  data: { needs_setup: boolean }
}

// 装饰小点落在 48px 网格的交点上（列、行号从 1 起），位置避开中央的登录卡；
// 负的 animation-delay 让各点错峰呼吸；视口放不下的点被容器裁掉。
const LOGIN_NODES = [
  { column: 2, row: 9, delay: '-1.5s' }, { column: 3, row: 13, delay: '-4.7s' }, { column: 4, row: 3, delay: '0s' },
  { column: 5, row: 20, delay: '-2.6s' }, { column: 6, row: 6, delay: '-3.8s' }, { column: 8, row: 17, delay: '-1.4s' },
  { column: 9, row: 2, delay: '-2.3s' }, { column: 11, row: 3, delay: '-0.6s' }, { column: 12, row: 21, delay: '-5.6s' },
  { column: 13, row: 6, delay: '-4.1s' }, { column: 14, row: 19, delay: '-3.3s' }, { column: 16, row: 2, delay: '-4.9s' },
  { column: 17, row: 21, delay: '-5.9s' }, { column: 20, row: 2, delay: '-1.2s' }, { column: 21, row: 22, delay: '-1.7s' },
  { column: 24, row: 2, delay: '-2.7s' }, { column: 25, row: 19, delay: '-3.6s' }, { column: 27, row: 4, delay: '-5s' },
  { column: 29, row: 6, delay: '-1.9s' }, { column: 29, row: 20, delay: '-4.6s' }, { column: 31, row: 2, delay: '-0.4s' },
  { column: 31, row: 17, delay: '-0.9s' }, { column: 33, row: 7, delay: '-3.4s' }, { column: 34, row: 16, delay: '-2.9s' },
  { column: 35, row: 4, delay: '-5.2s' }, { column: 36, row: 14, delay: '-4.4s' }, { column: 37, row: 11, delay: '-0.8s' },
  { column: 37, row: 21, delay: '-3.1s' }, { column: 38, row: 8, delay: '-0.2s' }, { column: 38, row: 18, delay: '-2.1s' },
]

const authStore = useAuthStore()
const { t } = useI18n()
const formRef = ref<FormInstance>()
const setupFormRef = ref<FormInstance>()

const setupMode = ref(false)
const checkingSetup = ref(true)

const form = reactive({
  username: '',
  password: '',
})

const setupForm = reactive({
  username: '',
  display_name: '',
  password: '',
  confirm: '',
})

const rules: FormRules = {
  username: [
    { required: true, message: t('common.app.login.enterUsername'), trigger: 'blur' },
  ],
  password: [
    { required: true, message: t('common.app.login.enterPassword'), trigger: 'blur' },
  ],
}

const setupRules: FormRules = {
  username: [
    { required: true, message: t('common.app.login.adminUsernameRequired'), trigger: 'blur' },
    {
      validator: (_rule: unknown, value: string, callback: (error?: Error) => void) => {
        const message = validateUsername(value)
        callback(message ? new Error(message) : undefined)
      },
      trigger: 'blur',
    },
  ],
  display_name: [
    { max: 50, message: t('common.app.login.displayNameTooLong'), trigger: 'blur' },
  ],
  password: [
    { required: true, message: t('common.app.login.enterPassword'), trigger: 'blur' },
    {
      validator: (_rule: unknown, value: string, callback: (error?: Error) => void) => {
        const message = validatePassword(value)
        callback(message ? new Error(message) : undefined)
      },
      trigger: 'blur',
    },
  ],
  confirm: [
    { required: true, message: t('common.app.login.reenterPassword'), trigger: 'blur' },
    {
      validator: (_rule: unknown, value: string, callback: (error?: Error) => void) => {
        if (value !== setupForm.password) {
          callback(new Error(t('common.app.login.passwordMismatch')))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
}

const error = ref('')
const loading = ref(false)
// v2.1.8 MFA 两步登录状态
const mfaStage = ref(false)
const mfaToken = ref('')
const mfaCode = ref('')
const mfaUseRecovery = ref(false)
// MFA 验证码输入：el-input-otp（6 位数字，validator 逐字符拦截非数字）；
// 恢复代码（6-16 位字母数字）走普通输入框
const mfaOtpRef = ref<InputOtpInstance>()
const isOtpDigitChar = (char: string): boolean => /^\d$/.test(char)

// OTP 自动聚焦：进入 MFA 步骤或从恢复代码切回验证码时（el-input-otp 无 autofocus
// 属性，expose 的 focus() 需在 nextTick 待其挂载后调用）
watch([mfaStage, mfaUseRecovery], async ([stage, useRecovery]) => {
  if (stage && !useRecovery) {
    await nextTick()
    mfaOtpRef.value?.focus()
  }
})

// 通道切换（验证码 ⇄ 恢复代码）即清空上一通道的输入与错误：
// 输错后输入框残留同一串错误码，用户回车会重复提交同一失败值。
watch(mfaUseRecovery, () => {
  mfaCode.value = ''
  error.value = ''
})

const resetToPasswordStep = () => {
  mfaStage.value = false
  mfaToken.value = ''
  mfaCode.value = ''
  mfaUseRecovery.value = false
  error.value = ''
}

const handleMfaVerify = async () => {
  if (loading.value || !mfaCode.value) return
  error.value = ''
  loading.value = true
  try {
    // 与 step-up/管理员重置同口径——归一化后仅提交首个 token，
    // 兼容整段粘贴恢复代码块（@input 已在恢复模式归一化，此处兜底）。
    const result = await authStore.verifyMfaLogin(mfaToken.value, normalizeMfaCodeInput(mfaCode.value))
    // store 重入护栏命中（请求未发出）——显式提示而非静默无事发生。
    if (result.skipped) error.value = t('common.app.login.loginInProgress')
  } catch (caught: unknown) {
    // 失败即清空验证码（watch 已自动 refocus）：残留同一串错误码会让
    // 用户回车重复提交同一失败值。
    mfaCode.value = ''
    error.value = errorMessage(caught, t('common.app.login.verifyFailedRetry'))
  } finally {
    loading.value = false
  }
}

const errorMessage = (caught: unknown, fallback: string): string => caught instanceof Error ? caught.message : fallback

// v2.3.0 OIDC 登录态
const oidcEnabled = ref(false)
const oidcDisplayName = ref('OIDC')
const showLocalForm = ref(false)
const oidcRedirecting = ref(false)
const oidcStatusError = ref('')
const oidcStatusLoading = ref(false)
const loadOidcStatus = async (): Promise<void> => {
  if (oidcStatusLoading.value) return
  oidcStatusLoading.value = true
  try {
    const res = await request.get<{ data?: { enabled?: boolean; display_name?: string } }>('/auth/oidc/status', { silent: true })
    oidcEnabled.value = res.data?.enabled === true
    if (oidcEnabled.value) oidcDisplayName.value = res.data?.display_name || 'OIDC'
    oidcStatusError.value = ''
  } catch (caught: unknown) {
    const status = caught instanceof ApiRequestError ? caught.status : undefined
    if (status === 403) {
      oidcEnabled.value = false
      oidcStatusError.value = ''
    } else {
      // 状态未知不等于未启用：纯 OIDC 账户必须看到故障与重试入口，
      // 本地表单仍保留给已有本地密码的账户使用。
      oidcStatusError.value = t('common.app.login.ssoStatusFailed')
    }
  } finally {
    oidcStatusLoading.value = false
  }
}
onMounted(async () => {
  // oidc_error 通道由 App 的 hash 预处理单源消费（本预处理先于路由视图执行，
  // 已持有效会话、本组件不挂载的形态也能提示并从 hash 剥离）；回调失败不经
  // sessionStorage 传递——App 解析 hash 时当场提示，这两条读取通道随之删除。
  await loadOidcStatus()
})
let oidcRedirectTimer: ReturnType<typeof setTimeout> | null = null
const clearOidcRedirectTimer = (): void => {
  if (oidcRedirectTimer !== null) clearTimeout(oidcRedirectTimer)
  oidcRedirectTimer = null
}
const goOIDCLogin = () => {
  if (oidcRedirecting.value) return
  clearOidcRedirectTimer()
  oidcRedirecting.value = true
  // 顶层导航若被浏览器/扩展中止，pageshow 不会触发；十秒后恢复入口。
  oidcRedirectTimer = setTimeout(() => {
    oidcRedirecting.value = false
    oidcRedirectTimer = null
  }, 10_000)
  // 深链保持：登录前停留的页面键（首屏 ?page= 已由 auth store 消费进
  // currentPage）随 return_to 回跳；后端只放行站内相对路径，App 侧再按
  // isPageId 白名单兜底（未知值回 dashboard）。
  // 回跳来源绑定：nonce 先写本标签页 sessionStorage，再随 return_to 往返
  //（后端原样回显到回调 fragment）——App 侧只有命中同值才接受令牌，构造链接
  // 里塞别人的令牌不可能知道受害者浏览器的 nonce。
  const nonce = createOidcAppNonce()
  try {
    sessionStorage.setItem(OIDC_APP_NONCE_KEY, nonce)
  } catch { /* 隐私模式：无 nonce 时回调侧一律拒绝并提示重新登录 */ }
  const returnTo = encodeURIComponent(withOidcAppNonce(`/${authStore.currentPage}`, nonce))
  window.location.href = `/api/v1/auth/oidc/login?return_to=${returnTo}`
}
// IdP 侧「返回」经 bfcache 恢复时 JS 状态保留——复位跳转锁,防 SSO
// 按钮永久禁用(整页跳转本无重复提交面,disabled 仅作点击反馈)。
// 监听器与计时器随组件卸载清理(防登出-登录循环渐进累积)。
const onPageShow = (e: PageTransitionEvent) => {
  if (!e.persisted) return
  clearOidcRedirectTimer()
  oidcRedirecting.value = false
}
window.addEventListener('pageshow', onPageShow)
onUnmounted(() => {
  clearOidcRedirectTimer()
  window.removeEventListener('pageshow', onPageShow)
})

const handleLogin = async () => {
  if (loading.value) return
  if (!formRef.value) return

  await formRef.value.validate(async (valid) => {
    if (!valid || loading.value) return

    error.value = ''
    loading.value = true
    try {
      const result = await authStore.login(form.username, form.password)
      // 重入护栏命中时不再伪装成功——分流前先判 skipped。
      if (result.skipped) {
        error.value = t('common.app.login.loginInProgress')
        return
      }
      if (result.mfaRequired && result.mfaToken) {
        mfaToken.value = result.mfaToken
        mfaStage.value = true
        mfaCode.value = ''
        return
      }
    } catch (caught: unknown) {
      error.value = errorMessage(caught, t('common.app.login.loginFailedRetry'))
    } finally {
      loading.value = false
    }
  })
}

const handleSetup = async () => {
  if (loading.value) return
  if (!setupFormRef.value) return

  await setupFormRef.value.validate(async (valid) => {
    if (!valid || loading.value) return

    error.value = ''
    loading.value = true
    try {
      // silent 抑制全局拦截器 toast——403「已完成初始化」竞态时
      // 全局 toast 与 inline alert 双通道呈现同一文案；改为单通道 inline。
      await request.post('/auth/setup', {
        username: setupForm.username,
        password: setupForm.password,
        display_name: setupForm.display_name,
      }, { silent: true })
    } catch (caught: unknown) {
      // 403 = 提交期间系统已被另一路径初始化——复探状态并切换
      // 登录表单（后端文案即指引），而非停在 setup 表单要求手动刷新。
      if (caught instanceof ApiRequestError && caught.status === 403) {
        // 复探失败时回显可行动提示（原代码清空错误但注释称「仍呈现」，
        // 复探失败态下用户停留 setup 表单且无任何提示）；复探成功才切换登录表单。
        try {
          const res = await request.get<SetupStatusResponse>('/auth/setup', { silent: true })
          if (!res.data.needs_setup) setupMode.value = false
          error.value = ''
        } catch {
          error.value = t('common.app.login.setupConfirmFailed')
        }
      } else {
        error.value = errorMessage(caught, t('common.app.login.createAdminFailed'))
      }
      loading.value = false
      return
    }
    // 创建已成功：后续自动登录是独立阶段，其失败不得报成「创建管理员失败」
    // （管理员实际已创建，重填提交只会得到 403 并让用户重输密码）。
    setupMode.value = false
    try {
      const loginResult = await authStore.login(setupForm.username, setupForm.password)
      // 管理员已创建但登录被重入护栏跳过（防御路径）——切回登录表单提示手动登录。
      if (loginResult.skipped) error.value = t('common.app.login.adminCreated')
    } catch (caught: unknown) {
      error.value = t('common.app.login.adminCreatedManual', { reason: errorMessage(caught, t('common.app.login.pleaseRetry')) })
    } finally {
      loading.value = false
    }
  })
}

onMounted(async () => {
  try {
    // silent：初始化探测失败由本组件自行提示，避免全局拦截器叠加一条重复 toast
    const res = await request.get<SetupStatusResponse>('/auth/setup', { silent: true })
    setupMode.value = res.data.needs_setup
  } catch (caught) {
    // 429 限流/网络异常时无法判定系统是否已初始化，静默降级为登录页会让
    // 未初始化系统的管理员误以为已有账号；此时保持登录表单但给出可见提示，
    // 仅 403/404（已有管理员语义）才无提示切换
    setupMode.value = false
    const status = caught instanceof ApiRequestError ? caught.status : undefined
    if (status !== 403 && status !== 404) {
      toast.error(t('common.app.login.setupStatusUnknown'))
    }
  } finally {
    checkingSetup.value = false
  }
})
</script>

<style scoped>
.login-container {
  min-height: 100vh;
  /* border-box：min-height: 100vh 连上下内边距一起算，页面不多出一截滚动 */
  box-sizing: border-box;
  display: flex;
  align-items: center;
  justify-content: center;
  background: linear-gradient(135deg, var(--surface-head) 0%, var(--text-code) 100%);
  position: relative;
  /* 裁剪装饰层：视口放不下的交点小点不得撑出滚动条。 */
  overflow: hidden;
  /* 上下对称留出右上角语言切换所在的一行：卡片仍在页面居中，矮视口下入口不压卡片 */
  padding: 32px 20px;
}

/* 装饰背景两层。颜色由 --primary 经 color-mix 派生，不写死色值；
   动画只动透明度，不触发布局，也没有横扫 / 移动的光带（DS-AU-9）。 */
.login-grid,
.login-nodes {
  position: absolute;
  inset: 0;
  pointer-events: none;
}
/* 静态网格：两向 1px 线，48px 间距，叠在页面渐变之上；卡片周围让开，网格只在页面外围清晰。 */
.login-grid {
  z-index: 0;
  background-image:
    linear-gradient(color-mix(in srgb, var(--primary) 7%, transparent) 1px, transparent 1px),
    linear-gradient(90deg, color-mix(in srgb, var(--primary) 7%, transparent) 1px, transparent 1px);
  background-size: 48px 48px;
  -webkit-mask-image: radial-gradient(75% 70% at 50% 50%, color-mix(in srgb, var(--text-primary) 15%, transparent) 0%, var(--text-primary) 75%);
  mask-image: radial-gradient(75% 70% at 50% 50%, color-mix(in srgb, var(--text-primary) 15%, transparent) 0%, var(--text-primary) 75%);
}
/* 交点小方块：这一层是一张与网格同间距的隐式网格，小方块贴在指定单元格的右下角，
   再向外位移半个身位，中心正好落在网格线交点上。取直角，与全站容器同一口径（§26-10）。 */
.login-nodes {
  z-index: 1;
  display: grid;
  grid-auto-columns: 48px;
  grid-auto-rows: 48px;
}
.login-nodes i {
  width: 6px;
  height: 6px;
  place-self: end;
  translate: 3px 3px;
  background: color-mix(in srgb, var(--primary) 70%, transparent);
  box-shadow: 0 0 14px 5px color-mix(in srgb, var(--primary) 24%, transparent);
  animation: login-node-pulse 6s ease-in-out infinite;
}
/* 6 秒一轮：亮起 2 秒、熄灭 2 秒、保持很暗 2 秒——亮起与熄灭等长
   （2026-12-26 用户裁定）；各点的起点由行内的 animation-delay 错开。 */
@keyframes login-node-pulse {
  0%     { opacity: 0.12; }
  33.33% { opacity: 0.9; }
  66.67% { opacity: 0.12; }
  100%   { opacity: 0.12; }
}
/* 系统开了「减弱动态效果」：停成静态的低透明度小点——页面仍是完整的一张，不是空白。 */
@media (prefers-reduced-motion: reduce) {
  .login-nodes i {
    animation: none;
    opacity: 0.35;
  }
}

/* 页面右上角的语言切换（与主界面顶栏共用 LanguageSwitcher）——在装饰层之上 */
.login-locale {
  position: absolute;
  top: 16px;
  right: 16px;
  z-index: 2;
}

.login-card {
  width: 100%;
  max-width: 400px;
  border-radius: 0;
  box-shadow: var(--shadow-card);
  z-index: 2;
}

.login-header {
  text-align: center;
  margin-bottom: 24px;
}

/* 直角标识：外层半径会把 SVG 方块的四角裁圆，必须与 AppLogo 的 rx=0 同口径。 */
.logo-wrapper {
  width: 64px;
  height: 64px;
  margin: 0 auto 16px;
  border-radius: 0;
  overflow: hidden;
  box-shadow: var(--shadow-card);
}

.login-title {
  font-size: var(--fs-display);
  font-weight: 600;
  color: var(--text-primary);
  margin: 0 0 6px;
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
}


.login-subtitle {
  font-size: var(--fs-base);
  color: var(--text-secondary);
  margin: 0;
}

.login-error {
  margin-bottom: 16px;
}

.login-btn {
  width: 100%;
  height: 42px;
  font-size: var(--fs-base);
  font-weight: 500;
}


/* v2.3.0 OIDC 品牌主按钮 */
.oidc-login { text-align: center; }
.oidc-sso-btn {
  width: 100%;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 4px;
  padding: 16px 16px;
  border: none;
  border-radius: 0;
  cursor: pointer;
  background: linear-gradient(135deg, var(--primary) 0%, var(--el-color-primary-dark-2) 100%);
  box-shadow: 0 4px 14px var(--shadow-card);
  color: var(--surface-card);
  transition: transform .15s ease, box-shadow .15s ease;
}
.oidc-sso-btn:hover:not(:disabled) { transform: translateY(-1px); box-shadow: 0 6px 18px var(--shadow-popover); }
.oidc-sso-btn:active:not(:disabled) { transform: translateY(0); }
.oidc-sso-btn:disabled { opacity: .75; cursor: default; }


.oidc-sso-title { font-size: var(--fs-base); font-weight: 600; letter-spacing: .3px; }
.oidc-sso-sub { font-size: var(--fs-caption); opacity: .82; }

.login-alt-divider {
  display: flex; align-items: center; gap: 12px;
  margin: 20px 0 6px;
  color: var(--text-muted); font-size: var(--fs-note);
}
.login-alt-divider::before, .login-alt-divider::after {
  content: ''; flex: 1; height: 1px; background: var(--border);
}
.local-toggle { margin-top: 6px; color: var(--text-regular); font-weight: 500; }
.back-to-oidc { margin-top: 16px; text-align: center; }

.login-footer {
  text-align: center;
  margin-top: 20px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
}

.version {
  font-size: var(--fs-note);
  color: var(--text-muted);
}

.mfa-step-title {
  text-align: center;
  font-size: var(--fs-heading);
  font-weight: 600;
  margin-bottom: 20px;
  color: var(--el-text-color-primary);
}
/* OTP 输入框在表单项内居中：el-form-item__content 为 flex 容器，组件根（inline-flex）
   作为 flex 项宽度收缩为内容宽——flex:1 撑满整行后 justify-content 才有居中空间 */
.mfa-otp {
  display: flex;
  flex: 1 1 auto;
  min-width: 0;
  justify-content: center;
}
.mfa-switch {
  display: flex;
  justify-content: space-between;
  padding: 0 2px;
}
</style>
