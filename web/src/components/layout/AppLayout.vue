<template>
  <el-container class="layout-container">
    <!-- 窄屏展开为浮层：遮罩承接「点空白收起」（纯视觉层，对读屏隐藏） -->
    <div v-if="sidebarOverlayVisible" class="sidebar-backdrop" aria-hidden="true" @click="closeNarrowSidebar" />
    <el-aside :width="sidebarWidth(effectiveCollapsed)" class="layout-aside" :class="{ 'is-overlay': sidebarOverlayVisible }">
      <div class="aside-header">
        <!-- 折叠入口的展开状态必须对读屏可见：折叠只由宽度表达，此前读屏无从得知
             （aria-expanded + aria-controls 指向被折叠的导航）。长按 Enter/Space
             经 activateOnce 去重，否则按系统重复率反复切换。 -->
        <div class="logo-area" role="button" tabindex="0" :aria-label="t('common.app.views.layout.toggleSidebarAria')" :aria-expanded="!effectiveCollapsed" aria-controls="app-sidebar-nav" @click="toggleSidebar" @keydown.enter.prevent="activateOnce($event, toggleSidebar)" @keydown.space.prevent="activateOnce($event, toggleSidebar)">
          <AppLogo :size="28" />
          <transition name="fade">
            <span v-if="!effectiveCollapsed" class="logo-text">
              {{ appName }} <span class="v2-badge">V2</span>
            </span>
          </transition>
        </div>
      </div>

      <el-menu
        id="app-sidebar-nav"
        :default-active="currentPage"
        class="layout-menu"
        :collapse="effectiveCollapsed"
        :collapse-transition="false"
        background-color="var(--surface-card)"
        text-color="var(--text-secondary)"
        active-text-color="var(--primary)"
      >
        <el-menu-item index="dashboard" @click="goPage('dashboard')">
          <el-icon><DataAnalysis /></el-icon>
          <template #title>{{ NAV_LABELS.dashboard }}</template>
        </el-menu-item>
        <el-menu-item index="rules" @click="goPage('rules')">
          <el-icon><List /></el-icon>
          <template #title>{{ NAV_LABELS.rules }}</template>
        </el-menu-item>
        <el-sub-menu index="security">
          <template #title>
            <el-icon><Lock /></el-icon>
            <span>{{ SECURITY_PARENT }}</span>
          </template>
          <el-menu-item index="security-overview" @click="goPage('security-overview')">
            <el-icon><DataAnalysis /></el-icon>
            <template #title>{{ NAV_LABELS['security-overview'] }}</template>
          </el-menu-item>
          <el-menu-item index="security-scenarios" @click="goPage('security-scenarios')">
            <el-icon><Grid /></el-icon>
            <template #title>{{ NAV_LABELS['security-scenarios'] }}</template>
          </el-menu-item>
          <el-menu-item index="security-policies" @click="goPage('security-policies')">
            <el-icon><Lock /></el-icon>
            <template #title>{{ NAV_LABELS['security-policies'] }}</template>
          </el-menu-item>
          <el-menu-item index="security-rules" @click="goPage('security-rules')">
            <el-icon><Notebook /></el-icon>
            <template #title>{{ NAV_LABELS['security-rules'] }}</template>
          </el-menu-item>
          <el-menu-item index="security-block-pages" @click="goPage('security-block-pages')">
            <el-icon><Document /></el-icon>
            <template #title>{{ NAV_LABELS['security-block-pages'] }}</template>
          </el-menu-item>
          <el-menu-item index="security-events" @click="goPage('security-events')">
            <el-icon><Warning /></el-icon>
            <template #title>{{ NAV_LABELS['security-events'] }}</template>
          </el-menu-item>
        </el-sub-menu>
        <el-menu-item index="caddy" @click="goPage('caddy')">
          <el-icon><Cpu /></el-icon>
          <template #title>{{ NAV_LABELS.caddy }}</template>
        </el-menu-item>
        <el-sub-menu index="settings">
          <template #title>
            <el-icon><Setting /></el-icon>
            <span>{{ settingsBreadcrumbParent() }}</span>
          </template>
          <el-menu-item index="settings-basic" @click="goPage('settings-basic')">
            <el-icon><Setting /></el-icon>
            <template #title>{{ NAV_LABELS['settings-basic'] }}</template>
          </el-menu-item>
          <el-menu-item index="settings-cluster" @click="goPage('settings-cluster')">
            <el-icon><Connection /></el-icon>
            <template #title>{{ NAV_LABELS['settings-cluster'] }}</template>
          </el-menu-item>
          <el-menu-item index="settings-certificates" @click="goPage('settings-certificates')">
            <el-icon><Lock /></el-icon>
            <template #title>{{ NAV_LABELS['settings-certificates'] }}</template>
          </el-menu-item>
          <el-menu-item index="settings-apikeys" @click="goPage('settings-apikeys')">
            <el-icon><Key /></el-icon>
            <template #title>{{ NAV_LABELS['settings-apikeys'] }}</template>
          </el-menu-item>
          <el-menu-item index="notifications" @click="goPage('notifications')">
            <el-icon><Bell /></el-icon>
            <template #title>{{ NAV_LABELS.notifications }}</template>
          </el-menu-item>
          <el-menu-item index="settings-tasks" @click="goPage('settings-tasks')">
            <el-icon><Timer /></el-icon>
            <template #title>{{ NAV_LABELS['settings-tasks'] }}</template>
          </el-menu-item>
          <el-menu-item index="users" @click="goPage('users')">
            <el-icon><User /></el-icon>
            <template #title>{{ NAV_LABELS.users }}</template>
          </el-menu-item>
        </el-sub-menu>
        <el-menu-item index="audit-log" @click="goPage('audit-log')">
          <el-icon><Document /></el-icon>
          <template #title>{{ NAV_LABELS['audit-log'] }}</template>
        </el-menu-item>
      </el-menu>

      <div class="aside-footer">
        <el-dropdown trigger="click" @command="handleCommand">
          <div class="user-info" :class="{ 'is-collapsed': effectiveCollapsed }" :aria-label="accountTriggerLabel(menuDisplayName)" :title="accountTriggerLabel(menuDisplayName)">
            <!-- 折叠态必须有可见标识与无障碍名称：此前只剩 24px 无内容条带，
                 而「退出登录」只存在于本下拉里（窄屏等于没有可发现的退出入口） -->
            <span v-if="effectiveCollapsed" class="user-avatar" aria-hidden="true">{{ accountInitial(menuDisplayName) }}</span>
            <transition name="fade">
              <div v-if="!effectiveCollapsed" class="user-detail">
                <div class="user-name">
                  <span class="user-name-text">{{ menuDisplayName }}</span>
                  <!-- v2.3.0:来源标签——与用户列表列同款(warning/OIDC、info/本地);
                       flex 同行居中,缩放用字号而非 transform(避免基线漂移) -->
                  <StatusTag :tone="authSourceTone(isOIDCUser)" class="user-source-tag">{{ isOIDCUser ? 'OIDC' : t('common.app.views.layout.userSourceLocal') }}</StatusTag>
                </div>
                <div v-if="hasCustomDisplayName" class="user-role">{{ authStore.user?.username || '-' }}</div>
              </div>
            </transition>
          </div>
          <template #dropdown>
            <el-dropdown-menu>
              <el-dropdown-item command="profile">{{ t('common.app.views.layout.profileMenuItem') }}</el-dropdown-item>
              <el-dropdown-item command="logout" divided>{{ t('common.app.views.layout.logoutMenuItem') }}</el-dropdown-item>
            </el-dropdown-menu>
          </template>
        </el-dropdown>
      </div>
    </el-aside>

    <el-container class="main-container">
      <el-header class="layout-header">
        <div class="layout-header-left">
          <el-breadcrumb separator="/">
            <el-breadcrumb-item>{{ appName }}</el-breadcrumb-item>
            <el-breadcrumb-item>{{ hasOwn(pageTitle, currentPage) ? pageTitle[currentPage] : t('common.app.views.layout.navDashboard') }}</el-breadcrumb-item>
          </el-breadcrumb>
        </div>
        <div class="header-right">
          <el-tooltip :show-after="200" v-if="authStore.readOnlyReason" :content="authStore.readOnlyMessage" placement="bottom">
            <StatusTag tone="warning" class="readonly-tag">{{ t('common.app.views.layout.readOnlyTag') }}</StatusTag>
          </el-tooltip>
          <LanguageSwitcher />
          <div class="node-tag" :class="authStore.nodeMode">
            <el-icon><Connection /></el-icon>
            <span>{{ authStore.nodeMode === 'master' ? t('common.app.views.layout.nodeMaster') : authStore.nodeMode === 'slave' ? t('common.app.views.layout.nodeSlave') : t('common.app.views.layout.nodeLoading') }}</span>
          </div>
        </div>
      </el-header>

      <!-- Caddy 进程停摆全局横幅：/caddy/status 的 status 字段（running|stopped）——
           只有仪表盘消费该字段时，停留在规则/设置/日志页完全看不到停摆
           （apply_error 可能为空）。全节点全页面可见，带重启入口。 -->
      <el-alert
        v-if="caddyStopped"
        type="error"
        :closable="false"
        show-icon
        class="error-banner"
      >
        <template #title>
          <div class="polling-error-title">
            <span>{{ t('common.app.views.layout.caddyStoppedBanner') }}</span>
            <el-button size="default" v-if="authStore.readOnlyReason === null" link type="danger" :loading="restarting" @click="handleRestartForDrift">{{ t('common.app.views.layout.restartServiceBtn') }}</el-button>
          </div>
        </template>
      </el-alert>

      <el-alert
        v-if="configDrift && authStore.nodeMode === 'master'"
        type="error"
        :closable="false"
        show-icon
        class="config-drift-banner error-banner"
      >
        <template #title>
          <div class="polling-error-title">
            <span class="drift-text">{{ t('common.app.views.layout.driftTitle', { detail: configDrift }) }}</span>
            <el-button size="default" v-if="authStore.readOnlyReason === null" link type="danger" :loading="restarting" @click="handleRestartForDrift">{{ t('common.app.views.layout.restartRestoreBtn') }}</el-button>
          </div>
          <!-- 高度稳定（2026-09-25：安全总览偶发 43px 塌缩实证）——Since 未回填的瞬时窗口
               meta 行不卸载，横幅恒两行，杜绝跨页/轮询周期内的高度跳变 -->
          <div class="polling-error-meta error-banner-meta">{{ configDriftSince ? t('common.app.views.layout.driftDetectedAt', { time: configDriftSince }) : t('common.app.views.layout.driftDetecting') }}</div>
        </template>
      </el-alert>

      <!-- 配置应用失败全局横幅：写路径保存分叉（apply_error，含「已保存但
           未生效」退化提交两态文案）与后台重载失败（background_apply_error，
           含从节点集群同步重载失败）同源轮询——全部节点全部页面可见 -->
      <el-alert
        v-if="applyErrorBanner"
        :type="applyErrorBannerKind"
        :closable="false"
        show-icon
        class="error-banner"
      >
        <template #title>
          <span>{{ applyErrorBanner }}</span>
          <div v-if="backgroundApplyErrorBanner" class="polling-error-meta error-banner-meta">{{ t('common.app.views.layout.bgReloadFailedPrefix', { detail: backgroundApplyErrorBanner }) }}</div>
        </template>
      </el-alert>

      <el-main class="layout-main">
        <slot />
      </el-main>
      <el-footer class="layout-footer">
        <span class="footer-text" v-html="footerHtml"></span>
      </el-footer>
    </el-container>

    <ProfileDialog v-model="showProfile" />
  </el-container>
</template>

<script setup lang="ts">
import LanguageSwitcher from '@/components/LanguageSwitcher.vue'
import { ref, computed, watch, onMounted, onUnmounted } from 'vue'
import { useMediaQuery } from '@vueuse/core'
import { useAuthStore } from '@/stores/auth'
import { accountInitial, accountTriggerLabel, sidebarCollapsed, sidebarOverlay, sidebarWidth, toggleSidebarState } from '@/utils/sidebarLayout'
import type { PageId } from '@/utils/pageIds'
import { request } from '@/utils/api'
import {Timer,  DataAnalysis, List, Setting, Cpu, User, Connection, Lock, Key, Document, Warning, Notebook, Bell, Grid } from '@element-plus/icons-vue'
import ProfileDialog from '@/components/ProfileDialog.vue'
import AppLogo from '@/components/AppLogo.vue'
import { appName, footerHtml } from '@/utils/branding'
import { restartServiceWithFeedback } from '@/utils/restart'
import { createVisibilityIntervals } from '@/composables/useVisibilityIntervals'
import { SETTINGS_TAB_IDS, settingsBreadcrumbParent, settingsTabTitle } from '@/utils/settingsPages'
import { confirmLeavingSettingsPage } from '@/composables/useSettingsLeaveGuard'
import { confirmLeavingScenarioPage } from '@/composables/useScenarioLeaveGuard'
import { activateOnce } from '@/utils/keyboardActivate'
import { hasOwn } from '@/utils/hasOwn'
import { useI18n } from 'vue-i18n'
import StatusTag from '@/components/common/StatusTag.vue'
import { authSourceTone } from '@/utils/statusTone'

const { t } = useI18n()
const authStore = useAuthStore()
// 宽屏用户折叠记忆与窄屏显式展开分开持有：窄屏强制折叠只是默认态，折叠入口
// 必须真的有可观察效果（此前点击/回车/空格只翻转 collapsed，窄屏下完全无效）。
const userCollapsed = ref(false)
const narrowExpanded = ref(false)
const isNarrowViewport = useMediaQuery('(max-width: 768px)')
const effectiveCollapsed = computed(() => sidebarCollapsed({
  narrow: isNarrowViewport.value,
  userCollapsed: userCollapsed.value,
  narrowExpanded: narrowExpanded.value,
}))
// 窄屏展开走浮层（不挤压内容区），遮罩点击收起
const sidebarOverlayVisible = computed(() => sidebarOverlay({ narrow: isNarrowViewport.value, collapsed: effectiveCollapsed.value }))
const toggleSidebar = (): void => {
  const next = toggleSidebarState({
    narrow: isNarrowViewport.value,
    userCollapsed: userCollapsed.value,
    narrowExpanded: narrowExpanded.value,
  })
  userCollapsed.value = next.userCollapsed
  narrowExpanded.value = next.narrowExpanded
}
const closeNarrowSidebar = (): void => { narrowExpanded.value = false }
// 视口回到宽屏后复位窄屏展开态：下次拉窄应回到默认折叠，而不是沿用旧选择
watch(isNarrowViewport, (narrow) => { if (!narrow) narrowExpanded.value = false })
const showProfile = ref(false)
const loggingOut = ref(false)

const currentPage = computed(() => authStore.currentPage)
// unknown（用户信息尚未拉取成功）窗口期 fail-closed，与 slave 同口径锁定
// 自助资料编辑；非管理员的自我显示名/改密是自助能力而非管理员操作，不随此收紧
//（后端恢复后仍按自身身份正确鉴权）。
const isOIDCUser = computed(() => authStore.user?.auth_provider === 'oidc')
const menuDisplayName = computed(() => authStore.user?.display_name || authStore.user?.username || t('common.app.views.layout.defaultUserName'))
const hasCustomDisplayName = computed(() => {
  const displayName = authStore.user?.display_name || ''
  return displayName !== '' && displayName !== authStore.user?.username
})

// 侧栏文案与顶栏面包屑唯一事实源：键→label（parent=面包屑前缀分组）。
// 此前侧栏 menu 与 pageTitle 各持一份页面名字面量，改名必漏一侧（菜单与
// 面包屑不一致）；现在模板与面包屑都从本表取值，settings 段继续复用
// utils/settingsPages 的标题单源。
// i18n:词条随 locale 响应式重算——模块/setup 顶层 t() 会固化切换前语言
// (英文界面出中文导航的事故根因),必须 computed 化,模板消费自动解包。
// SECURITY_PARENT 同为词条派生,不得在 setup 顶层快照(与 NAV_ITEMS 同口径)。
const SECURITY_PARENT = computed(() => t('common.app.views.layout.securityParent'))
const NAV_ITEMS = computed<ReadonlyArray<{ id: string; label: string; parent?: string }>>(() => [
  { id: 'dashboard', label: t('common.app.views.layout.navDashboard') },
  { id: 'rules', label: t('common.app.views.layout.navRules') },
  { id: 'security-overview', label: t('common.app.views.layout.navSecurityOverview'), parent: SECURITY_PARENT.value },
  { id: 'security-scenarios', label: t('common.app.views.layout.navSecurityScenarios'), parent: SECURITY_PARENT.value },
  { id: 'security-policies', label: t('common.app.views.layout.navSecurityPolicies'), parent: SECURITY_PARENT.value },
  { id: 'security-rules', label: t('common.app.views.layout.navSecurityRules'), parent: SECURITY_PARENT.value },
  { id: 'security-block-pages', label: t('common.app.views.layout.navSecurityBlockPages'), parent: SECURITY_PARENT.value },
  { id: 'security-events', label: t('common.app.views.layout.navSecurityEvents'), parent: SECURITY_PARENT.value },
  { id: 'caddy', label: t('common.app.views.layout.navCaddy') },
  { id: 'users', label: t('common.app.views.layout.navUsers'), parent: settingsBreadcrumbParent() },
  { id: 'audit-log', label: t('common.app.views.layout.navAuditLog') },
  { id: 'notifications', label: t('common.app.views.layout.navNotifications'), parent: settingsBreadcrumbParent() },
])

// 系统设置五个分页标题与 Settings.vue 页头同源（utils/settingsPages）——原两处
// 各持一份同构映射，改名必然漏改其一。
// settings 分页标题经 settingsPageTitle(tab) 取 i18n 词条(utils/settingsPages
// 供键表),与页面头同源。
const navLabels = computed<Record<string, string>>(() => ({
  ...Object.fromEntries(NAV_ITEMS.value.map((item) => [item.id, item.label])),
  ...Object.fromEntries(SETTINGS_TAB_IDS.map((tab) => [`settings-${tab}`, settingsTabTitle(tab)])),
}))
const NAV_LABELS = navLabels
const pageTitle = computed<Record<string, string>>(() => ({
  ...Object.fromEntries(NAV_ITEMS.value.map((item) => [item.id, item.parent ? `${item.parent} / ${item.label}` : item.label])),
  ...Object.fromEntries(SETTINGS_TAB_IDS.map((tab) => [`settings-${tab}`, `${t('common.app.views.layout.settingsBreadcrumbParent')} / ${settingsTabTitle(tab)}`])),
}))

const goPage = async (page: PageId): Promise<void> => {
  // 设置域有未保存改动时先确认（含切到设置内其它分页）；「留在本页」不切页。
  if (!(await confirmLeavingSettingsPage(page, currentPage.value))) return
  // 场景防护页有未应用意图时同样先确认（DS-SN-3）；「放弃并离开」回填重读。
  if (!(await confirmLeavingScenarioPage(page, currentPage.value))) return
  authStore.setCurrentPage(page)
  // 窄屏浮层选完页面即收起（否则浮层挡住新页内容）
  if (isNarrowViewport.value) narrowExpanded.value = false
}

const logout = async (): Promise<void> => {
  if (loggingOut.value) return
  loggingOut.value = true
  try {
    await authStore.logout()
  } finally {
    loggingOut.value = false
  }
}

const handleCommand = async (command: string): Promise<void> => {
  if (command === 'profile') {
    showProfile.value = true
  } else if (command === 'logout') {
    await logout()
  }
}

// 配置一致性看门狗横幅：轮询 /caddy/status，漂移时展示并给出重启恢复入口。
const configDrift = ref('')
const configDriftSince = ref('')
// 配置应用失败全局横幅（全部节点、全部页面）：apply_error=写路径
// 「保存失败/已保存未生效」（库态分叉），background_apply_error=后台数据类
// 重载失败（证书部署/CRS/IP库/威胁库/自动封禁/集群同步重载——从节点
// 「快照已提交但运行配置未收敛」分叉的唯一全局信号）。此前两者都只在
// 仪表盘以标签呈现，非仪表盘页面与从节点完全不可见。
const applyErrorBanner = ref('')
const backgroundApplyErrorBanner = ref('')
const applyErrorBannerKind = ref<'error' | 'warning'>('error')
// Caddy 进程状态（running|stopped）：非仪表盘页面的停摆信号（Dashboard 另有一处
// 消费）。查询失败时不改写旧值——保留最后一次已知状态，避免横幅闪烁。
const caddyStopped = ref(false)
const restarting = ref(false)
let disposed = false

const fetchDriftStatus = async () => {
  // 节点模式未知（/config 未就绪窗口）仍查询——apply 失败横幅全节点有效；
  // 漂移看门狗语义主节点权威，漂移文案仍仅 master 渲染。
  try {
    const res = await request.get('/caddy/status', { silent: true })
    const drifted = res.data?.config_consistent === 'false' && authStore.nodeMode === 'master'
    configDrift.value = drifted ? (res.data?.config_drift || t('common.app.views.layout.driftFallback')) : ''
    configDriftSince.value = drifted ? (res.data?.config_drift_since || '') : ''
    const applyErr = res.data?.apply_error || ''
    const bgErr = res.data?.background_apply_error || ''
    caddyStopped.value = res.data?.status === 'stopped'
    applyErrorBanner.value = applyErr || bgErr
    // 两者触发源不同且 apply_error 仅在下一次成功保存时清空：并存时后台失败
    // 必须单独成行，否则在 apply_error 清空前完全不可见（从节点同步重载失败即此类）。
    backgroundApplyErrorBanner.value = applyErr ? bgErr : ''
    applyErrorBannerKind.value = applyErr ? 'error' : 'warning'
  } catch {
    // 状态查询失败静默——网络层错误已有全局处理
  }
}

const handleRestartForDrift = async () => {
  if (restarting.value) return
  restarting.value = true
  // 确认/重启/就绪轮询流程单源（utils/restart），与设置页同一实现
  const result = await restartServiceWithFeedback({
    confirmMessage: t('common.app.views.layout.restartConfirmMessage'),
    confirmTitle: t('common.app.views.layout.restartConfirmTitle'),
    confirmButtonText: t('common.app.views.layout.restartConfirmBtn'),
    successMessage: t('common.app.views.layout.restartSuccessMessage'),
    isDisposed: () => disposed,
  })
  if (result !== 'reloaded') restarting.value = false
}

// 漂移轮询接可见性间隔单源（与 usePollingTask/
// useLogTailPolling 同范式）——hidden 停表、恢复可见立即补查；原手写
// setInterval+document.hidden 只跳过轮次，返回页后横幅最长 60s 陈旧。
// immediate:true = 挂载即首查（替代原显式 fetchDriftStatus 调用）。
const driftPolling = createVisibilityIntervals({
  intervals: [{ tick: () => { void fetchDriftStatus() }, ms: 60000, immediate: true }],
})

onMounted(() => {
  driftPolling.start()
})

onUnmounted(() => {
  disposed = true
  driftPolling.stop()
})
</script>

<style scoped>
.layout-container { height: 100vh; }

.config-drift-banner {
  border-radius: 0;
  /* 垂直留白由全局 .error-banner（main.css）供给（去双份）*/
}
/* 与站内 polling-error-alert 统一模式（Rules/CertJobs/ClusterSettings）同构：
   图标+标题 flex（文案左、动作右）+ 12px meta 次行——flex/字号/行高全部由全局
   .polling-error-title / .error-banner .error-banner-meta（main.css）供给，此处不重复声明。 */
.config-drift-banner .drift-text { font-weight: 500; }

.layout-aside {
  background: var(--surface-card);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  transition: width 0.2s;
}

/* 窄屏展开=浮层：不挤压内容区，抬到内容之上；遮罩承接「点空白收起」。
   height/inset 用固定定位脱离 el-container 流式布局。
   层级契约（设计规范 §26-11）：弹框遮罩必须高于侧栏底部用户区——Element Plus
   的 `.el-overlay` 从 2000 起逐次递增，故布局侧栏浮层与其承接遮罩一律取 2000 以下
   的号段（1901/1900）。写成 2000+ 会让左下角用户块浮在弹框遮罩之上、点不开也
   关不掉（窄屏展开侧栏 + 打开任一弹框时的实测形态）。守卫：tests/layerStacking.spec.ts。 */
.layout-aside.is-overlay {
  position: fixed;
  top: 0;
  bottom: 0;
  left: 0;
  z-index: 1901;
  box-shadow: 0 8px 24px var(--shadow-card);
}

.sidebar-backdrop {
  position: fixed;
  inset: 0;
  z-index: 1900;
  background: var(--backdrop-bg);
}

.aside-header {
  padding: 16px;
  border-bottom: 1px solid var(--surface-hover);
}

.logo-area {
  display: flex;
  align-items: center;
  gap: 12px;
  cursor: pointer;
}

.logo-text {
  font-size: var(--fs-heading);
  font-weight: 600;
  color: var(--text-primary);
  white-space: nowrap;
  display: flex;
  align-items: center;
  gap: 6px;
}


.layout-menu {
  border-right: none;
  flex: 1;
}

.layout-menu :deep(.el-menu),
.layout-menu :deep(.el-sub-menu) {
  border: none !important;
}

.layout-menu :deep(.el-menu-item),
.layout-menu :deep(.el-sub-menu__title) {
  height: 44px;
  line-height: 44px;
  margin: 4px 8px;
  border-radius: 0;
  padding-right: 16px !important;
}

.layout-menu :deep(.el-menu-item .el-icon),
.layout-menu :deep(.el-sub-menu__title .el-icon) {
  margin-right: 12px;
  font-size: var(--icon-ms);
  width: 18px;
  text-align: center;
}

.layout-menu :deep(.el-sub-menu__title) {
  display: flex;
  align-items: center;
}

.layout-menu :deep(.el-sub-menu__icon-arrow) {
  position: static;
  margin-left: auto;
  margin-top: 0;
  transform: none;
}

.layout-menu :deep(.el-menu-item.is-active) {
  background: var(--primary-bg) !important;
  color: var(--primary);
}

.layout-menu :deep(.el-menu-item:hover),
.layout-menu :deep(.el-sub-menu__title:hover) {
  background: var(--surface-head);
}

.layout-menu :deep(.el-sub-menu.is-active .el-sub-menu__title) {
  color: var(--primary);
}

.layout-menu :deep(.el-sub-menu .el-menu) {
  background-color: transparent !important;
  padding: 0 !important;
  margin: 0 !important;
  border: none !important;
}

.layout-menu :deep(.el-sub-menu .el-menu-item) {
  height: 40px;
  line-height: 40px;
  margin: 4px 8px;
  border-radius: 0;
  min-width: 0;
}

.layout-menu :deep(.el-sub-menu .el-menu-item .el-icon) {
  margin-right: 8px;
  font-size: var(--icon-sm);
  width: 17px;
}

.layout-menu :deep(.el-sub-menu__title + .el-menu) {
  margin-top: 0 !important;
  padding-top: 0 !important;
}

.layout-menu :deep(.el-sub-menu) {
  margin-top: 4px !important;
  margin-bottom: 4px !important;
}

.layout-menu :deep(.el-sub-menu .el-menu-item) {
  margin-top: 4px !important;
}

.layout-menu :deep(.el-sub-menu .el-menu-item:first-child) {
  margin-top: 0 !important;
}

.aside-footer {
  padding: 0;
  border-top: 1px solid var(--surface-hover);
}

.aside-footer :deep(.el-dropdown) {
  display: block;
  width: 100%;
}

.aside-footer :deep(.el-dropdown .el-dropdown__caret-button),
.aside-footer :deep(.el-dropdown > span),
.aside-footer :deep(.el-dropdown > div) {
  width: 100%;
}

.user-info {
  display: flex;
  align-items: center;
  gap: 12px;
  width: 100%;
  box-sizing: border-box;
  padding: 12px 16px;
  border-radius: 0;
  cursor: pointer;
  transition: background-color 0.2s;
}

.user-info:hover {
  background: var(--surface-head);
}

/* 折叠态：只余头像标识，水平居中（原实现是无内容的热区） */
.user-info.is-collapsed {
  justify-content: center;
  padding: 12px 8px;
}

.user-avatar {
  width: 32px;
  height: 32px;
  flex: 0 0 32px;
  border-radius: 0;
  background: var(--primary-bg);
  color: var(--primary);
  display: flex;
  align-items: center;
  justify-content: center;
  font-size: var(--fs-base);
  font-weight: 600;
}


.user-detail { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 2px; }

.user-name {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  font-size: var(--fs-base);
  font-weight: 500;
  color: var(--text-primary);
  line-height: 1.3;
}

.user-role {
  font-size: var(--fs-note);
  color: var(--text-muted);
  line-height: 1.3;
  margin-top: 0;
}

.main-container { background: var(--surface-hover); }

.layout-header {
  background: var(--surface-card);
  border-bottom: 1px solid var(--border);
  display: flex;
  justify-content: space-between;
  align-items: center;
  padding: 0 24px;
}

.header-right { display: flex; align-items: center; gap: 12px; }
.readonly-tag { cursor: default; }

.node-tag {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  padding: 6px 16px;
  border-radius: 0;
  font-size: var(--fs-body);
  font-weight: 500;
  border: 1px solid transparent;
}

.node-tag.master {
  background: var(--success-bg);
  color: var(--el-color-success-dark-2);
  border-color: var(--el-color-success-light-5);
}

.node-tag.slave {
  background: var(--warning-bg);
  color: var(--el-color-warning-dark-2);
  border-color: var(--el-color-warning-light-5);
}

.node-tag .el-icon {
  font-size: var(--icon-xs);
}

.layout-main {
  padding: 20px;
  overflow-y: auto;
}

.layout-footer {
  height: 44px;
  line-height: 44px;
  text-align: center;
  font-size: var(--fs-body);
  font-weight: 500;
  color: var(--el-text-color-regular);
  letter-spacing: 0.2px;
  flex-shrink: 0;
  background-color: var(--surface-card);
}

.footer-text :deep(.footer-link) {
  color: var(--el-color-primary);
  text-decoration: none;
}
.footer-text :deep(.footer-link:hover) {
  text-decoration: underline;
}

.fade-enter-active,
.fade-leave-active {
  transition: opacity 0.2s ease;
}

.fade-enter-from,
.fade-leave-to {
  opacity: 0;
}

.user-name-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.user-source-tag { flex-shrink: 0; height: 18px; padding: 0 6px; font-size: var(--fs-caption); line-height: 16px; }

/* 布局顶栏左侧（面包屑）占满剩余宽：原全局 .header-left 已随页头类废止 */
.layout-header-left { flex: 1; min-width: 0; }
</style>
