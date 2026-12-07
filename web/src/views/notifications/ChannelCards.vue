<template>
  <div class="page-stack">
    <!-- 通道管理：工具栏入卡头（全站 list-card 规范），类型筛选置卡头 -->
    <SectionCard :title="t('app.notification.rules.channelsTab')">
      <template #icon><el-icon><ChatDotRound /></el-icon></template>
      <template #actions>
          <el-radio-group v-model="filterType" size="small">
            <el-radio-button value="">{{ t('app.notification.channels.filterAll') }}</el-radio-button>
            <el-radio-button v-for="typ in CHANNEL_TYPES" :key="typ" :value="typ">{{ typeLabel(typ) }}</el-radio-button>
          </el-radio-group>
          <el-select v-if="isAdminUser" v-model="filterUserId" size="small" clearable :placeholder="t('app.notification.channels.allUsers')" style="width: 160px" @change="fetchChannels">
            <el-option v-for="u in userList" :key="u.id" :value="u.id" :label="u.username" />
          </el-select>
          <el-tooltip :show-after="200" :disabled="!writeBlocked" :content="writeBlockedReason">
            <div>
              <el-button type="primary" size="small" :disabled="writeBlocked || drawerVisible" @click="openCreate">
                <el-icon><Plus /></el-icon>
                {{ t('app.notification.channels.add') }}
              </el-button>
            </div>
          </el-tooltip>
      </template>

      <!-- 通道卡片网格：统一尺寸/间距/层级（名称+类型 tag / 接收者+传输摘要 / 底栏=测试态+文字操作） -->
      <el-row v-loading="loading" :gutter="16">
        <el-col v-for="ch in filteredChannels" :key="ch.id" :xs="24" :sm="12" :lg="8" class="ch-col">
          <el-card class="ds-card ch-card" :class="[`ch-${ch.type}`, { 'ch-disabled': !ch.enabled }]">
            <div class="ch-card-head">
              <div class="ch-icon" :class="`ch-icon-${ch.type}`">
                <el-icon style="font-size: var(--icon-md)"><component :is="typeIcon(ch.type)" /></el-icon>
              </div>
              <div class="ch-head-info">
                <div class="ch-name" :title="ch.name">{{ ch.name }}</div>
                <div class="ch-tags">
                  <StatusTag tone="info">{{ typeLabel(ch.type) }}</StatusTag>
                  <StatusTag v-if="ch.type === 'wx_clawbot'" tone="warning">{{ t('app.notification.channels.betaBadge') }}</StatusTag>
                  <StatusTag v-if="!isMine(ch)" tone="info">{{ t('app.notification.channels.ownerTag', { id: ch.user_id }) }}</StatusTag>
                  <StatusTag v-if="rebindIncompleteIds.has(ch.id)" tone="danger">{{ t('app.notification.channels.rebindIncompleteTag') }}</StatusTag>
                  <StatusTag v-if="!ch.enabled" tone="warning">{{ t('app.notification.channels.disabledTag') }}</StatusTag>
                </div>
              </div>
              <el-switch v-model="ch.enabled" :disabled="writeBlocked" @change="toggleEnabled(ch)" />
            </div>
            <div class="ch-info">
              <div class="ch-target">
                <span class="ch-target-label">{{ targetLabelShort(ch.type) }}</span>
                <code class="ch-target-value" :title="displayTarget(ch)">{{ displayTarget(ch) }}</code>
              </div>
              <div class="ch-transport">
                <span class="ch-transport-label">{{ t('app.notification.channels.transportSection') }}</span>
                <span class="ch-transport-value">{{ transportSummary(ch) }}</span>
              </div>
            </div>
            <!-- 说明位：恒占一行高（有无提示都等高——2026-12-03 用户裁定），文案单行、
                 文本左、操作右；绑定未完成优先于会话失效。 -->
            <div class="info-note-bar rebind-note" :class="{ 'is-empty': !cardNote(ch) }">
              <template v-if="cardNote(ch)">
                <span class="info-note-desc">{{ cardNote(ch)?.text }}</span>
                <el-button size="small" link type="primary" :disabled="writeBlocked" @click="openEdit(ch)">{{ cardNote(ch)?.action }}</el-button>
              </template>
            </div>
            <div class="ch-foot">
              <el-tooltip :show-after="200" :content="channelHealthTip(ch)" placement="top">
                <StatusTag :tone="channelHealth(ch).tone">{{ channelHealth(ch).label }}</StatusTag>
              </el-tooltip>
              <span class="ch-verified">{{ ch.last_test_at ? formatDate(ch.last_test_at) : t('app.notification.channels.healthNeverVerified') }}</span>
              <div class="ch-actions">
                <el-button size="small" link type="primary" :loading="testingId === ch.id" :disabled="writeBlocked" @click="testChannel(ch)">
                  {{ t('app.notification.channels.test') }}
                </el-button>
                <el-button size="small" link type="primary" :disabled="writeBlocked" @click="openEdit(ch)">
                  {{ t('app.notification.channels.edit') }}
                </el-button>
                <el-button size="small" link type="danger" :loading="deletingIds.has(ch.id)" :disabled="writeBlocked" @click="deleteChannel(ch)">
                  {{ t('app.notification.channels.delete') }}
                </el-button>
              </div>
            </div>
          </el-card>
        </el-col>
      </el-row>
      <el-alert v-if="loadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
        <template #title>
          <div class="polling-error-title">
            <span>{{ t('app.notification.channels.loadFailed') }}</span>
            <el-button size="default" link type="danger" @click="fetchChannels()">{{ t('common.app.views.audit.retryNow') }}</el-button>
          </div>
        </template>
      </el-alert>
      <EmptyState v-if="!loading && filteredChannels.length === 0 && !loadError"
        :description="t('app.notification.channels.emptyText')" :image-size="80" />
    </SectionCard>

    <!-- 编辑弹窗（DialogHeader 规范）：基本信息 + 传输配置分组。
         机器人协议固定（QQ=Markdown/微信=纯文本），无传输配置区；
         webhook 保留 method/headers，email 保留 subject/body_format。
         宽度 760 = §26-1「分栏表单」档（含分区标题的基本信息 / 传输配置两组）；
         顶边由全局 6vh 决定，组件不再写 top。 -->
    <el-dialog v-model="drawerVisible" class="dlg-form" width="min(760px, 94vw)"
      :close-on-click-modal="false" @close="resetDrawer">
      <template #header>
        <DialogHeader :icon="editTarget ? Edit : Plus" :title="editTarget ? t('app.notification.channels.edit') : t('app.notification.channels.add')" :subtitle="typeLabel(drawerForm.type)" tone="primary" />
      </template>
      <DialogSectionHeader :title="t('app.notification.channels.configSection')" />
      <el-form label-position="left" label-width="auto" class="settings-grid settings-grid--notes" :disabled="saving">
        <el-form-item :label="t('app.notification.channels.name')" :title="t('app.notification.channels.helpName')">
          <el-input v-model="drawerForm.name" maxlength="100" :placeholder="t('app.notification.channels.namePlaceholder')" />
        </el-form-item>
        <el-form-item :label="t('app.notification.channels.colType')" :title="t('app.notification.channels.helpType')">
          <el-radio-group v-if="!editTarget" v-model="drawerForm.type">
            <el-radio-button v-for="typ in CHANNEL_TYPES" :key="typ" :value="typ">
              {{ typeLabel(typ) }}<span v-if="typ === 'wx_clawbot'" class="ch-beta-badge">{{ t('app.notification.channels.betaBadge') }}</span>
            </el-radio-button>
          </el-radio-group>
          <span v-else>{{ typeLabel(drawerForm.type) }}</span>
        </el-form-item>
        <el-form-item v-if="drawerForm.type === 'webhook' || drawerForm.type === 'email'" :label="targetLabel(drawerForm.type)" :title="t('app.notification.channels.helpTarget')">
          <el-input v-model="drawerForm.targetValue" :placeholder="targetPlaceholder(drawerForm.type)" />
        </el-form-item>
        <template v-else>
          <el-divider />
          <div class="bind-area bind-center">
            <div class="bind-helper">
              <el-button v-if="bindPhase === 'idle' && !editTarget" size="small" :loading="bindLoading" @click="startBind">{{ t('app.notification.channels.bindGenerate') }}</el-button>
              <el-button v-if="bindPhase === 'idle' && editTarget" size="small" type="primary" plain :loading="rebindStarting" :disabled="writeBlocked" @click="startRebind">{{ t('app.notification.channels.rebindAction') }}</el-button>
              <FormNote v-if="bindPhase === 'idle' && editTarget" :text="t('app.notification.channels.rebindIdleHint')" class="bind-tip" />
              <!-- 重绑暂停提示：连接成功前只说暂停+扫码，不提前要求发送「绑定测试」
                   （指令延迟到 awaiting_message 阶段——用户裁定 2026-11-21）。 -->
              <el-alert v-if="rebindActive && bindPhase !== 'awaiting_message' && bindPhase !== 'confirmed'" type="warning" :closable="false" show-icon class="bind-success-alert">
                <template #title><span v-for="(p, i) in bindParts(t('app.notification.channels.rebindPausedHint'))" :key="i"><b v-if="p.bold">{{ p.text }}</b><template v-else>{{ p.text }}</template></span></template>
              </el-alert>
              <img v-if="bindQrImg" :src="bindQrImg" class="bind-qr-img" />
              <FormNote v-if="bindPhase === 'scanning'" :text="t('app.notification.channels.bindScanHint')" class="bind-tip" />
              <FormNote v-if="bindPhase === 'scanning' && bindQrExpiresAt" :text="t('app.notification.channels.bindQrCountdown', { time: bindCountdownText })" class="bind-tip" />
              <FormNote v-if="bindPhase === 'scanning' && !bindQrExpiresAt" :text="t('app.notification.channels.bindQrWxHint')" class="bind-tip" />
              <el-alert v-if="bindPhase === 'expired'" type="error" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindExpiredHint') }}</template>
              </el-alert>
              <!-- 微信扫码的两个终止态（协议对齐，2026-12-08）：后端已结束会话，只能刷新二维码重来。 -->
              <el-alert v-if="bindPhase === 'verify_code_blocked'" type="error" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.verifyCodeBlocked') }}</template>
              </el-alert>
              <el-alert v-if="bindPhase === 'binded_redirect'" type="warning" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.wxAlreadyBound') }}</template>
              </el-alert>
              <!-- 绑定会话发起失败（不是本人本次扫码的机器人 / 同一扫码正由另一个账号进行 /
                   限流 / 网络）：服务端没有这次会话，继续轮询只会一直拿到 idle；具体原因
                   由请求层按后端回执提示，这里只能刷新二维码重来。 -->
              <el-alert v-if="bindPhase === 'register_failed'" type="error" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindRegisterFailed') }}</template>
              </el-alert>
              <el-button v-if="bindPhase === 'expired' || bindPhase === 'register_failed' || bindPhase === 'verify_code_blocked' || bindPhase === 'binded_redirect'" size="small" type="primary" :loading="bindLoading" @click="startBind">{{ t('app.notification.channels.bindRefresh') }}</el-button>
              <el-alert v-if="bindPhase === 'connecting'" type="info" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindConnecting') }}</template>
              </el-alert>
              <el-alert v-if="bindPhase === 'awaiting_message'" type="warning" :closable="false" show-icon class="bind-success-alert">
                <template #title><span v-for="(p, i) in bindParts(t(rebindActive ? 'app.notification.channels.rebindAwaitMsg' : 'app.notification.channels.bindAwaitMsg'))" :key="i"><b v-if="p.bold">{{ p.text }}</b><template v-else>{{ p.text }}</template></span></template>
              </el-alert>
              <el-alert v-if="bindPhase === 'confirmed'" type="success" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindConfirmed') }}</template>
              </el-alert>
              <!-- 本分区唯一说明块：已登录提示（条件行）+ 绑定操作说明，合并在一条块内
                   （§26-5：每分区最多一条） -->
              <FormNote block>
                <p v-if="bindPhase === 'idle' && drawerForm.type === 'wx_clawbot' && wxAlreadyLoggedIn"><span v-for="(p, i) in bindParts(t('app.notification.channels.wxAlreadyLoggedInHint'))" :key="i"><b v-if="p.bold">{{ p.text }}</b><template v-else>{{ p.text }}</template></span></p>
                <p><span v-for="(p, i) in bindParts(drawerForm.type === 'qq' ? t('app.notification.channels.qqBindHint') : t('app.notification.channels.wxSendMsgHint'))" :key="i"><b v-if="p.bold">{{ p.text }}</b><template v-else>{{ p.text }}</template></span></p>
              </FormNote>
            </div>
            <FormNote v-if="drawerForm.targetValue" :text="t('app.notification.channels.bindReceiverCaptured', { id: drawerForm.targetValue })" class="bind-receiver" />
          </div>
          <!-- 手机端数字配对码（协议对齐，2026-12-08）：扫码后手机要求输入数字时出现，
               输入的数字随下一次状态轮询提交；数字不匹配时提醒重输。 -->
          <el-form-item v-if="bindPhase === 'need_verifycode'" :label="t('app.notification.channels.verifyCodeLabel')">
            <div class="verify-code-row">
              <el-input v-model="verifyCode" maxlength="8" inputmode="numeric" :placeholder="t('app.notification.channels.verifyCodePlaceholder')" style="width: var(--form-control-w-short)" @input="onVerifyCodeInput" @keyup.enter="submitVerifyCode" />
              <el-button size="small" :loading="verifySubmitting" :disabled="verifyCode === ''" @click="submitVerifyCode">{{ t('app.notification.channels.verifyCodeSubmit') }}</el-button>
            </div>
            <FormNote :tone="verifyCodeMismatch ? 'warning' : undefined" :text="t(verifyCodeMismatch ? 'app.notification.channels.verifyCodeMismatch' : 'app.notification.channels.verifyCodeHint')" />
          </el-form-item>
        </template>
      </el-form>

      <!-- 传输配置（编辑既有 webhook/email 通道）：请求方式/请求头/标题/正文格式。
           消息正文模板已归通知规则（每通道模板），此处不再编辑模板。 -->
      <template v-if="editTarget && (drawerForm.type === 'webhook' || drawerForm.type === 'email')">
        <DialogSectionHeader :title="t('app.notification.channels.transportSection')" class="ch-form-section" />
        <el-form label-position="left" label-width="auto" class="settings-grid settings-grid--notes" :disabled="saving">
          <template v-if="drawerForm.type === 'webhook'">
            <el-form-item :label="t('app.notification.channels.styleMethod')" :title="t('app.notification.channels.helpMethod')">
              <div class="field-col">
                <el-radio-group v-model="styleForm.method" size="small">
                  <el-radio-button value="POST">POST</el-radio-button>
                  <el-radio-button value="GET">GET</el-radio-button>
                </el-radio-group>
                <FormNote :text="t('app.notification.channels.styleMethodHint')" />
              </div>
            </el-form-item>
            <el-form-item :label="t('app.notification.channels.styleHeaders')" class="headers-form-item" :title="t('app.notification.channels.helpHeaders')">
              <div class="header-rows">
                <div v-for="(row, i) in headerRows" :key="i" class="header-row">
                  <el-select v-model="row.name" size="small" filterable allow-create default-first-option :placeholder="t('app.notification.channels.styleHeaderName')" class="header-name">
                    <el-option v-for="h in WEBHOOK_HEADER_PRESETS" :key="h" :value="h" :label="h" />
                  </el-select>
                  <el-input v-model="row.value" size="small" :placeholder="t('app.notification.channels.styleHeaderValue')" class="header-value" />
                  <el-button size="small" link type="danger" class="header-del" @click="removeHeaderRow(i)">{{ t('app.notification.channels.delete') }}</el-button>
                </div>
                <el-button size="small" link type="primary" :disabled="headerRows.length >= 8" @click="addHeaderRow">+ {{ t('app.notification.channels.styleHeaderAdd') }}</el-button>
                <!-- 允许头清单超 §26-5 同行阈值（中文 16 字 / 英文 40 字符）→ 块级说明 -->
                <FormNote :text="t('app.notification.channels.styleHeadersHint')" />
              </div>
            </el-form-item>
          </template>
          <template v-else>
            <el-form-item :label="t('app.notification.channels.styleSubjectTpl')" :title="t('app.notification.channels.helpSubject')">
              <el-input v-model="styleForm.subject_template" :placeholder="t('app.notification.channels.styleSubjectPlaceholder')" />
            </el-form-item>
            <el-form-item :label="t('app.notification.channels.styleBodyFormat')" :title="t('app.notification.channels.helpBodyFormat')">
              <el-radio-group v-model="styleForm.body_format" size="small">
                <el-radio-button value="text">{{ t('app.notification.channels.styleFormatText') }}</el-radio-button>
                <el-radio-button value="html">{{ t('app.notification.channels.styleFormatHtml') }}</el-radio-button>
              </el-radio-group>
            </el-form-item>
          </template>
          <FormNote block><p>{{ t('app.notification.channels.transportMovedHint') }}</p></FormNote>
        </el-form>
      </template>
      <FormNote v-else-if="editTarget" block><p>{{ t('app.notification.channels.botProtocolHint') }}</p></FormNote>
      <template #footer>
        <el-button size="default" @click="drawerVisible = false">{{ t('app.notification.channels.cancel') }}</el-button>
        <el-button size="default" type="primary" :loading="saving" :disabled="!canSave || rebindActive" @click="saveDrawer">{{ t('app.notification.channels.save') }}</el-button>
      </template>
    </el-dialog>
  </div>
</template>

<script setup lang="ts">
import EmptyState from '@/components/common/EmptyState.vue'
import { computed, ref, onMounted, onUnmounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { ChatDotRound, ChatLineRound, Edit, Link, Message, Plus } from '@element-plus/icons-vue'
import { ElMessageBox } from 'element-plus'
import { formatDate } from '@/utils/date'
import FormNote from '@/components/common/FormNote.vue'
import { request, mfaAwareSuccess, ApiRequestError } from '@/utils/api'
import { safeLocalStorageGet, safeLocalStorageSet } from '@/utils/safeWebStorage'
import { createVisibilityIntervals } from '@/composables/useVisibilityIntervals'
import { useAuthStore } from '@/stores/auth'
import {
  buildChannelStyleConfig, channelStyleExtras, channelStyleFormFrom, emptyChannelStyleForm, parseStyleConfig,
} from '@/utils/channelStyle'
import { channelEditPayload, channelTargetKey } from '@/utils/channelEdit'
import { channelHealthState, type ChannelHealthState } from '@/utils/channelHealth'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import type { NotificationChannel, NotificationChannelType, NotificationChannelsResponse } from '@/types/notifications.ts'
import StatusTag from '@/components/common/StatusTag.vue'
import { channelHealthTone, type Tone } from '@/utils/statusTone'
import { toast } from '@/utils/feedback'

const { t } = useI18n()
const authStore = useAuthStore()

const CHANNEL_TYPES: readonly NotificationChannelType[] = ['webhook', 'email', 'qq', 'wx_clawbot']

const loading = ref(false)
const loadError = ref(false)
const channels = ref<NotificationChannel[]>([])
const filterType = ref<NotificationChannelType | ''>('')
const filterUserId = ref<number | ''>('')
const userList = ref<{ id: number; username: string }[]>([])
const isAdminUser = computed(() => authStore.user?.role === 'admin')
const testingId = ref<number | null>(null)
const deletingIds = ref(new Set<number>())
const drawerVisible = ref(false)
const editTarget = ref<NotificationChannel | null>(null)
let fetchSeq = 0

// 重新扫码绑定（编辑态机器人通道）：记旧 target 供失败回滚；未完成标记按
// 通道 id 持久化（旧 bot 不可用→保持停用，不静默丢，卡片提示重试）。
const REBIND_INCOMPLETE_KEY = 'lb.notification.rebind_incomplete'
interface RebindState {
  channelId: number
  channelType: NotificationChannelType
  oldTarget: string
  enabledBefore: boolean
}
const rebind = ref<RebindState | null>(null)
// 重绑启用基线交接：finalizeRebind 落库后从 rb.enabledBefore 写入，
// verifyReboundChannel 的成功提示据此选用（基线停用不声称「恢复投递」）。
// verify 阶段经此 ref 交接：verifyReboundChannel 的单参调用形态被钉测固定
//（tests/notificationsCenter.spec.ts），不扩签名。
const enabledBefore = ref(false)
const rebindActive = computed(() => rebind.value !== null)
const rebindStarting = ref(false)
const rebindIncompleteIds = ref(new Set<number>())
let rebindTimer: ReturnType<typeof setTimeout> | null = null
let rebindFinalizing = false
const loadRebindIncomplete = (): void => {
  const raw = safeLocalStorageGet(REBIND_INCOMPLETE_KEY)
  if (!raw) return
  try {
    const parsed = JSON.parse(raw) as unknown
    if (Array.isArray(parsed)) {
      rebindIncompleteIds.value = new Set(parsed.filter((v): v is number => typeof v === 'number'))
    }
  } catch { /* 坏值按空集 */ }
}
const markRebindIncomplete = (id: number, on: boolean): void => {
  const next = new Set(rebindIncompleteIds.value)
  if (on) next.add(id)
  else next.delete(id)
  rebindIncompleteIds.value = next
  safeLocalStorageSet(REBIND_INCOMPLETE_KEY, JSON.stringify([...next]))
}

const writeBlocked = computed(() => authStore.isSlaveNode || authStore.readOnlyReason === 'unknown')
const writeBlockedReason = computed(() =>
  authStore.isSlaveNode ? t('common.app.views.keys.slaveReadOnly') : t('common.app.views.keys.nodeUnknownReadOnly'))

const filteredChannels = computed(() =>
  filterType.value ? channels.value.filter((ch) => ch.type === filterType.value) : channels.value)
const isMine = (ch: NotificationChannel): boolean => ch.user_id === (authStore.user?.id ?? -1)

const typeIcon = (typ: NotificationChannelType) => {
  switch (typ) {
    case 'webhook': return Link
    case 'email': return Message
    case 'qq': return ChatDotRound
    default: return ChatLineRound
  }
}
const typeLabel = (typ: NotificationChannelType | undefined): string => {
  switch (typ) {
    case 'webhook': return t('app.notification.channels.typeWebhook')
    case 'email': return t('app.notification.channels.typeEmail')
    case 'qq': return t('app.notification.channels.typeQQ')
    default: return t('app.notification.channels.typeWx')
  }
}
const targetLabelShort = (typ: NotificationChannelType): string => {
  switch (typ) {
    case 'webhook': return 'URL'
    case 'email': return '@'
    case 'qq': return 'OpenID'
    default: return 'wxid'
  }
}
const targetField = (typ: NotificationChannelType): string => channelTargetKey(typ)
const parseTargetValue = (ch: NotificationChannel): string => {
  try {
    const parsed = JSON.parse(ch.target) as Record<string, unknown>
    const value = parsed[targetField(ch.type)]
    return typeof value === 'string' ? value : ch.target
  } catch {
    return ch.target
  }
}
const displayTarget = (ch: NotificationChannel): string => {
  const v = parseTargetValue(ch)
  // 后端已脱敏（非属主视角）：脱敏串不再是合法 target JSON，直接照原样展示，
  // 不得再二次切片（会把 "abc***xyz" 再次切成乱码）。
  if (ch.target_masked) return v || '-'
  if (!isMine(ch) && v.length > 8) return v.slice(0, 4) + '••••' + v.slice(-4)
  return v || '-'
}

// 卡片传输摘要（机器人协议固定：QQ=Markdown、微信=纯文本；webhook=请求方式、email=正文格式）
const transportSummary = (ch: NotificationChannel): string => {
  let sc: Record<string, string> = {}
  try { sc = JSON.parse(ch.style_config || '{}') as Record<string, string> } catch { sc = {} }
  if (ch.type === 'webhook') return (sc.method || 'POST').toUpperCase()
  if (ch.type === 'email') return sc.body_format === 'html' ? 'HTML' : t('app.notification.channels.styleFormatText')
  if (ch.type === 'qq') return 'Markdown'
  return t('app.notification.channels.styleFormatText') // 微信 iLink 仅文本
}

// 「绑定测试」关键词加粗（提示更醒目，降低困惑）。
const bindParts = (s: string): { text: string; bold: boolean }[] => {
  const parts: { text: string; bold: boolean }[] = []
  const kw = '绑定测试'
  let rest = s
  let idx = rest.indexOf(kw)
  while (idx >= 0) {
    if (idx > 0) parts.push({ text: rest.slice(0, idx), bold: false })
    parts.push({ text: kw, bold: true })
    rest = rest.slice(idx + kw.length)
    idx = rest.indexOf(kw)
  }
  if (rest) parts.push({ text: rest, bold: false })
  return parts
}
// 复合健康态（单一事实呈现，避免「在线+就绪+测试失败」自相矛盾）：
// disabled > link_down > session_stale(wx) > unverified > test_failed > ready
// 判定逻辑单源在 utils/channelHealth（未验证必须早于验证失败：后端
// last_test_ok 默认 0，从未测试的通道此前被误报「验证失败」）。
type HealthTag = { state: ChannelHealthState; label: string; tone: Tone }
const healthTagOf = (state: ChannelHealthState): HealthTag => {
  const label = {
    disabled: t('app.notification.channels.healthDisabled'),
    link_down: t('app.notification.channels.healthLinkDown'),
    session_stale: t('app.notification.channels.healthSessionStale'),
    unverified: t('app.notification.channels.healthUnverified'),
    test_failed: t('app.notification.channels.healthTestFailed'),
  } as const
  return { state, label: state === 'ready' ? t('app.notification.channels.healthReady') : label[state], tone: channelHealthTone(state) }
}
const channelHealth = (ch: NotificationChannel): HealthTag => healthTagOf(channelHealthState(ch))
const channelHealthTip = (ch: NotificationChannel): string => {
  const verified = ch.last_test_at ? formatDate(ch.last_test_at) : t('app.notification.channels.healthNeverVerified')
  return t('app.notification.channels.healthTooltip', { state: channelHealth(ch).label, time: verified })
}
// 会话就绪与测试结果是两轴：测试失败走 test_failed 徽章，不得折叠成
// “会话失效”并引导重新绑定（可能中断投递）。这里只表达会话是否就绪。
const wxSessionOk = (ch: NotificationChannel): boolean => ch.session_ready === true

// 卡片说明位（恒占一行高，有无提示都等高——2026-12-03 用户裁定）：绑定未完成优先
// 于会话失效（同一入口「重新绑定」，前者更严重且卡头已有危险标签）；皆无=空态。
type ChannelCardNote = { text: string; action: string }
const cardNote = (ch: NotificationChannel): ChannelCardNote | null => {
  if (rebindIncompleteIds.value.has(ch.id)) {
    return { text: t('app.notification.channels.rebindIncompleteHint'), action: t('app.notification.channels.rebindRetry') }
  }
  if (ch.type === 'wx_clawbot' && !wxSessionOk(ch)) {
    return { text: t('app.notification.channels.wxSessionStaleHint'), action: t('app.notification.channels.rebindRetry') }
  }
  return null
}

const fetchChannels = async (silent = false): Promise<void> => {
  const seq = ++fetchSeq
  if (!silent) loading.value = true
  try {
    const url = filterUserId.value ? `/notification/channels?user_id=${filterUserId.value}` : '/notification/channels'
    const res = await request.get<NotificationChannelsResponse>(url)
    if (seq !== fetchSeq) return
    channels.value = res.data?.channels ?? []
    // 已恢复投递且测试通过=重绑闭环，清理陈旧未完成标记。
    if (rebindIncompleteIds.value.size) {
      for (const c of channels.value) {
        if (c.enabled && c.last_test_ok && rebindIncompleteIds.value.has(c.id)) markRebindIncomplete(c.id, false)
      }
    }
    loadError.value = false
  } catch {
    if (seq === fetchSeq) loadError.value = true
  } finally {
    if (seq === fetchSeq) loading.value = false
  }
}

const drawerForm = ref({ type: 'webhook' as NotificationChannelType, name: '', targetValue: '' })
const saving = ref(false)
const canSave = computed(() => {
  if (drawerForm.value.name.trim() === '') return false
  const typ = drawerForm.value.type
  // 机器人通道新建：须绑定会话 confirmed（收到「绑定测试」）才允许保存。
  if ((typ === 'qq' || typ === 'wx_clawbot') && !editTarget.value) {
    return bindPhase.value === 'confirmed' && drawerForm.value.targetValue.trim() !== ''
  }
  // 编辑脱敏目标：输入框置空是预期形态——未重新输入也允许保存（只改名称/样式），
  // 保存体不提交 target（见 channelEditPayload）。
  if (editTarget.value?.target_masked) return true
  return drawerForm.value.targetValue.trim() !== ''
})

// 传输配置表单（键白名单=后端 validateChannelStyle；模板键保留回填不编辑——
// 正文模板已归通知规则，保存时原样透传既有模板键避免覆盖丢失。
// 机器人协议固定：QQ 恒 msg_type=markdown，微信纯文本，无表单控件）
interface HeaderRow { name: string; value: string }
// webhook 请求头预设（后端白名单同口径）：下拉选择+可创建 X-* 自定义头。
const WEBHOOK_HEADER_PRESETS = ['Authorization', 'X-API-Key', 'Content-Type', 'Accept', 'User-Agent']
const styleForm = ref(emptyChannelStyleForm())
// 表单不认识的既有 style_config 键（daily_mode 等）——全量覆盖保存必须原样带回，
// 否则保存一次就抹掉日报渲染模式（见 utils/channelStyle.ts 契约说明）。
const styleExtras = ref<Record<string, unknown>>({})
const headerRows = ref<HeaderRow[]>([])
const addHeaderRow = (): void => { if (headerRows.value.length < 8) headerRows.value.push({ name: '', value: '' }) }
const removeHeaderRow = (i: number): void => { headerRows.value.splice(i, 1) }
const buildStyleConfig = (): Record<string, unknown> => {
  const headers: Record<string, string> = {}
  for (const row of headerRows.value) {
    if (row.name.trim() && row.value.trim()) headers[row.name.trim()] = row.value.trim()
  }
  return buildChannelStyleConfig(drawerForm.value.type, styleForm.value, headers, styleExtras.value)
}

const targetLabel = (typ: NotificationChannelType): string => {
  const map: Record<string, string> = { webhook: t('app.notification.channels.targetWebhookUrl'), email: t('app.notification.channels.targetEmail'), qq: t('app.notification.channels.targetQQ'), wx_clawbot: t('app.notification.channels.targetWx') }
  return map[typ] ?? 'Target'
}
const targetPlaceholder = (typ: NotificationChannelType): string => {
  if (editTarget.value?.target_masked) return t('app.notification.channels.targetMaskedPlaceholder')
  const map: Record<string, string> = { webhook: t('app.notification.channels.targetWebhookPlaceholder'), email: t('app.notification.channels.targetEmailPlaceholder') }
  return map[typ] ?? ''
}

const saveDrawer = async (): Promise<void> => {
  if (saving.value || !canSave.value) return
  // 操作确认标准：保存写库需弹框确认。
  try {
    await ElMessageBox.confirm(t('app.notification.channels.saveConfirm'), t('app.notification.channels.confirmTitle'), { type: 'warning' })
  } catch { return }
  saving.value = true
  try {
    // 编辑目标必须在任何 await 之前捕获：抽屉关闭（drawerVisible=false →
    // resetDrawer）会把 editTarget 清空，保存后才判 `editTarget.value` 恒为
    // null，机器人通道的「保存即自动测试」整段被跳过（静默不回测）。
    const editing = editTarget.value
    const key = { webhook: 'url', email: 'email', qq: 'openid', wx_clawbot: 'receiver' }[drawerForm.value.type] ?? 'target'
    const target = JSON.stringify({ [key]: drawerForm.value.targetValue.trim() })
    if (editing) {
      // 编辑：名称/样式一次提交（样式全量覆盖=所见即所存）；target 由脱敏态
      // 决定——脱敏且未重新输入=省略键，防止脱敏串回写覆盖真实目标。
      await request.put(`/notification/channels/${editing.id}`, {
        ...channelEditPayload({
          name: drawerForm.value.name.trim(),
          targetValue: drawerForm.value.targetValue,
          type: drawerForm.value.type,
          targetMasked: editing.target_masked === true,
          originalTarget: editing.target,
        }),
        style_config: buildStyleConfig(),
      })
      mfaAwareSuccess(t('app.notification.channels.updateSuccess'))
    } else {
      const res = await request.post<{ data?: { id?: number; reused?: boolean } }>('/notification/channels', { type: drawerForm.value.type, name: drawerForm.value.name.trim(), target })
      mfaAwareSuccess(res.data?.reused ? t('app.notification.channels.reusedHint') : t('app.notification.channels.createSuccess'))
      const newId = res.data?.id
      const reused = res.data?.reused === true
      drawerVisible.value = false
      await fetchChannels()
      // 新建保存即自动测试：立即验证可达性并刷新测试态（复用既有通道不重复测试）
      if (newId && !reused) {
        const created = channels.value.find(c => c.id === newId)
        if (created) await doTestChannel(created)
      }
      return
    }
    drawerVisible.value = false
    await fetchChannels()
    // 机器人通道保存后自动测试：按捕获的编辑目标类型判定（关闭抽屉已清
    // editTarget，用 target 判型才能稳定触发），绑定「绑定测试」确认后立即
    // 验证可达性，无需手动点测试。
    if (editing.type === 'qq' || editing.type === 'wx_clawbot') {
      const cur = channels.value.find(c => c.id === editing.id)
      if (cur) await doTestChannel(cur)
    }
  } catch (e) { console.error(e) } finally { saving.value = false }
}

const bindLoading = ref(false)
const bindQrImg = ref('')
// 绑定会话状态机：idle→scanning（扫码）→connecting（连接测试）→awaiting_message
// （待发送“绑定测试”）→confirmed（入站确认+品牌回复，允许保存）。微信另有：
// need_verifycode（手机要求输入数字配对码，等用户提交后继续轮询）、
// verify_code_blocked / binded_redirect（后端已结束会话，只能刷新二维码）。
// 终止态（只能刷新二维码重来）另有：expired（二维码失效，或服务端已没有这次绑定
// 会话 / 等待超时）、register_failed（绑定会话发起失败）。
const bindPhase = ref<'idle' | 'scanning' | 'connecting' | 'awaiting_message' | 'confirmed' | 'expired' | 'need_verifycode' | 'verify_code_blocked' | 'binded_redirect' | 'register_failed'>('idle')
const bindScannerID = ref('')
const bindBotKey = ref('')
const bindQrExpiresAt = ref<number | null>(null) // QQ 已知 TTL（expires_in）；wx 服务端驱动=null
const bindQrLeft = ref(0)
// 微信手机端数字配对码（协议对齐，2026-12-08）：扫码后状态含 need_verifycode 时输入，
// 随下一次状态轮询提交；带着码仍被要求 = 上一次的数字不匹配。
const verifyCode = ref('')
const verifyCodePending = ref('') // 待随下一次轮询提交的码（提交后到响应前）
const verifyCodeMismatch = ref(false) // 上一次提交的数字不匹配
const verifySubmitting = ref(false) // 已提交、等状态轮询返回
const onVerifyCodeInput = (v: string): void => {
  verifyCode.value = v.replace(/\D/g, '').slice(0, 8)
}
let bindCountTimer: ReturnType<typeof setInterval> | null = null
const bindCountdownText = computed(() => {
  const s = Math.max(0, bindQrLeft.value)
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`
})
// QQ 产码带 expires_in→倒计时，归零置 expired；wx 无客户端 TTL→不倒计时（提示尽快扫码）。
const startQrCountdown = (expiresIn: number | undefined): void => {
  if (bindCountTimer) { clearInterval(bindCountTimer); bindCountTimer = null }
  if (!expiresIn) { bindQrExpiresAt.value = null; return }
  bindQrExpiresAt.value = Date.now() + expiresIn * 1000
  bindQrLeft.value = expiresIn
  bindCountTimer = setInterval(() => {
    bindQrLeft.value = Math.max(0, Math.round(((bindQrExpiresAt.value ?? 0) - Date.now()) / 1000))
    if (bindQrLeft.value <= 0) {
      if (bindCountTimer) { clearInterval(bindCountTimer); bindCountTimer = null }
      if (bindPhase.value === 'scanning') { bindPhase.value = 'expired'; bindQrImg.value = ''; stopBindPolling() }
    }
  }, 1000)
}
const wxAlreadyLoggedIn = ref(false) // 本人已有可用的微信机器人（待钉的扫码凭据，或通道里钉着凭据）→提示无需重复扫码
const checkWxLoggedIn = async (): Promise<void> => {
  try {
    const res = await request.get<{ data?: { bot_ready?: boolean } }>('/notification/wx/bind-state', { silent: true })
    wxAlreadyLoggedIn.value = res.data?.bot_ready === true
  } catch { wxAlreadyLoggedIn.value = false }
}
// 切换通道类型：旧类型是机器人且已注册绑定会话时，先按旧三元组回收后端会话
// （此刻 drawerForm.value.type 已是新类型，必须显式传旧值），再重置本地绑定态，
// 否则切走会留下幽灵绑定会话；切到微信探测本人是否已有机器人（提示无需重复扫码）。
watch(() => drawerForm.value.type, (typ, oldTyp) => {
  if (bindRegistered && (oldTyp === 'qq' || oldTyp === 'wx_clawbot')) {
    void cleanupBindSessionFor(oldTyp, bindScannerID.value, bindBotKey.value)
  }
  bindPhase.value = 'idle'
  bindRegistered = false
  bindScannerID.value = ''
  bindBotKey.value = ''
  bindQrImg.value = ''
  bindQrExpiresAt.value = null
  verifyCode.value = ''
  verifyCodePending.value = ''
  verifyCodeMismatch.value = false
  verifySubmitting.value = false
  stopBindPolling()
  if (typ === 'wx_clawbot') void checkWxLoggedIn()
  else wxAlreadyLoggedIn.value = false
})
const startBind = async (): Promise<boolean> => {
  bindLoading.value = true
  bindPhase.value = 'scanning'
  bindRegistered = false
  verifyCode.value = ''
  verifyCodeMismatch.value = false
  verifyCodePending.value = ''
  verifySubmitting.value = false
  // 代次守卫（DS-LV-6）：产码 / 出码在途时弹框被关闭或复位（停表递增代次），这条链
  // 已作废——不得再起新的轮询链与倒计时，也不得把结果写回已复位的表单。
  const gen = pollGen
  try {
    const endpoint = drawerForm.value.type === 'qq' ? '/notification/qq/bind-code' : '/notification/wx/qr/start'
    const res = await request.post<{ data?: { qr_content?: string; expires_in?: number } }>(endpoint, {})
    if (gen !== pollGen) return false
    const qrUrl = res.data?.qr_content ?? ''
    if (!qrUrl) {
      bindPhase.value = 'idle'
      return false
    }
    const QRCode = (await import('qrcode')).default
    const qrImg = await QRCode.toDataURL(qrUrl, { width: 200, margin: 1 })
    if (gen !== pollGen) return false
    bindQrImg.value = qrImg
    pollScan()
    startQrCountdown(Math.min(res.data?.expires_in ?? 300, 300)) // 统一 5min；wx 服务端更早 expired 优先
    return true
  } catch (e) {
    console.error(e)
    if (gen !== pollGen) return false
    bindPhase.value = 'idle'
    return false
  } finally { bindLoading.value = false }
}
let bindTimer: ReturnType<typeof setInterval> | null = null
let bindTimeout: ReturnType<typeof setTimeout> | null = null
// 轮询代次：每次停表或起一轮新轮询都递增。在途请求返回后代次不符=这条链已被停表或被
// 新一轮取代：丢弃响应、不再续排（DS-LV-6 弹框关闭即停表——只清定时器拦不住在途请求
// 返回后的续排，会留下一条关了弹框还在每 3 秒请求的残留链，挤占本人的轮询限流额度，
// 还会把过期的响应写回界面）。
let pollGen = 0
const stopBindPolling = (): void => {
  pollGen++
  if (bindTimer !== null) { clearInterval(bindTimer); bindTimer = null }
  if (bindTimeout !== null) { clearTimeout(bindTimeout); bindTimeout = null }
  if (bindCountTimer !== null) { clearInterval(bindCountTimer); bindCountTimer = null }
}
// 扫码轮询（顺序 setTimeout 链：wx qr/status 为长轮询 ≤40s，setInterval 会并发
// 堆积且 confirmed 时多回调重复注册；顺序轮询避免）。confirmed/bound/终止态即停。
const pollScan = (): void => {
  stopBindPolling()
  const gen = pollGen
  const isQQ = drawerForm.value.type === 'qq'
  const tick = async (): Promise<void> => {
    try {
      if (isQQ) {
        const res = await request.get<{ data?: { bound?: boolean; openid?: string; appid?: string; expired?: boolean; has_task?: boolean; status?: number } }>('/notification/qq/bind-code', { silent: true })
        if (gen !== pollGen) return
        if (res.data?.bound && res.data?.openid) {
          bindScannerID.value = res.data.openid
          bindBotKey.value = res.data.appid ?? ''
          drawerForm.value.targetValue = res.data.openid
          bindQrImg.value = ''
          stopBindPolling()
          void registerBindSession()
          return
        } else if (res.data?.expired || res.data?.has_task === false || res.data?.status === 3) {
          bindPhase.value = 'expired'; bindQrImg.value = ''; stopBindPolling(); return
        }
      } else {
        const sentCode = verifyCodePending.value
        const qs = await request.get<{ data?: { confirmed?: boolean; scanner_id?: string; bot_key?: string; status?: string } }>('/notification/wx/qr/status', { silent: true, params: sentCode ? { verify_code: sentCode } : undefined })
        if (gen !== pollGen) return
        if (sentCode) verifySubmitting.value = false
        const wxStatus = qs.data?.status ?? ''
        if (qs.data?.confirmed) {
          bindScannerID.value = qs.data.scanner_id ?? ''
          bindBotKey.value = qs.data.bot_key ?? ''
          drawerForm.value.targetValue = qs.data.scanner_id ?? ''
          bindQrImg.value = ''
          stopBindPolling()
          void registerBindSession()
          return
        } else if (wxStatus === 'expired' || wxStatus === 'cancelled' || wxStatus === 'idle') {
          // 二维码过期 / 被放弃 / 服务端已没有这次会话（等配对码跨过了会话期）：
          // 只能刷新二维码重来。
          bindPhase.value = 'expired'; bindQrImg.value = ''; stopBindPolling(); return
        } else if (wxStatus === 'verify_code_blocked' || wxStatus === 'binded_redirect') {
          // 后端已结束会话（数字错误次数过多 / 该微信已绑定、未签发新凭据）：只能刷新二维码
          bindPhase.value = wxStatus; bindQrImg.value = ''; stopBindPolling(); return
        } else if (wxStatus.includes('need_verifycode')) {
          // 手机要求输入数字配对码：停止自动轮询等用户输入。已提交的码只随一次轮询
          // 使用；带着码仍被要求 = 上一次的数字不匹配。
          if (sentCode) verifyCodeMismatch.value = true
          verifyCodePending.value = ''
          bindPhase.value = 'need_verifycode'; bindQrImg.value = ''
          stopBindPolling()
          bindTimeout = setTimeout(() => { if (bindPhase.value === 'need_verifycode') bindPhase.value = 'expired' }, 300000)
          return
        } else if (sentCode && bindPhase.value === 'need_verifycode') {
          // 数字已被接受：回到扫码进行中的展示，继续等手机确认
          verifyCodePending.value = ''
          bindPhase.value = 'scanning'
        }
      }
    } catch {
      if (gen !== pollGen) return
      verifySubmitting.value = false /* keep polling */
    }
    bindTimer = setTimeout(() => { void tick() }, 3000)
  }
  bindTimer = setTimeout(() => { void tick() }, 1000)
  bindTimeout = setTimeout(() => { stopBindPolling(); if (bindPhase.value === 'scanning') bindPhase.value = 'expired' }, 300000)
}
// 提交手机端数字配对码：随下一次状态轮询带 verify_code；响应回来前按钮转圈。
const submitVerifyCode = async (): Promise<void> => {
  if (!/^\d{1,8}$/.test(verifyCode.value) || drawerForm.value.type !== 'wx_clawbot') return
  verifySubmitting.value = true
  verifyCodeMismatch.value = false
  verifyCodePending.value = verifyCode.value
  pollScan()
}

// 注册绑定会话→连接测试→轮询入站「绑定测试」确认（bindRegistered 防重复注册）。
let bindRegistered = false
const registerBindSession = async (): Promise<void> => {
  if (bindRegistered) return
  bindRegistered = true
  bindPhase.value = 'connecting'
  const gen = pollGen
  // 发起失败（不是本人本次扫码的机器人 / 同一扫码正由另一个账号进行 / 限流 / 网络）必须
  // 让用户看到：服务端没有这次会话，继续轮询只会一直拿到 idle，界面停在「连接测试中」
  // 直到超时。原因由请求层按后端回执提示；这里进终止态（可刷新二维码重来），重绑由
  // 终止态监听回滚。
  try {
    await request.post('/notification/bind-session', { type: drawerForm.value.type, scanner_id: bindScannerID.value, bot_key: bindBotKey.value })
  } catch {
    if (gen !== pollGen) return
    bindPhase.value = 'register_failed'
    return
  }
  if (gen !== pollGen) return
  pollBindSession()
}
const pollBindSession = (): void => {
  stopBindPolling()
  const gen = pollGen
  const q = `/notification/bind-session?type=${encodeURIComponent(drawerForm.value.type)}&scanner_id=${encodeURIComponent(bindScannerID.value)}&bot_key=${encodeURIComponent(bindBotKey.value)}`
  const tick = async (): Promise<void> => {
    try {
      const res = await request.get<{ data?: { phase?: string; receiver?: string; connected?: boolean } }>(q, { silent: true })
      // 这条链已被停表或被新一轮取代（见 pollGen）：丢弃响应，不再续排。
      if (gen !== pollGen) return
      const d = res.data
      if (d?.phase === 'confirmed') {
        bindPhase.value = 'confirmed'
        if (d.receiver) drawerForm.value.targetValue = d.receiver
        stopBindPolling()
        return
      }
      // 服务端已没有这次会话（过期 / 面板重启）：再轮询也只会一直是 idle，按终止态收口
      // （可刷新二维码重来），不在「连接测试中」空等到超时。
      if (!d || d.phase === 'idle') {
        bindPhase.value = 'expired'
        stopBindPolling()
        return
      }
      bindPhase.value = d.connected ? 'awaiting_message' : 'connecting'
    } catch { if (gen !== pollGen) return /* keep polling */ }
    bindTimer = setTimeout(() => { void tick() }, 2500)
  }
  bindTimer = setTimeout(() => { void tick() }, 500)
  bindTimeout = setTimeout(() => {
    // 到点仍未确认：进终止态而不是只停表——只停表的话界面停在「连接测试中」且再无请求。
    stopBindPolling()
    if (bindPhase.value !== 'confirmed') bindPhase.value = 'expired'
  }, 600000)
}
onUnmounted(() => {
  stopBindPolling()
  clearRebindTimer()
})

// 会话归属由入参三元组显式决定（切类型回调执行时 drawerForm.value.type 已是
// 新类型，必须由调用方传旧值），helper 不读当前表单类型。
const cleanupBindSessionFor = async (typ: NotificationChannelType, scannerID: string, botKey: string): Promise<void> => {
  // 清理后端绑定会话+待绑定凭据，防幽灵入站连接（未保存通道的 bot）。
  // 先同步捕获并复位本地态，再等 DELETE 完成（回滚/落库前的顺序保证）。
  if (!bindRegistered || !scannerID) return
  bindRegistered = false
  bindScannerID.value = ''
  bindBotKey.value = ''
  try {
    await request.delete(`/notification/bind-session?type=${encodeURIComponent(typ)}&scanner_id=${encodeURIComponent(scannerID)}&bot_key=${encodeURIComponent(botKey)}`, { silent: true })
  } catch { /* 会话可能已过期：忽略 */ }
}
// 薄包装：回滚/落库路径在编辑态（类型未变）内调用，会话归属即当前表单类型。
const cleanupBindSession = async (): Promise<void> =>
  cleanupBindSessionFor(drawerForm.value.type, bindScannerID.value, bindBotKey.value)

const clearRebindTimer = (): void => {
  if (rebindTimer !== null) { clearTimeout(rebindTimer); rebindTimer = null }
}
// 旧 bot 可用性探测：通道 target 未改动，link/session/test 字段即旧 bot 现状。
const botChannelAvailable = (ch: NotificationChannel | undefined): boolean => {
  if (!ch) return false
  if (ch.link_connected === true) return true
  if (ch.type === 'wx_clawbot' && ch.session_ready === true) return true
  return ch.last_test_ok === true
}
// 重绑未完成（弹框关闭/扫码超时/未 confirmed/中途失败）：按旧 bot 可用性回滚，
// 旧 bot 不可用则保持停用并标记未完成（不静默丢旧 target），提示重试。
const revertRebind = async (rb: RebindState): Promise<void> => {
  await fetchChannels(true)
  const ch = channels.value.find(c => c.id === rb.channelId)
  if (!ch) { markRebindIncomplete(rb.channelId, false); return }
  if (botChannelAvailable(ch)) {
    try {
      await request.put(`/notification/channels/${rb.channelId}`, { target: rb.oldTarget, enabled: rb.enabledBefore })
      markRebindIncomplete(rb.channelId, false)
      // 提示按基线选用：重绑前停用的通道回滚后仍停用，不得声称「恢复投递」。
      mfaAwareSuccess(t(rb.enabledBefore ? 'app.notification.channels.rebindRollbackOk' : 'app.notification.channels.rebindRollbackKeptDisabled'))
    } catch (e) {
      console.error(e)
      markRebindIncomplete(rb.channelId, true)
      toast.error(t('app.notification.channels.rebindRollbackFailed'))
    }
  } else {
    try {
      await request.put(`/notification/channels/${rb.channelId}`, { enabled: false })
    } catch (e) { console.error(e) }
    markRebindIncomplete(rb.channelId, true)
    toast.warning(t('app.notification.channels.rebindIncompleteWarn'))
  }
  await fetchChannels(true)
}
const abortRebind = async (): Promise<void> => {
  const rb = rebind.value
  if (!rb) return
  rebind.value = null
  clearRebindTimer()
  stopBindPolling()
  // 先清绑定会话/待钉凭据，再回滚 target：防 wx 回滚 PUT 误钉本轮新扫凭据。
  await cleanupBindSession()
  bindQrImg.value = ''
  bindQrExpiresAt.value = null
  bindPhase.value = 'idle'
  await revertRebind(rb)
}
// 重绑落库后立即走真实测试：卡片 last_test_ok 必须由新 target 的验证结果
// 刷新，不能保留重绑前那次失败（用户可见“绑定成功但验证失败”根因）。
// 成功提示按启用基线选用（enabledBefore）：基线停用不得声称「恢复投递」。
const verifyReboundChannel = async (channelId: number): Promise<void> => {
  await fetchChannels(true)
  const ch = channels.value.find(c => c.id === channelId)
  if (!ch) return
  testingId.value = ch.id
  try {
    await request.post(`/notification/channels/${ch.id}/test`, {}, { silent: true })
    mfaAwareSuccess(t(enabledBefore.value ? 'app.notification.channels.rebindSuccess' : 'app.notification.channels.rebindSuccessKeptDisabled'))
  } catch {
    toast.error(t('app.notification.channels.testFailed'))
  } finally {
    testingId.value = null
    await fetchChannels(true)
  }
}

// confirmed（收到「绑定测试」入站）→ 落新 target 并恢复投递。
const finalizeRebind = async (): Promise<void> => {
  const rb = rebind.value
  if (!rb || rebindFinalizing) return
  const newTarget = drawerForm.value.targetValue.trim()
  if (!newTarget) { await abortRebind(); return }
  rebindFinalizing = true
  clearRebindTimer()
  try {
    const target = JSON.stringify({ [targetField(rb.channelType)]: newTarget })
    // 落库按重绑前基线还原启用态：重绑前停用的通道不得被静默拉起重新投递。微信的
    // 保存体带 rebind 标记：服务端只在这时钉进这次扫码（绑定会话已确认）得到的机器人；
    // 不带标记的普通保存不换机器人——回滚 PUT（旧 target）因此不会误钉本轮扫码。
    await request.put(`/notification/channels/${rb.channelId}`, { target, enabled: rb.enabledBefore, ...(rb.channelType === 'wx_clawbot' ? { rebind: true } : {}) })
    // 新 target 已落库（凭据已钉住），再清绑定会话/待钉凭据。
    await cleanupBindSession()
    markRebindIncomplete(rb.channelId, false)
    // 成功提示按基线选用（verifyReboundChannel 读取 enabledBefore）。
    enabledBefore.value = rb.enabledBefore
    rebind.value = null
    drawerVisible.value = false
    await verifyReboundChannel(rb.channelId)
  } catch (e) {
    console.error(e)
    toast.error(t('app.notification.channels.rebindSaveFailed'))
    await abortRebind()
  } finally { rebindFinalizing = false }
}
const startRebind = async (): Promise<void> => {
  const ch = editTarget.value
  if (!ch || (ch.type !== 'qq' && ch.type !== 'wx_clawbot')) return
  if (rebind.value || rebindStarting.value || writeBlocked.value) return
  // 旧 target 必须可解析且带接收者键（非属主脱敏/损坏值无法回滚，拒绝进入流程）。
  let readable = false
  try {
    const parsed = JSON.parse(ch.target) as Record<string, unknown>
    readable = typeof parsed[targetField(ch.type)] === 'string'
  } catch { readable = false }
  if (!readable) {
    toast.error(t('app.notification.channels.rebindTargetUnreadable'))
    return
  }
  try {
    await ElMessageBox.confirm(t('app.notification.channels.rebindConfirm'), t('app.notification.channels.confirmTitle'), { type: 'warning' })
  } catch { return }
  rebindStarting.value = true
  // 记录重绑前启用基线（必须在暂停投递前捕获：PUT enabled:false 后本地态已置停用）。
  rebind.value = { channelId: ch.id, channelType: ch.type, oldTarget: ch.target, enabledBefore: ch.enabled === true }
  try {
    // 先暂停投递（target 保持旧值，任何失败都可原样回滚）。
    await request.put(`/notification/channels/${ch.id}`, { enabled: false })
    ch.enabled = false
    rebindTimer = setTimeout(() => { void abortRebind() }, 600000)
    const started = await startBind()
    if (!started) {
      // 产码在途时流程已被中止（关框 / 超时回滚）：回滚已做，不再提示「取码失败」。
      if (!rebind.value) return
      toast.error(t('app.notification.channels.rebindQrFailed'))
      await abortRebind()
    }
  } catch (e) {
    console.error(e)
    toast.error(t('app.notification.channels.rebindPauseFailed'))
    // 请求结果不确定（可能已在服务端生效）：按旧 bot 可用性对账回滚/标记。
    await abortRebind()
  } finally { rebindStarting.value = false }
}
watch(bindPhase, (phase) => {
  if (!rebind.value) return
  if (phase === 'confirmed') void finalizeRebind()
  else if (phase === 'expired' || phase === 'register_failed' || phase === 'verify_code_blocked' || phase === 'binded_redirect') void abortRebind()
})

const resetDrawer = (): void => {
  if (rebind.value && !rebindFinalizing) {
    // 弹框关闭=重绑未完成：先按旧机器人可用性回滚/标记，再复位表单。
    void abortRebind()
  } else if (!rebind.value) {
    stopBindPolling()
    void cleanupBindSession()
  }
  // 重绑落库中（rebindFinalizing）：绑定清理由 finalizeRebind 收口，避免抢跑清 pin。
  bindQrImg.value = ''
  bindQrExpiresAt.value = null
  bindPhase.value = 'idle'
  bindRegistered = false
  bindScannerID.value = ''
  bindBotKey.value = ''
  wxAlreadyLoggedIn.value = false
  drawerForm.value = { type: 'webhook', name: '', targetValue: '' }
  styleForm.value = emptyChannelStyleForm()
  styleExtras.value = {}
  headerRows.value = []
  editTarget.value = null
}

const openCreate = (): void => {
  editTarget.value = null
  drawerVisible.value = true
}

const openEdit = (ch: NotificationChannel): void => {
  editTarget.value = ch
  // 脱敏 target 不回填（置空 + 占位提示）：脱敏串不是合法 target JSON，回填后
  // 保存未修改会把脱敏串当新目标覆盖真实接收者。
  drawerForm.value = { type: ch.type, name: ch.name, targetValue: ch.target_masked ? '' : parseTargetValue(ch) }
  if (ch.type === 'wx_clawbot') void checkWxLoggedIn()
  // 回填既有样式（style_config JSON → 表单；缺省键=默认形态；未知键进
  // styleExtras 原样带回，保存不得抹掉）
  const s = channelStyleFormFrom(ch.style_config)
  const rows: HeaderRow[] = []
  const parsedHeaders = parseStyleConfig(ch.style_config).headers
  if (parsedHeaders && typeof parsedHeaders === 'object') {
    for (const [hk, hv] of Object.entries(parsedHeaders as Record<string, unknown>)) {
      if (typeof hv === 'string') rows.push({ name: hk, value: hv })
    }
  }
  styleForm.value = s
  styleExtras.value = channelStyleExtras(ch.style_config)
  headerRows.value = rows
  drawerVisible.value = true
}

const toggleEnabled = async (ch: NotificationChannel): Promise<void> => {
  if (writeBlocked.value) return
  const target = ch.enabled
  // 操作确认标准：启用/禁用属状态变更，需弹框确认；取消回滚开关。
  try {
    await ElMessageBox.confirm(
      target ? t('app.notification.channels.enableConfirm', { name: ch.name }) : t('app.notification.channels.disableConfirm', { name: ch.name }),
      t('app.notification.channels.confirmTitle'), { type: 'warning' })
  } catch { ch.enabled = !target; return }
  try {
    await request.put(`/notification/channels/${ch.id}`, { enabled: target })
    if (target) markRebindIncomplete(ch.id, false)
    await fetchChannels() // 刷新连接/会话/测试态，状态准确
    // 启用即复验：主动测一次使状态从「未验证」变为真实结果（失败给出引导）
    if (target && (ch.type === 'qq' || ch.type === 'wx_clawbot')) {
      const cur = channels.value.find(c => c.id === ch.id)
      if (cur) await doTestChannel(cur)
    }
  } catch {
    ch.enabled = !target
  }
}

const doTestChannel = async (ch: NotificationChannel): Promise<void> => {
  testingId.value = ch.id
  try {
    await request.post(`/notification/channels/${ch.id}/test`, {}, { silent: true })
    mfaAwareSuccess(t('app.notification.channels.testSuccess'))
  } catch (e) {
    // 投递记录写失败（notify.testDeliveryRecordFailed）时测试消息其实已经发出：
    // 不能提示「发送失败」（用户会重发造成重复外发），改用警告并显示后端文案。
    if (e instanceof ApiRequestError && e.messageKey === 'notify.testDeliveryRecordFailed') toast.warning(e.message)
    // 发送前就能判定的原因（QQ / 微信通道没带机器人凭据）后端回稳定键、不外发：按键
    // 渲染后的文案提示，用户才知道该去绑定机器人。
    else if (e instanceof ApiRequestError && (e.messageKey === 'notify.qqBotUnbound' || e.messageKey === 'notify.wxBotUnbound')) toast.error(e.message)
    else toast.error(t('app.notification.channels.testFailed'))
  } finally {
    testingId.value = null
    await fetchChannels()
  }
}
const testChannel = async (ch: NotificationChannel): Promise<void> => {
  if (writeBlocked.value || testingId.value !== null) return
  // 操作确认标准：测试会真实外发消息，需弹框确认。
  try {
    const msg = (ch.type === 'wx_clawbot' && !ch.session_ready)
      ? t('app.notification.channels.testConfirmWxNoSession', { name: ch.name })
      : t('app.notification.channels.testConfirm', { name: ch.name })
    await ElMessageBox.confirm(msg, t('app.notification.channels.confirmTitle'), { type: 'warning' })
  } catch { return }
  await doTestChannel(ch)
}

const deleteChannel = async (ch: NotificationChannel): Promise<void> => {
  if (writeBlocked.value || deletingIds.value.has(ch.id)) return
  try {
    await ElMessageBox.confirm(t('app.notification.channels.deleteConfirm'), t('app.notification.channels.delete'), { type: 'warning' })
  } catch { return }
  deletingIds.value.add(ch.id)
  try {
    await request.delete(`/notification/channels/${ch.id}`)
    markRebindIncomplete(ch.id, false)
    mfaAwareSuccess(t('app.notification.channels.deleteSuccess'))
    await fetchChannels()
  } catch { /* handled */ }
  finally {
    deletingIds.value.delete(ch.id)
  }
}

let linkPoll: ReturnType<typeof createVisibilityIntervals> | null = null
onMounted(() => {
  loadRebindIncomplete()
  void fetchChannels()
  // 实时连接态：常驻入站会话在线态周期刷新（静默，不闪 loading）。轮询走
  // 可见性单源——页面隐藏即停摆、恢复可见立即补一轮；后台标签页不再每 15s
  // 拉一次全量通道（管理员视角含 style_config JSON）。
  linkPoll = createVisibilityIntervals({ intervals: [{ tick: () => { void fetchChannels(true) }, ms: 15000 }] })
  linkPoll.start()
  if (isAdminUser.value) {
    request.get<{ data?: { users: { id: number; username: string }[] } }>('/notification/admin/overview', { silent: true })
      .then(r => { userList.value = r.data?.users ?? [] }).catch(() => {})
  }
})
onUnmounted(() => { linkPoll?.stop() })

defineExpose({ fetchChannels })
</script>

<style scoped>
.el-card { --el-card-border-color: var(--border); }

/* 通道卡片：等高网格（flex 列齐高），统一间距/层级，全站直角 */
.ch-col { margin-bottom: 16px; display: flex; }
.ch-card { width: 100%; margin-bottom: 0; display: flex; flex-direction: column; }
.ch-card :deep(.el-card__body) { padding: 16px; flex: 1; display: flex; flex-direction: column; }
.ch-disabled { opacity: 0.6; }

.ch-card-head { display: flex; align-items: center; gap: 12px; margin-bottom: 12px; }
.ch-icon {
  width: 40px; height: 40px; border-radius: 0;
  display: flex; align-items: center; justify-content: center;
  flex: none;
}
.ch-beta-badge { margin-left: 6px; padding: 0 4px; border: 1px solid var(--el-color-warning); border-radius: 0; color: var(--el-color-warning); font-size: 10px; line-height: 14px; vertical-align: 1px; }
.ch-icon-webhook { background: var(--primary-bg); color: var(--primary); }
.ch-icon-email { background: var(--success-bg); color: var(--success); }
.ch-icon-qq { background: var(--primary-bg); color: var(--primary); }
.ch-icon-wx_clawbot { background: var(--success-bg); color: var(--success); }

.ch-head-info { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 4px; }
.ch-name { font-size: 14px; font-weight: 600; color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ch-tags { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }

/* 信息区：接收者+传输摘要两行紧凑排布，间距统一 */
.ch-info { display: flex; flex-direction: column; gap: 6px; margin-bottom: 12px; }

.ch-target {
  display: flex; align-items: baseline; gap: 8px;
  padding: 8px 12px;
  background: var(--el-fill-color-extra-light);
  border-radius: 0;
}
.ch-target-label { flex: none; font-size: 11px; font-weight: 600; color: var(--text-secondary); }
.ch-target-value { font-size: 12px; color: var(--text-regular); word-break: break-all; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ch-transport { display: flex; align-items: baseline; gap: 8px; }
.ch-transport-label { flex: none; font-size: 11px; font-weight: 600; color: var(--text-secondary); }
.ch-transport-value { font-size: 12px; color: var(--text-regular); }

/* 底栏：测试态（左）+文字操作（右），分隔线收口，margin-top:auto 齐高 */
.ch-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; border-top: 1px solid var(--el-border-color-extra-light); padding-top: 8px; margin-top: auto; }
.ch-verified { font-size: 12px; color: var(--text-secondary); margin-right: auto; }

.ch-actions { display: flex; align-items: center; gap: 4px; }

/* 卡片说明位：文本左、操作右，直角细边框。恒占一行高——空态以不换行空格撑出与
   单行提示同高的行盒，且不画底色/边框；有无提示的卡片等高（文案保持单行）。 */
.rebind-note { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin: 0 0 12px; }
.rebind-note .info-note-desc { flex: 1; min-width: 0; }
.rebind-note.is-empty { background: none; border-color: transparent; }
.rebind-note.is-empty::before { content: '\00a0'; }

/* 编辑弹窗：绑定辅助区 + 传输配置分组 */
.ch-form-section { margin-top: 4px; }
.bind-area { display: flex; flex-direction: column; align-items: stretch; gap: 12px; padding: 16px; border: 1px dashed var(--el-border-color); width: 100%; box-sizing: border-box; }
.bind-helper { display: flex; flex-direction: column; align-items: center; gap: 8px; }
.bind-qr-img { width: 200px; height: 200px; }
/* 绑定辅助区描述走 FormNote 块级形态（§26-5），此处仅补居中摆放 */
.bind-tip { text-align: center; }
.bind-center { align-items: center; text-align: center; }
.bind-receiver { text-align: center; word-break: break-all; color: var(--el-color-success-dark-2); }
.bind-success-alert { margin-bottom: 8px; }
.verify-code-row { display: flex; gap: 8px; width: 100%; align-items: center; }
.field-col { display: flex; flex-direction: column; align-items: flex-start; gap: 2px; }
/* 自定义请求头：label 与右侧第一行输入框（无行时与添加按钮）垂直对齐 */
.headers-form-item { align-items: flex-start; }
.headers-form-item :deep(.el-form-item__label) { line-height: 24px; }
.header-rows { width: 100%; display: flex; flex-direction: column; gap: 8px; }
/* 间距单源（§27.33）：容器 gap 已提供 8px，下置说明不再叠 margin-top。 */
.header-rows > .form-hint-below { margin-top: 0; }
.header-row { display: grid; grid-template-columns: 180px 1fr auto; gap: 8px; align-items: center; }
.header-name { width: 100%; }
.header-value { width: 100%; }
.header-del { flex: none; }
</style>
