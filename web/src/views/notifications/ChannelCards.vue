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
          <!-- 用户发起的刷新：必须零参调用——裸引用编译产物是原样函数引用，
               EP change 事件带选中值会把 user id 传进 silent 形参（不出加载态）。 -->
          <el-select v-if="isAdminUser" v-model="filterUserId" size="small" clearable :placeholder="t('app.notification.channels.allUsers')" style="width: 160px" @change="() => fetchChannels()">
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
            <!-- 说明位：恒占一行高（有无提示都等高——2026-12-03 约定），文案单行、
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
         机器人协议固定（QQ=Markdown），无传输配置区；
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
              {{ typeLabel(typ) }}
            </el-radio-button>
          </el-radio-group>
          <span v-else>{{ typeLabel(drawerForm.type) }}</span>
        </el-form-item>
        <el-form-item v-if="drawerForm.type === 'webhook' || drawerForm.type === 'email'" :label="targetLabel(drawerForm.type)" :title="t('app.notification.channels.helpTarget')">
          <el-input v-model="drawerForm.targetValue" :placeholder="targetPlaceholder(drawerForm.type)" />
        </el-form-item>
        <!-- 飞书：结构化凭据三件套 + 配对区（用户自建应用凭据由用户自己提交） -->
        <template v-else-if="drawerForm.type === 'feishu'">
          <el-form-item :label="t('app.notification.channels.fsAppId')">
            <el-input v-model="drawerForm.fsAppId" :placeholder="t('app.notification.channels.fsAppIdPlaceholder')" />
          </el-form-item>
          <el-form-item :label="t('app.notification.channels.fsAppSecret')" :title="t('app.notification.channels.fsAppSecretHint')">
            <el-input v-model="drawerForm.fsAppSecret" type="password" show-password :placeholder="fsSecretPlaceholder" autocomplete="new-password" />
          </el-form-item>
          <!-- 配对引导（分区级说明块，含开发者后台跳转链接；2026-12-08 多轮实测
               约定：离开字段行修复标签错位，文案精简为一句+链接） -->
          <FormNote block v-if="drawerForm.type === 'feishu'">
            <p>{{ t('app.notification.channels.feishuGuidePre') }}<a href="https://open.feishu.cn/app" target="_blank" rel="noopener">open.feishu.cn</a>{{ t('app.notification.channels.feishuGuideTail') }}</p>
          </FormNote>
          <!-- 接收者类型暂不开放（2026-12-08 约定：暂不支持群聊，仅 open_id
               私聊）——隐藏控件，表单态恒 open_id -->
          <el-divider />
          <div class="bind-area bind-center">
            <div class="bind-helper">
              <el-button v-if="fsPairPhase === 'idle'" size="small" type="primary" plain :loading="fsPairLoading" @click="startFeishuPair">{{ t('app.notification.channels.fsPairGenerate') }}</el-button>
              <el-button v-if="fsPairPhase === 'confirmed'" size="small" type="primary" plain :loading="fsPairLoading" @click="startFeishuPair">{{ t('app.notification.channels.fsPairRegenerate') }}</el-button>
              <template v-if="fsPairPhase === 'awaiting'">
                <div class="fs-pair-row">
                  <code class="fs-pair-code">{{ fsPairCode }}</code>
                  <el-tooltip :show-after="200" :content="t('common.app.views.keys.copy')" placement="top">
                    <el-button size="small" link :aria-label="t('common.app.views.keys.copy')" @click="copyFeishuPairCode">
                      <el-icon><CopyDocument /></el-icon>
                    </el-button>
                  </el-tooltip>
                </div>
                <FormNote :text="t('app.notification.channels.fsPairCountdown', { time: fsCountdownText })" class="bind-tip" />
                <p class="bind-await-line"><span v-for="(p, i) in fsParts(t('app.notification.channels.feishuPairAwait'), fsPairCode)" :key="i"><b v-if="p.bold">{{ p.text }}</b><template v-else>{{ p.text }}</template></span></p>
              </template>
              <el-alert v-if="fsPairPhase === 'confirmed' && fsPairJustConfirmed" type="success" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindConfirmed') }}</template>
              </el-alert>
              <!-- 配对码失效（服务端已过期/会话不存在，或本地倒计时到点）：停轮询、
                   明示原因并给重新生成入口（DS-LV-4 陈旧披露 / DS-LV-5 失败可见）。 -->
              <el-alert v-if="fsPairPhase === 'expired'" type="warning" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.fsPairExpired') }}</template>
              </el-alert>
              <el-button v-if="fsPairPhase === 'expired'" size="small" type="primary" plain :loading="fsPairLoading" @click="startFeishuPair">{{ t('app.notification.channels.fsPairRegenerate') }}</el-button>
            </div>
            <FormNote v-if="fsPairPhase === 'confirmed' && drawerForm.targetValue" :text="t('app.notification.channels.bindReceiverCaptured', { id: drawerForm.targetValue })" class="bind-receiver" />
          </div>
        </template>
        <template v-else-if="drawerForm.type === 'cloud'">
          <FormNote block><p>{{ t('app.notification.channels.cloudChannelHint') }}</p></FormNote>
        </template>
        <template v-else>
          <el-divider />
          <div class="bind-area bind-center">
            <div class="bind-helper">
              <el-button v-if="bindPhase === 'idle' && !editTarget" size="small" :loading="bindLoading" @click="startBind">{{ t('app.notification.channels.bindGenerate') }}</el-button>
              <el-button v-if="bindPhase === 'idle' && editTarget" size="small" type="primary" plain :loading="rebindStarting" :disabled="writeBlocked" @click="startRebind">{{ t('app.notification.channels.rebindAction') }}</el-button>
              <FormNote v-if="bindPhase === 'idle' && editTarget" :text="t('app.notification.channels.rebindIdleHint')" class="bind-tip" />
              <!-- 重绑暂停提示：连接成功前只说暂停+扫码，不提前要求发送「绑定测试」
                   （指令延迟到 awaiting_message 阶段——约定 2026-11-21）。 -->
              <el-alert v-if="rebindActive && bindPhase !== 'awaiting_message' && bindPhase !== 'confirmed'" type="warning" :closable="false" show-icon class="bind-success-alert">
                <template #title><span v-for="(p, i) in bindParts(t('app.notification.channels.rebindPausedHint'))" :key="i"><b v-if="p.bold">{{ p.text }}</b><template v-else>{{ p.text }}</template></span></template>
              </el-alert>
              <img v-if="bindQrImg" :src="bindQrImg" class="bind-qr-img" />
              <FormNote v-if="bindPhase === 'scanning'" :text="t('app.notification.channels.bindScanHint')" class="bind-tip" />
              <FormNote v-if="bindPhase === 'scanning' && bindQrExpiresAt" :text="t('app.notification.channels.bindQrCountdown', { time: bindCountdownText })" class="bind-tip" />
              <el-alert v-if="bindPhase === 'expired'" type="error" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindExpiredHint') }}</template>
              </el-alert>
              <!-- 绑定会话发起失败（不是本人本次绑定的机器人 / 同一绑定正由另一个账号进行 /
                   限流 / 网络）：服务端没有这次会话，继续轮询只会一直拿到 idle；具体原因
                   由请求层按后端回执提示，这里只能刷新二维码重来。 -->
              <el-alert v-if="bindPhase === 'register_failed'" type="error" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindRegisterFailed') }}</template>
              </el-alert>
              <el-button v-if="bindPhase === 'expired' || bindPhase === 'register_failed'" size="small" type="primary" :loading="bindLoading" @click="startBind">{{ t('app.notification.channels.bindRefresh') }}</el-button>
              <el-alert v-if="bindPhase === 'connecting'" type="info" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindConnecting') }}</template>
              </el-alert>
              <el-alert v-if="bindPhase === 'awaiting_message'" type="warning" :closable="false" show-icon class="bind-success-alert">
                <template #title><span v-for="(p, i) in bindParts(t(rebindActive ? 'app.notification.channels.rebindAwaitMsg' : 'app.notification.channels.bindAwaitMsg'))" :key="i"><b v-if="p.bold">{{ p.text }}</b><template v-else>{{ p.text }}</template></span></template>
              </el-alert>
              <el-alert v-if="bindPhase === 'confirmed'" type="success" :closable="false" show-icon class="bind-success-alert">
                <template #title>{{ t('app.notification.channels.bindConfirmed') }}</template>
              </el-alert>
              <!-- 本分区唯一说明块：绑定操作说明（§26-5：每分区最多一条） -->
              <FormNote block>
                <p><span v-for="(p, i) in bindParts(t('app.notification.channels.qqBindHint'))" :key="i"><b v-if="p.bold">{{ p.text }}</b><template v-else>{{ p.text }}</template></span></p>
              </FormNote>
            </div>
            <FormNote v-if="drawerForm.targetValue" :text="t('app.notification.channels.bindReceiverCaptured', { id: drawerForm.targetValue })" class="bind-receiver" />
          </div>
        </template>
      </el-form>

      <!-- 传输配置（编辑既有 webhook/email 通道）：请求方式/请求头/标题/正文格式。
           消息正文模板已归通知规则（每通道模板），此处不再编辑模板。
           飞书编辑：消息形态三选一（缺省=卡片；正文模板同样归通知规则）。 -->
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
                <!-- 允许头清单超 §26-5 同行阈值（中文 16 字 / 英文 40 字符）：单字段多句说明按
                     §27.33.1 选择顺序落字段级说明块（scope="field"，dsFormScope 对字段壳内说明块的
                     硬要求）。非块 FormNote 的下置形态在这里不可用：空编辑器态「添加」按钮只有
                     18px 高、落在首行 32px 行高带内，说明顶边落进带内，几何判据 D-1 从带底量出负间距。 -->
                <FormNote block scope="field">
                  <p>{{ t('app.notification.channels.styleHeadersHint') }}</p>
                </FormNote>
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
      <template v-else-if="editTarget && drawerForm.type === 'feishu'">
        <DialogSectionHeader :title="t('app.notification.channels.transportSection')" class="ch-form-section" />
        <el-form label-position="left" label-width="auto" class="settings-grid settings-grid--notes" :disabled="saving">
          <el-form-item :label="t('app.notification.channels.styleMsgType')">
            <div class="field-col">
              <el-radio-group v-model="styleForm.msg_type" size="small">
                <el-radio-button value="interactive">{{ t('app.notification.channels.styleMsgCard') }}</el-radio-button>
                <el-radio-button value="post" disabled>{{ t('app.notification.channels.styleMsgPost') }}</el-radio-button>
                <el-radio-button value="text" disabled>{{ t('app.notification.channels.styleMsgText') }}</el-radio-button>
              </el-radio-group>
              <FormNote :text="t('app.notification.channels.styleMsgTypeHint')" />
            </div>
          </el-form-item>
        </el-form>
      </template>
      <FormNote v-else-if="editTarget && drawerForm.type === 'cloud'" block><p>{{ t('app.notification.channels.cloudChannelHint') }}</p></FormNote>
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
import { ChatDotRound, Cloudy, CopyDocument, Edit, Link, Message, Plus, Promotion } from '@element-plus/icons-vue'
import { ElMessageBox } from 'element-plus'
import { formatDate } from '@/utils/date'
import FormNote from '@/components/common/FormNote.vue'
import { request, mfaAwareSuccess, ApiRequestError } from '@/utils/api'
import { safeLocalStorageGet, safeLocalStorageSet } from '@/utils/safeWebStorage'
import { createVisibilityIntervals } from '@/composables/useVisibilityIntervals'
import { useAuthStore } from '@/stores/auth'
import {
  buildChannelStyleConfig, channelStyleExtras, channelStyleFormFrom, effectiveEmailBodyFormat, emailBodyFormatStored, emptyChannelStyleForm, parseStyleConfig,
} from '@/utils/channelStyle'
import { channelEditPayload, channelTargetKey } from '@/utils/channelEdit'
import { channelTypeLabel } from '@/utils/channelType'

import { channelHealthState, type ChannelHealthState } from '@/utils/channelHealth'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import type { NotificationChannel, NotificationChannelType, NotificationChannelsResponse } from '@/types/notifications.ts'
import StatusTag from '@/components/common/StatusTag.vue'
import { channelHealthTone, type Tone } from '@/utils/statusTone'
import { copyText } from '@/utils/copy'
import { toast } from '@/utils/feedback'

const { t } = useI18n()
const authStore = useAuthStore()

const CHANNEL_TYPES: readonly NotificationChannelType[] = ['webhook', 'email', 'qq', 'feishu', 'cloud']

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
    case 'feishu': return Promotion
    case 'cloud': return Cloudy
    default: return ChatDotRound
  }
}
const typeLabel = (typ: NotificationChannelType | string | undefined): string => channelTypeLabel(t, typ)
const targetLabelShort = (typ: NotificationChannelType): string => {
  switch (typ) {
    case 'webhook': return 'URL'
    case 'email': return '@'
    case 'feishu': return 'ID'
    case 'cloud': return t('app.notification.channels.cloudTargetLabel')
    default: return 'OpenID'
  }
}
const targetField = (typ: NotificationChannelType): string => channelTargetKey(typ)
const parseTargetValue = (ch: NotificationChannel): string => {
  if (ch.type === 'cloud') return t('app.notification.channels.cloudScopeTenant')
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

// 卡片传输摘要（QQ=Markdown 固定；飞书=消息形态三选一；webhook=请求方式、email=正文格式）
const transportSummary = (ch: NotificationChannel): string => {
  if (ch.type === 'cloud') return t('app.notification.channels.cloudTransportSummary')
  let sc: Record<string, string> = {}
  try { sc = JSON.parse(ch.style_config || '{}') as Record<string, string> } catch { sc = {} }
  if (ch.type === 'webhook') return (sc.method || 'POST').toUpperCase()
  // 正文格式摘要两种口径如实表达：显式落库值（text/html）直显；缺省键是
  // 推导态（有事件正文模板实发纯文本、否则默认 HTML 卡片），注明「未设置」
  // 并标明实发格式——原缺陷（显示纯文本、实发 HTML）不得回潮。
  if (ch.type === 'email') {
    const label = effectiveEmailBodyFormat(ch.style_config) === 'html' ? 'HTML' : t('app.notification.channels.styleFormatText')
    return emailBodyFormatStored(ch.style_config) === '' ? t('app.notification.channels.bodyFormatUnset', { format: label }) : label
  }
  if (ch.type === 'feishu') {
    if (sc.msg_type === 'post') return t('app.notification.channels.styleMsgPost')
    if (sc.msg_type === 'text') return t('app.notification.channels.styleMsgText')
    return t('app.notification.channels.styleMsgCard')
  }
  return 'Markdown'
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
// 复合健康态（单一事实呈现，避免「在线+测试失败」自相矛盾）：
// disabled > link_down(qq) > unverified > test_failed > ready
// 判定逻辑单源在 utils/channelHealth（未验证必须早于验证失败：后端
// last_test_ok 默认 0，从未测试的通道此前被误报「验证失败」）。
type HealthTag = { state: ChannelHealthState; label: string; tone: Tone }
const healthTagOf = (state: ChannelHealthState): HealthTag => {
  const label = {
    disabled: t('app.notification.channels.healthDisabled'),
    link_down: t('app.notification.channels.healthLinkDown'),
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

// 卡片说明位（恒占一行高，有无提示都等高——2026-12-03 约定）：重绑未完成
// 提示；皆无=空态。
type ChannelCardNote = { text: string; action: string }
const cardNote = (ch: NotificationChannel): ChannelCardNote | null => {
  if (rebindIncompleteIds.value.has(ch.id)) {
    return { text: t('app.notification.channels.rebindIncompleteHint'), action: t('app.notification.channels.rebindRetry') }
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

const drawerForm = ref({
  type: 'webhook' as NotificationChannelType,
  name: '',
  targetValue: '',
  // 飞书结构化 target 三件套（app_secret 编辑态留空=沿用库内，后端回填）。
  fsAppId: '',
  fsAppSecret: '',
  fsReceiverType: 'open_id' as 'open_id' | 'chat_id',
})
const saving = ref(false)
const canSave = computed(() => {
  if (drawerForm.value.name.trim() === '') return false
  const typ = drawerForm.value.type
  if (typ === 'cloud') return true
  // 飞书：新建须配对 confirmed（捕获 receive_id）+ 三键齐；编辑须 app_id/接收者
  // 齐（app_secret 可空=沿用库内；接收者变更允许直接编辑——凭据随通道自带，
  // 无服务端钉定面，与 QQ 重绑机制不同）。
  if (typ === 'feishu') {
    if (editTarget.value) {
      return drawerForm.value.fsAppId.trim() !== '' && drawerForm.value.targetValue.trim() !== ''
    }
    return fsPairPhase.value === 'confirmed' && drawerForm.value.fsAppId.trim() !== ''
      && drawerForm.value.fsAppSecret.trim() !== '' && drawerForm.value.targetValue.trim() !== ''
  }
  // 机器人通道新建：须绑定会话 confirmed（收到「绑定测试」）才允许保存。
  if (typ === 'qq' && !editTarget.value) {
    return bindPhase.value === 'confirmed' && drawerForm.value.targetValue.trim() !== ''
  }
  // 编辑脱敏目标：输入框置空是预期形态——未重新输入也允许保存（只改名称/样式），
  // 保存体不提交 target（见 channelEditPayload）。
  if (editTarget.value?.target_masked) return true
  return drawerForm.value.targetValue.trim() !== ''
})

// 传输配置表单（键白名单=后端 validateChannelStyle；模板键保留回填不编辑——
// 正文模板已归通知规则，保存时原样透传既有模板键避免覆盖丢失。
// 机器人协议固定：QQ 恒 msg_type=markdown，无表单控件）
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
  const map: Record<string, string> = { webhook: t('app.notification.channels.targetWebhookUrl'), email: t('app.notification.channels.targetEmail'), qq: t('app.notification.channels.targetQQ') }
  return map[typ] ?? 'Target'
}
const targetPlaceholder = (typ: NotificationChannelType): string => {
  if (editTarget.value?.target_masked) return t('app.notification.channels.targetMaskedPlaceholder')
  const map: Record<string, string> = { webhook: t('app.notification.channels.targetWebhookPlaceholder'), email: t('app.notification.channels.targetEmailPlaceholder') }
  return map[typ] ?? ''
}
// 飞书密钥占位：编辑态留空=沿用库内（新建态提示必填）。
const fsSecretPlaceholder = computed(() =>
  editTarget.value ? t('app.notification.channels.fsSecretKeepPlaceholder') : t('app.notification.channels.fsSecretPlaceholder'))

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
    // 飞书结构化 target：app_id/receive_id_type/receive_id 必带，app_secret 仅在
    // 用户填写时提交（编辑留空=沿用库内，后端 restoreStoredBotCredentials 回填）。
    const feishuTarget = (): string => {
      const ft: Record<string, string> = {
        app_id: drawerForm.value.fsAppId.trim(),
        receive_id_type: drawerForm.value.fsReceiverType,
        receive_id: drawerForm.value.targetValue.trim(),
      }
      const secret = drawerForm.value.fsAppSecret.trim()
      if (secret) ft.app_secret = secret
      return JSON.stringify(ft)
    }
    const key = ({ webhook: 'url', email: 'email', qq: 'openid' } as Record<string, string>)[drawerForm.value.type] ?? 'target'
    const target = drawerForm.value.type === 'cloud' ? JSON.stringify({ scope: 'tenant' })
      : drawerForm.value.type === 'feishu' ? feishuTarget() : JSON.stringify({ [key]: drawerForm.value.targetValue.trim() })
    if (editing) {
      // 编辑：名称/样式一次提交（样式全量覆盖=所见即所存）；target 由脱敏态
      // 决定——脱敏且未重新输入=省略键，防止脱敏串回写覆盖真实目标。
      // 飞书不走 channelEditPayload（单键合并形态）：三键+可选密钥结构化提交。
      const payload = drawerForm.value.type === 'cloud' || drawerForm.value.type === 'feishu'
        ? { name: drawerForm.value.name.trim(), target, style_config: buildStyleConfig() }
        : {
            ...channelEditPayload({
              name: drawerForm.value.name.trim(),
              targetValue: drawerForm.value.targetValue,
              type: drawerForm.value.type,
              targetMasked: editing.target_masked === true,
              originalTarget: editing.target,
            }),
            style_config: buildStyleConfig(),
          }
      await request.put(`/notification/channels/${editing.id}`, payload)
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
    // editTarget，用 target 判型才能稳定触发），QQ 绑定「绑定测试」确认 /
    // 飞书配对确认后立即验证可达性，无需手动点测试。
    if (editing.type === 'qq' || editing.type === 'feishu') {
      const cur = channels.value.find(c => c.id === editing.id)
      if (cur) await doTestChannel(cur)
    }
  } catch (e) { console.error(e) } finally { saving.value = false }
}

const bindLoading = ref(false)
const bindQrImg = ref('')
// 绑定会话状态机：idle→scanning（扫码）→connecting（连接测试）→awaiting_message
// （待发送“绑定测试”）→confirmed（入站确认+品牌回复，允许保存）。
// 终止态（只能刷新二维码重来）另有：expired（二维码失效，或服务端已没有这次绑定
// 会话 / 等待超时）、register_failed（绑定会话发起失败）。
const bindPhase = ref<'idle' | 'scanning' | 'connecting' | 'awaiting_message' | 'confirmed' | 'expired' | 'register_failed'>('idle')
const bindScannerID = ref('')
const bindBotKey = ref('')
const bindQrExpiresAt = ref<number | null>(null) // 已知 TTL（expires_in）
const bindQrLeft = ref(0)
let bindCountTimer: ReturnType<typeof setInterval> | null = null
const bindCountdownText = computed(() => {
  const s = Math.max(0, bindQrLeft.value)
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`
})
// QQ 产码带 expires_in→倒计时，归零置 expired。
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
// 切换通道类型：旧类型是机器人且已注册绑定会话时，先按旧三元组回收后端会话
// （此刻 drawerForm.value.type 已是新类型，必须显式传旧值），再重置本地绑定态，
// 否则切走会留下幽灵绑定会话。
watch(() => drawerForm.value.type, (_, oldTyp) => {
  if (bindRegistered && oldTyp === 'qq') {
    void cleanupBindSessionFor(oldTyp, bindScannerID.value, bindBotKey.value)
  }
  if (oldTyp === 'feishu' && (fsPairPhase.value !== 'idle' || fsPairLoading.value)) {
    void cancelFeishuPair()
  }
  bindPhase.value = 'idle'
  bindRegistered = false
  bindScannerID.value = ''
  bindBotKey.value = ''
  bindQrImg.value = ''
  bindQrExpiresAt.value = null
  stopBindPolling()
})
const startBind = async (): Promise<boolean> => {
  bindLoading.value = true
  bindPhase.value = 'scanning'
  bindRegistered = false
  // 代次守卫（DS-LV-6）：产码 / 出码在途时弹框被关闭或复位（停表递增代次），这条链
  // 已作废——不得再起新的轮询链与倒计时，也不得把结果写回已复位的表单。
  const gen = pollGen
  try {
    const res = await request.post<{ data?: { qr_content?: string; expires_in?: number } }>('/notification/qq/bind-code', {})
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
    startQrCountdown(Math.min(res.data?.expires_in ?? 300, 300)) // 统一 5min；服务端更早 expired 优先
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
// 扫码轮询（顺序 setTimeout 链：setInterval 会并发堆积且 confirmed 时多回调重复
// 注册；顺序轮询避免）。confirmed/终止态即停。
const pollScan = (): void => {
  stopBindPolling()
  const gen = pollGen
  const tick = async (): Promise<void> => {
    try {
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
    } catch {
      if (gen !== pollGen) return /* keep polling */
    }
    bindTimer = setTimeout(() => { void tick() }, 3000)
  }
  bindTimer = setTimeout(() => { void tick() }, 1000)
  bindTimeout = setTimeout(() => { stopBindPolling(); if (bindPhase.value === 'scanning') bindPhase.value = 'expired' }, 300000)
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
  // 飞书配对等待中离开页面：停轮询并取消服务端会话（DS-LV-6）。不取消的话后台每
  // 2.5 秒查一次直到倒计时结束，残留的轮询还会按 uid 抢走下一轮配对的结果。
  if (fsPairPhase.value === 'awaiting') void cancelFeishuPair()
})

// ===== 飞书配对（与 QQ 扫码绑定不同协议：REST 发起→用户在飞书发「绑定 码」→
// 长连接入站匹配→REST 轮询取接收者）。会话在服务端按用户隔离，10min TTL；
// 发起/轮询各有限流（后端 notify.bindRateLimited）。=====
const fsPairPhase = ref<'idle' | 'awaiting' | 'expired' | 'confirmed'>('idle')
// 刚刚在本次弹框会话内配对成功（区别于「编辑已绑定通道的回显」——回显态不弹
// 绑定成功提示，按钮直接是重新生成配对码）。
const fsPairJustConfirmed = ref(false)
const fsPairLoading = ref(false)
const fsPairCode = ref('')
const fsPairExpiresAt = ref<number | null>(null)
const fsPairLeft = ref(0)
let fsPollTimer: ReturnType<typeof setTimeout> | null = null
let fsCountTimer: ReturnType<typeof setInterval> | null = null
let fsGen = 0
let fsPairGen = 0
let fsPairAbort: AbortController | null = null
const fsCountdownText = computed(() => {
  const s = Math.max(0, fsPairLeft.value)
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`
})
const stopFeishuPairPolling = (): void => {
  fsGen++
  if (fsPollTimer !== null) { clearTimeout(fsPollTimer); fsPollTimer = null }
  if (fsCountTimer !== null) { clearInterval(fsCountTimer); fsCountTimer = null }
}
const startFeishuPair = async (): Promise<void> => {
  if (fsPairLoading.value) return
  stopFeishuPairPolling()
  const gen = ++fsPairGen
  const controller = new AbortController()
  fsPairAbort = controller
  fsPairLoading.value = true
  try {
    // 编辑态带 channel_id：用库内凭据（不回传请求体密钥）；新建态三键发起。
    const body = editTarget.value
      ? { channel_id: editTarget.value.id }
      : { app_id: drawerForm.value.fsAppId.trim(), app_secret: drawerForm.value.fsAppSecret.trim(), receive_id_type: drawerForm.value.fsReceiverType }
    const res = await request.post<{ data?: { code?: string; expires_in?: number } }>('/notification/feishu/pair', body, { signal: controller.signal })
    // 取消（关框/切类型/卸载）后晚到的产码响应一律丢弃：不写相位、不起轮询。
    if (gen !== fsPairGen) return
    const code = res.data?.code ?? ''
    if (!code) return
    fsPairCode.value = code
    fsPairPhase.value = 'awaiting'
    pollFeishuPair()
    fsPairExpiresAt.value = Date.now() + (res.data?.expires_in ?? 300) * 1000
    fsPairLeft.value = res.data?.expires_in ?? 300
    if (fsCountTimer) clearInterval(fsCountTimer)
    fsCountTimer = setInterval(() => {
      fsPairLeft.value = Math.max(0, Math.round(((fsPairExpiresAt.value ?? 0) - Date.now()) / 1000))
      if (fsPairLeft.value <= 0) {
        if (fsCountTimer) { clearInterval(fsCountTimer); fsCountTimer = null }
        if (fsPairPhase.value === 'awaiting') expireFeishuPair()
      }
    }, 1000)
  } catch (e) {
    if (gen !== fsPairGen) return
    console.error(e)
  } finally {
    if (gen === fsPairGen) { fsPairLoading.value = false; fsPairAbort = null }
  }
}
// 配对码失效：停轮询、收起配对码，进入可重新生成的 expired 态。
const expireFeishuPair = (): void => {
  fsPairCode.value = ''
  fsPairPhase.value = 'expired'
  stopFeishuPairPolling()
  if (fsCountTimer !== null) { clearInterval(fsCountTimer); fsCountTimer = null }
}
const pollFeishuPair = (): void => {
  stopFeishuPairPolling()
  const gen = fsGen
  const tick = async (): Promise<void> => {
    try {
      const res = await request.get<{ data?: { bound?: boolean; has_task?: boolean; expired?: boolean; app_id?: string; receive_id_type?: string; receive_id?: string } }>('/notification/feishu/pair', { silent: true })
      // 这条链已被停表或被新一轮取代：丢弃响应，不再续排（DS-LV-6 同口径）。
      if (gen !== fsGen) return
      // 服务端已无会话（过期 / 面板重启 / 另一标签页取消 / 错码次数用尽）：配对码
      // 已失效，不能继续当有效倒计时——停表并提示重新生成。
      if (res.data?.has_task === false) {
        expireFeishuPair()
        return
      }
      if (res.data?.bound && res.data?.receive_id) {
        drawerForm.value.fsReceiverType = res.data.receive_id_type === 'chat_id' ? 'chat_id' : 'open_id'
        drawerForm.value.targetValue = res.data.receive_id
        fsPairPhase.value = 'confirmed'
        fsPairJustConfirmed.value = true
        fsPairCode.value = ''
        stopFeishuPairPolling()
        return
      }
    } catch { if (gen !== fsGen) return /* keep polling */ }
    fsPollTimer = setTimeout(() => { void tick() }, 2500)
  }
  fsPollTimer = setTimeout(() => { void tick() }, 800)
}
const cancelFeishuPair = async (): Promise<void> => {
  stopFeishuPairPolling()
  fsPairGen++
  if (fsPairAbort) { fsPairAbort.abort(); fsPairAbort = null }
  fsPairLoading.value = false
  fsPairPhase.value = 'idle'
  fsPairJustConfirmed.value = false
  fsPairCode.value = ''
  fsPairExpiresAt.value = null
  fsPairLeft.value = 0
  try { await request.delete('/notification/feishu/pair', { silent: true }) } catch { /* 会话可能已过期：忽略 */ }
}

onUnmounted(() => {
  // 产码在途（phase 尚未进 awaiting）离开页面：作废代次、中断请求并取消服务端会话。
  if (fsPairPhase.value !== 'awaiting' && fsPairLoading.value) void cancelFeishuPair()
  // QQ 重绑未完成且未在落库时切页/卸载：中止重绑并按基线回滚旧 target 与启用状态。
  if (rebind.value && !rebindFinalizing) void abortRebind()
})
// 配对码复制（复用 utils/copy 单源；成功提示用通用「已复制」词条）。
const copyFeishuPairCode = async (): Promise<void> => {
  if (await copyText(fsPairCode.value)) {
    toast.success(t('common.app.views.logViewer.copied'))
    return
  }
  toast.error(t('common.app.views.mfa.copyFailedToast'))
}
// 配对指令文案加粗「绑定 {code}」（与 bindParts 同族，关键词含动态码）。
const fsParts = (s: string, code: string): { text: string; bold: boolean }[] => {
  const kw = `${t('app.notification.channels.fsPairKeyword')} ${code}`
  const parts: { text: string; bold: boolean }[] = []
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
// 旧 bot 可用性探测：通道 target 未改动，link/test 字段即旧 bot 现状。
const botChannelAvailable = (ch: NotificationChannel | undefined): boolean => {
  if (!ch) return false
  if (ch.link_connected === true) return true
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
  // 先清绑定会话/待钉凭据，再回滚 target：防回滚 PUT 误钉本轮新绑凭据。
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
    // 落库按重绑前基线还原启用态：重绑前停用的通道不得被静默拉起重新投递。
    await request.put(`/notification/channels/${rb.channelId}`, { target, enabled: rb.enabledBefore })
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
  if (!ch || ch.type !== 'qq') return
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
  else if (phase === 'expired' || phase === 'register_failed') void abortRebind()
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
  if (fsPairPhase.value !== 'idle' || fsPairLoading.value) void cancelFeishuPair()
  drawerForm.value = {
    type: 'webhook', name: '', targetValue: '',
    fsAppId: '', fsAppSecret: '', fsReceiverType: 'open_id',
  }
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
  // 飞书例外：掩码只去 app_secret，掩码行仍是合法 JSON 且含 receive_id——照常
  // 回填（后端 restoreStoredBotCredentials 会在保存时回填密钥）。
  drawerForm.value = {
    type: ch.type, name: ch.name,
    targetValue: ch.target_masked && ch.type !== 'feishu' ? '' : parseTargetValue(ch),
    fsAppId: '', fsAppSecret: '', fsReceiverType: 'open_id',
  }
  if (ch.type === 'feishu') {
    try {
      const parsed = JSON.parse(ch.target) as Record<string, unknown>
      drawerForm.value.fsAppId = typeof parsed.app_id === 'string' ? parsed.app_id : ''
      drawerForm.value.fsReceiverType = parsed.receive_id_type === 'chat_id' ? 'chat_id' : 'open_id'
    } catch { /* 坏 target 走表单默认态 */ }
    drawerForm.value.fsAppSecret = ''
    // 已绑定回显：确认态展示已捕获接收者 + 重新生成配对码按钮（不弹「绑定成功」，
    // fsPairJustConfirmed=false）；无接收者=未绑定，走 idle 生成流程。
    fsPairPhase.value = drawerForm.value.targetValue ? 'confirmed' : 'idle'
    fsPairJustConfirmed.value = false
  }
  // 回填既有样式（style_config JSON → 表单；缺省键=默认形态；未知键进
  // styleExtras 原样带回，保存不得抹掉）。邮件正文格式初值=显式存量
  // （channelStyleFormFrom；缺省键=未设置空选）：初值与写值分离——推导出的
  // 有效格式只用于摘要展示，落进表单会让仅改收件人的保存把缺省键固化成
  // 显式 text，日报模板模式复用同一事件键判 Content-Type，该通道日报邮件
  // 从 HTML 静默降为纯文本。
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
    if (target && (ch.type === 'qq' || ch.type === 'feishu')) {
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
    // 三支互斥链形：record-failed 键（notify.testDeliveryRecordFailed）时测试
    // 消息其实已经发出——不能提示「发送失败」（用户会重发造成重复外发），只
    // 弹警告一条并显示后端文案；拆成两条独立 if 会让该键同时命中警告与下方
    // 兜底 else，多弹一条「发送失败」。
    if (e instanceof ApiRequestError && e.messageKey === 'notify.testDeliveryRecordFailed') toast.warning(e.message)
    // 发送前就能判定的原因（QQ 通道没带机器人凭据 / 飞书凭据或接收者问题）后端回
    // 稳定键、不外发：按键渲染后的文案提示，用户才知道该去绑定/修配置。
    else if (e instanceof ApiRequestError && e.messageKey && (e.messageKey === 'notify.qqBotUnbound' || e.messageKey.startsWith('notify.feishu'))) toast.error(e.message)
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
    await ElMessageBox.confirm(t('app.notification.channels.testConfirm', { name: ch.name }), t('app.notification.channels.confirmTitle'), { type: 'warning' })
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
.ch-icon-webhook { background: var(--primary-bg); color: var(--primary); }
.ch-icon-email { background: var(--success-bg); color: var(--success); }
.ch-icon-qq { background: var(--primary-bg); color: var(--primary); }
.ch-icon-feishu { background: var(--primary-bg); color: var(--primary); }

/* 飞书配对码：大号等宽展示（6 位数字），居中 */
.fs-pair-code {
  font-size: var(--fs-hero);
  font-weight: 700;
  letter-spacing: 6px;
  color: var(--text-primary);
  font-variant-numeric: tabular-nums;
}

/* 配对码行：大号等宽码 + 复制按钮同行居中 */
.fs-pair-row { display: flex; align-items: center; gap: 8px; }

/* 配对等待说明：单行居中（加粗「绑定 码」段），与 QQ bind-tip 同形 */
.bind-await-line { font-size: var(--fs-note); color: var(--text-regular); margin: 0; text-align: center; }

.ch-head-info { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 4px; }
.ch-name { font-size: var(--fs-base); font-weight: 600; color: var(--text-primary); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ch-tags { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; }

/* 信息区：接收者+传输摘要两行紧凑排布，间距统一 */
.ch-info { display: flex; flex-direction: column; gap: 6px; margin-bottom: 12px; }

.ch-target {
  display: flex; align-items: baseline; gap: 8px;
  padding: 8px 12px;
  background: var(--el-fill-color-extra-light);
  border-radius: 0;
}
.ch-target-label { flex: none; font-size: var(--fs-caption); font-weight: 600; color: var(--text-secondary); }
.ch-target-value { font-size: var(--fs-note); color: var(--text-regular); word-break: break-all; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.ch-transport { display: flex; align-items: baseline; gap: 8px; }
.ch-transport-label { flex: none; font-size: var(--fs-caption); font-weight: 600; color: var(--text-secondary); }
.ch-transport-value { font-size: var(--fs-note); color: var(--text-regular); }

/* 底栏：测试态（左）+文字操作（右），分隔线收口，margin-top:auto 齐高 */
.ch-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; border-top: 1px solid var(--el-border-color-extra-light); padding-top: 8px; margin-top: auto; }
.ch-verified { font-size: var(--fs-note); color: var(--text-secondary); margin-right: auto; }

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
.field-col { display: flex; flex-direction: column; align-items: flex-start; gap: 2px; }
/* 自定义请求头：label 与右侧第一行输入框（无行时与添加按钮）垂直对齐 */
.headers-form-item { align-items: flex-start; }
.headers-form-item :deep(.el-form-item__label) { line-height: 24px; }
.header-rows { width: 100%; display: flex; flex-direction: column; gap: 8px; }
/* 间距单源（§27.33）：容器 gap 已提供 8px，字段级说明块不再叠 margin-top。 */
.header-rows > .form-note-block { margin-top: 0; }
.header-row { display: grid; grid-template-columns: 180px 1fr auto; gap: 8px; align-items: center; }
.header-name { width: 100%; }
.header-value { width: 100%; }
.header-del { flex: none; }
</style>
