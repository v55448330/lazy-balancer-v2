<template>
  <div class="page">
    <PageHeader :title="t('app.notification.pageTitle')" :desc="t('app.notification.pageDesc')">
      <template #icon><el-icon><Bell /></el-icon></template>
    </PageHeader>

    <el-tabs v-model="activeTab">
      <!-- Tab 0: 概览（全平台仪表盘：统计+趋势+三维分布；不区分用户） -->
      <el-tab-pane :label="t('app.notification.rules.overviewTab')" name="overview">
        <SectionCard class="overview-card" :title="t('app.notification.rules.statsTitle')">
          <template #icon><el-icon><DataAnalysis /></el-icon></template>
          <template #actions>
            <span v-if="isAdmin" class="scope-hint">{{ t('app.notification.rules.allPlatformHint') }}</span>
          </template>
          <el-alert v-if="overviewError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
            <template #title>
              <div class="polling-error-title">
                <span v-if="overviewLoadError">{{ t('app.notification.rules.overviewLoadFailed') }}</span>
                <span v-else>{{ t('app.notification.rules.rulesLoadFailed') }}</span>
                <el-button size="default" link type="danger" @click="retryOverview">{{ t('common.app.views.audit.retryNow') }}</el-button>
              </div>
            </template>
          </el-alert>
          <el-row :gutter="16">
            <el-col :xs="12" :sm="6">
              <StatCard :icon="ChatDotRound" tone="blue" :value="overviewRulesFailed ? '—' : overviewStats.channels" :label="t('app.notification.rules.statChannels')" />
            </el-col>
            <el-col :xs="12" :sm="6">
              <StatCard :icon="Bell" tone="purple" :value="overviewRulesFailed ? '—' : overviewStats.rules" :label="t('app.notification.rules.statRules')" />
            </el-col>
            <el-col :xs="12" :sm="6">
              <StatCard :icon="CircleCheckFilled" tone="green" :value="overviewStats.deliveries" :label="t('app.notification.rules.statDeliveries')" />
            </el-col>
            <el-col :xs="12" :sm="6">
              <StatCard :icon="Odometer" :tone="overviewStats.successRate >= 0.9 ? 'green' : 'amber'" :value="(overviewStats.successRate * 100).toFixed(1) + '%'" :label="t('app.notification.rules.statSuccessRate')" />
            </el-col>
          </el-row>
        </SectionCard>

        <el-row :gutter="16" class="overview-charts">
          <el-col :xs="24" :md="14">
            <SectionCard class="chart-card" :title="t('app.notification.rules.trendTitle')">
              <template #icon><el-icon><TrendCharts /></el-icon></template>
              <div class="chart-body chart-body--sm">
                <v-chart v-if="trendData.length" :option="trendChartOption" autoresize />
                <EmptyState v-else :description="t('app.notification.rules.trendEmpty')" :image-size="60" />
              </div>
            </SectionCard>
          </el-col>
          <el-col :xs="24" :md="10">
            <SectionCard class="chart-card" :title="t('app.notification.rules.channelDistTitle')">
              <template #icon><el-icon><ChatDotRound /></el-icon></template>
              <div class="chart-body chart-body--sm">
                <v-chart v-if="channelDist.length && !overviewRulesFailed" :option="channelDistOption" autoresize />
                <EmptyState v-else-if="overviewRulesFailed" :description="t('app.notification.rules.rulesLoadFailed')" :image-size="60" />
                <EmptyState v-else :description="t('app.notification.rules.channelDistEmpty')" :image-size="60" />
              </div>
            </SectionCard>
          </el-col>
        </el-row>

        <!-- 投递分布三维（每通道结果口径，7 天） -->
        <el-row :gutter="16" class="overview-charts">
          <el-col :xs="24" :md="8">
            <SectionCard class="chart-card" :title="t('app.notification.rules.distByChannelTitle')">
              <template #icon><el-icon><ChatDotRound /></el-icon></template>
              <div class="chart-body chart-body--sm">
                <v-chart v-if="deliveryStats.by_channel.length" :option="byChannelOption" autoresize />
                <EmptyState v-else :description="t('app.notification.rules.distEmpty')" :image-size="60" />
              </div>
            </SectionCard>
          </el-col>
          <el-col :xs="24" :md="8">
            <SectionCard class="chart-card" :title="t('app.notification.rules.distRateTitle')">
              <template #icon><el-icon><Odometer /></el-icon></template>
              <div class="chart-body chart-body--sm">
                <v-chart v-if="deliveryStats.by_type.length" :option="rateByTypeOption" autoresize />
                <EmptyState v-else :description="t('app.notification.rules.distEmpty')" :image-size="60" />
              </div>
            </SectionCard>
          </el-col>
          <el-col :xs="24" :md="8">
            <SectionCard class="chart-card" :title="t('app.notification.rules.distByEventTitle')">
              <template #icon><el-icon><Bell /></el-icon></template>
              <div class="chart-body chart-body--sm">
                <v-chart v-if="deliveryStats.by_event.length" :option="byEventOption" autoresize />
                <EmptyState v-else :description="t('app.notification.rules.distEmpty')" :image-size="60" />
              </div>
            </SectionCard>
          </el-col>
        </el-row>
      </el-tab-pane>

      <!-- Tab 1: 通道管理 -->
      <el-tab-pane :label="t('app.notification.rules.channelsTab')" name="channels">
        <ChannelCards ref="channelCardsRef" />
      </el-tab-pane>

      <!-- Tab 2: 通知规则（每日摘要独立卡片 + 事件规则表格） -->
      <el-tab-pane :label="t('app.notification.rules.rulesTab')" name="rules">
        <!-- 每日摘要：独立交互卡片（定时摘要与事件规则形态不同，不混表格） -->
        <SectionCard v-if="dailyRule" class="daily-card" :title="t('app.notification.rules.dailyTitle')">
          <template #icon><el-icon><Calendar /></el-icon></template>
          <template #actions>
            <template v-if="dailyDraftDirty">
              <el-button size="small" type="primary" :loading="savingDaily" :disabled="!rulesWriteReady" @click="saveDailyDraft">{{ t('app.notification.rules.save') }}</el-button>
              <el-button size="small" @click="cancelDailyDraft">{{ t('app.notification.rules.cancel') }}</el-button>
            </template>
            <el-button size="small" link type="primary" :disabled="!rulesWriteReady" @click="openDailyTpl">{{ t('app.notification.daily.editTemplate') }}</el-button>
            <el-button size="small" link type="primary" :loading="testingDaily" :disabled="!rulesWriteReady" @click="testDaily">{{ t('app.notification.daily.testSend') }}</el-button>
            <el-switch v-model="dailyRule.enabled" :disabled="!rulesWriteReady" @change="toggleRule(dailyRule)" />
          </template>
          <div v-if="dailyDraft" class="daily-body">
            <div class="daily-field">
              <span class="daily-label">{{ t('app.notification.rules.dailySendTime') }}</span>
              <div>
                <el-time-select v-model="dailyDraft.send_time" start="00:00" end="23:30" step="00:30" size="small" style="width: 120px" />
                <FormNote :text="t('app.notification.rules.dailyTimeHint')" />
              </div>
            </div>
            <div class="daily-field">
              <span class="daily-label">{{ t('app.notification.daily.itemsLabel') }}</span>
              <!-- 大模块勾选（2026-11-21 约定：项目粒度太细）——模块=项目稳定分组，
                   勾=整组入 items，取消=整组移除；存储仍是 items[]（渲染契约不变）。 -->
              <div class="daily-ch-select">
                <el-checkbox-group :model-value="dailyModuleChecked" size="small" class="notif-pick-group daily-items" @update:model-value="toggleDailyModule">
                  <el-checkbox v-for="mod in dailyModules" :key="mod.id" :value="mod.id" border size="small">{{ mod.emoji }} {{ moduleLabel(mod) }}</el-checkbox>
                </el-checkbox-group>
                <FormNote :text="t('app.notification.daily.modulesHint')" />
              </div>
            </div>
            <div class="daily-field">
              <span class="daily-label">{{ t('app.notification.rules.sendTo') }}</span>
              <div class="daily-ch-select">
                <el-checkbox-group v-model="dailyDraft.channel_ids" size="small" class="notif-pick-group">
                  <el-checkbox v-for="ch in channelOptions" :key="ch.id" :value="ch.id" border size="small"  :disabled="!channelSendable(ch)" :title="channelPickTitle(ch)">
                    {{ ch.name }}（{{ channelTypeLabel(ch.type) }}）
                  </el-checkbox>
                </el-checkbox-group>
                <FormNote :text="t('app.notification.rules.channelSelectHint') + (hasDisabledChannels ? '；' + t('app.notification.rules.channelDisabledHint') : '')" />
                <span v-if="!userChannels.length" class="ev-more">{{ t('app.notification.rules.noChannelsHint') }}</span>
                <div class="daily-warn-slot">
                  <FormNote v-if="dailyDraft.channel_ids.length === 0" block tone="warning"><p>{{ t('app.notification.rules.noDeliveryWarn') }}</p></FormNote>
                </div>
              </div>
            </div>
            <div class="daily-meta">
              <span class="daily-meta-item">{{ t('app.notification.rules.colUpdatedBy') }}：<b>{{ dailyRule.updated_by_name || '—' }}</b></span>
              <span class="daily-meta-sep">·</span>
              <span class="daily-meta-item">{{ t('app.notification.rules.colUpdatedAt') }}：<b>{{ formatDate(dailyRule.updated_at) || '—' }}</b></span>
            </div>
          </div>
        </SectionCard>

        <SectionCard :title="t('app.notification.rules.eventRulesTitle')">
          <template #icon><el-icon><Bell /></el-icon></template>
          <template #actions>
            <template v-if="anyRuleDirty">
              <el-button size="small" type="primary" :loading="savingAllRules" :disabled="!rulesWriteReady" @click="saveAllRuleDrafts">{{ t('app.notification.rules.save') }}</el-button>
              <el-button size="small" @click="cancelAllRuleDrafts">{{ t('app.notification.rules.cancel') }}</el-button>
            </template>
            <div v-if="isAdmin" class="user-pick">
              <span class="user-pick-label">{{ t('app.notification.rules.userLabel') }}</span>
              <el-select v-model="rulesUserId" size="small" style="width: 160px" @change="() => fetchRules(true)">
                <el-option v-for="u in adminUsers" :key="u.id" :value="u.id" :label="u.username" />
              </el-select>
            </div>
          </template>
          <el-alert v-if="channelsLoadError" type="warning" :closable="false" show-icon class="polling-error-alert error-banner">
            <template #title>
              <div class="polling-error-title">
                <span>{{ t('app.notification.rules.channelsLoadFailed') }}</span>
                <el-button size="default" link type="warning" @click="() => fetchRules(false)">{{ t('common.app.views.audit.retryNow') }}</el-button>
              </div>
            </template>
          </el-alert>
          <el-alert v-if="rulesLoadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
            <template #title>
              <div class="polling-error-title">
                <span>{{ t('app.notification.rules.rulesLoadFailed') }}</span>
                <el-button size="default" link type="danger" @click="() => fetchRules(false)">{{ t('common.app.views.audit.retryNow') }}</el-button>
              </div>
            </template>
          </el-alert>
          <el-table class="ds-table" :data="visibleEventRules" v-loading="loading" stripe>
            <el-table-column :label="t('app.notification.rules.trigger')" width="90">
              <template #default="{ row }">
                <span class="rule-name-text">{{ eventGroup(row.title) }}</span>
              </template>
            </el-table-column>
            <el-table-column :label="t('app.notification.rules.events')" min-width="360">
              <template #default="{ row }">
                <el-popover placement="bottom-start" trigger="click" :width="pickWidth.events" :popper-options="pickPopperOptions" popper-class="nd-pick-popper">
                  <template #reference>
                    <button type="button" class="pick-trigger pick-trigger--events" :title="ruleEventSummary(asRule(row))" @click="measurePickWidth($event, 'events')">
                      <span class="pick-summary" :class="{ 'is-empty': ruleDraftOf(asRule(row)).events.length === 0 }">{{ ruleEventSummary(asRule(row)) }}</span>
                      <el-icon class="pick-caret"><ArrowDown /></el-icon>
                    </button>
                  </template>
                  <div class="notif-pick-panel">
                    <el-checkbox-group v-model="ruleDraftOf(asRule(row)).events" size="small" class="notif-pick-group notif-pick-sections">
                      <div v-for="sec in eventLevelSections(asRule(row))" :key="sec.level" class="notif-level-section" :class="`is-${sec.level}`">
                        <div class="notif-level-head">{{ t(`app.notification.subs.levels.${sec.level}`) }}</div>
                        <div class="notif-level-items">
                          <el-tooltip v-for="ev in sec.events" :key="ev" :content="eventDescription(asRule(row), ev)" placement="top" :show-after="200">
                            <el-checkbox :value="ev" border size="small">
                              {{ eventTitle(asRule(row), ev) }}
                            </el-checkbox>
                          </el-tooltip>
                        </div>
                      </div>
                    </el-checkbox-group>
                    <div v-if="checkedMultiLevelEvents(asRule(row)).length" class="notif-agg-levels">
                      <div class="notif-level-head">{{ t('app.notification.rules.aggLevelTitle') }}</div>
                      <div v-for="ev in checkedMultiLevelEvents(asRule(row))" :key="ev" class="notif-agg-level-row">
                        <span class="notif-agg-level-name">{{ eventTitle(asRule(row), ev) }}</span>
                        <el-radio-group
                          :model-value="eventMinLevelInDraft(asRule(row), ev)"
                          size="small"
                          @update:model-value="(val) => setEventMinLevelInDraft(asRule(row), ev, val)"
                        >
                          <el-radio-button value="info">{{ t('app.notification.rules.aggLevelInfo', { n: attackThresholds.info_at }) }}</el-radio-button>
                          <el-radio-button value="warn">{{ t('app.notification.rules.aggLevelWarn', { n: attackThresholds.warn_at }) }}</el-radio-button>
                          <el-radio-button value="critical">{{ t('app.notification.rules.aggLevelCritical', { n: attackThresholds.critical_at }) }}</el-radio-button>
                        </el-radio-group>
                      </div>
                      <div class="notif-pick-hint">{{ t('app.notification.rules.aggLevelHint') }}</div>
                    </div>
                    <div class="notif-pick-hint">{{ t('app.notification.rules.eventSelectHint') }}</div>
                  </div>
                </el-popover>
              </template>
            </el-table-column>
            <el-table-column :label="t('app.notification.rules.sendTo')" min-width="320">
              <template #default="{ row }">
                <el-popover placement="bottom-start" trigger="click" :width="pickWidth.channels" :popper-options="pickPopperOptions" popper-class="nd-pick-popper">
                  <template #reference>
                    <button type="button" class="pick-trigger pick-trigger--channels" :title="ruleChannelSummary(asRule(row))" @click="measurePickWidth($event, 'channels')">
                      <span class="pick-summary" :class="{ 'is-empty': ruleDraftOf(asRule(row)).channel_ids.length === 0 }">{{ ruleChannelSummary(asRule(row)) }}</span>
                      <el-icon class="pick-caret"><ArrowDown /></el-icon>
                    </button>
                  </template>
                  <div class="notif-pick-panel">
                    <el-checkbox-group v-model="ruleDraftOf(asRule(row)).channel_ids" size="small" class="notif-pick-group">
                      <el-checkbox v-for="ch in channelOptions" :key="ch.id" :value="ch.id" border size="small"  :disabled="!channelSendable(ch)" :title="channelPickTitle(ch)">
                        {{ ch.name }}（{{ channelTypeLabel(ch.type) }}）
                      </el-checkbox>
                    </el-checkbox-group>
                    <div v-if="!userChannels.length" class="notif-pick-hint">{{ t('app.notification.rules.noChannelsHint') }}</div>
                    <div v-else class="notif-pick-hint">{{ t('app.notification.rules.channelSelectHint') }}</div>
                    <FormNote v-if="hasDisabledChannels" block tone="warning"><p>{{ t('app.notification.rules.channelDisabledHint') }}</p></FormNote>
                    <div v-if="userChannels.length && ruleDraftOf(asRule(row)).channel_ids.length === 0" class="notif-pick-hint">{{ t('app.notification.rules.noDeliveryWarn') }}</div>
                  </div>
                </el-popover>
              </template>
            </el-table-column>
            <el-table-column :label="t('app.notification.rules.colUpdatedBy')" width="110" show-overflow-tooltip>
              <template #default="{ row }">{{ row.updated_by_name || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('app.notification.rules.colUpdatedAt')" class-name="is-time" width="176">
              <template #default="{ row }">{{ formatDate(row.updated_at) || '—' }}</template>
            </el-table-column>
            <el-table-column :label="t('app.notification.rules.enabled')" width="65">
              <template #default="{ row }"><el-switch v-model="row.enabled" :disabled="!rulesWriteReady" @change="toggleRule(asRule(row))" /></template>
            </el-table-column>
            <el-table-column :label="t('app.notification.rules.actions')" width="150" fixed="right">
              <template #default="{ row }">
                <div class="row-actions">
                <el-button size="small" link type="primary" :disabled="!rulesWriteReady" @click="editTemplate(asRule(row))">{{ t('app.notification.daily.editTemplate') }}</el-button>
                <el-button size="small" link type="primary" :loading="testingRuleId === row.id" :disabled="!rulesWriteReady" @click="testRule(asRule(row))">{{ t('app.notification.rules.test') }}</el-button>
                </div>
              </template>
            </el-table-column>
          </el-table>
          <EmptyState v-if="!loading && eventRules.length === 0" :description="t('app.notification.rules.emptyText')" :image-size="80" />
        </SectionCard>
      </el-tab-pane>

      <!-- Tab 3: 投递记录 -->
      <el-tab-pane :label="t('app.notification.rules.deliveriesTab')" name="deliveries">
        <DeliveryLog ref="deliveryLogRef" />
      </el-tab-pane>

      <!-- Tab 4: 通知设置（管理员）：SMTP 凭据 + 安全聚合阈值两张独立卡片 -->
      <el-tab-pane v-if="isAdmin" :label="t('app.notification.rules.smtpTab')" name="smtp">
        <SystemCredentials ref="systemCredentialsRef" />
      </el-tab-pane>
    </el-tabs>

    <!-- 模板弹框（事件规则与日报每通道共享）：rule 模式=每通道规则模板（接收通道已前移到
         事件规则表格的多选浮层草稿）；daily 模式=日报正文模板（style_config：机器人 daily_content_template/webhook daily_payload_template/email daily_body_template）。
         两模式同一版式：通道切换 radio + 格式行 + 编辑器 + 变量芯片 + 提示 + 折叠预览 + 取消/保存，
         仅数据源不同。机器人格式协议固定（仅高亮/预览样式）；rule 模式 webhook/邮件格式由内容决定；
         daily 模式 webhook/email 格式可选。 -->
    <!-- 宽度 960 = §26-1「复合编辑」档（代码编辑器 + 预览区 + 分区标题）；顶边由全局 6vh 决定 -->
    <el-dialog v-model="tplDialogVisible" append-to-body class="rule-edit-dialog dlg-form" width="min(960px, 94vw)">
      <template #header>
        <DialogHeader :icon="Bell" :title="t('app.notification.rules.editTemplateTitle')" :subtitle="tplMode === 'rule' ? (tplEditingRule?.title || '') : (tplActiveChannel?.name || '')" tone="primary" />
      </template>

      <!-- 每通道模板：tab=目标通道（rule 模式=规则已保存的选定通道，未选=全部；daily 模式=全部通道） -->
      <template v-if="tplTabChannels.length">
        <!-- 正文语言：切换即载入该语言默认预设（中文/English），保存即消息正文语言 -->
        <div class="tpl-lang-row">
          <span class="tpl-format-label">{{ t('app.notification.rules.tplLangLabel') }}</span>
          <el-radio-group :model-value="tplLang" size="small" @change="onTplLangChange">
            <el-radio-button value="zh">中文</el-radio-button>
            <el-radio-button value="en">English</el-radio-button>
          </el-radio-group>
          <!-- 26 字超 §26-5 同行阈值 → 块级说明 -->
          <FormNote :text="t('app.notification.rules.tplLangHint')" />
        </div>
        <div class="tpl-channel-row">
          <span class="tpl-format-label">{{ t('app.notification.rules.tplChannelLabel') }}</span>
          <el-radio-group v-model="tplChannelTab" size="small">
            <el-radio-button v-for="ch in tplTabChannels" :key="ch.id" :value="String(ch.id)">{{ ch.name }}</el-radio-button>
          </el-radio-group>
        </div>

          <div class="tpl-field">
            <div class="tpl-section-head">
              <DialogSectionHeader :title="tplEditorLabel" />
              <el-button size="small" link type="primary" @click="resetTplToDefault">{{ t('app.notification.rules.tplDefault') }}</el-button>
            </div>
          <div class="tpl-format-row">
            <span class="tpl-format-label">{{ t('app.notification.rules.tplFormatLabel') }}</span>
            <StatusTag v-if="tplMode === 'rule' || isBotChannel(tplActiveChannel?.type || '')" tone="info">{{ dailyFormatLabel(tplActiveFormat) }}</StatusTag>
            <el-select v-else :model-value="tplFormatSelectValue" size="small" style="width: 160px" @change="onTplFormatChange">
              <el-option v-for="f in dailyFormatOptions" :key="f.value" :value="f.value" :label="f.label" />
            </el-select>
          </div>
          <!-- 日报渲染模式显式开关（2026-11-22 约定）：模块拼装/自定义模板二选一可见可切。
               §27.33：单选组是字段控件 → 用字段行（标签在左、与控件同行，§27.34）+ 字段级
               说明块；分区级块会与该分区其它块抢占唯一名额（R2）。 -->
          <el-form label-position="left" label-width="auto" v-if="tplMode === 'daily'" class="tpl-mode-form">
            <el-form-item :label="t('app.notification.daily.renderMode')">
              <el-radio-group v-model="tplDailyMode" size="small">
                <el-radio-button value="modules">{{ t('app.notification.daily.modeModules') }}</el-radio-button>
                <el-radio-button value="template">{{ t('app.notification.daily.modeTemplate') }}</el-radio-button>
              </el-radio-group>
              <FormNote block scope="field" :text="tplDailyMode === 'modules' ? t('app.notification.daily.modeModulesHint') : t('app.notification.daily.modeTemplateHint')" />
            </el-form-item>
          </el-form>
          <!-- JSON/HTML/Markdown 高亮编辑（CodeEditor 全站单源）；纯文本用 textarea；
               日报模块拼装模式下编辑器只读（模板保留但不生效） -->
          <CodeEditor v-if="tplEditorLang !== 'text'" v-model="tplText" :language="tplEditorLang" height="240px" :aria-label="tplEditorLabel" :readonly="tplMode === 'daily' && tplDailyMode === 'modules'" />
          <el-input v-else v-model="tplText" type="textarea" :rows="6" :placeholder="tplPlaceholder" :readonly="tplMode === 'daily' && tplDailyMode === 'modules'" />
          <div v-if="tplLengthLimit > 0" class="tpl-length-row">
            <FormNote :text="`${tplByteLength} / ${tplLengthLimit}`" :class="{ 'tpl-length-over': tplByteLength > tplLengthLimit }" />
          </div>
          <div class="ph-row">
            <StatusTag v-for="ph in tplActivePh" :key="ph" class="ph-tag" @click="tplText += ph" tone="info">{{ ph }}</StatusTag>
          </div>
          <FormNote block class="tpl-hints">
            <p v-for="hint in tplHints" :key="hint">{{ hint }}</p>
          </FormNote>
          <FormNote v-if="tplLengthLimit > 0 && tplByteLength > tplLengthLimit" block tone="error"><p>{{ tplActiveChannel?.type === 'email' ? t('app.notification.daily.bodyTemplateTooLong') : t('app.notification.daily.templateTooLong') }}</p></FormNote>
        </div>

        <el-divider />
        <!-- 预览区默认折叠（防弹框超屏）：展开后渲染/源码切换与预览正文 -->
        <el-collapse v-model="tplPreviewOpen" class="tpl-preview-collapse">
          <el-collapse-item name="preview">
            <template #title><DialogSectionHeader :title="t('app.notification.rules.preview')" /></template>
            <!-- 上半部分即正文源码，预览区直接渲染：HTML iframe / Markdown 渲染；不再提供源码切换。
                 日报内置模板模式：预览同一端点（/notification/daily/preview）渲染内置成品——
                 与「日报预览」弹框同源（2026-11-22 约定：预览就该在本弹框里，不再外移提示）。 -->
            <template v-if="tplMode === 'daily' && tplDailyMode === 'modules'">
              <FormNote block :text="t('app.notification.daily.modeModulesPreviewHint')" />
              <iframe v-if="tplBuiltinPreviewFmt === 'html'" class="tpl-html-preview" sandbox="" :srcdoc="tplBuiltinPreviewText" :title="t('app.notification.rules.preview')" />
              <div v-else-if="tplBuiltinPreviewFmt === 'markdown'" v-loading="tplBuiltinPreviewLoading" class="tpl-md-preview md-preview" v-html="tplBuiltinPreviewHtml"></div>
              <pre v-else v-loading="tplBuiltinPreviewLoading" class="tpl-preview">{{ tplBuiltinPreviewText || t('app.notification.daily.previewEmpty') }}</pre>
            </template>
            <iframe v-else-if="tplEditorLang === 'markup'" class="tpl-html-preview" sandbox="" :srcdoc="previewText" :title="t('app.notification.rules.preview')" />
            <div v-else-if="tplEditorLang === 'markdown'" class="tpl-md-preview md-preview" v-html="tplPreviewHtml"></div>
            <pre v-else class="tpl-preview">{{ previewText }}</pre>
          </el-collapse-item>
        </el-collapse>
      </template>
      <EmptyState v-else :description="t('app.notification.rules.noChannelsHint')" :image-size="60" />

      <template #footer>
        <el-button size="default" @click="tplDialogVisible = false">{{ t('app.notification.rules.cancel') }}</el-button>
        <el-button size="default" type="primary" :loading="tplSaving" @click="saveTplDialog">{{ t('app.notification.rules.save') }}</el-button>
      </template>
    </el-dialog>

  </div>
</template>

<script setup lang="ts">
import EmptyState from '@/components/common/EmptyState.vue'
import StatCard from '@/components/common/StatCard.vue'
import { ref, computed, onMounted, watch, shallowRef } from 'vue'
import { useI18n } from 'vue-i18n'
import { watchDebounced } from '@vueuse/core'
import { ArrowDown, Calendar, Bell, ChatDotRound, CircleCheckFilled, DataAnalysis, Odometer, TrendCharts } from '@element-plus/icons-vue'
import { ElMessageBox } from 'element-plus'
import type { EChartsOption } from 'echarts'
import VChart from 'vue-echarts'
import '@/utils/echarts' // 统一注册（副作用，全站单点）
import { axisChartBase, barSeries, chartPalette, horizontalAxisChartBase, lineSeries, pieChartBase, valueAxis } from '@/utils/chartBase'
import FormNote from '@/components/common/FormNote.vue'
import { securityActionColors } from '@/utils/chartTheme'
import { mailTheme } from '@/utils/mailTheme'
import { request, mfaAwareSuccess, ApiRequestError } from '@/utils/api'
import { hasOwn } from '@/utils/hasOwn'
import { notificationEventTitle } from '@/utils/notificationEventTitle'
import type { NotificationChannel, NotificationChannelsResponse } from '@/types/notifications.ts'
import { useAuthStore } from '@/stores/auth'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import CodeEditor from '@/components/CodeEditor.vue'
import SectionCard from '@/components/common/SectionCard.vue'
import DeliveryLog from './DeliveryLog.vue'
import { mdToHtml, dailyMultiValueMd } from '@/utils/mdPreview'
import { defaultEventTpl } from '@/utils/eventDefaultTemplates'
import {
  dailyBodyTplKey, effectiveDailyMode, parseStyleConfig, planDailyChannelStyle,
  type DailyRenderMode,
} from '@/utils/channelStyle'
import { countActiveNotificationRules, overviewDeliveryStats } from '@/utils/notificationOverview'
import { createLatestReadSession } from '@/utils/viewAsyncState'
import { renderDailySamples } from '@/utils/dailySamples'
import {
  channelTemplateByteLimit, mergeChannelTemplateDrafts, ruleTemplateIsHtml, toggleDailyModules, utf8ByteLength,
} from '@/utils/notificationDrafts'
import { channelTypeLabel as resolveChannelTypeLabel } from '@/utils/channelType'
import { formatDate } from '@/utils/date'
import ChannelCards from './ChannelCards.vue'
import SystemCredentials from './SystemCredentials.vue'
import PageHeader from '@/components/common/PageHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { toast } from '@/utils/feedback'

const { t, tm, locale } = useI18n()
const authStore = useAuthStore()
const isAdmin = computed(() => authStore.user?.role === 'admin')
const activeTab = ref('overview')
// tab 重入刷新：三个子组件各自 defineExpose 取数入口，父组件按 tab 切换调用
//（此前 expose 零消费 = 死导出，切回投递/通知设置仍显示旧数据）。
const channelCardsRef = ref<{ fetchChannels: (silent?: boolean) => Promise<void> } | null>(null)
const deliveryLogRef = ref<{ fetchDeliveries: () => Promise<void> } | null>(null)
const systemCredentialsRef = ref<{ fetchSettings: () => Promise<void> } | null>(null)

interface RuleChannel { id: number; type: string; name: string; last_test_ok?: boolean; enabled?: boolean }
interface Rule {
  id: string; trigger: string; title: string; events?: string[]
  event_titles?: Record<string, string>; event_levels?: Record<string, string>; event_min_levels?: Record<string, string>; min_level?: string; send_time?: string
  channels: RuleChannel[]; channel_ids?: number[]; channel_templates?: Record<string, string>
  body_template: string; enabled: boolean
  updated_at?: string; updated_by?: number; updated_by_name?: string
  items?: string[]; formats?: Record<string, string>
  subscribed?: boolean
}
// 事件目录行（rules 端点返回；内联事件选项数据源，按 group 分组）
interface CatalogEvent { id: string; title: string; level: string; group: string; description?: string }

// 事件可读标题多语言（规则浮层）：词条映射优先，回退该组后端 catalog title，再回退
// 事件键（映射与回退链见 notificationEventTitle）。禁止裸键展示。
const eventTitle = (row: Rule, ev: string): string => {
  const titles = row.event_titles
  return notificationEventTitle(tm, ev, (titles && hasOwn(titles, ev) ? titles[ev] : '') || ev)
}

const MULTI_LEVEL_AGGREGATE_EVENTS = ['sec.blocked_aggregate', 'sec.challenge_summary'] as const
const isMultiLevelEvent = (ev: string): boolean => (MULTI_LEVEL_AGGREGATE_EVENTS as readonly string[]).includes(ev)
const attackThresholds = ref<{ info_at: number; warn_at: number; critical_at: number }>({ info_at: 10, warn_at: 50, critical_at: 200 })

const eventDescription = (rule: Rule, ev: string): string => {
  if (ev === 'sec.blocked_aggregate') {
    return t('app.notification.rules.aggBlockedDesc', {
      info: attackThresholds.value.info_at,
      warn: attackThresholds.value.warn_at,
      critical: attackThresholds.value.critical_at,
    })
  }
  if (ev === 'sec.challenge_summary') {
    return t('app.notification.rules.aggChallengeDesc', {
      info: attackThresholds.value.info_at,
      warn: attackThresholds.value.warn_at,
      critical: attackThresholds.value.critical_at,
    })
  }
  const m = (tm('app.notification.eventDescriptions') || {}) as Record<string, string>
  if (hasOwn(m, ev) && m[ev]) return m[ev]
  const found = eventCatalog.value.find(e => e.id === ev)
  return found?.description || eventTitle(rule, ev)
}
const eventGroup = (group: string): string => {
  const m = (tm('app.notification.eventGroups') || {}) as Record<string, string>
  return hasOwn(m, group) ? m[group] : group
}
// 事件级别（目录 level 单源，回退规则携带的 event_levels，再回退 info）：
// 浮层多选按级别分区（严重/警告/信息），中性样式不着色。
const EVENT_LEVELS = ['info', 'warn', 'critical'] as const
type EventLevel = typeof EVENT_LEVELS[number]
const eventLevel = (row: Rule, ev: string): EventLevel => {
  const lv = eventCatalog.value.find(e => e.id === ev)?.level ?? row.event_levels?.[ev] ?? 'info'
  return lv === 'critical' || lv === 'warn' ? lv : 'info'
}

const overviewStats = ref({ channels: 0, rules: 0, deliveries: 0, successRate: 0 })
const rulesUserId = ref<number>(0) // 管理员视角用户（0=未初始化，adminUsers 到达后默认本人）；非管理员恒本人
const adminUsers = ref<{ id: number; username: string }[]>([])
const channelDist = ref<{ type: string; count: number }[]>([])
const userChannels = ref<RuleChannel[]>([])
// 全量通道（含停用）：rules 端点只回启用通道（投递语义），停用态经
// /notification/channels 补齐——发送至选项需展示停用通道并禁选，已选项自动移出草稿。
const allChannels = ref<RuleChannel[]>([])
const channelOptions = computed<RuleChannel[]>(() => {
  if (!allChannels.value.length) return userChannels.value
  const live = new Map(userChannels.value.map(c => [c.id, c]))
  return allChannels.value.map(c => {
    const l = live.get(c.id)
    return { ...c, last_test_ok: l?.last_test_ok ?? c.last_test_ok }
  })
})
const hasDisabledChannels = computed(() => channelOptions.value.some(c => c.enabled === false))
const channelPickTitle = (ch: RuleChannel): string | undefined =>
  ch.enabled === false ? t('app.notification.rules.channelDisabledHint')
    : ch.last_test_ok !== true ? t('app.notification.rules.channelUntestedHint') : undefined
// 可选通道集=启用通道（channel_ids 缺省=全部启用通道）；停用通道从草稿移除，
// 避免保存时把停用通道写回。基线同口径裁剪，禁用联动不产生伪脏草稿。
const enabledChannelIds = (): number[] => channelOptions.value.filter(c => c.enabled !== false).map(c => c.id)
// 可发送就绪（2026-11-22 约定）：已停用通道不再允许选择/发送——选择显示
// 自动取消。未测试通道不在此列：后端把「未测」视为可投递（规则草稿保留
// channel_ids），前端只以提示（channelUntestedHint）引导先测试，不得剪枝/禁选
// ——否则一次无关保存就会把未测通道写成显式空集，永久停止投递。
const channelSendable = (ch: RuleChannel): boolean => ch.enabled !== false
const pruneChannelIds = (ids: number[]): number[] => ids.filter(id => { const c = channelOptions.value.find(x => x.id === id); return !!c && channelSendable(c) })
const baselineChannelIds = (ids?: number[]): number[] => pruneChannelIds(ids ?? enabledChannelIds())
const eventCatalog = ref<CatalogEvent[]>([])
// 行事件选项=该行所属 catalog 分组的事件（group: 端点按组写订阅）；
// catalog 未到达时回退规则自带 events。
const rowEventOptions = (rule: Rule): string[] => {
  const ids = eventCatalog.value.filter(e => e.group === rule.title).map(e => e.id)
  if (ids.length) return ids
  // catalog 未到达时的回退：后端伪行的 event_titles/event_levels 键集恒为
  // 「组内全部事件」，而 events 现为「已订阅子集」（仅 enabled=1 的显式行）——
  // 拿 events 当选项源会让浮层只剩已订阅项、无法新增订阅。events 只作订阅态回显。
  const titles = Object.keys(rule.event_titles ?? {})
  return titles.length ? titles : (rule.events ?? [])
}
// 浮层事件分区：按级别分三段（严重→警告→信息），仅列非空段；级别取 catalog level。
const EVENT_SECTION_ORDER: readonly EventLevel[] = ['critical', 'warn', 'info']
const eventLevelSections = (rule: Rule): { level: EventLevel; events: string[] }[] =>
  EVENT_SECTION_ORDER
    .map(level => ({ level, events: rowEventOptions(rule).filter(ev => eventLevel(rule, ev) === level) }))
    .filter(sec => sec.events.length > 0)

// 表格多选浮层（事件/发送至）：宽度=触发器实测 offsetWidth（点击时测量），
// 与触发器/下拉框同宽。定位底部优先，底部空间不足翻到触发器上方——回退候选
// 仅垂直（通用视口安全工具含左右回退，会把面板横向挤出表格列）。
const pickWidth = ref<{ events: number; channels: number }>({ events: 340, channels: 300 })
const measurePickWidth = (e: MouseEvent, kind: 'events' | 'channels'): void => {
  const w = (e.currentTarget as HTMLElement | null)?.offsetWidth ?? 0
  if (w > 0) pickWidth.value = { ...pickWidth.value, [kind]: w }
}
const pickPopperOptions = {
  modifiers: [
    { name: 'flip', options: { fallbackPlacements: ['top-start', 'top'] } },
    // 仅纵向兜底；altAxis=false 禁止横向位移（面板不得向右挤）
    { name: 'preventOverflow', options: { padding: 8, altAxis: false } },
  ],
}

// 7 天投递趋势（ECharts：成功/失败堆叠柱 + 成功率折线，SecurityOverview/Dashboard 同构）
const trendData = ref<{ date: string; total: number; sent: number; rate: number }[]>([])
// 概览图表直角规范：柱/饼 borderRadius 0 + 图例 icon rect（chartBase 基线上的局部
// 覆盖，对齐全站图表页直角形态；饼保留白描边仅作分块间隔）。
const squareChartCorners = (opt: EChartsOption): EChartsOption => {
  if (opt.legend && !Array.isArray(opt.legend)) opt.legend.icon = 'rect'
  if (Array.isArray(opt.series)) {
    for (const s of opt.series) {
      if (s.type === 'bar') s.itemStyle = { ...s.itemStyle, borderRadius: 0 }
      else if (s.type === 'pie') s.itemStyle = { ...s.itemStyle, borderRadius: 0 }
    }
  }
  return opt
}

// 概览图表色序：全站 c1–c6（designTokens.chart）；拦截=危险、检出=警示走语义色
// 别名（securityActionColors 已指向 c4/c5）。
const softChartColors = {
  blue: chartPalette[0],
  green: chartPalette[1],
  teal: chartPalette[5],
  orange: securityActionColors.detected,
  red: securityActionColors.blocked,
} as const
const softPiePalette = chartPalette

const trendChartOption = computed<EChartsOption>(() => {
  const rows = trendData.value
  const labels = rows.map(d => d.date.slice(5))
  const sentName = t('app.notification.rules.trendSent')
  const failedName = t('app.notification.rules.trendFailed')
  const rateName = t('app.notification.rules.trendRate')
  const opt = axisChartBase(
    [sentName, failedName, rateName],
    labels,
    [
      barSeries(sentName, softChartColors.green, rows.map(d => d.sent), { stack: 'total', barMaxWidth: 28 }),
      barSeries(failedName, softChartColors.red, rows.map(d => d.total - d.sent), { stack: 'total', barMaxWidth: 28 }),
      lineSeries(rateName, softChartColors.blue, rows.map(d => Math.round(d.rate * 100)), { yAxisIndex: 1, areaStyle: undefined, showSymbol: true }),
    ],
    { legendTop: true, yExtra: { minInterval: 1 } },
  )
  // 成功率右轴（0-100%）：单轴基线上追加第二数值轴
  const base = (Array.isArray(opt.yAxis) ? opt.yAxis : [opt.yAxis]).filter((a) => a != null) as Record<string, unknown>[]
  return squareChartCorners({ ...opt, yAxis: [...base, valueAxis({ min: 0, max: 100, splitLine: { show: false }, axisLabel: { formatter: '{value}%' } })] as EChartsOption['yAxis'] })
})

const channelTypeLabel = (typ: string): string => resolveChannelTypeLabel(t, typ)
const channelDistOption = computed<EChartsOption>(() => squareChartCorners(pieChartBase(
  channelDist.value.map((d, i) => ({ name: channelTypeLabel(d.type), value: d.count, itemStyle: { color: softPiePalette[i % softPiePalette.length] } })),
)))

// 投递分布三维（delivery-stats：每通道结果口径，7 天）
interface DeliveryStats {
  by_channel: { channel_id: number; name: string; type: string; total: number; sent: number; rate: number }[]
  by_type: { type: string; total: number; sent: number; rate: number }[]
  by_event: { event_type: string; title: string; total: number }[]
}
const deliveryStats = ref<DeliveryStats>({ by_channel: [], by_type: [], by_event: [] })
const byChannelOption = computed<EChartsOption>(() => squareChartCorners(pieChartBase(
  deliveryStats.value.by_channel.map((d, i) => ({ name: d.name, value: d.total, itemStyle: { color: softPiePalette[i % softPiePalette.length] } })),
)))
const rateByTypeOption = computed<EChartsOption>(() => {
  const rows = deliveryStats.value.by_type
  const name = t('app.notification.rules.trendRate')
  return squareChartCorners(axisChartBase([name], rows.map(d => channelTypeLabel(d.type)), [
    barSeries(name, softChartColors.blue, rows.map(d => Math.round(d.rate * 100)), { barMaxWidth: 36 }),
  ], { yExtra: { min: 0, max: 100, axisLabel: { formatter: '{value}%' } } }))
})
// 类目=事件可读标题：词条映射优先，回退后端标题（中文母本），再回退事件键——
// 目录外事件（日报、通道测试）的后端标题是裸键，不得直出。
const byEventOption = computed<EChartsOption>(() => {
  const rows = deliveryStats.value.by_event
  const name = t('app.notification.rules.statDeliveries')
  return squareChartCorners(horizontalAxisChartBase([name], rows.map(d => notificationEventTitle(tm, d.event_type, d.title)), [
    barSeries(name, softChartColors.teal, rows.map(d => d.total), { barMaxWidth: 18 }),
  ], { xExtra: { minInterval: 1 } }))
})
const fetchDeliveryStats = async (): Promise<boolean> => {
  try {
    const res = await request.get<{ data?: DeliveryStats }>('/notification/delivery-stats', { silent: true })
    if (res.data) deliveryStats.value = { by_channel: res.data.by_channel ?? [], by_type: res.data.by_type ?? [], by_event: res.data.by_event ?? [] }
    return true
  } catch { return false }
}

const fetchTrend = async (): Promise<boolean> => {
  try {
    // 概览「投递量/成功率」卡统一「近 7 天」口径：管理员=全平台、普通用户=本人
    // （端点按角色收窄）。此前管理员读全平台全时统计、普通用户读近 7 天本人。
    const res = await request.get<{ data?: { trend: { date: string; total: number; sent: number; rate: number }[] } }>('/notification/delivery-trend', { silent: true })
    trendData.value = res.data?.trend ?? []
    const stats = overviewDeliveryStats(trendData.value)
    overviewStats.value = { ...overviewStats.value, deliveries: stats.deliveries, successRate: stats.successRate }
    return true
  } catch { return false }
}

const fetchAdminOverview = async (): Promise<boolean> => {
  if (!isAdmin.value) return true
  try {
    // 仅取通道/规则数与分布、用户列表；投递量/成功率统一由近 7 天趋势派生。
    const res = await request.get<{ data?: { stats: { channels: number; rules: number }; channel_by_type?: { type: string; count: number }[]; users: { id: number; username: string }[] } }>('/notification/admin/overview', { silent: true })
    if (res.data?.stats) {
      overviewStats.value = { ...overviewStats.value, channels: res.data.stats.channels, rules: res.data.stats.rules }
    }
    channelDist.value = res.data?.channel_by_type ?? []
    adminUsers.value = res.data?.users ?? []
    // 规则视角默认本人（首次到达时初始化；不覆盖用户已选）
    if (rulesUserId.value === 0 && authStore.user?.id) rulesUserId.value = authStore.user.id
    return true
  } catch { return false }
}

// 概览取数失败态：错误条 + 重试——不得静默落成 0 /「暂无数据」。序号守卫：
// 慢返回的旧失败不得覆盖已成功的重试。
const overviewLoadError = ref(false)
let overviewLoadSeq = 0
const loadOverview = async (): Promise<void> => {
  const seq = ++overviewLoadSeq
  overviewLoadError.value = false
  const results = await Promise.all([fetchDeliveryStats(), fetchTrend(), fetchAdminOverview()])
  if (seq === overviewLoadSeq) overviewLoadError.value = results.some(ok => !ok)
}

// 普通用户的「通道数 / 活跃规则 / 通道分布」取自规则端点：该端点单独失败而
// 三个统计源成功时同样不得静默落成 0（上一条契约的普通用户面）——错误条与
// 重试并入概览，卡片显示「—」，重试一并重取规则。
const overviewRulesFailed = computed(() => !isAdmin.value && rulesLoadError.value)
const overviewError = computed(() => overviewLoadError.value || overviewRulesFailed.value)
const retryOverview = (): void => {
  void loadOverview()
  if (overviewRulesFailed.value) void fetchRules(false)
}
const asRule = (row: unknown): Rule => row as Rule
const loading = ref(false)
const rules = ref<Rule[]>([])
// 已落地规则数据的属主：只有它等于当前视角属主时才渲染事件行与日报卡，切用户加载失败不残留上一位属主数据。
const loadedRulesOwnerUserId = ref<number | null>(null)
const rulesOwnerUserId = computed<number>(() =>
  isAdmin.value && rulesUserId.value > 0 ? rulesUserId.value : (authStore.user?.id ?? 0))
const rulesOwnerMatches = computed<boolean>(() =>
  loadedRulesOwnerUserId.value !== null && loadedRulesOwnerUserId.value === rulesOwnerUserId.value)
const eventRules = computed(() => rules.value.filter(r => r.trigger === 'event'))
const visibleEventRules = computed(() => (rulesOwnerMatches.value ? eventRules.value : []))
const dailyRule = computed(() => (rulesOwnerMatches.value ? (rules.value.find(r => r.trigger === 'daily') ?? null) : null))
const testingRuleId = ref<string | null>(null)
// 大模块（2026-11-21 约定）：模块勾选=整组项目入/出 items
const dailyModules = ref<Array<{ id: string; label: string; emoji: string; items: string[] }>>([])
const dailyModuleChecked = computed<string[]>(() =>
  (dailyModules.value ?? [])
    .filter(mod => mod.items.every(it => dailyDraft.value?.items.includes(it)))
    .map(mod => mod.id))
const toggleDailyModule = (checked: Array<string | number> | string | number | undefined): void => {
  const on = Array.isArray(checked) ? checked.map(String) : checked !== undefined ? [String(checked)] : []
  if (!dailyDraft.value) return
  dailyDraft.value.items = toggleDailyModules(dailyDraft.value.items, dailyModules.value, on)
}
const testingDaily = ref(false)
const dailyFormatLabel = (v: string): string => {
  const m = (tm('app.notification.dailyFormats') || {}) as Record<string, string>
  return hasOwn(m, v) ? m[v] : v
}
// 大模块显示名：已知 mod.id 走 daily.modules 词条（en 界面不再直出后端中文
// label）；未知/新增模块回落后端 label（向前兼容）。
const moduleLabel = (mod: { id: string; label: string }): string => {
  const labels = (tm('app.notification.daily.modules') || {}) as Record<string, string>
  return hasOwn(labels, mod.id) ? labels[mod.id] : mod.label
}
const dailyFormatOptions = computed(() => ['auto', 'markdown', 'text', 'html', 'json'].map(v => ({ value: v, label: dailyFormatLabel(v) })))

// ===== 模板弹框（事件规则 + 日报每通道共享） =====
// rule 模式=每通道规则模板（接收通道已前移到事件规则表格内联编辑）；daily 模式=通道正文模板（style_config）。
const tplDialogVisible = ref(false)
const tplMode = ref<'rule' | 'daily'>('rule')
const tplEditingRule = ref<Rule | null>(null)
const tplChannelTab = ref('') // 通道 ID 字符串
const tplTexts = ref<Record<string, string>>({}) // 通道 ID → 草稿模板
const tplPreviewOpen = ref<string[]>([]) // 预览区默认折叠（防弹框超屏），开弹框时复位
const savingTpl = ref(false)
const tplPh = ['{{title}}', '{{body}}', '{{level}}', '{{time}}', '{{event}}', '{{event_title}}', '{{node}}', '{{brand}}']

// 模板 tab 通道集：rule 模式=规则已保存的选定通道∩userChannels（未选/缺省=全部，
// 仍可编辑模板）；daily 模式=全部通道（含停用——模板可先配好，启用即生效）。
// 通道选择不再在弹框内编辑。
const tplTabChannels = computed<RuleChannel[]>(() => {
  if (tplMode.value === 'daily') return channelOptions.value
  const ids = tplEditingRule.value?.channel_ids
  if (ids === undefined || ids === null || ids.length === 0) return userChannels.value
  return userChannels.value.filter(ch => ids.includes(ch.id))
})
const tplActiveChannel = computed(() => tplTabChannels.value.find(ch => String(ch.id) === tplChannelTab.value) ?? tplTabChannels.value[0])
const tplText = computed({
  get: () => tplTexts.value[tplChannelTab.value] ?? '',
  set: (v: string) => { tplTexts.value = { ...tplTexts.value, [tplChannelTab.value]: v } },
})
// 正文格式：机器人协议固定（QQ=markdown，仅决定高亮/预览样式）；
// daily 模式 webhook/email 随日报生效格式（日报覆盖 > 类型自动映射，持久化）；
// rule 模式 webhook/邮件由模板内容决定——后端没有规则级格式字段，按通道形态
// 投递：webhook 恒为 JSON 载荷；邮件含 HTML 标签按 text/html、否则按纯文本
// （ruleTemplateIsHtml，与后端派发同判据）。格式行此时只展示不可选，预览即
// 实发形态。
const tplActiveFormat = computed<string>(() => {
  const ch = tplActiveChannel.value
  if (!ch) return 'text'
  if (isBotChannel(ch.type)) return fixedDailyFormat(ch.type)
  // rule 模式：格式由内容决定（见上）。
  if (tplMode.value === 'rule') {
    if (ch.type === 'webhook') return 'json'
    if (ch.type === 'email') return ruleTemplateIsHtml(tplText.value) ? 'html' : 'text'
    return 'text'
  }
  // daily 模式读持久化格式：auto=回退类型映射。
  const f = dailyRule.value ? dailyFormatOf(dailyRule.value, ch.type) : 'auto'
  return f === 'auto' ? autoDailyFormat(ch.type) : f
})
// 版式统一：rule/daily 共用同一格式行——rule 与机器人=固定 tag（由通道形态/
// 协议决定），daily 的 webhook/email=持久化格式下拉（auto=回退类型映射）。
const tplFormatSelectValue = computed<string>(() => {
  const ch = tplActiveChannel.value
  if (!ch) return 'text'
  return dailyFormatOf(dailyRule.value, ch.type)
})
const onTplFormatChange = (v: string): void => {
  if (tplMode.value === 'daily') void saveDailyFormat(dailyRule.value, tplActiveChannel.value?.type || '', v)
}
// 提示行统一结构：占位符说明恒在；类型提示 + 模式提示次序一致。
// daily 模式按渲染模式切换措辞：内置模板下模板不生效——旧文案「保存后该通道
// 改用自定义模板渲染」与新开关自相矛盾（用户以为保存即生效）。
const tplHints = computed<string[]>(() => {
  const typ = tplActiveChannel.value?.type || ''
  const hints = [t('app.notification.rules.tplPhHint')]
  if (typ === 'email') hints.push(t('app.notification.rules.tplSubjectHint'))
  if (typ === 'qq') hints.push(t('app.notification.rules.tplQqMdHint'))
  if (typ === 'feishu') hints.push(t('app.notification.rules.tplFeishuMdHint'))
  if (typ === 'cloud') hints.push(t('app.notification.rules.tplCloudHint'))
  if (tplMode.value === 'rule') hints.push(t('app.notification.rules.templateHint'))
  else if (tplDailyMode.value === 'modules') hints.push(t('app.notification.daily.templateInactiveHint'))
  else if (isBotChannel(typ)) hints.push(t('app.notification.daily.contentTemplateHint'))
  else if (typ === 'webhook') hints.push(t('app.notification.daily.webhookTplHint'))
  else if (typ === 'cloud') hints.push(t('app.notification.rules.templateHint'))
  else hints.push(t('app.notification.daily.emailTplHint'))
  return hints
})
const tplEditorLang = computed(() => {
  const fmt = tplActiveFormat.value
  if (fmt === 'json') return 'json'
  if (fmt === 'html') return 'markup'
  if (fmt === 'markdown') return 'markdown'
  return 'text'
})
const tplEditorLabel = computed(() => {
  if (tplMode.value === 'daily') return t('app.notification.daily.contentTemplate')
  const typ = tplActiveChannel.value?.type
  if (typ === 'webhook') return t('app.notification.rules.tplJson')
  if (typ === 'email') return t('app.notification.rules.tplBody')
  return t('app.notification.rules.tplText')
})
// 占位符集：rule 模式=事件变量；daily 模式机器人/邮件/webhook 全部=日报+事件变量
// （后端日报派发对 daily_content_template/daily_body_template/daily_payload_template
// 都替换日报变量；webhook 的值按 JSON 编码嵌入，见 renderStyleTemplateJSON）。
const tplActivePh = computed<string[]>(() => {
  if (tplMode.value === 'daily') return [...dailyPh, ...tplPh]
  return tplPh
})
const tplPlaceholder = computed(() => {
  const typ = tplActiveChannel.value?.type || 'qq'
  return tplMode.value === 'daily' ? defaultChannelTplFor(typ, tplLang.value) : defaultTplFor(typ, tplLang.value)
})

// ===== 模板语言预设（正文语言在弹框内切换；不做 per-user locale） =====
// 语言切换只重载该语言默认预设（zh/en 两套同构版式）；保存入库的是正文本身，
// 即消息语言。默认取当前界面语言。
type TplLang = 'zh' | 'en'
const tplLang = ref<TplLang>(String(locale.value).toLowerCase().startsWith('en') ? 'en' : 'zh')
const TPL_LABELS: Record<TplLang, Record<string, string>> = {
  zh: {
    emailDailyTitle: '{{title}}（{{date}}）',
    signature: '此邮件由 {{brand}} 通知中心自动发送 · {{time}}',
    fieldHeader: '项目', valueHeader: '内容',
    level: '级别', event: '事件', node: '节点', time: '时间', date: '日期',
    dailyHeader: '📊 {{brand}} 日报', dailyHeaderFull: '📊 {{brand}} 每日报告', dataPeriod: '数据周期', generatedAt: '生成于',
    secOverview: '🌐 全局概览', secSecurity: '🛡 安全风险', secCert: '🔒 证书状态',
    secCluster: '🖥 服务状态', secIntegrations: '🔌 接入与任务', secAuth: '👤 用户认证',
    txtCluster: '🖥 服务状态', secRun: '⚙️ 运行状态', metricHeader: '指标',
    requests: '请求数', allowed: '放行次数', logged: '观察次数', distinctIps: '独立 IP 数',
    bandwidth: '总带宽', peakQps: '峰值请求/窗', blocked: '拦截次数', attackTop: '攻击 TOP 规则',
    topIps: 'TOP 攻击源 IP', topPaths: 'TOP 攻击路径', cc: 'CC 触发次数', autoban: '自动封禁次数',
    certStatus: '证书状态', certExpiring: '临期证书明细', clusterStatus: '集群状态', nodesSummary: '各节点摘要',
    uptime: '运行时长', threatDb: '威胁库版本', appVersion: '应用版本',
    apiCalls: 'API 调用(今日)', mcpCalls: 'MCP 调用', taskStatus: '定时任务', backup: '自动备份',
    loginStatus: '登录认证',
    txtBandwidth: '带宽', txtPeakQps: '峰值 QPS', txtThreatDb: '规则库', txtAppVersion: '版本', txtBackup: '备份', txtLogin: '登录',
    colon: '：',
  },
  en: {
    emailDailyTitle: '{{title}} ({{date}})',
    signature: 'Sent automatically by {{brand}} Notification Center · {{time}}',
    fieldHeader: 'Field', valueHeader: 'Value',
    level: 'Level', event: 'Event', node: 'Node', time: 'Time', date: 'Date',
    dailyHeader: '📊 {{brand}} Daily Report', dailyHeaderFull: '📊 {{brand}} Daily Report', dataPeriod: 'Data period', generatedAt: 'Generated at',
    secOverview: '🌐 Overview', secSecurity: '🛡 Security', secCert: '🔒 Certificates',
    secCluster: '🖥 Service Status', secIntegrations: '🔌 Integrations & Tasks', secAuth: '👤 User Authentication',
    txtCluster: '🖥 Service Status', secRun: '⚙️ Runtime Status', metricHeader: 'Metric',
    requests: 'Requests', allowed: 'Allowed', logged: 'Logged', distinctIps: 'Distinct IPs',
    bandwidth: 'Bandwidth', peakQps: 'Peak QPS', blocked: 'Blocked', attackTop: 'Top attack rule',
    topIps: 'Top source IPs', topPaths: 'Top attack paths', cc: 'CC triggers', autoban: 'Auto bans',
    certStatus: 'Certificate status', certExpiring: 'Expiring certificates', clusterStatus: 'Cluster status', nodesSummary: 'Per-node summary',
    uptime: 'Uptime', threatDb: 'Threat DB', appVersion: 'App version',
    apiCalls: 'API calls (today)', mcpCalls: 'MCP calls', taskStatus: 'Scheduled tasks', backup: 'Backup',
    loginStatus: 'Login',
    txtBandwidth: 'Bandwidth', txtPeakQps: 'Peak QPS', txtThreatDb: 'Rule DB', txtAppVersion: 'Version', txtBackup: 'Backup', txtLogin: 'Login',
    colon: ': ',
  },
}
const tplLabelsFor = (lang: TplLang): Record<string, string> => TPL_LABELS[lang]

// 预置模板（各通道最佳实践形态，事件与日报同族版式）：
// - QQ：markdown 富文本（官方 msg_type=2；## 标题+emoji 分节+指标表+引用正文+品牌时间署名）
// - webhook：完整六键 JSON（与默认载荷同构）
// - email：信函版式 HTML（emailCardTpl 单源：内嵌 logo 品牌行+品牌色横线+标题+正文+
//   「标签|数值」信息行+自动发送说明），与后端 emailLetterFrame 同形态、全程直角。
// 邮件 html 一律 multipart/related 内嵌 logo（Content-ID lb-logo），模板里的 cid: 引用可用。
const emailCardTpl = (titleTpl: string, bodyHtml: string, metaRows: [string, string][], footer: string): string => {
  const meta = metaRows.map(([k, v]) => `      <tr><td style="padding:7px 28px 7px 0;border-right:1px solid ${mailTheme.line};font-size:14px;font-weight:600;white-space:nowrap;">${k}</td><td style="padding:7px 0 7px 28px;font-size:14px;">${v}</td></tr>`).join('\n')
  return [
    `<div style="background:${mailTheme.canvas};padding:32px 12px;font-family:'Helvetica Neue',Arial,'PingFang SC','Microsoft YaHei',sans-serif;">`,
    `  <div style="max-width:640px;margin:0 auto;background:${mailTheme.card};border:1px solid ${mailTheme.line};color:${mailTheme.title};">`,
    '    <div style="padding:28px 0 0;"><div style="padding:0 40px;"><table role="presentation" style="border-collapse:collapse;"><tr>',
    '      <td style="width:38px;vertical-align:middle;padding:0;"><img src="cid:lb-logo" width="28" height="28" alt="" style="display:block;width:28px;height:28px;border:0;"></td>',
    `      <td style="vertical-align:middle;padding:0;font-size:20px;font-weight:600;line-height:28px;">{{brand}}</td>`,
    '    </tr></table></div></div>',
    `    <div style="padding:14px 0 0;"><div style="padding:0 40px;"><div style="height:2px;line-height:2px;background:${mailTheme.accent};font-size:0;">&nbsp;</div></div></div>`,
    '    <div style="padding:28px 0 20px;"><div style="padding:0 40px;">',
    `      <div style="font-size:20px;font-weight:700;line-height:1.35;">${titleTpl}</div>`,
    bodyHtml,
    '      <table role="presentation" style="border-collapse:collapse;margin-top:20px;">',
    meta,
    '      </table>',
    `      <div style="margin-top:24px;border-top:1px solid ${mailTheme.line};font-size:0;line-height:0;">&nbsp;</div>`,
    `      <p style="margin:20px 0 0;font-size:12px;line-height:1.8;color:${mailTheme.footnote};">${footer}</p>`,
    '    </div></div>',
    '  </div>',
    '</div>',
  ].join('\n')
}
const defaultTplFor = (typ: string, lang: TplLang): string => {
  const L = tplLabelsFor(lang)
  if (typ === 'webhook') return JSON.stringify({ level: '{{level}}', time: '{{time}}', node: '{{node}}', title: '{{title}}', body: '{{body}}', event: '{{event}}' }, null, 2)
  if (typ === 'email') return emailCardTpl('{{title}}',
    `      <div style="margin-top:16px;font-size:14px;line-height:1.8;white-space:pre-wrap;">{{body}}</div>`,
    [[L.event, '{{event_title}}'], [L.node, '{{node}}'], [L.time, '{{time}}']],
    L.signature)
  // 事件缺省模板（QQ markdown）与后端 notify.defaultEventTemplate
  // 同源：zh 逐字等价（跨栈夹具两端共读），en 为本地化版式——单源在
  // utils/eventDefaultTemplates，不在本文件自写字符串（曾漂移）。
  return defaultEventTpl(typ, lang)
}
const resetTplToDefault = (): void => {
  const ch = tplActiveChannel.value
  if (!ch) return
  tplText.value = tplMode.value === 'daily' ? defaultChannelTplFor(ch.type, tplLang.value) : defaultTplFor(ch.type, tplLang.value)
}
// 日报预览样例值见 utils/dailySamples（键集跨栈对表 DailyItemIDs）
const previewText = computed(() => {
  let text = tplText.value
    .replace(/\{\{event_title\}\}/g, t('app.notification.rules.previewSampleTitle'))
    .replace(/\{\{title\}\}/g, t('app.notification.rules.previewSampleTitle'))
    .replace(/\{\{body\}\}/g, t('app.notification.rules.previewSampleBody'))
    .replace(/\{\{level\}\}/g, 'critical')
    .replace(/\{\{event\}\}/g, 'cert.failed')
    .replace(/\{\{node\}\}/g, 'node-a')
    .replace(/\{\{time\}\}/g, '2026-11-18 09:00')
    .replace(/\{\{brand\}\}/g, 'Lazy Balancer')
  if (tplMode.value === 'daily') {
    // webhook 载荷模板同样含日报变量（后端日报派发对 daily_payload_template 也替换），
    // 只是值按 JSON 编码嵌入（模板写 "date": {{date}}）——预览必须与实发同形，
    // 否则用户看到的是永远不展开的字面占位符。
    const isWebhookPayload = tplActiveChannel.value?.type === 'webhook'
    const format = isWebhookPayload ? 'json' : tplEditorLang.value === 'markdown' ? 'markdown' : 'text'
    text = renderDailySamples(text, {
      format,
      // QQ（markdown）多值变量展开语义表格（与实际投递同口径）；其余格式回退原始多行值
      mdMultiValue: dailyMultiValueMd,
    })
  }
  return text
})
// 长度校验提示（与后端保存门同口径，见 channelTemplateByteLimit）：机器人
// ≤2000、邮件 ≤4000；webhook 无长度限制（保存校验 JSON 可解析）。日报卡与
// 规则弹框同限。
const tplLengthLimit = computed<number>(() => channelTemplateByteLimit(tplActiveChannel.value?.type || ''))
const tplByteLength = computed(() => utf8ByteLength(tplText.value))

// 全量通道 DTO（enabled/last_test_ok/style_config 单源）：rules 端点只回启用通道
// （投递语义），停用通道经此补齐发送至选项的禁用态，同时作为日报模板草稿来源。
// 只返回不写入：本函数在规则读取会话的 load 闭包里执行，会话只丢弃过期会话的
// onSuccess/onError——闭包内部的副作用写入不受保护，写在这里会被「先发出的旧
// 响应」晚到覆盖当前视角（发送至选项串视角、规则卡伪脏、取消把草稿裁成 []）。
// 写入由规则读取会话的 onSuccess 消费；null=取数失败不写入，全量通道集合保持原样
// （可能仍是上一位用户的；集合为空时发送至选项才退化为 rules 端点的启用通道集）。
const fetchChannels = async (forUserId?: number): Promise<NotificationChannel[] | null> => {
  try {
    // 管理员视角：显式传入本次 rules 请求的目标属主时按同一属主取通道，避免在途切用户串通道集合。
    let url = '/notification/channels'
    if (isAdmin.value) {
      const uid = forUserId !== undefined ? (forUserId > 0 ? forUserId : authStore.user?.id) : (rulesUserId.value > 0 ? rulesUserId.value : authStore.user?.id)
      if (!uid) return null
      url = `/notification/channels?user_id=${uid}`
    }
    const res = await request.get<NotificationChannelsResponse>(url, { silent: true })
    return res.data?.channels ?? []
  } catch { return null }
}

// 规则读取会话：新请求作废在途旧请求——管理员切换用户、或保存后的刷新与
// 切换叠加时，先发出的旧响应不得覆盖当前视角（否则随后的保存会把 A 用户
// 的规则草稿写进 B 用户名下）。
const rulesReadSession = createLatestReadSession()
// 规则取数失败态：错误条 + 重试（不得静默落成「暂无数据」）
const rulesLoadError = ref(false)
// 通道读取失败态：全量通道集合保留上一视角是已披露契约（只返回不写入），
// 但失败态必须可见且阻断写入类操作——管理员切换代管用户后若新用户通道读取
// 失败，旧属主集合会进入日报模板保存并按展示的通道 ID 直写（管理员权限可越
// 过属主门），误改上一位用户的通道。
const channelsLoadError = ref(false)
// 写操作闸：通道读取失败时不得按展示集合发写请求。返回 true=已拦截（提示后
// 直接返回），写入方在确认框之前调用。
const guardChannelsLoadError = (): boolean => {
  // 规则+通道统一写闸：通道读取失败、当前视角规则读取失败、或表格数据属主与目标属主不一致均拦截写请求。
  if (!channelsLoadError.value && !rulesLoadError.value && rulesOwnerMatches.value) return false
  toast.error(t(channelsLoadError.value ? 'app.notification.rules.channelsLoadFailed' : 'app.notification.rules.rulesLoadFailed'))
  return true
}
const rulesWriteReady = computed<boolean>(() =>
  rulesOwnerMatches.value && !rulesLoadError.value && !channelsLoadError.value)
// 强制播种的意图跨会话粘滞：带强制标志的会话被作废时（切用户的强制刷新在
// 途，保存后刷新/回到规则页的非强制刷新后发先至），胜出会话必须继承——否则
// 落地的 seedDrafts(false) 会按规则 id 保留上一位用户的行内草稿，点保存即写
// 进新视角用户名下。失败时意图保留，重试（非强制）同样补播种。双保险：记录
// 草稿属主，视角用户与属主不同一律强制播种。
let reseedArmed = true
let draftsOwnerUserId = 0
const fetchRules = (reseedDrafts: boolean): Promise<void> => {
  if (reseedDrafts) reseedArmed = true
  // 目标属主与请求 URL 在发起前捕获，后续通道读取、草稿播种与属主登记都按同一属主记账。
  const targetOwner = rulesOwnerUserId.value
  const rulesUrl = isAdmin.value && targetOwner > 0 ? `/notification/rules?user_id=${targetOwner}` : '/notification/rules'
  return rulesReadSession.run(
    async () => {
      // 默认当前用户；管理员可选其他用户（规则/通道按用户区分，概览才全平台）
      const res = await request.get<{ code: number; data?: { rules: Rule[]; channels?: RuleChannel[]; catalog?: CatalogEvent[]; daily_items?: { id: string; label: string }[]; daily_modules?: { id: string; label: string; emoji: string; items: string[] }[]; attack_thresholds?: { info_at: number; warn_at: number; critical_at: number } } }>(rulesUrl, { silent: true })
      const channels = await fetchChannels(targetOwner)
      return { res, channels }
    },
    {
      onStart: () => { loading.value = true },
      onSuccess: (payload) => {
        rulesLoadError.value = false
        rules.value = payload.res.data?.rules ?? []
        loadedRulesOwnerUserId.value = targetOwner
        userChannels.value = payload.res.data?.channels ?? []
        eventCatalog.value = payload.res.data?.catalog ?? []
        dailyModules.value = payload.res.data?.daily_modules ?? []
        const th = payload.res.data?.attack_thresholds
        if (th && Number.isInteger(th.info_at) && Number.isInteger(th.warn_at) && Number.isInteger(th.critical_at)) {
          attackThresholds.value = { info_at: th.info_at, warn_at: th.warn_at, critical_at: th.critical_at }
        }
        // 全量通道 DTO 由本会话消费：过期会话的通道响应到此为止，不覆盖当前视角。
        // 写入顺序必须在 seedDailyTplDrafts 之前（草稿基线按全量通道裁剪）。
        if (payload.channels !== null) {
          dailyFullChannels.value = payload.channels
          allChannels.value = payload.channels.map(c => ({ id: c.id, type: c.type, name: c.name, enabled: c.enabled, last_test_ok: c.last_test_ok }))
          channelsLoadError.value = false
        } else {
          // null=本会话通道读取失败：集合保留上一视角（契约），失败态置位——
          // 可见错误条 + 写操作闸生效，直到下一次成功读取复位。
          channelsLoadError.value = true
        }
        seedDailyTplDrafts()
        const owner = targetOwner
        seedDrafts(reseedArmed || owner !== draftsOwnerUserId)
        // 消费「写操作改变订阅态」的待同步行：只套用到登记时的同一属主（管理员
        // 切换代管视角时整表已重建，不套到另一个用户的同名规则行）。
        if (pendingReseed.owner === owner) {
          for (const id of pendingReseed.ruleIDs) reseedRuleDraft(id)
        }
        pendingReseed.ruleIDs.clear()
        reseedArmed = false
        draftsOwnerUserId = owner
        if (!isAdmin.value) {
          const chs = userChannels.value
          overviewStats.value = { channels: chs.length, rules: countActiveNotificationRules(rules.value), deliveries: overviewStats.value.deliveries, successRate: overviewStats.value.successRate }
          const counts = new Map<string, number>()
          for (const ch of chs) counts.set(ch.type, (counts.get(ch.type) ?? 0) + 1)
          channelDist.value = [...counts.entries()].map(([type, count]) => ({ type, count }))
        }
      },
      onError: (e) => { console.error(e); rulesLoadError.value = true },
      onFinally: () => { loading.value = false },
    },
  )
}

// 写请求归属：管理员在他人视角时代管该用户（?user_id 与 GET 视角同口径）
const ruleWriteUrl = (ruleId: string): string =>
  isAdmin.value && rulesUserId.value > 0 && rulesUserId.value !== authStore.user?.id
    ? `/notification/rules/${ruleId}?user_id=${rulesUserId.value}`
    : `/notification/rules/${ruleId}`

const revertRuleToggle = (rule: Rule): void => { rule.enabled = !rule.enabled }
const toggleRule = async (rule: Rule): Promise<void> => {
  // 启停写操作需确认；取消/失败/守卫拦截时回拨开关（switch 的 @change 已先行改值）
  if (guardChannelsLoadError()) return revertRuleToggle(rule)
  const confirmText = rule.enabled ? t('app.notification.rules.enableConfirm') : t('app.notification.rules.disableConfirm')
  try { await ElMessageBox.confirm(confirmText, t('app.notification.rules.confirmTitle'), { type: 'warning' }) }
  catch { rule.enabled = !rule.enabled; return }
  if (guardChannelsLoadError()) { rule.enabled = !rule.enabled; return }
  try {
    // 组开关整组启用/停用会改变订阅态而草稿不动：该行草稿没有未保存改动时，刷新
    // 落地后按新订阅态重建——否则该行立刻显示「有未保存改动」，再点保存会把刚启用
    // 的事件重新停用（反向同理）。
    armRuleDraftReseed(rule)
    await request.post(ruleWriteUrl(rule.id), { enabled: rule.enabled })
    await fetchRules(false) // 刷新启用态与更新用户/时间
  } catch (e) {
    pendingReseed.ruleIDs.delete(rule.id)
    rule.enabled = !rule.enabled
    if (!(e instanceof ApiRequestError)) toast.error(e instanceof Error ? e.message : t('common.app.api.requestFailed'))
  }
}

// ===== 内联编辑草稿（事件规则行 + 每日摘要卡） =====
// 选择类字段在表格/卡片内联编辑：草稿 dirty 时行内（卡头）呈现保存/取消；
// 保存=确认后部分更新 POST，取消=回滚草稿。通道三态同口径：undefined=全部
// （草稿呈现全选）、[]=不投递、非空=选定。
// 行草稿不承载组级 min_level（最低级别列已下线）：回传的组聚合级别会成为新订阅
// 行的门槛，让 info 级事件永不投递。仅对多级聚合事件（窗末按累计数判级的
// 拦截/挑战聚合）承载逐事件订阅下限 event_min_levels——用户自选收哪一档起。
interface RuleDraft { events: string[]; channel_ids: number[]; event_min_levels: Record<string, EventLevel> }
interface DailyDraft { items: string[]; channel_ids: number[]; send_time: string }
const ruleDrafts = ref<Record<string, RuleDraft>>({})
const dailyDraft = ref<DailyDraft | null>(null)
const savingAllRules = ref(false)
const savingDaily = ref(false)
const normalizeEventMinLevel = (lv?: string): EventLevel => (lv === 'critical' || lv === 'warn' ? lv : 'info')
const baselineEventMinLevels = (rule: Rule): Record<string, EventLevel> => {
  const out: Record<string, EventLevel> = {}
  for (const ev of MULTI_LEVEL_AGGREGATE_EVENTS) {
    const raw = rule.event_min_levels && hasOwn(rule.event_min_levels, ev) ? rule.event_min_levels[ev] : undefined
    out[ev] = normalizeEventMinLevel(raw)
  }
  return out
}
const newRuleDraft = (rule: Rule): RuleDraft => ({
  events: [...(rule.events ?? [])],
  channel_ids: baselineChannelIds(rule.channel_ids),
  event_min_levels: baselineEventMinLevels(rule),
})
const checkedMultiLevelEvents = (rule: Rule): string[] => ruleDraftOf(rule).events.filter(isMultiLevelEvent)
const eventMinLevelInDraft = (rule: Rule, ev: string): EventLevel => {
  const levels = ruleDraftOf(rule).event_min_levels
  return normalizeEventMinLevel(hasOwn(levels, ev) ? levels[ev] : undefined)
}
const setEventMinLevelInDraft = (rule: Rule, ev: string, lv: string | number | boolean | undefined): void => {
  const d = ruleDraftOf(rule)
  d.event_min_levels = { ...d.event_min_levels, [ev]: normalizeEventMinLevel(String(lv ?? 'info')) }
}
const newDailyDraft = (rule: Rule): DailyDraft => ({
  items: [...(rule.items ?? [])],
  channel_ids: baselineChannelIds(rule.channel_ids),
  send_time: rule.send_time || '09:00',
})
// 草稿播种：force=全量重建（首次加载/管理员切换视角）；否则保留已有脏草稿
// （弹框打开/模板保存后的刷新不得抹掉未保存的内联编辑）。停用通道联动：
// 已选通道中已被停用的自动移出草稿（不产生伪脏态）。
const seedDrafts = (force: boolean): void => {
  const drafts: Record<string, RuleDraft> = {}
  for (const r of rules.value) {
    if (r.trigger !== 'event') continue
    const existing = ruleDrafts.value[r.id]
    drafts[r.id] = !force && existing ? { ...existing, channel_ids: pruneChannelIds(existing.channel_ids) } : newRuleDraft(r)
  }
  ruleDrafts.value = drafts
  const daily = dailyRule.value
  if (daily) dailyDraft.value = !force && dailyDraft.value ? { ...dailyDraft.value, channel_ids: pruneChannelIds(dailyDraft.value.channel_ids) } : newDailyDraft(daily)
}
const ruleDraftOf = (rule: Rule): RuleDraft => {
  const existing = ruleDrafts.value[rule.id]
  if (existing) return existing
  const fresh = newRuleDraft(rule)
  ruleDrafts.value = { ...ruleDrafts.value, [rule.id]: fresh }
  return fresh
}
// 单行草稿重建（与 seedDrafts(true) 同一工厂，只作用一行）。
const reseedRuleDraft = (ruleID: string): void => {
  const rule = rules.value.find(r => r.id === ruleID)
  if (!rule || rule.trigger !== 'event') return
  ruleDrafts.value = { ...ruleDrafts.value, [rule.id]: newRuleDraft(rule) }
}
// 「不改草稿却改变订阅态」的写操作（模板保存、组开关）的草稿基线同步：写之前该行
// 草稿没有未保存改动时登记；刷新真正落地（fetchRules 的 onSuccess）后按新订阅态
// 重建并清空。刷新失败或被顶替时保留到下一次落地——旧草稿不同步会让该行显示
// 「有未保存改动」、事件摘要「不投递」，再点保存会把刚启用/物化的事件退订。按属主
// 登记，不套用到管理员切换视角后另一个用户的同名规则行。
const pendingReseed = { owner: 0, ruleIDs: new Set<string>() }
const armRuleDraftReseed = (rule: Rule): void => {
  if (ruleDraftDirty(rule)) return
  pendingReseed.owner = rulesOwnerUserId.value
  pendingReseed.ruleIDs.add(rule.id)
}
// 表格多选触发器摘要：前 2 项名称 + 余量（事件=可读标题，通道=通道名）；
// 空选=不投递（'[]' 落库语义），与保存侧同口径。
const summarizePick = (names: string[]): string =>
  names.length > 2 ? `${names.slice(0, 2).join('、')} +${names.length - 2}` : names.join('、')
const eventSummaryTitle = (rule: Rule, ev: string): string => {
  const base = eventTitle(rule, ev)
  if (!isMultiLevelEvent(ev)) return base
  const lv = eventMinLevelInDraft(rule, ev)
  if (lv === 'info') return base
  const badge = lv === 'critical' ? t('app.notification.rules.aggLevelBadgeCritical') : t('app.notification.rules.aggLevelBadgeWarn')
  return locale.value.startsWith('zh') ? `${base}（${badge}）` : `${base} (${badge})`
}
const ruleEventSummary = (rule: Rule): string => {
  const evs = ruleDraftOf(rule).events
  if (!evs.length) return t('app.notification.rules.noDelivery')
  return summarizePick(evs.map(ev => eventSummaryTitle(rule, ev)))
}
const ruleChannelSummary = (rule: Rule): string => {
  const ids = ruleDraftOf(rule).channel_ids
  if (!ids.length) return t('app.notification.rules.noDelivery')
  const names = channelOptions.value.filter(ch => ids.includes(ch.id)).map(ch => ch.name)
  return names.length ? summarizePick(names) : t('app.notification.rules.noDelivery')
}
// 选择类字段按集合比较（多选顺序不影响 dirty 判定）
const sameSet = <T>(a: readonly T[], b: readonly T[]): boolean => {
  if (a.length !== b.length) return false
  const s = new Set(b)
  return a.every(x => s.has(x))
}
const ruleDraftDirty = (rule: Rule): boolean => {
  const d = ruleDrafts.value[rule.id]
  if (!d) return false
  if (!sameSet(d.events, rule.events ?? []) || !sameSet(d.channel_ids, baselineChannelIds(rule.channel_ids))) return true
  const baseLevels = baselineEventMinLevels(rule)
  return d.events.filter(isMultiLevelEvent).some(ev => eventMinLevelInDraft(rule, ev) !== baseLevels[ev])
}
const dailyDraftDirty = computed<boolean>(() => {
  const r = dailyRule.value
  const d = dailyDraft.value
  if (!r || !d) return false
  return !sameSet(d.items, r.items ?? [])
    || !sameSet(d.channel_ids, baselineChannelIds(r.channel_ids))
    || d.send_time !== (r.send_time || '09:00')
})

// 事件规则卡头统一保存/取消：存在任一行草稿脏时显示，保存所有脏行。
const anyRuleDirty = computed<boolean>(() => rulesOwnerMatches.value && eventRules.value.some(r => ruleDraftDirty(asRule(r))))
const saveAllRuleDrafts = async (): Promise<void> => {
  const dirty = eventRules.value.map(asRule).filter(r => ruleDraftDirty(r))
  if (!dirty.length || savingAllRules.value) return
  if (guardChannelsLoadError()) return
  // 确认文案带勾选集总量：events 现为「已订阅子集」，空勾选=取消订阅本组
  // 全部事件（合法保存，不拦截）；非空时显式提示将启用 N 个事件订阅。
  const eventsToEnable = dirty.reduce((n, r) => n + (ruleDrafts.value[r.id]?.events.length ?? 0), 0)
  try {
    await ElMessageBox.confirm(
      eventsToEnable > 0
        ? t('app.notification.rules.saveRuleConfirmWithEvents', { rules: dirty.length, events: eventsToEnable })
        : t('app.notification.rules.saveRuleConfirm'),
      t('app.notification.rules.confirmTitle'), { type: 'warning' })
  }
  catch { return }
  if (guardChannelsLoadError()) return
  savingAllRules.value = true
  try {
    for (const rule of dirty) {
      const d = ruleDrafts.value[rule.id]
      if (!d) continue
      const eventMinLevels: Record<string, EventLevel> = {}
      for (const ev of d.events.filter(isMultiLevelEvent)) {
        eventMinLevels[ev] = eventMinLevelInDraft(rule, ev)
      }
      await request.post(ruleWriteUrl(rule.id), {
        events: d.events,
        channel_ids: d.channel_ids,
        ...(Object.keys(eventMinLevels).length ? { event_min_levels: eventMinLevels } : {}),
      })
      rule.events = [...d.events]
      rule.channel_ids = [...d.channel_ids]
      if (Object.keys(eventMinLevels).length) {
        rule.event_min_levels = { ...(rule.event_min_levels ?? {}), ...eventMinLevels }
      }
    }
    mfaAwareSuccess(t('app.notification.rules.saved'))
    await fetchRules(true) // 刷新更新用户/更新时间与草稿基线
  } catch (e) {
    if (!(e instanceof ApiRequestError)) toast.error(e instanceof Error ? e.message : t('common.app.api.requestFailed'))
  } finally { savingAllRules.value = false }
}
const cancelAllRuleDrafts = (): void => {
  const m = { ...ruleDrafts.value }
  for (const r of eventRules.value) m[r.id] = newRuleDraft(asRule(r))
  ruleDrafts.value = m
}

// 每日摘要卡保存：确认后部分更新 items/channel_ids/send_time；空项目拦截同口径。
const saveDailyDraft = async (): Promise<void> => {
  const r = dailyRule.value
  const d = dailyDraft.value
  if (!r || !d || savingDaily.value) return
  if (guardChannelsLoadError()) return
  if (d.items.length === 0) { toast.warning(t('app.notification.daily.itemsRequired')); return }
  try { await ElMessageBox.confirm(t('app.notification.daily.saveDailyConfirm'), t('app.notification.rules.confirmTitle'), { type: 'warning' }) }
  catch { return }
  if (guardChannelsLoadError()) return
  savingDaily.value = true
  try {
    await request.post(ruleWriteUrl(r.id), { items: d.items, channel_ids: d.channel_ids, send_time: d.send_time })
    r.items = [...d.items]
    r.channel_ids = [...d.channel_ids]
    r.send_time = d.send_time
    mfaAwareSuccess(t('app.notification.rules.saved'))
    await fetchRules(true) // 刷新摘要更新用户/更新时间
  } catch (e) {
    if (!(e instanceof ApiRequestError)) toast.error(e instanceof Error ? e.message : t('common.app.api.requestFailed'))
  } finally { savingDaily.value = false }
}
const cancelDailyDraft = (): void => {
  const r = dailyRule.value
  if (r) dailyDraft.value = newDailyDraft(r)
}
// 日报 per-channel 格式保存：formats 键=通道族；auto=删除该键（回退自动映射）；
// 写操作需确认，失败回滚本地格式（select 经 :model-value 单向绑定随回滚复位）
const saveDailyFormat = async (rule: Rule | null, channelType: string, format: string): Promise<void> => {
  if (!rule) return
  if (guardChannelsLoadError()) return
  try { await ElMessageBox.confirm(t('app.notification.daily.formatSaveConfirm'), t('app.notification.rules.confirmTitle'), { type: 'warning' }) }
  catch { return }
  if (guardChannelsLoadError()) return
  const formats: Record<string, string> = { ...(rule.formats || {}) }
  if (format === 'auto') delete formats[channelType]
  else formats[channelType] = format
  const prev = rule.formats
  rule.formats = formats
  try {
    await request.post(ruleWriteUrl(rule.id), { formats })
    mfaAwareSuccess(t('app.notification.rules.saved'))
  } catch (e) {
    rule.formats = prev
    if (!(e instanceof ApiRequestError)) toast.error(e instanceof Error ? e.message : t('common.app.api.requestFailed'))
  }
}
const dailyFormatOf = (rule: Rule | null, channelType: string): string => rule?.formats?.[channelType] || 'auto'
// 通道自动映射（webhook=json/email=html；机器人协议固定：QQ/飞书=markdown）
const autoDailyFormat = (typ: string): string => {
  switch (typ) {
    case 'webhook': return 'json'
    case 'email': return 'html'
    case 'qq': return 'markdown'
    case 'feishu': return 'markdown'
    default: return 'text'
  }
}
// 日报测试发送：与定时日报同管线，落投递行（结果见投递记录）；写操作需确认
const testDaily = async (): Promise<void> => {
  if (testingDaily.value) return
  if (guardChannelsLoadError()) return
  try { await ElMessageBox.confirm(t('app.notification.daily.testConfirm'), t('app.notification.rules.confirmTitle'), { type: 'warning' }) }
  catch { return }
  if (guardChannelsLoadError()) return
  testingDaily.value = true
  try {
    const dailyTestUrl = isAdmin.value && rulesUserId.value > 0 && rulesUserId.value !== authStore.user?.id
      ? `/notification/daily/test?user_id=${rulesUserId.value}`
      : '/notification/daily/test'
    await request.post(dailyTestUrl, {})
    mfaAwareSuccess(t('app.notification.daily.testSent'))
  } catch (e) {
    if (!(e instanceof ApiRequestError)) toast.error(e instanceof Error ? e.message : t('common.app.api.requestFailed'))
  } finally { testingDaily.value = false }
}

// ===== 日报模板（每通道格式/内容模板；基本配置已前移到摘要卡内联） =====
const dailyFullChannels = ref<NotificationChannel[]>([])
const dailyTplDrafts = ref<Record<number, string>>({})
const savingDailyTpl = ref(false)

// 日报卡：机器人通道（QQ/飞书）格式固定不开放选择
const isBotChannel = (typ: string): boolean => typ === 'qq' || typ === 'feishu'
const fixedDailyFormat = (typ: string): string => (typ === 'qq' || typ === 'feishu' ? 'markdown' : 'text')
// 日报变量（后端派发时从日报载荷 values 替换；键集=DailyItemIDs 全集+date）
const dailyPh = ['{{date}}', '{{requests}}', '{{allowed}}', '{{logged}}', '{{blocked}}', '{{distinct_ips}}', '{{bandwidth}}', '{{peak_qps}}', '{{attack_top}}', '{{top_ips}}', '{{top_paths}}', '{{cc_triggered}}', '{{autoban}}', '{{cert_status}}', '{{cert_expiring}}', '{{cluster_status}}', '{{nodes_summary}}', '{{uptime}}', '{{threat_db}}', '{{app_version}}', '{{api_calls}}', '{{mcp_calls}}', '{{task_status}}', '{{backup_status}}', '{{login_status}}']
// 预置日报模板（事件与日报同族版式；分节=全局概览/安全风险/证书/集群与系统/运行状态）：
// QQ=Markdown 分节表格（含 top_ips/top_paths/cert_expiring 多行变量）；
// email=只透传正文：后端已把日报渲染成完整信函（emailLetterFrame），预置再包一层
// 会出现卡片套卡片；留一个 HTML 标签是为让后端按 text/html 发送。
const defaultDailyTplFor = (typ: string, lang: TplLang): string => {
  const L = tplLabelsFor(lang)
  const c = L.colon
  const row = (label: string, key: string): string => `| ${label} | {{${key}}} |`
  if (typ === 'email') return '<div>{{body}}</div>'
  // 飞书日报预置（2026-12-08 多轮实测约定）：卡片单卡表格上限 3 张（11310）——
  // 仅 服务状态/全局概览 两张指标表，其余分节加粗标签列表，多值保持原始多行
  // （不注入 md 表格）；与后端 renderDailyMarkdownFeishu 布局镜像。
  if (typ === 'feishu') return [
    `# ${L.dailyHeaderFull}`,
    `> ${L.dataPeriod} {{date}} · ${L.generatedAt} {{time}}`,
    '',
    `## ${L.secCluster}`,
    '',
    `| ${L.metricHeader} | ${L.valueHeader} |`,
    '| :--- | ---: |',
    row(L.clusterStatus, 'cluster_status'),
    row(L.uptime, 'uptime'),
    row(L.appVersion, 'app_version'),
    '',
    `**${L.nodesSummary}**`,
    '{{nodes_summary}}',
    '',
    `## ${L.secOverview}`,
    '',
    `| ${L.metricHeader} | ${L.valueHeader} |`,
    '| :--- | ---: |',
    row(L.requests, 'requests'),
    row(L.allowed, 'allowed'),
    row(L.distinctIps, 'distinct_ips'),
    row(L.bandwidth, 'bandwidth'),
    row(L.peakQps, 'peak_qps'),
    '',
    `## ${L.secSecurity}`,
    '',
    `- **${L.blocked}**：{{blocked}}`,
    `- **${L.logged}**：{{logged}}`,
    `- **${L.attackTop}**：{{attack_top}}`,
    `**${L.topIps}**`,
    '{{top_ips}}',
    `**${L.topPaths}**`,
    '{{top_paths}}',
    `- **${L.cc}**：{{cc_triggered}}`,
    `- **${L.autoban}**：{{autoban}}`,
    `- **${L.threatDb}**：{{threat_db}}`,
    '',
    `## ${L.secCert}`,
    '',
    `- **${L.certStatus}**：{{cert_status}}`,
    `**${L.certExpiring}**`,
    '{{cert_expiring}}',
    '',
    `## ${L.secIntegrations}`,
    '',
    `- **${L.apiCalls}**：{{api_calls}}`,
    `- **${L.mcpCalls}**：{{mcp_calls}}`,
    `- **${L.taskStatus}**：{{task_status}}`,
    `- **${L.backup}**：{{backup_status}}`,
    '',
    `## ${L.secAuth}`,
    '',
    `- **${L.loginStatus}**：{{login_status}}`,
    '',
    '---',
    '> {{brand}}',
  ].join('\n')
  // QQ 日报预置=内置模板（模块拼装渲染形态）逐字镜像：标题/数据周期前缀/
  // `:--- | ---:` 对齐分隔行/尾部分节线与 renderDailyFromValues 同口径；
  // 多值变量（{{top_ips}} 等）投递时展开语义表格（dailyMultiValueMd 同源）。
  if (typ === 'qq') return [
    `# ${L.dailyHeaderFull}`,
    `> ${L.dataPeriod} {{date}} · ${L.generatedAt} {{time}}`,
    '',
    `## ${L.secCluster}`,
    '',
    `| ${L.metricHeader} | ${L.valueHeader} |`,
    '| :--- | ---: |',
    row(L.clusterStatus, 'cluster_status'),
    row(L.uptime, 'uptime'),
    row(L.appVersion, 'app_version'),
    '',
    `**${L.nodesSummary}**`,
    '{{nodes_summary}}',
    '',
    `## ${L.secOverview}`,
    '',
    `| ${L.metricHeader} | ${L.valueHeader} |`,
    '| :--- | ---: |',
    row(L.requests, 'requests'),
    row(L.allowed, 'allowed'),
    row(L.distinctIps, 'distinct_ips'),
    row(L.bandwidth, 'bandwidth'),
    row(L.peakQps, 'peak_qps'),
    '',
    `## ${L.secSecurity}`,
    '',
    `| ${L.metricHeader} | ${L.valueHeader} |`,
    '| :--- | ---: |',
    row(L.blocked, 'blocked'),
    row(L.logged, 'logged'),
    row(L.attackTop, 'attack_top'),
    row(L.cc, 'cc_triggered'),
    row(L.autoban, 'autoban'),
    row(L.threatDb, 'threat_db'),
    '',
    `**${L.topIps}**`,
    '{{top_ips}}',
    `**${L.topPaths}**`,
    '{{top_paths}}',
    '',
    `## ${L.secCert}`,
    '',
    `| ${L.metricHeader} | ${L.valueHeader} |`,
    '| :--- | ---: |',
    row(L.certStatus, 'cert_status'),
    '',
    `**${L.certExpiring}**`,
    '{{cert_expiring}}',
    '',
    `## ${L.secIntegrations}`,
    '',
    `| ${L.metricHeader} | ${L.valueHeader} |`,
    '| :--- | ---: |',
    row(L.apiCalls, 'api_calls'),
    row(L.mcpCalls, 'mcp_calls'),
    row(L.taskStatus, 'task_status'),
    row(L.backup, 'backup_status'),
    '',
    `## ${L.secAuth}`,
    '',
    `| ${L.metricHeader} | ${L.valueHeader} |`,
    '| :--- | ---: |',
    row(L.loginStatus, 'login_status'),
    '',
    '---',
    '> {{brand}}',
  ].join('\n')
  const line = (label: string, key: string): string => `${label}${c}{{${key}}}`
  return [
    `${L.dailyHeader}${lang === 'en' ? ' ({{date}})' : '（{{date}}）'}`,
    '────────────',
    '',
    L.txtCluster,
    line(L.clusterStatus, 'cluster_status'),
    line(L.uptime, 'uptime'),
    line(L.txtAppVersion, 'app_version'),
    `${L.nodesSummary}${c}`,
    '{{nodes_summary}}',
    '',
    L.secOverview,
    line(L.requests, 'requests'),
    line(L.allowed, 'allowed'),
    line(L.distinctIps, 'distinct_ips'),
    line(L.txtBandwidth, 'bandwidth'),
    line(L.txtPeakQps, 'peak_qps'),
    '',
    L.secSecurity,
    line(L.blocked, 'blocked'),
    line(L.logged, 'logged'),
    line(L.attackTop, 'attack_top'),
    `${L.topIps}${c}`,
    '{{top_ips}}',
    `${L.topPaths}${c}`,
    '{{top_paths}}',
    line(L.cc, 'cc_triggered'),
    line(L.autoban, 'autoban'),
    line(L.txtThreatDb, 'threat_db'),
    '',
    L.secCert,
    line(L.certStatus, 'cert_status'),
    `${L.certExpiring}${c}`,
    '{{cert_expiring}}',
    '',
    line(L.apiCalls, 'api_calls'),
    line(L.mcpCalls, 'mcp_calls'),
    '',
    L.secRun,
    line(L.taskStatus, 'task_status'),
    line(L.txtBackup, 'backup_status'),
    line(L.txtLogin, 'login_status'),
    '',
    '—— {{brand}}',
  ].join('\n')
}
// 通道模式预置（日报）：机器人=分节日报模板；email=统一 HTML 卡片（日报版式）；
// webhook=JSON 载荷模板（占位符不裹引号，与保存侧 probe 校验同口径）。
const defaultChannelTplFor = (typ: string, lang: TplLang): string => {
  if (typ === 'webhook') return [
    '{',
    '  "date": {{date}},',
    '  "brand": {{brand}},',
    '  "requests": {{requests}},',
    '  "allowed": {{allowed}},',
    '  "logged": {{logged}},',
    '  "blocked": {{blocked}},',
    '  "distinct_ips": {{distinct_ips}},',
    '  "bandwidth": {{bandwidth}},',
    '  "peak_qps": {{peak_qps}},',
    '  "attack_top": {{attack_top}},',
    '  "top_ips": {{top_ips}},',
    '  "top_paths": {{top_paths}},',
    '  "cc_triggered": {{cc_triggered}},',
    '  "autoban": {{autoban}},',
    '  "cert_status": {{cert_status}},',
    '  "cert_expiring": {{cert_expiring}},',
    '  "cluster_status": {{cluster_status}},',
    '  "uptime": {{uptime}},',
    '  "threat_db": {{threat_db}},',
    '  "app_version": {{app_version}},',
    '  "api_calls": {{api_calls}},',
    '  "mcp_calls": {{mcp_calls}},',
    '  "task_status": {{task_status}},',
    '  "backup_status": {{backup_status}},',
    '  "login_status": {{login_status}}',
    '}',
  ].join('\n')
  return defaultDailyTplFor(typ, lang)
}

// 弹框打开即时刷新（不依赖页面刷新）：rules=规则数据+通道摘要测试态（不重建内联
// 脏草稿）；fetchRules 内已含全量通道 DTO（enabled/style_config——规则端点摘要不含样式键）。
// 管理员代管 user_id 与规则视角同口径。
const refreshDialogState = async (): Promise<void> => {
  await fetchRules(false)
}

// 日报渲染模式（显式二选一开关，2026-11-22 约定）：'modules'=模块拼装（已存
// 模板保留但不生效），'template'=自定义模板独占。初值=通道 style_config
// daily_mode 显式值，缺省按存量推断（有正文模板键=template，与后端
// DailyModuleModeEffective 同口径，单源 utils/channelStyle）。
const dailyModes = ref<Record<string, DailyRenderMode>>({})
const styleDailyModeFor = (ch: RuleChannel): DailyRenderMode => {
  const full = dailyFullChannels.value.find(c => c.id === ch.id)
  return effectiveDailyMode(full?.style_config, ch.type)
}
const seedDailyModes = (): void => {
  const modes: Record<string, DailyRenderMode> = {}
  for (const ch of channelOptions.value) modes[String(ch.id)] = styleDailyModeFor(ch)
  dailyModes.value = modes
}
const tplDailyMode = computed<DailyRenderMode>({
  get: () => dailyModes.value[tplChannelTab.value] ?? 'modules',
  set: (v) => { dailyModes.value = { ...dailyModes.value, [tplChannelTab.value]: v } },
})

// 日报草稿库：既有日报正文模板（daily_*；存量行由列表接口归一输出）> 通道
// 形态预置（逐通道；未保存过=预置形态）
const seedDailyTplDrafts = (): void => {
  const drafts: Record<number, string> = {}
  for (const ch of channelOptions.value) {
    const full = dailyFullChannels.value.find(c => c.id === ch.id)
    const tpl = parseStyleConfig(full?.style_config)[dailyBodyTplKey(ch.type)]
    const saved = typeof tpl === 'string' ? tpl : ''
    drafts[ch.id] = saved || defaultChannelTplFor(ch.type, tplLang.value)
  }
  dailyTplDrafts.value = drafts
}

// 日报模式入口（每日摘要卡「编辑模板」）：与事件规则共享同一模板弹框——
// 仅数据源不同：daily 模式通道范围=全部通道，默认模板=日报版式。
const openDailyTpl = async (): Promise<void> => {
  if (!dailyRule.value) return
  tplMode.value = 'daily'
  tplEditingRule.value = null
  try { await refreshDialogState() } catch (e) { console.error(e) }
  const drafts: Record<string, string> = {}
  for (const c of tplTabChannels.value) drafts[String(c.id)] = dailyTplDrafts.value[c.id] ?? defaultChannelTplFor(c.type, tplLang.value)
  tplTexts.value = drafts
  seedDailyModes()
  tplChannelTab.value = tplTabChannels.value.length ? String(tplTabChannels.value[0].id) : ''
  void fetchTplBuiltinPreview()
  tplPreviewOpen.value = []
  tplDialogVisible.value = true
}

// 语言切换：载入该语言默认预设进全部通道编辑器（未保存编辑随之重置；保存即正文语言）
const onTplLangChange = (v: string | number | boolean | undefined): void => {
  tplLang.value = v === 'en' ? 'en' : 'zh'
  const drafts: Record<string, string> = {}
  for (const ch of tplTabChannels.value) {
    drafts[String(ch.id)] = tplMode.value === 'daily'
      ? defaultChannelTplFor(ch.type, tplLang.value)
      : defaultTplFor(ch.type, tplLang.value)
  }
  tplTexts.value = drafts
  if (!tplTabChannels.value.some(ch => String(ch.id) === tplChannelTab.value)) {
    tplChannelTab.value = tplTabChannels.value.length ? String(tplTabChannels.value[0].id) : ''
  }
}
// daily 模式保存：遍历弹框内全部 tab 通道（rule 模式 saveTemplate 同口径的
// 全量保存），逐通道算差异后只提交真正变化的通道——原实现只落当前 tab，
// 其余 tab 的编辑与模式选择静默丢失。未编辑/与任一语言预置相同=不落库
// （预置升级继续生效）。所有 PUT 成功（后端确认）后才提示并关闭弹框。
const saveDailyTplFromDialog = async (): Promise<void> => {
  if (savingDailyTpl.value) return
  // 日报模板按展示的通道 ID 直写：通道读取失败态必须阻断（旧属主集合不得
  // 进入写入——管理员权限可越过属主门，E1 已复现跨属主误写）。
  if (guardChannelsLoadError()) return
  const plans: { ch: RuleChannel; style: Record<string, unknown> }[] = []
  for (const ch of tplTabChannels.value) {
    const full = dailyFullChannels.value.find(c => c.id === ch.id)
    if (!full) continue
    const draft = tplTexts.value[String(ch.id)] ?? ''
    const byteLimit = channelTemplateByteLimit(ch.type)
    if (byteLimit > 0 && utf8ByteLength(draft) > byteLimit) {
      toast.error(ch.type === 'email' ? t('app.notification.daily.bodyTemplateTooLong') : t('app.notification.daily.templateTooLong'))
      return
    }
    const plan = planDailyChannelStyle({
      raw: full.style_config,
      type: ch.type,
      draft,
      presets: [defaultChannelTplFor(ch.type, 'zh'), defaultChannelTplFor(ch.type, 'en')],
      mode: dailyModes.value[String(ch.id)] ?? 'modules',
    })
    if (plan.changed) plans.push({ ch, style: plan.style })
  }
  if (!plans.length) { toast.info(t('app.notification.daily.templateNoChanges')); return }
  try {
    await ElMessageBox.confirm(
      t('app.notification.daily.saveTplConfirmAll', { count: plans.length }),
      t('app.notification.rules.confirmTitle'), { type: 'warning' })
  } catch { return }
  savingDailyTpl.value = true
  let saved = 0
  try {
    for (const { ch, style } of plans) {
      if (guardChannelsLoadError()) return
      await request.put(`/notification/channels/${ch.id}`, { style_config: style })
      const full = dailyFullChannels.value.find(c => c.id === ch.id)
      if (full) full.style_config = JSON.stringify(style)
      dailyTplDrafts.value = { ...dailyTplDrafts.value, [ch.id]: (tplTexts.value[String(ch.id)] ?? '').trim() }
      saved++
    }
    // 后端已确认全部 PUT：此时才提示成功并关闭（失败分支不呈现任何"已保存"）
    mfaAwareSuccess(t('app.notification.daily.templateSavedAll', { count: saved }))
    tplDialogVisible.value = false
  } catch (e) {
    if (saved > 0) toast.warning(t('app.notification.daily.templateSavePartial', { saved, total: plans.length }))
    else if (!(e instanceof ApiRequestError)) toast.error(e instanceof Error ? e.message : t('common.app.api.requestFailed'))
    // 部分保存/失败：弹框保持打开（未落库 tab 的编辑不得被关闭丢弃）
  } finally { savingDailyTpl.value = false }
}

// 弹框底部保存入口（版式统一：两模式同按钮/同确认；仅写库数据源不同）
const tplSaving = computed(() => tplMode.value === 'rule' ? savingTpl.value : savingDailyTpl.value)
const saveTplDialog = (): void => {
  if (tplMode.value === 'rule') void saveTemplate()
  else void saveDailyTplFromDialog()
}

const editTemplate = async (rule: Rule): Promise<void> => {
  // 直接用当前行数据打开（不重拉 rules，避免表格重排导致行跳到首行）
  const fresh = rules.value.find(r => r.id === rule.id) ?? rule
  tplMode.value = 'rule'
  tplEditingRule.value = fresh
  // 草稿初始化：既有每通道模板 > 事件级模板 > 通道形态预置。
  const drafts: Record<string, string> = {}
  for (const ch of userChannels.value) {
    drafts[String(ch.id)] = fresh.channel_templates?.[String(ch.id)] || fresh.body_template || defaultTplFor(ch.type, tplLang.value)
  }
  tplTexts.value = drafts
  // tab 集=规则已保存的选定通道（未选=全部）；通道选择已前移到表格内联
  const targets = tplTabChannels.value
  tplChannelTab.value = targets.length ? String(targets[0].id) : ''
  tplPreviewOpen.value = []
  tplDialogVisible.value = true
}

const saveTemplate = async (): Promise<void> => {
  if (!tplEditingRule.value || savingTpl.value) return
  if (guardChannelsLoadError()) return
  // 长度预检（与后端保存门同口径）：超长的通道直接点名并切过去，不发请求。
  for (const ch of tplTabChannels.value) {
    const limit = channelTemplateByteLimit(ch.type)
    if (limit && utf8ByteLength(tplTexts.value[String(ch.id)] ?? '') > limit) {
      tplChannelTab.value = String(ch.id)
      toast.error(t('app.notification.rules.ruleTemplateTooLong'))
      return
    }
  }
  // 保存写库需确认（取消不执行）
  try { await ElMessageBox.confirm(t('app.notification.rules.saveTplConfirm'), t('app.notification.rules.confirmTitle'), { type: 'warning' }) }
  catch { return }
  if (guardChannelsLoadError()) return
  savingTpl.value = true
  try {
    // 每通道模板部分更新（不动启用态/级别/时间/通道选择——通道选择已前移到表格内联）。
    // 仅提交与事件级模板不同、或与「不等价于默认链」的预置不同的草稿：
    // 中文机器人预置=后端默认链（删键沿用）；webhook/邮件预置与英文预置
    // 的后端默认并不等价——必须落库，否则实际投递与编辑器预览不一致。
    // 只重建本次展示的通道；未展示（停用）通道的既有模板原样保留。
    const tpls = mergeChannelTemplateDrafts(
      tplEditingRule.value.channel_templates,
      tplTabChannels.value.map(ch => ({
        channelId: String(ch.id),
        text: tplTexts.value[String(ch.id)] ?? '',
        defaultZh: defaultTplFor(ch.type, 'zh'),
        defaultEn: defaultTplFor(ch.type, 'en'),
        bodyTemplate: tplEditingRule.value?.body_template ?? '',
        presetIsDefaultChain: isBotChannel(ch.type),
      })),
    )
    // 模板保存会改变订阅态（默认订阅事件物化为启用行）：该行草稿没有未保存的内联
    // 编辑时登记「刷新落地后按新订阅态重建」；已有内联编辑的行保留草稿。规则行在
    // 写请求之前捕获——await 之后编辑目标可能已被置空。
    const editingRule = tplEditingRule.value
    armRuleDraftReseed(editingRule)
    await request.post(ruleWriteUrl(editingRule.id), { channel_templates: tpls })
    editingRule.channel_templates = tpls
    mfaAwareSuccess(t('app.notification.rules.saved'))
    tplDialogVisible.value = false
    await fetchRules(false)
  } catch (e) {
    pendingReseed.ruleIDs.delete(tplEditingRule.value?.id ?? '')
    if (!(e instanceof ApiRequestError)) toast.error(e instanceof Error ? e.message : t('common.app.api.requestFailed'))
  } finally { savingTpl.value = false }
}

const testRule = async (rule: Rule): Promise<void> => {
  // 按规则选定通道+每通道模板渲染发送（后端 TestRuleDelivery；不落投递行）；真实发送需确认
  if (testingRuleId.value !== null) return
  if (guardChannelsLoadError()) return
  try { await ElMessageBox.confirm(t('app.notification.rules.testConfirm'), t('app.notification.rules.confirmTitle'), { type: 'warning' }) }
  catch { return }
  if (guardChannelsLoadError()) return
  testingRuleId.value = rule.id
  try {
    const base = ruleWriteUrl(rule.id)
    const url = base.includes('?') ? base.replace('?', '/test?') : base + '/test'
    const res = await request.post<{ code: number; message?: string }>(url, {}, { silent: true })
    if (res.code === 0) mfaAwareSuccess(res.message || t('app.notification.rules.testSent'))
    else toast.error(res.message || t('app.notification.rules.testFailed'))
  } catch (e) {
    toast.error(e instanceof Error ? e.message : t('app.notification.rules.testFailed'))
  } finally { testingRuleId.value = null }
}

// 预览 Markdown 渲染防抖（与 useDebouncedHighlight 同思路）：模板编辑器每次
// 键入都会触发 marked+DOMPurify 全文解析，同步 computed 下大模板（HTML 卡片/
// 六段表格）在键入期反复整篇重解析造成卡顿。首帧立即渲染，其后按 160ms 停顿 /
// 500ms 封顶落一次——预览是阅读面，短暂延迟不损失可读性。
const tplPreviewHtml = shallowRef(mdToHtml(previewText.value))
watchDebounced(previewText, (raw: string) => { tplPreviewHtml.value = mdToHtml(raw) }, { debounce: 160, maxWait: 500 })
// 模板弹框内置模板预览（2026-11-22 约定：独立「日报预览」弹框下线——
// 预览统一收敛到编辑消息模板弹框）：同一端点（items=当前「包含模块」勾选，
// format=当前通道渲染格式）。切换模式/通道/tab 时按需重拉。
const tplBuiltinPreviewText = ref('')
const tplBuiltinPreviewFmt = ref('markdown')
const tplBuiltinPreviewLoading = ref(false)
const tplBuiltinPreviewHtml = computed(() => mdToHtml(tplBuiltinPreviewText.value))
const fetchTplBuiltinPreview = async (): Promise<void> => {
  if (tplMode.value !== 'daily' || tplDailyMode.value !== 'modules') return
  tplBuiltinPreviewLoading.value = true
  try {
    // 格式=当前通道的**实际**渲染格式（webhook=json / email=html / 机器人协议固定）——
    // 此前误用 fixedDailyFormat 使其恒落 text，webhook/邮件内置预览成纯文本。
    const format = tplActiveFormat.value || 'markdown'
    const res = await request.post<{ data?: { content: string; format: string } }>('/notification/daily/preview', {
      items: dailyRule.value?.items,
      format,
    })
    tplBuiltinPreviewText.value = res.data?.content ?? ''
    tplBuiltinPreviewFmt.value = res.data?.format || format
  } catch (e) { console.error(e) } finally { tplBuiltinPreviewLoading.value = false }
}
watch([() => tplMode.value, () => tplDailyMode.value, () => tplChannelTab.value, () => tplActiveFormat.value], () => { void fetchTplBuiltinPreview() })


onMounted(() => {
  void fetchRules(true)
  void loadOverview()
})
// 回到规则页即时刷新：通道管理里刚停用的通道必须立刻反映为禁选（已选自动移出草稿）。
// 其余 tab 同理按需重取（子组件在首次渲染后保留实例，切回不会自动重挂载）：
// 投递记录/通知设置/通道卡都可能在别处被外部改动，陈旧展示会误导操作。
watch(activeTab, v => {
  if (v === 'rules') void fetchRules(false)
  else if (v === 'channels') void channelCardsRef.value?.fetchChannels(true)
  else if (v === 'deliveries') void deliveryLogRef.value?.fetchDeliveries()
  else if (v === 'smtp') void systemCredentialsRef.value?.fetchSettings()
})
</script>

<style scoped>
/* Dashboard 卡片规范同构（设计规范 §2：边框 var(--border)）。
 * tab 内容区 overflow:hidden 会裁剪卡片四周阴影——padding 留出阴影空间。 */
:deep(.el-tabs__content) { overflow: visible; }
.chart-icon { color: var(--warning); }
.pie-icon { color: var(--accent); }
.overview-card { margin-bottom: 16px; }
.overview-charts { margin-bottom: 16px; }
.chart-card :deep(.el-card__body) { padding: 16px; box-sizing: border-box; }
.user-pick { display: inline-flex; align-items: center; gap: 8px; }
.user-pick-label { font-size: var(--fs-body); color: var(--text-regular); }
.rule-name-text { font-weight: 600; }
.ev-more { font-size: var(--fs-caption); color: var(--text-secondary); }
/* 表格多选触发器（事件/发送至）：摘要 + 展开箭头，点击弹 bordered 复选组 */
.pick-trigger {
  display: flex; align-items: center; gap: 6px; width: 100%; max-width: 100%;
  height: 24px; padding: 0 8px; background: var(--surface-card);
  border: 1px solid var(--border); border-radius: 0; color: var(--text-primary);
  font-family: inherit; font-size: var(--fs-note); line-height: 1; cursor: pointer; text-align: left;
}
.pick-trigger:hover { border-color: var(--primary); }
/* 焦点环走 main.css 全局单源（DS-ST-2）。 */
/* 触发器 min-width 与浮层面板同宽（事件=340、发送至=300）：摘要与面板对齐不截断 */
.pick-trigger--events { min-width: 340px; }
.pick-trigger--channels { min-width: 300px; }
.pick-summary { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.pick-summary.is-empty { color: var(--text-muted); }
.pick-caret { flex: none; font-size: var(--icon-2xs); color: var(--text-secondary); }
.tpl-lang-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; }
/* 间距单源（§27.33 DS-DESC-1）：容器已有 8px gap 时，行内说明不再叠加自身 8px margin
   （否则实测 16px）。 */
.tpl-lang-row > .form-hint-inline, .tpl-format-row > .form-hint-inline { margin-left: 0; }

.tpl-channel-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 16px; }
.tpl-field { margin-bottom: 12px; }
.tpl-section-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
.tpl-format-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
.tpl-format-label { flex: none; font-size: var(--fs-note); color: var(--text-secondary); }
.ph-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
.ph-tag { cursor: pointer; user-select: none; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
.tpl-hints { margin-top: 6px; }
/* 渲染模式字段行：与上方格式行同节奏（12px）。 */
.tpl-mode-form { margin-bottom: var(--form-row-gap); }
.tpl-mode-form .el-form-item { margin-bottom: 0; }
.tpl-preview { background: var(--surface-head); padding: 12px; font-size: var(--fs-note); font-family: ui-monospace, monospace; white-space: pre-wrap; margin: 0; height: 360px; max-height: 46vh; overflow: auto; }
/* Markdown 预览（marked+DOMPurify）：容器只负责布局（底色/边框/高度/滚动），
   正文/标题/表格/引用的排版单源 main.css .md-preview（DS-WD Markdown 预览）。 */
.tpl-md-preview { background: var(--surface-head); padding: 16px; border: 1px solid var(--border); height: 360px; max-height: 46vh; overflow: auto; }
/* HTML 预览 iframe（模板弹框预览专用；独立日报预览弹框已下线）。 */
.tpl-html-preview { width: 100%; height: 300px; max-height: 46vh; border: 1px solid var(--border); background: var(--surface-card); }
/* 预览折叠区：默认折叠防超屏；头仿节标题形态，去默认边框 */
.tpl-preview-collapse { border: none; --el-collapse-header-height: 36px; }
.tpl-preview-collapse :deep(.el-collapse-item__header) { font-size: var(--fs-body); font-weight: 600; color: var(--text-regular); border-bottom: none; }
.tpl-preview-collapse :deep(.el-collapse-item__wrap) { border-bottom: none; }
.tpl-preview-collapse :deep(.el-collapse-item__content) { padding-bottom: 0; }
.scope-hint { font-size: var(--fs-note); color: var(--text-muted); }
.daily-card { margin-bottom: 16px; }
.daily-icon { color: var(--accent); }
.daily-body { display: flex; flex-direction: column; gap: 12px; }
.daily-meta { display: flex; align-items: center; gap: 8px; font-size: var(--fs-note); color: var(--text-secondary); }
.daily-meta b { font-weight: 600; color: var(--text-primary); }
.daily-meta-sep { color: var(--border-strong); }
.daily-field { display: flex; align-items: flex-start; gap: 12px; flex-wrap: wrap; }
.daily-label { font-size: var(--fs-body); color: var(--text-regular); flex: none; width: 70px; line-height: 24px; }
.daily-items { flex: 1; min-width: 0; }
.daily-ch-select { flex: 1; min-width: 0; }
/* 空选警告常驻占位槽（设计规范 §13：条件提示 min-height 保证卡片等高） */
.daily-warn-slot { min-height: 38px; }
.daily-warn-slot .form-note-block { margin: 0; }
/* 日报预览弹窗 */
/* 模板长度计数：右对齐贴编辑器；超限红字+info-note-bar 明示（保存侧同口径拦截） */
.tpl-length-row { display: flex; justify-content: flex-end; margin-top: 4px; }
.tpl-length-row .form-hint-inline { margin-top: 0; font-variant-numeric: tabular-nums; }
.tpl-length-over { color: var(--danger); font-weight: 600; }
</style>

<style>
/* 通知中心多选组（日报卡 + 事件/发送至浮层共用同一视觉）。
 * el-popover 内容 teleport 到 body，故用唯一前缀的全局类；bordered 复选组
 * 自适应容器宽度换行（无固定 max-width），长标签换行不撑破浮层。 */
.notif-pick-group { display: flex; flex-wrap: wrap; gap: 8px; }
.notif-pick-group .el-checkbox { margin-right: 0; margin-bottom: 0; }
.notif-pick-group .el-checkbox.is-bordered { height: auto; min-height: 24px; padding: 2px 12px; margin: 0; }
.notif-pick-group .el-checkbox.is-bordered .el-checkbox__label { padding-left: 0; white-space: normal; line-height: 1.35; word-break: break-word; }
.notif-pick-panel { display: flex; flex-direction: column; gap: 12px; max-height: 380px; overflow-y: auto; padding-top: 2px; }
.notif-pick-hint { font-size: var(--fs-note); color: var(--text-secondary); line-height: 1.5; }
.nd-pick-popper.el-popover { padding: 16px 16px 16px; box-sizing: border-box; }
/* 事件浮层按级别分区（严重/警告/信息）：中性样式，仅节标题分组，不着色 */
.notif-pick-group.notif-pick-sections { display: flex; flex-direction: column; gap: 16px; }
.notif-level-section { display: flex; flex-direction: column; gap: 8px; }
.notif-level-section + .notif-level-section { border-top: 1px dashed var(--border-subtle); padding-top: 12px; }
.notif-level-head { position: relative; padding-left: 12px; font-size: var(--fs-note); font-weight: 600; color: var(--text-secondary); line-height: 1.4; margin-bottom: 2px; }
.notif-level-items { display: flex; flex-wrap: wrap; gap: 8px; }
.notif-level-head::before { content: ''; position: absolute; left: 0; top: 2px; bottom: 2px; width: 3px; background: var(--el-color-primary, var(--primary)); }
.notif-level-section.is-critical .notif-level-head::before { background: var(--el-color-danger, var(--danger)); }
.notif-level-section.is-warn .notif-level-head::before { background: var(--el-color-warning, var(--warning)); }
.notif-level-section.is-info .notif-level-head::before { background: var(--el-color-primary, var(--primary)); }
.notif-agg-levels { display: flex; flex-direction: column; gap: 8px; border-top: 1px dashed var(--border-subtle); padding-top: 12px; }
.notif-agg-level-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
.notif-agg-level-name { font-size: var(--fs-note); color: var(--text-regular); font-weight: 500; }
/* 弹框体限高与内部滚动走全局单源（设计规范 §26-2，main.css 的
   .el-dialog .el-dialog__body）。此处只补「预览弹框禁横向滚动条」（§16）——
   自写 max-height 公式（曾为 100dvh − 180px / 100vh − 300px）一律废止。 */
.rule-edit-dialog .el-dialog__body { overflow-x: hidden; }
.notif-pick-group .el-checkbox.is-bordered .el-checkbox__inner { display: none; }
.daily-items .el-checkbox.is-bordered .el-checkbox__inner { display: none; }
.daily-items .el-checkbox.is-bordered .el-checkbox__label { padding-left: 0; }
.notif-pick-group .el-checkbox.is-bordered.is-disabled { border-color: var(--border); }
.notif-pick-group .el-checkbox.is-bordered.is-disabled .el-checkbox__label { color: var(--text-muted); }
</style>
