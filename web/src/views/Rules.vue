<template>
  <div class="page">
    <PageHeader :title="t('common.app.rules.list.pageTitle')" :desc="t('common.app.rules.list.pageDescription')">
      <template #icon><el-icon><Operation /></el-icon></template>
      <template #actions>
        <el-button size="default" type="primary" :disabled="isReadOnly || saving" @click="openWizard()">
                    <el-icon><Plus /></el-icon>
                    {{ t('common.app.rules.wizard.newRule') }}
                  </el-button>
      </template>
    </PageHeader>

    <el-alert v-if="certPollingError.errorMessage.value" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('common.app.rules.list.certLoadFailPrefix') }}{{ certPollingError.errorMessage.value }}</span>
          <el-button size="default" link type="danger" :loading="certRetryLoading" @click="retryCertPolling">{{ t('common.app.rules.list.retryNow') }}</el-button>
        </div>
      </template>
      <div class="polling-error-meta">{{ certPollingErrorDescription }}</div>
    </el-alert>

    <el-alert v-if="certInfoError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('common.app.rules.list.certDetailFailBanner') }}</span>
          <el-button size="default" link type="danger" :loading="certInfoRetryLoading" @click="retryCertInfo">{{ t('common.app.rules.list.retryNow') }}</el-button>
        </div>
      </template>
    </el-alert>

    <el-alert v-if="healthPollingError.errorMessage.value" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('common.app.rules.list.healthLoadFailPrefix') }}{{ healthPollingError.errorMessage.value }}</span>
          <el-button size="default" link type="danger" :loading="healthRetryLoading" @click="retryHealthPolling">{{ t('common.app.rules.list.retryNow') }}</el-button>
        </div>
      </template>
      <div class="polling-error-meta">{{ healthPollingErrorDescription }}</div>
    </el-alert>

    <el-alert v-if="rulesLoadError" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('common.app.rules.list.loadFailBanner') }}</span>
          <el-button size="default" link type="danger" :loading="loading" @click="fetchRules()">{{ t('common.app.rules.list.retryNow') }}</el-button>
        </div>
      </template>
    </el-alert>

    <el-alert v-if="auxDataLoadFailed" type="error" :closable="false" show-icon class="polling-error-alert error-banner">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('common.app.rules.list.auxLoadFailPrefix') }}{{ [
            usersLoadError ? t('common.app.rules.list.auxUpdatersFailHint') : '',
            certConfigsLoadError ? t('common.app.rules.wizard.dnsConfigSelectorNote') : '',
            caProvidersLoadError ? t('common.app.rules.wizard.caProviderSelectorNote') : '',
          ].filter(Boolean).join(t('common.app.rules.list.auxLoadFailJoin')) }}{{ t('common.app.rules.list.auxLoadFailSuffix') }}</span>
          <el-button size="default" link type="danger" :loading="auxDataRetryLoading" @click="retryAuxData">{{ t('common.app.rules.list.retryNow') }}</el-button>
        </div>
      </template>
    </el-alert>

    <el-alert v-if="securityBindingsError" type="warning" :closable="false" show-icon class="polling-error-alert">
      <template #title>
        <div class="polling-error-title">
          <span>{{ t('common.app.rules.list.securityBindingsFailHint') }}</span>
          <el-button size="default" link type="warning" :loading="securityBindingsLoading" @click="retrySecurityBindings">{{ t('common.app.rules.cfg.reload') }}</el-button>
        </div>
      </template>
    </el-alert>

    <el-card class="ds-card">
      <div class="table-toolbar">
        <el-input v-model="searchQuery" :placeholder="t('common.app.rules.list.searchPlaceholder')" clearable :prefix-icon="Search" class="search-input" />
      </div>
      <el-table :data="pagedRules" row-key="caddy_id" v-loading="loading" stripe class="ds-table rules-table" :data-tier="tableTier">
        <el-table-column prop="name" :label="t('common.app.rules.common.ruleName')" :min-width="colW.name">
          <template #default="{ row }">
            <div class="rule-name-cell">
              <!-- 锁 hover 摘要（鼠标悬停）：按阶段 0/1/2/3 分组的紧凑摘要；
                   「查看完整处理流程」链接跳转流程弹框（跳转前 hide 本 popover 防遮挡）。
                   键盘可达：popover 内容 teleport 到 body，Tab 序到不了里面的按钮，
                   故锁图标本身是 role=button —— Enter/Space 直接打开流程弹框（弹框内
                   含完整阶段链路，信息面覆盖本摘要）；trigger-keys 置空是关掉 EP
                   默认的 Enter/Space 开关 popover（否则同键既开弹框又弹只读面板）。
                   2026-09-21 用户裁定：HTTP/HTTPS 规则恒显示锁（未绑定=warning 黄锁，
                   四阶段灰态「未启用」；绑定=is-allow 绿锁现状）；TCP 规则与 HTTP 同构
                   （阶段 0/1 放开）：未绑/已绑同色阶，阶段 2/3 恒灰态「不适用」。 -->
              <el-popover
                :ref="(el: unknown) => setLockPopover(row.caddy_id, el)"
                placement="right-start"
                trigger="hover"
                :trigger-keys="[]"
                :width="360"
                :popper-options="popperViewportSafe"
                popper-class="rule-lock-popper"
>
                <template #reference>
                  <el-icon
                    style="font-size: var(--icon-sm)"
                    class="acl-lock-icon"
                    :class="ruleStageModel(row as Rule).ruleDisabled ? 'is-unbound' : ruleStageModel(row as Rule).hasAnyPolicy ? 'is-allow' : 'is-unbound'"
                    role="button"
                    tabindex="0"
                    :aria-label="t('common.app.rules.list.viewFlowAria', { ruleName: row.name })"
                    @click="openFlowFromLock(row as Rule)"
                    @keydown.enter.prevent="activateOnce($event, () => openFlowFromLock(row as Rule))"
                    @keydown.space.prevent="activateOnce($event, () => openFlowFromLock(row as Rule))"
                  ><Lock /></el-icon>
                </template>
                <div class="lock-summary">
                  <div class="popover-title">{{ t('common.app.rules.list.stageSummaryTitle') }}</div>
                  <!-- 禁用规则的安全链不进入运行配置（零 listener 路由）——
                       摘要顶部必须点名，否则从锁图标巡检会高估防护 -->
                  <div v-if="ruleStageModel(row as Rule).ruleDisabled" class="lock-summary-hint">
                    {{ t('common.app.rules.list.disabledHint') }}
                  </div>
                  <template v-for="stage in ruleStageModel(row as Rule).stages" :key="stage.stage">
                    <div class="lock-stage">
                      <div class="lock-stage-head" :class="`lock-stage-head--s${stage.stage}`">{{ stage.title }}</div>
                      <!-- TCP 规则阶段 2/3 恒灰态「不适用」（L4 无 CC 防护/WAF 引擎面，绑定侧已门）——
                           组有无均不落「未启用」（未启用=可绑未绑，语义不同） -->
                      <div v-if="row.protocol === 'tcp' && stage.stage >= 2" class="lock-stage-line lock-stage-empty">{{ t('common.app.rules.list.stageNotApplicable') }}</div>
                      <!-- 四阶段恒出（2026-09-21 用户裁定：与流程弹框同口径）——空阶段灰态「未启用」不再整段缺席 -->
                      <div v-else-if="stage.groups.length === 0" class="lock-stage-line lock-stage-empty">{{ t('common.app.rules.common.notEnabled') }}</div>
                      <!-- 按策略分小组（2026-09-21 用户裁定）：策略名做弱化小标题，该策略的阶段能力行
                           （含拦截页行）逐行挂其下，信息密度与流程弹框面板一致；单策略绑定时免分组框
                           保持紧凑。阶段 3 的 WAF 模式由投影首行（WAF（拦截/检测/仅自定义））承载，
                           不再单独渲染 mode tag -->
                      <template v-else>
                        <div
                          v-for="group in stage.groups"
                          :key="group.key"
                          class="lock-policy-group"
                          :class="{ 'is-compact': stage.groups.length === 1, 'is-disabled': !group.enabled }"
>
                          <div class="lock-policy-head">
                            <span class="lock-policy-name" :title="defaultPresetRowLabel(group, 'name', t)">{{ defaultPresetRowLabel(group, 'name', t) }}</span>
                          </div>
                          <div v-for="row in group.rows" :key="row.label" class="lock-stage-row">
                            <span class="lock-row-label">{{ row.label }}</span>
                            <span class="lock-row-detail" :title="row.detail">{{ row.detail }}</span>
                          </div>
                        </div>
                      </template>
                    </div>
                  </template>
                  <div class="lock-summary-hint"><el-button size="default" link type="primary" @click="openFlowFromLock(row as Rule)">{{ t('common.app.rules.list.viewFullFlow') }}</el-button></div>
                </div>
              </el-popover>
              <!-- 规则名入口复用 AccessibleLink：手写 <a role=button> 缺按键自动重复
                   守卫与统一焦点环（同页曾有两套键盘语义） -->
              <AccessibleLink class="rule-name-link" :title="row.name" @click="viewConfig(row as Rule)">{{ row.name }}</AccessibleLink>
            </div>
          </template>
        </el-table-column>
        <el-table-column prop="domain" :label="t('common.app.rules.common.domain')" :min-width="colW.domain" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="domain">{{ row.domain || '-' }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('common.app.rules.common.protocol')" :width="colW.protocol">
          <template #default="{ row }">
            <StatusTag :tone="protocolTone(row.protocol, row.enable_tls)">
              {{ row.protocol === 'tcp' ? 'TCP' : (row.enable_tls ? 'HTTPS' : 'HTTP') }}
            </StatusTag>
          </template>
        </el-table-column>
        <el-table-column :label="t('common.app.rules.common.lbPolicy')" :width="colW.policy" show-overflow-tooltip>
          <template #default="{ row }">
            <span>{{ getStrategyLabel(row.strategy) }}</span>
          </template>
        </el-table-column>
        <el-table-column class-name="is-num" prop="listen_port" :label="t('common.app.rules.common.port')" :width="colW.port">
          <template #default="{ row }">
            <span class="port">{{ row.listen_port }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('common.app.rules.common.upstreamType')" :width="colW.upstreamType">
          <template #default="{ row }">
            <StatusTag :tone="dynamicDnsTone(row.dynamic_dns)">
              {{ row.dynamic_dns ? t('common.app.rules.list.dnsDynamic') : t('common.app.rules.list.dnsStatic') }}
            </StatusTag>
          </template>
        </el-table-column>
        <el-table-column label="TLS" :width="colW.tls">
          <template #default="{ row }">
            <el-popover
              v-if="row.enable_tls"
              placement="top"
              trigger="hover"
              :width="280"
              :popper-options="popperViewportSafe"
              :disabled="!certInfoMap[row.caddy_id]"
>
              <template #reference>
                <StatusTag :tone="tlsTone({ tlsSource: row.tls_source, certStatus: certInfoMap[row.caddy_id]?.status, hasCertInfo: certInfoMap[row.caddy_id] !== undefined, certInfoError, jobStatus: certJobMap[row.caddy_id]?.status })" class="tls-tag">
                  {{ tlsTagLabel(row as Rule) }}
                </StatusTag>
              </template>
              <div class="cert-tooltip" v-if="certInfoMap[row.caddy_id]">
                <div class="popover-title">{{ t('common.app.rules.list.certInfoTitle') }}</div>
                <div class="cert-row">
                  <span class="cert-label">{{ t('common.app.rules.list.certSourceLabel') }}</span>
                  <StatusTag :tone="certSourceTone(certInfoMap[row.caddy_id]?.source)">
                    {{ certInfoMap[row.caddy_id]?.source === 'manual' ? t('common.app.rules.wizard.manualUpload') : t('common.app.rules.wizard.acmeAuto') }}
                  </StatusTag>
                </div>
                <div class="cert-row">
                  <span class="cert-label">{{ t('common.app.rules.common.domain') }}</span>
                  <span class="cert-value" :title="certInfoMap[row.caddy_id]?.domains">{{ certInfoMap[row.caddy_id]?.domains || '-' }}</span>
                </div>
                <div class="cert-row">
                  <span class="cert-label">{{ t('common.app.rules.list.certIssuerLabel') }}</span>
                  <span class="cert-value" :title="certInfoMap[row.caddy_id]?.issuer">{{ certInfoMap[row.caddy_id]?.issuer || '-' }}</span>
                </div>
                <div class="cert-row">
                  <span class="cert-label">{{ t('common.app.rules.list.certValidFrom') }}</span>
                  <span class="cert-value">{{ formatDate(certInfoMap[row.caddy_id]?.not_before || '') || '-' }}</span>
                </div>
                <div class="cert-row">
                  <span class="cert-label">{{ t('common.app.rules.list.certExpiryLabel') }}</span>
                  <span class="cert-value">{{ formatDate(certInfoMap[row.caddy_id]?.not_after || '') || '-' }}</span>
                </div>
                <div class="cert-row">
                  <span class="cert-label">{{ t('common.app.rules.wizard.daysRemaining') }}</span>
                  <!-- 有效期结论与色阶经单源（与向导、流程弹框同一口径）；天数不可得时显示「-」 -->
                  <span :class="['cert-days', certDaysConclusion(certInfoMap[row.caddy_id])?.tone ?? 'is-unknown']">
                    {{ certDaysConclusion(certInfoMap[row.caddy_id])?.text ?? '-' }}
                  </span>
                </div>
                <div class="cert-row" v-if="certInfoMap[row.caddy_id]?.error">
                  <span class="cert-label">{{ t('common.app.rules.list.certErrorLabel') }}</span>
                  <span class="cert-error" :title="certInfoMap[row.caddy_id]?.error">{{ certInfoMap[row.caddy_id]?.error }}</span>
                </div>
                <div class="cert-row" v-if="certInfoMap[row.caddy_id]?.status === 'valid' && certJobMap[row.caddy_id]?.status === 'failed'">
                  <span class="cert-label">{{ t('common.app.rules.list.certLastRenew') }}</span>
                  <span class="cert-error" :title="storedMessageText(certJobMap[row.caddy_id])"> {{ t('common.app.rules.list.failPrefix') }}{{ storedMessageText(certJobMap[row.caddy_id]) || t('common.app.rules.list.unknownError') }}</span>
                </div>
              </div>
            </el-popover>
            <span v-else class="text-secondary">-</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('common.app.rules.common.health')" :width="colW.health">
          <template #default="{ row }">
            <!-- 零启用上游的启用态规则：渲染层跳过（不发路由/不注册 logger），
                 与「已禁用」的「-」同形会让用户无法从列表区分「未发布」。 -->
            <el-tooltip :show-after="200"
              v-if="row.enabled && Array.isArray(row.upstreams) && getEnabledUpstreams(row as Rule).length === 0"
              :content="t('common.app.rules.list.unpublishedHint')"
              placement="top"
>
              <StatusTag tone="warning">{{ t('common.app.rules.list.statusUnpublished') }}</StatusTag>
            </el-tooltip>
            <el-popover v-else-if="row.enabled && healthStatus[row.caddy_id]" placement="top" trigger="hover" :width="240" :popper-options="popperViewportSafe">
              <template #reference>
                <StatusTag :tone="ruleHealthSummaryTone(healthStatus[row.caddy_id])" class="health-tag">
                  {{ getHealthLabel(healthStatus[row.caddy_id]) }}
                </StatusTag>
              </template>
              <div class="health-tooltip">
                <div class="popover-title">{{ t('common.app.rules.list.upstreamStatusTitle') }}</div>
                <template v-if="row.dynamic_dns">
                  <div v-for="(status, address) in healthStatus[row.caddy_id]?.upstreams || {}" :key="address" class="upstream-item">
                    <span class="upstream-address">{{ address }}</span>
                    <el-tooltip :show-after="200" v-if="status.unknown && status.dynamic" :content="t('common.app.rules.list.healthUnobservable')" placement="top"><span class="upstream-na">{{ t('common.app.rules.common.notApplicable') }}</span></el-tooltip>
                    <StatusTag v-else-if="status.unknown" tone="info">{{ t('common.app.rules.list.enabledPending') }}</StatusTag>
                    <el-icon v-else-if="status.degraded" class="upstream-degraded"><WarningFilled /></el-icon>
                    <el-icon v-else-if="status.healthy" class="upstream-healthy"><CircleCheckFilled /></el-icon>
                    <el-icon v-else class="upstream-unhealthy"><CircleCloseFilled /></el-icon>
                  </div>
                </template>
                <template v-else>
                  <div v-for="upstream in getEnabledUpstreams(row as Rule)" :key="upstream.id" class="upstream-item">
                    <div class="upstream-item-row">
                      <span class="upstream-address">{{ upstream.host }}:{{ upstream.port }}</span>
                      <span class="upstream-status">
                        <el-tooltip :show-after="200" v-if="getUpstreamHealthStatus(row.caddy_id, upstream).unknown && (getUpstreamHealthStatus(row.caddy_id, upstream).dynamic || (row.protocol === 'tcp' && !row.enable_active_health_check))" :content="t('common.app.rules.list.healthUnobservable')" placement="top"><span class="upstream-na">{{ t('common.app.rules.common.notApplicable') }}</span></el-tooltip>
                        <StatusTag v-else-if="getUpstreamHealthStatus(row.caddy_id, upstream).unknown" tone="info">{{ t('common.app.rules.list.enabledPending') }}</StatusTag>
                        <el-icon v-else-if="getUpstreamHealthStatus(row.caddy_id, upstream).degraded" class="upstream-degraded"><WarningFilled /></el-icon>
                        <el-icon v-else-if="getUpstreamHealthStatus(row.caddy_id, upstream).healthy" class="upstream-healthy"><CircleCheckFilled /></el-icon>
                        <el-icon v-else class="upstream-unhealthy"><CircleCloseFilled /></el-icon>
                        <span v-if="getUpstreamMetrics(row.caddy_id, upstream).fails > 0" class="upstream-fails"> {{ t('common.app.rules.list.failsCount', { n: getUpstreamMetrics(row.caddy_id, upstream).fails }) }}</span>
                      </span>
                    </div>
                  </div>
                </template>
                <!-- 路径规则自定义上游（2026-09-21 用户裁定）：仅自定义路由开启且路径规则携带上游时，
                     主上游之后按路径规则分组展示（健康/指标键同 host:port，复用既有查询函数） -->
                <template v-for="pathRule in healthPathRules(row as Rule)" :key="pathRule.id ?? pathRule.path">
                  <div v-if="pathRule.upstreams && pathRule.upstreams.length > 0" class="path-rule-health-group">
                    <div class="path-rule-health-title">{{ pathRule.path }}（{{ pathRule.match_type === 'exact' ? t('common.app.rules.common.exact') : t('common.app.rules.common.prefix') }}）</div>
                    <div v-for="pu in pathRule.upstreams" :key="`${pu.address}:${pu.port}`" class="upstream-item">
                      <div class="upstream-item-row">
                        <span class="upstream-address">{{ pu.address }}:{{ pu.port }}</span>
                        <span class="upstream-status">
                          <el-tooltip :show-after="200" v-if="getUpstreamHealthStatus(row.caddy_id, pathUpstreamRef(pu)).unknown && getUpstreamHealthStatus(row.caddy_id, pathUpstreamRef(pu)).dynamic" :content="t('common.app.rules.list.healthUnobservable')" placement="top"><span class="upstream-na">{{ t('common.app.rules.common.notApplicable') }}</span></el-tooltip>
                          <StatusTag v-else-if="getUpstreamHealthStatus(row.caddy_id, pathUpstreamRef(pu)).unknown" tone="info">{{ t('common.app.rules.list.enabledPending') }}</StatusTag>
                          <el-icon v-else-if="getUpstreamHealthStatus(row.caddy_id, pathUpstreamRef(pu)).degraded" class="upstream-degraded"><WarningFilled /></el-icon>
                          <el-icon v-else-if="getUpstreamHealthStatus(row.caddy_id, pathUpstreamRef(pu)).healthy" class="upstream-healthy"><CircleCheckFilled /></el-icon>
                          <el-icon v-else class="upstream-unhealthy"><CircleCloseFilled /></el-icon>
                          <span v-if="getUpstreamMetrics(row.caddy_id, pathUpstreamRef(pu)).fails > 0" class="upstream-fails"> {{ t('common.app.rules.list.failsCount', { n: getUpstreamMetrics(row.caddy_id, pathUpstreamRef(pu)).fails }) }}</span>
                        </span>
                      </div>
                    </div>
                  </div>
                </template>
              </div>
            </el-popover>
            <StatusTag v-else-if="!row.enabled" tone="info">-</StatusTag>
            <span v-else class="text-secondary">-</span>
          </template>
        </el-table-column>
        <!-- 时间列禁止截断（2026-11-26 用户裁定）：宽度按完整时间戳预算（无 min 折行），
             时间列不吃 show-overflow-tooltip（声明式省略只允许名称/域名列）。
             时间列必须排在更新者列之前：check:layout TB-23 按 /更新时间|Updated/ 表头取
             首个匹配列，en「Updated by」也命中，更新者在前会被误量其列宽（与安全策略 /
             拦截页两表同序）。 -->
        <el-table-column :label="t('common.app.rules.list.updatedAt')" class-name="is-time" :width="updatedAtColumnWidth">
          <template #default="{ row }">
            <span class="updated-time">{{ formatUpdatedTime(row.updated_at) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('common.app.rules.list.updatedBy')" :width="colW.updatedBy" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="updater-name">{{ getUpdaterName(row.updated_by || row.created_by) }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="t('common.app.rules.common.status')" :width="colW.status">
          <template #default="{ row }">
            <el-tooltip :show-after="200"
              :disabled="!isReadOnly && !isCertJobActive(certJobMap[row.caddy_id]?.status) && !ruleTogglePending[row.caddy_id]"
              :content="isReadOnly ? readOnlyMessage : ruleTogglePending[row.caddy_id] ? t('common.app.rules.list.togglePendingTooltip') : certJobLockTooltip(row as Rule, t('common.app.rules.list.certJobToggleLockTooltip'))"
>
              <div>
                <el-switch
                  v-model="row.enabled"
                  :loading="ruleTogglePending[row.caddy_id]"
                  :disabled="isReadOnly || isCertJobActive(certJobMap[row.caddy_id]?.status) || ruleTogglePending[row.caddy_id]"
                  :aria-label="t('common.app.rules.list.toggleStatusLabel', { name: row.name })"
                  @change="toggleRule(row as Rule)"
                  class="status-switch"
                />
              </div>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column :label="t('common.app.rules.common.actions')" :width="colW.actions" fixed="right">
          <template #default="{ row }">
            <div class="row-actions">
              <!-- 只读态（从节点/非管理员）全部渲染但禁用，tooltip 显示原因（authStore.readOnlyMessage 同构） -->
              <el-tooltip :show-after="200"
                :disabled="!isReadOnly && canEditRule(row as Rule)"
                :content="isReadOnly ? readOnlyMessage : certJobLockTooltip(row as Rule, t('common.app.rules.list.certJobEditLockTooltip'))"
>
                <div>
                <el-button type="primary" link size="small" @click="openWizard(row as Rule)" :disabled="isReadOnly || saving || !canEditRule(row as Rule)">
                    {{ t('common.app.rules.common.edit') }}
                  </el-button>
                </div>
              </el-tooltip>
              <el-tooltip :show-after="200" :disabled="!isReadOnly" :content="readOnlyMessage">
                <div>
                <el-button type="primary" link size="small" :disabled="isReadOnly || saving" @click="duplicateRule(row as Rule)">
                  {{ t('common.app.rules.common.copy') }}
                </el-button>
                </div>
              </el-tooltip>
              <!-- 访问日志入口两态：已开启=查看，只读用户同样可看（后端对全部登录用户开放读）；
                   未开启=禁用并说明原因 -->
              <el-button v-if="row.log_enabled" type="primary" link size="small" @click="openRuleLogDialog(row as Rule)">
                {{ t('common.app.rules.common.log') }}
              </el-button>
              <el-tooltip :show-after="200" v-else :content="t('common.app.rules.list.logDisabledTooltip')">
                <div>
                <el-button type="primary" link size="small" disabled>
                  {{ t('common.app.rules.common.log') }}
                </el-button>
                </div>
              </el-tooltip>
              <!-- TCP（阶段 0/1）与 HTTP 同入口；含 2/3 特征策略的拒绝由编辑器选择侧置灰 + 后端 400 承接 -->
              <el-tooltip :show-after="200" :disabled="!isReadOnly && !securityBindingsLoading && !securityBindingsError" :content="securityBindingsLoading ? t('common.app.rules.list.securityBindingsLoadingTip') : securityBindingsError ? t('common.app.rules.list.securityBindingsFailReloadTip') : readOnlyMessage">
                <div>
                <el-button type="primary" link size="small" :disabled="isReadOnly || saving || securityBindingsLoading || securityBindingsError || bindDialogOpening" @click="openBindDialog(row as Rule)">
                  {{ t('common.app.rules.common.security') }}
                </el-button>
                </div>
              </el-tooltip>
              <el-tooltip :show-after="200"
                :disabled="!isReadOnly && canDeleteRule(row as Rule) && certJobStatusOf(row as Rule) !== 'waiting_ca'"
                :content="isReadOnly ? readOnlyMessage : certJobLockTooltip(row as Rule, t('common.app.rules.list.certJobDeleteLockTooltip'))"
>
                <div>
                <el-button type="danger" link size="small" @click="deleteRule(row as Rule)" :disabled="isReadOnly || !canDeleteRule(row as Rule)">
                    {{ t('common.app.rules.common.delete') }}
                  </el-button>
                </div>
              </el-tooltip>
            </div>
          </template>
        </el-table-column>
        <template #empty>
          <EmptyState :description="t('common.app.rules.list.empty')" :image-size="80" />
        </template>
      </el-table>
      <TablePager
        v-model:current-page="currentPage"
        v-model:page-size="pageSize"
        :total="filteredRules.length"
      />
    </el-card>


    <!-- 宽度 960 = §26-1「复合编辑」档（向导步骤条 + 上游表格 + 预览）；顶边由全局 6vh 决定 -->
    <el-dialog v-model="wizardVisible" class="dlg-form" width="min(960px, 94vw)" :close-on-click-modal="false" :before-close="beforeWizardClose" @close="resetWizard" @open="wizardDraft.open" @opened="wizardDraft.settle">
      <template #header>
        <DialogHeader :icon="Connection" :title="editingRule ? t('common.app.rules.wizard.editRule') : (isCopyMode ? t('common.app.rules.wizard.copyRule') : t('common.app.rules.wizard.newRule'))"
          :subtitle="t('common.app.rules.list.pageSubtitle')" />
      </template>
      <el-steps :active="visualStepIndex" finish-status="success" align-center class="wizard-steps" :class="{ 'is-clickable': stepsClickable }">
        <el-step :title="t('common.app.rules.wizard.basicConfig')" :icon="InfoFilled" @click="jumpToStep(WIZARD_STEP.BASIC)" />
        <el-step v-if="showTlsStep" :title="t('common.app.rules.wizard.tlsConfig')" :icon="Lock" @click="jumpToStep(WIZARD_STEP.TLS)" />
        <el-step :title="t('common.app.rules.wizard.upstreamServers')" :icon="Connection" @click="jumpToStep(WIZARD_STEP.UPSTREAMS)" />
        <el-step v-if="showCustomRoutesStep" :title="t('common.app.rules.common.customRoutes')" :icon="Guide" @click="jumpToStep(WIZARD_STEP.CUSTOM_ROUTES)" />
        <el-step :title="t('common.app.rules.wizard.advancedOptions')" :icon="Setting" @click="jumpToStep(WIZARD_STEP.ADVANCED)" />
        <el-step :title="t('common.app.rules.wizard.previewSave')" :icon="Check" @click="jumpToStep(WIZARD_STEP.PREVIEW)" />
      </el-steps>

      <div class="wizard-content" @pointerdown.capture="wizardDraft.touch" @keydown.capture="wizardDraft.touch">
        <!-- Step 0: 基本配置 -->
        <div v-show="currentStep === WIZARD_STEP.BASIC" class="step-content">
          <!-- 说明按归属挂在字段下（2026-11-26 用户裁定：顶部整段说明无逻辑归属）：
               域名说明归域名、端口校验说明归端口、副本禁用提示归协议。 -->
          <el-form label-position="left" label-width="auto" :model="wizardForm" :disabled="saving">
            <el-form-item :label="t('common.app.rules.common.ruleName')" required>
              <el-input v-model="wizardForm.name" :placeholder="t('common.app.rules.wizard.nameExample')" maxlength="100" show-word-limit />
            </el-form-item>
            
            <!-- 原生表单行（2026-10-11 用户裁定：对齐统一走 el-form-item，弃自管标签行
                 ——后者曾因侧距与 el-form-item 不一致致 20px 漂移；radio-group 的 Firefox
                 label-for 控制台告警为 EP 上游已知形态，非用户可见） -->
            <el-form-item :label="t('common.app.rules.common.protocol')" required for="radio---0">
              <input type="text" id="radio---0" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
              <el-radio-group v-model="wizardForm.protocol" :aria-label="t('common.app.rules.common.protocol')">
                <el-radio value="http">HTTP</el-radio>
                <el-radio value="tcp">TCP</el-radio>
              </el-radio-group>
              <FormNote v-if="isCopyMode && wizardForm.protocol !== 'http'" block scope="field">
                <p>{{ t('common.app.rules.wizard.copyDisabledTip') }}</p>
              </FormNote>
            </el-form-item>

            <el-form-item :label="t('common.app.rules.common.domain')" required v-if="wizardForm.protocol === 'http'" class="domain-item">
              <el-input v-model="wizardForm.domain" :placeholder="t('common.app.rules.wizard.domainsExample')" />
              <FormNote block scope="field">
                <p>{{ t('common.app.rules.wizard.domainsHint') }}</p>
                <p v-if="isCopyMode">{{ t('common.app.rules.wizard.copyDomainTip') }}</p>
              </FormNote>
            </el-form-item>

            <el-form-item :label="t('common.app.rules.wizard.listenPort')" required>
              <el-input-number v-model="wizardForm.listen_port" :min="1" :max="65535" controls-position="right" @change="userExplicitPort = true" />
              <!-- 行内右置（§26-5）：端口提示是单句短说明，压在控件右侧、不加行 -->
              <FormNote v-if="portWarning" :text="portWarning" tone="warning" />
              <FormNote v-else-if="wizardForm.protocol === 'http'" :text="t('common.app.rules.wizard.portHintHttp')" />
              <FormNote v-else :text="t('common.app.rules.wizard.portHintTcp')" />
              <FormNote block scope="field">
                <p>{{ t('common.app.rules.wizard.portServerValidationHint') }}</p>
              </FormNote>
            </el-form-item>

            <el-form-item :label="t('common.app.rules.wizard.enableHttps')" v-if="wizardForm.protocol === 'http'">
              <el-switch v-model="wizardForm.enable_tls" :disabled="isCurrentRuleLocked" />
              <FormNote v-if="isCurrentRuleLocked" :text="t('common.app.rules.wizard.certJobTlsLockedHint')" tone="warning" />
              <FormNote v-else :text="t('common.app.rules.wizard.enableTlsTransport')" />
            </el-form-item>

            <el-form-item :label="t('common.app.rules.common.description')">
              <el-input v-model="wizardForm.description" type="textarea" :rows="3" :placeholder="t('common.app.rules.wizard.descHint')" maxlength="300" show-word-limit class="description-input" />
            </el-form-item>

            <el-form-item :label="t('common.app.rules.common.accessLog')" v-if="wizardForm.protocol === 'http'">
              <el-switch v-model="wizardForm.log_enabled" />
              <FormNote :text="t('common.app.rules.wizard.accessLogHint')" />
            </el-form-item>

          </el-form>
        </div>

        <!-- Step 1: TLS 配置 (仅当启用 HTTPS 时显示) -->
        <div v-show="currentStep === WIZARD_STEP.TLS" class="step-content">
          <div v-if="tlsDetailError && wizardForm.tls_source === 'manual'" class="info-note-bar">
            <span class="info-note-desc">{{ t('common.app.rules.wizard.certDetailManualBlockNote') }}</span>
            <el-button size="small" type="primary" plain :loading="tlsDetailLoading" @click="retryTlsDetail">{{ t('common.app.rules.cfg.reload') }}</el-button>
          </div>
          <el-form label-position="left" label-width="auto" :model="wizardForm" v-if="wizardForm.enable_tls && wizardForm.protocol === 'http'" :disabled="saving">
            <el-form-item :label="t('common.app.rules.wizard.certSource')" for="radio---1">
              <input type="text" id="radio---1" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
              <el-radio-group v-model="wizardForm.tls_source" :disabled="isCurrentRuleLocked" :aria-label="t('common.app.rules.wizard.certSource')">
                <el-radio value="manual">{{ t('common.app.rules.wizard.manualUpload') }}</el-radio>
                <el-radio value="acme_dns">{{ t('common.app.rules.wizard.acmeDnsAuto') }}</el-radio>
              </el-radio-group>
              <FormNote v-if="isCurrentRuleLocked" :text="t('common.app.rules.wizard.certJobSourceLockedHint')" tone="warning" />
            </el-form-item>
            <template v-if="wizardForm.tls_source === 'acme_dns'">
              <el-form-item :label="t('common.app.rules.wizard.dnsConfig')">
                <el-select v-model="wizardForm.acme_config_id" :placeholder="t('common.app.rules.wizard.dnsConfigPlaceholder')" style="width: var(--form-control-w-mid);">
                  <!-- 口径与下方 CA 下拉同源：启用项 ∪ 当前值（已禁用仅回显、置 disabled
                       不可新选；后端写侧要求 enabled=1，选禁用项保存必 400） -->
                  <el-option v-for="cfg in wizardCertConfigOptions" :key="cfg.id" :label="referencedOptionLabel(cfg)" :value="cfg.id" :disabled="!cfg.enabled" />
                </el-select>
                <FormNote v-if="certConfigsLoadError" :text="t('common.app.rules.msgs.dnsConfigLoadFail')" tone="warning" />
                <FormNote v-else :text="t('common.app.rules.wizard.dnsProviderMissingHint')" />
              </el-form-item>
              <el-form-item :label="t('common.app.rules.wizard.caProvider')">
                <el-select v-model="wizardForm.ca_provider_id" :placeholder="t('common.app.rules.common.systemDefault')" clearable style="width: var(--form-control-w-mid)">
                  <el-option :label="t('common.app.rules.common.systemDefault')" :value="0" />
                  <!-- 选项=启用 ∪ 当前值（已禁用项仅回显、置 disabled 不可新选；
                       口径单源 utils/caProviderOptions） -->
                  <el-option v-for="p in wizardCAProviderOptions" :key="p.id" :label="referencedOptionLabel(p)" :value="p.id" :disabled="!p.enabled" />
                </el-select>
                <FormNote :text="t('common.app.rules.wizard.caProviderHint')" />
              </el-form-item>
            </template>
            <template v-else>
              <el-form-item :label="t('common.app.rules.wizard.certificatePem')">
                <div class="cert-input-wrapper">
                  <el-input 
                    v-model="wizardForm.tls_cert" 
                    type="textarea" 
                    :rows="6" 
                    placeholder="-----BEGIN CERTIFICATE-----..." 
                    class="cert-textarea"
                    @blur="validateCertificate"
                  />
                  <el-button size="small" class="paste-btn" @click="pasteFromFile('cert')">
                    <el-icon><Document /></el-icon>{{ t('common.app.rules.wizard.pasteFromFile') }}
                  </el-button>
                </div>
              </el-form-item>
              <el-form-item :label="t('common.app.rules.wizard.privateKey')">
                <div class="cert-input-wrapper">
                  <el-input 
                    v-model="wizardForm.tls_key" 
                    type="textarea" 
                    :rows="6" 
                    :placeholder="wizardForm.tlsKeySet && !wizardForm.tls_key.trim() ? t('common.app.rules.wizard.keyHiddenPlaceholder') : '-----BEGIN PRIVATE KEY-----...'"
                    class="cert-textarea"
                    @blur="validateCertificate"
                  />
                  <el-button size="small" class="paste-btn" @click="pasteFromFile('key')">
                    <el-icon><Document /></el-icon>{{ t('common.app.rules.wizard.pasteFromFile') }}
                  </el-button>
                </div>
              </el-form-item>
              
              <!-- Certificate Info Display -->
              <div v-if="certInfo.valid || certInfo.warning || certInfo.error" class="cert-info-container">
                <div v-if="certInfo.valid" class="info-note-bar cert-info-alert" :class="{ 'is-warn': certWarnings.length > 0 }">
                  <span class="info-note-desc">{{ certInfo.warning ? t('common.app.rules.wizard.certVerifyPassedWarned') : t('common.app.rules.wizard.certVerifyPassed') }}</span>
                  <dl class="cert-facts">
                    <div class="cert-fact">
                      <dt>{{ t('common.app.rules.wizard.certDomainLabel') }}</dt>
                      <dd>{{ certInfo.domain }}</dd>
                    </div>
                    <div class="cert-fact">
                      <dt>{{ t('common.app.rules.wizard.certExpiryLabel') }}</dt>
                      <dd>{{ certInfo.expiryDate }}<span class="cert-fact-note" :class="certExpiryMood">{{ certExpiryText }}</span></dd>
                    </div>
                  </dl>
                  <ul v-if="certWarnings.length > 0" class="cert-warn-list">
                    <li v-for="item in certWarnings" :key="item">⚠️ {{ item }}</li>
                  </ul>
                </div>
                <div v-if="certInfo.error" class="info-note-bar cert-info-alert"><span class="info-note-desc">{{ certInfo.error }}</span></div>
              </div>
            </template>
            <el-form-item :label="t('common.app.rules.wizard.httpRedirect')">
              <el-switch v-model="wizardForm.tls_http_redirect" />
              <FormNote :text="t('common.app.rules.wizard.httpRedirectHint')" />
            </el-form-item>
          </el-form>
          <!-- 原「请先在基本配置中启用 HTTPS」说明框已删除：
               showTlsStep=protocol http && enable_tls 时本步才渲染，而该框 v-if 要
               !enable_tls——恒不可达的死模板。 -->
        </div>


        <!-- Step 2: 上游服务器 -->
        <div v-show="currentStep === WIZARD_STEP.UPSTREAMS" class="step-content">
          <el-form label-position="left" label-width="auto" :model="wizardForm" :disabled="saving">
            <div class="upstream-header">
              <span class="section-title">{{ t('common.app.rules.wizard.upstreamListTitle') }}</span>
              <el-button size="small" type="primary" @click="addUpstream" :disabled="wizardForm.upstreams.length >= MAX_UPSTREAM_ROWS || (wizardForm.dynamic_dns && wizardForm.upstreams.length >= 1)">
                <el-icon><Plus /></el-icon>{{ t('common.app.rules.wizard.addUpstream') }}
              </el-button>
            </div>

            <el-table :data="wizardForm.upstreams" border class="ds-table upstream-table" :fit="true">
              <el-table-column :label="t('common.app.rules.wizard.hostAddressRequired')" min-width="150">
                <template #default="{ row, $index }">
                  <el-input 
                    v-model="row.host" 
                    :placeholder="t('common.app.rules.common.ipOrDomain')" 
                    size="small" 
                    class="upstream-input"
                    :aria-label="t('common.app.rules.wizard.upstreamRowHost', { rowNumber: $index + 1 })"
                    :class="{ 'is-error': upstreamRowInvalid(row as UpstreamInput, $index) }"
                    @blur="upstreamTouched[$index] = true"
                  />
                </template>
              </el-table-column>
              <el-table-column :label="t('common.app.rules.common.port')" width="96">
                <template #default="{ row, $index }">
                  <el-input-number v-model="row.port" :min="1" :max="65535" size="small" controls-position="right" class="upstream-input-small" :class="{ 'is-error': upstreamRowMissingPort(row as UpstreamInput, $index) }" :aria-label="t('common.app.rules.wizard.upstreamRowPort', { rowNumber: $index + 1 })" @blur="upstreamTouched[$index] = true" />
                </template>
              </el-table-column>
              <el-table-column :label="t('common.app.rules.common.protocol')" width="88">
                <template #default="{ row, $index }">
                  <el-select v-model="row.protocol" size="small" :placeholder="t('common.app.rules.common.protocol')" :aria-label="t('common.app.rules.wizard.upstreamRowProtocol', { rowNumber: $index + 1 })">
                    <template v-if="wizardForm.protocol === 'tcp'">
                      <el-option value="tcp" label="TCP" />
                      <el-option value="tls" label="TLS" />
                    </template>
                    <template v-else>
                      <el-option value="http" label="HTTP" />
                      <el-option value="https" label="HTTPS" />
                    </template>
                  </el-select>
                </template>
              </el-table-column>
              <el-table-column min-width="124" v-if="wizardForm.protocol === 'http'">
                <template #header>
                  {{ t('common.app.rules.wizard.originHostDomain') }}<FieldHelpIcon :content="t('common.app.rules.wizard.hostHeaderHint')" />
                </template>
                <template #default="{ row, $index }">
                  <el-tooltip :show-after="200" placement="top" :disabled="!wizardForm.dynamic_dns" :content="t('common.app.rules.msgs.duHostHeaderUnsupported')">
                    <el-input
                      v-model="row.origin_domain"
                      :placeholder="t('common.app.rules.wizard.hostHeaderLeaveEmpty')"
                      size="small"
                      class="upstream-input"
                      :aria-label="t('common.app.rules.wizard.upstreamRowOriginDomain', { rowNumber: $index + 1 })"
                      :disabled="wizardForm.dynamic_dns"
                    />
                  </el-tooltip>
                </template>
              </el-table-column>
              <el-table-column width="80">
                <template #header>
                  {{ t('common.app.rules.paths.weightPercent') }}<FieldHelpIcon :content="t('common.app.rules.wizard.weightHint')" />
                </template>
                <template #default="{ row, $index }">
                  <el-input-number v-model="row.weight" :min="1" :max="100" size="small" controls-position="right" class="upstream-input-small" :aria-label="t('common.app.rules.wizard.upstreamRowWeight', { rowNumber: $index + 1 })" :disabled="!row.enabled" @change="onWeightChange($index)" />
                </template>
              </el-table-column>
              <el-table-column width="104">
                <template #header>
                  {{ wizardForm.protocol === 'tcp' ? t('common.app.rules.wizard.maxConnections') : t('common.app.rules.wizard.maxRequests') }}<FieldHelpIcon :content="wizardForm.protocol === 'tcp'
                    ? t('common.app.rules.wizard.maxConnTcpHint')
                    : t('common.app.rules.wizard.maxRequestsHttpHint')" />
                </template>
                <template #default="{ row, $index }">
                  <el-tooltip :show-after="200" placement="top" :disabled="!wizardForm.dynamic_dns" :content="t('common.app.rules.wizard.duLimitNA', { field: wizardForm.protocol === 'tcp' ? t('common.app.rules.wizard.maxConnections') : t('common.app.rules.wizard.maxRequests') })">
                    <el-input-number v-model="row.max_connections" :min="RULE_NUMERIC_LIMITS.maxConnectionsMin" size="small" controls-position="right" class="upstream-input-small" :aria-label="t('common.app.rules.wizard.upRowField', { row: $index + 1, field: wizardForm.protocol === 'tcp' ? t('common.app.rules.wizard.maxConnections') : t('common.app.rules.wizard.maxRequests') })" :disabled="wizardForm.dynamic_dns" />
                  </el-tooltip>
                </template>
              </el-table-column>
              <el-table-column :label="t('common.app.rules.list.enabledCol')" width="52">
                <template #default="{ row, $index }">
                  <el-switch v-model="row.enabled" :aria-label="t('common.app.rules.wizard.upstreamRowEnable', { rowNumber: $index + 1 })" @change="onWeightChange($index)" />
                </template>
              </el-table-column>
              <el-table-column width="48">
                <template #default="{ $index }">
                  <el-button type="danger" link size="small" :aria-label="t('common.app.rules.wizard.deleteUpstreamRow', { rowNumber: $index + 1 })" @click="removeUpstream($index)">
                    <el-icon><Delete /></el-icon>
                  </el-button>
                </template>
              </el-table-column>
            </el-table>
            <!-- 本分区唯一说明块：动态域名模式的上游限制 + 表格级校验警示（不属于任何单个字段） -->
            <FormNote v-if="wizardForm.dynamic_dns || upstreamFieldWarning" block>
              <p v-if="wizardForm.dynamic_dns">{{ t('common.app.rules.wizard.dynamicUpstreamHint') }}</p>
              <p v-if="upstreamFieldWarning" class="port-warning">{{ upstreamFieldWarning }}</p>
            </FormNote>

            <template v-if="wizardForm.protocol === 'http'">
              <DialogSectionHeader :title="t('common.app.rules.wizard.routeBackendCompat')" />
              <el-form-item :label="t('common.app.rules.common.customRoutes')">
                <el-switch v-model="wizardForm.custom_routes_enabled" @change="onCustomRoutesToggle" />
                <FormNote :text="t('common.app.rules.wizard.customRoutesHint')" />
              </el-form-item>
              <!-- NTLM 兼容（2026-10-12 用户定稿）：与自定义路由同区（后端兼容域）；
                   开启后以 NTLM 接管形态锁定 7 字段（清单见 onNtlmToggle 弹框） -->
              <el-form-item>
                <template #label><span>{{ t('common.app.rules.wizard.ntlmCompat') }}<FieldHelpIcon popper-class="ntlm-help-popper">
                    <template #content>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.ntlmSceneHint') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.ntlmKnownLimits') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.ntlmKerberosHint') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.ntlmHttp2Hint') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.ntlmTakeoverHint') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.ntlmDoubleAuthHint') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.ntlmHttpsOriginHint') }}</div>
                    </template>
                  </FieldHelpIcon></span>
                </template>
                <el-switch :model-value="ntlmOn" @change="onNtlmToggle" />
                <FormNote :text="t('common.app.rules.wizard.ntlmHint')" />
              </el-form-item>

              <!-- 认证网关（forward_auth，NTLM 同款开关形态）：开启后全部请求
                   先经网关校验；配置项开启后展示（路径/身份头折叠在高级项） -->
              <el-form-item>
                <template #label><span>{{ t('common.app.rules.wizard.forwardAuthLabel') }}<FieldHelpIcon popper-class="fa-help-popper">
                    <template #content>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.forwardAuthSceneHint') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.faKnownNotes') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.authGatewaySubrequestHint') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.ntlmHostRewriteHint') }}</div>
                      <div class="ntlm-help-line">{{ t('common.app.rules.wizard.authGatewayTrustedProxyHint') }}</div>
                    </template>
                  </FieldHelpIcon></span>
                </template>
                <el-switch :model-value="forwardAuthOn" @change="onForwardAuthToggle" />
                <FormNote :text="t('common.app.rules.wizard.authGatewayHint')" />
              </el-form-item>

              <template v-if="forwardAuthOn">
                <el-form-item :label="t('common.app.rules.wizard.gatewayAddress')" required>
                  <el-input
                    v-model="wizardForm.forward_auth_upstream"
                    :placeholder="t('common.app.rules.wizard.forwardAuthPlaceholder')"
                    clearable
                  />
                  <FormNote :text="t('common.app.rules.wizard.authGatewayAddrHint')" />
                </el-form-item>
                <el-form-item :label="t('common.app.rules.wizard.authPath')">
                  <el-input v-model="wizardForm.forward_auth_uri"  />
                  <FormNote :text="t('common.app.rules.wizard.forwardAuthPathHint')" />
                </el-form-item>
                <el-collapse class="fa-advanced-collapse">
                  <el-collapse-item :title="t('common.app.rules.wizard.identityHeadersAdvanced')" name="headers">
                    <el-input
                      v-model="wizardForm.forward_auth_copy_headers"
                      placeholder="Remote-User,Remote-Groups,Remote-Email,Remote-Name"
                      
                    />
                    <FormNote :text="t('common.app.rules.wizard.forwardAuthHeadersHint')" />
                  </el-collapse-item>
                </el-collapse>
              </template>
            </template>

            <DialogSectionHeader :title="t('common.app.rules.common.lbPolicy')" />

            <div class="strategy-cards" role="radiogroup" :aria-label="t('common.app.rules.common.lbPolicy')">
              <el-tooltip :show-after="200"
                v-for="card in strategyCardOptions"
                :key="card.value"
                placement="top"
                :disabled="!ntlmOn || card.value === 'cookie'"
                :content="t('common.app.rules.wizard.ntlmLocked')"
>
                <div
                  class="strategy-card"
                  :class="{ active: wizardForm.strategy === card.value, locked: strategyLocked(card.value) }"
                  role="radio"
                  :aria-checked="wizardForm.strategy === card.value"
                  :aria-disabled="strategyLocked(card.value)"
                  :tabindex="strategyTabindex(card.value)"
                  :ref="(el: unknown) => setStrategyCardRef(card.value, el)"
                  @click="selectStrategy(card.value)"
                  @keydown="onStrategyKeydown($event)"
                  @keydown.enter.prevent="activateOnce($event, () => selectStrategy(card.value))"
                  @keydown.space.prevent="activateOnce($event, () => selectStrategy(card.value))"
>
                  <div class="strategy-card-head">
                    <span class="strategy-card-icon" aria-hidden="true">
                      <el-icon><component :is="strategyIcon(card.value)" /></el-icon>
                    </span>
                    <span class="strategy-card-title">{{ card.title }}</span>
                    <span class="strategy-card-mark" aria-hidden="true">
                      <el-icon v-if="ntlmOn && card.value === 'cookie'" class="strategy-lock-icon"><Lock /></el-icon>
                      <el-icon v-else-if="wizardForm.strategy === card.value" class="strategy-check-icon"><Check /></el-icon>
                    </span>
                  </div>
                  <div class="strategy-card-desc">{{ card.desc }}</div>
                </div>
              </el-tooltip>
            </div>


            <DialogSectionHeader :title="t('common.app.rules.wizard.healthCheck')" />

            <!-- 三个健康阈值控件均不设上限：后端只校验 ≥1（handlers.go），
                 带外合法值（API/MCP 写入 20）不得在编辑触碰控件时被静默夹到 10。 -->
            <el-form-item :label="t('common.app.rules.wizard.failThreshold')">
              <el-input-number v-model="wizardForm.health_check_unhealthy_threshold" :min="1" controls-position="right" style="width: var(--form-control-w-short);" />
              <FormNote :text="t('common.app.rules.wizard.unhealthyThresholdHint')" />
            </el-form-item>


            <el-form-item :label="t('common.app.rules.wizard.checkInterval')">
              <el-input-number v-model="wizardForm.health_check_interval" :min="RULE_NUMERIC_LIMITS.healthCheckIntervalMin" controls-position="right" style="width: var(--form-control-w-short);" />
              <FormNote :text="t('common.app.rules.wizard.checkIntervalHint')" />
            </el-form-item>

            <template v-if="wizardForm.protocol === 'http'">
              <el-form-item :label="t('common.app.rules.wizard.activeCheck')">
                <div class="active-check-control">
                  <el-switch v-model="wizardForm.enable_active_health_check" :disabled="ntlmOn" />
                  <TakeoverBadge v-if="ntlmOn" />
                  <FormNote :text="ntlmOn
                    ? t('common.app.rules.wizard.activeCheckNtlmOffHint')
                    : (wizardForm.enable_active_health_check ? t('common.app.rules.wizard.activeCheckHint') : t('common.app.rules.wizard.passiveOnlyHint'))" />
                </div>
              </el-form-item>

              <!-- 混合回源域名 + 主动检查提示（2026-10-10 用户裁定）：探测不感知
                   逐上游回源域名（引擎硬墙：probe 不走处理链、replacer 无提供者），
                   统一 Host 探测可能误摘按域名严格校验的后端节点 -->
              <FormNote v-if="mixedOriginActiveCheckWarn" block tone="warning"><p>{{ t('common.app.rules.wizard.mixedOriginCheckHint') }}</p></FormNote>

              <template v-if="wizardForm.enable_active_health_check">
                <el-form-item :label="t('common.app.rules.wizard.probeTimeout')">
                  <el-input-number v-model="wizardForm.health_check_timeout" :min="RULE_NUMERIC_LIMITS.healthCheckTimeoutMin" controls-position="right" style="width: var(--form-control-w-short);" />
                  <FormNote :text="t('common.app.rules.wizard.probeTimeoutSuffix')" />
                </el-form-item>
                <el-form-item :label="t('common.app.rules.wizard.checkPath')">
                  <el-input v-model="wizardForm.health_check_path" :placeholder="t('common.app.rules.paths.defaultSlash')" style="width: var(--form-control-w-mid);" />
                  <FormNote :text="t('common.app.rules.wizard.checkPathHint')" />
                </el-form-item>
                <el-form-item :label="t('common.app.rules.wizard.healthCheckDomain')">
                  <el-input v-model="wizardForm.health_check_host" :placeholder="t('common.app.rules.wizard.healthCheckDomainHint')" style="width: var(--form-control-w-long);" />
                  <FormNote :text="t('common.app.rules.wizard.checkHostHint')" />
                </el-form-item>
                <el-form-item :label="t('common.app.rules.wizard.recoverThreshold')">
                  <el-input-number v-model="wizardForm.health_check_healthy_threshold" :min="1" controls-position="right" style="width: var(--form-control-w-short);" />
                  <FormNote :text="t('common.app.rules.wizard.recoverSuffix')" />
                </el-form-item>
              </template>
            </template>

            <template v-if="wizardForm.protocol === 'tcp'">
              <el-form-item :label="t('common.app.rules.wizard.activeCheck')">
                <div class="active-check-control">
                  <el-switch v-model="wizardForm.enable_active_health_check" />
                  <FormNote :text="wizardForm.enable_active_health_check ? t('common.app.rules.wizard.upstreamProbeHint') : t('common.app.rules.wizard.passiveOnlyHint')" />
                </div>
              </el-form-item>

              <template v-if="wizardForm.enable_active_health_check">
                <el-form-item :label="t('common.app.rules.wizard.probeTimeout')">
                  <el-input-number v-model="wizardForm.health_check_timeout" :min="RULE_NUMERIC_LIMITS.healthCheckTimeoutMin" controls-position="right" style="width: var(--form-control-w-short);" />
                  <FormNote :text="t('common.app.rules.wizard.probeTimeoutSuffix')" />
                </el-form-item>
                <el-form-item :label="t('common.app.rules.wizard.checkPort')">
                  <el-input-number v-model="wizardForm.tcp_health_check_port" :min="0" :max="65535" controls-position="right" style="width: var(--form-control-w-short);" />
                  <FormNote :text="t('common.app.rules.wizard.checkPortHint')" />
                </el-form-item>
                <el-form-item :label="t('common.app.rules.wizard.recoverThreshold')">
                  <el-input-number v-model="wizardForm.health_check_healthy_threshold" :min="1" controls-position="right" style="width: var(--form-control-w-short);" />
                  <FormNote :text="t('common.app.rules.wizard.recoverSuffix')" />
                </el-form-item>
              </template>
            </template>
          </el-form>
        </div>

        <!-- Step 3: 自定义路由（仅 HTTP 且启用时显示） -->
        <div v-show="currentStep === WIZARD_STEP.CUSTOM_ROUTES" class="step-content">
          <PathRulesEditor v-if="showCustomRoutesStep" v-model="wizardForm.path_rules" />
        </div>

        <!-- Step 4: 高级选项（2026-11-26 用户裁定：单列纵向节奏，行距 12 / 分区 24；
             分区合并——「DNS 服务器 + 动态上游」「压缩 + 上游兼容」各为一个分区，
             减少标题数量；说明行内优先，剩余宽度足够时不提前折行） -->
        <div v-show="currentStep === WIZARD_STEP.ADVANCED" class="step-content">
          <el-form label-position="left" label-width="auto" :model="wizardForm" class="advanced-grid" :disabled="saving">
            <template v-if="wizardForm.protocol === 'http'">
              <!-- 分区 1：DNS 服务器 + 动态上游（同一个 DNS 解析子树，合并为一个标题） -->
              <DialogSectionHeader :title="`${t('common.app.rules.wizard.dnsServers')} · ${t('common.app.rules.wizard.dynamicUpstreams')}`" />

              <el-form-item :label="t('common.app.rules.wizard.enableDns')">
                <el-switch v-model="wizardForm.enable_dns_server" />
                <FormNote :text="t('common.app.rules.wizard.dnsForwardHint')" />
              </el-form-item>

              <template v-if="wizardForm.enable_dns_server">
                <el-form-item :label="t('common.app.rules.wizard.dnsServers')">
                  <el-input v-model="wizardForm.dns_server" :placeholder="t('common.app.rules.wizard.dnsServersPlaceholder')" style="width: var(--form-control-w-long);" />
                  <FormNote :text="t('common.app.rules.wizard.dnsServersHint')" />
                </el-form-item>
              </template>

              <el-form-item :label="t('common.app.rules.wizard.enableDynamicUpstreams')">
                <el-switch v-model="wizardForm.dynamic_dns" @change="onDynamicDnsToggle" />
                <FormNote :text="t('common.app.rules.wizard.dynamicDnsHint')" />
              </el-form-item>

              <template v-if="wizardForm.dynamic_dns">
                <el-form-item :label="t('common.app.rules.wizard.protocolStack')">
                  <el-checkbox-group v-model="wizardForm.dns_family" style="width: 200px;" :aria-label="t('common.app.rules.wizard.protocolStack')">
                    <el-checkbox value="ipv4">IPv4</el-checkbox>
                    <el-checkbox value="ipv6">IPv6</el-checkbox>
                  </el-checkbox-group>
                </el-form-item>
              </template>

              <!-- 分区 2：压缩 + 上游兼容（同属「回源编码/协议兼容」开关组） -->
              <DialogSectionHeader :title="`${t('common.app.rules.wizard.compressionTitle')} · ${t('common.app.rules.wizard.upstreamCompatTitle')}`" />

              <el-form-item :label="t('common.app.rules.wizard.enableCompression')">
                <el-switch v-model="wizardForm.enable_compress" />
                <FormNote :text="t('common.app.rules.wizard.compressionHint')" />
              </el-form-item>
              <el-form-item v-if="wizardForm.enable_compress" :label="t('common.app.rules.wizard.compressionType')" for="radio---2">
                <input type="text" id="radio---2" aria-hidden="true" tabindex="-1" autocomplete="off" style="display:none">
                <el-radio-group v-model="compressType" :aria-label="t('common.app.rules.wizard.compressionType')">
                  <el-radio value="gzip">gzip</el-radio>
                  <el-radio value="zstd">{{ t('common.app.rules.wizard.zstdOption') }}</el-radio>
                </el-radio-group>
              </el-form-item>

              <!-- 上游兼容：通用强制 HTTP/1.1（https 上游禁 ALPN h2）；
                   NTLM 接管时由开关锁定为开，呈灰态 -->
              <el-form-item :label="t('common.app.rules.wizard.forceHttp11')">
                <div class="active-check-control">
                  <el-switch v-model="wizardForm.upstream_force_http1" :active-value="1" :inactive-value="0" :disabled="ntlmOn" />
                  <TakeoverBadge v-if="ntlmOn" />
                  <FormNote :text="t('common.app.rules.wizard.http2UpgradeHint')" />
                </div>
              </el-form-item>

              <DialogSectionHeader :title="t('common.app.rules.wizard.proxyTimeout')" />
              <ProxyTimeoutFields :value="wizardForm" :inherit-label="t('common.app.rules.common.global')" :field-overrides="proxyTimeoutFieldOverrides" @update="updateRuleProxyTimeout" />

              <DialogSectionHeader :title="t('common.app.rules.wizard.securityHeadersTitle')" />

              <el-form-item :label="t('common.app.rules.wizard.securityHeaderMode')">
                <el-radio-group :model-value="securityHeaderMode" :aria-label="t('common.app.rules.wizard.securityHeaderMode')" @update:model-value="onSecurityHeaderModeChange">
                  <el-radio-button value="off">{{ t('common.app.rules.common.off') }}</el-radio-button>
                  <el-radio-button value="baseline">{{ t('common.app.rules.wizard.securityHeaderModeBaseline') }}</el-radio-button>
                  <el-radio-button value="custom">{{ t('common.app.rules.wizard.securityHeaderModeCustom') }}</el-radio-button>
                </el-radio-group>
                <FormNote :text="t('common.app.rules.wizard.securityHeaderModeHint')" />
              </el-form-item>

              <template v-if="securityHeaderMode !== 'off'">
              <el-form-item :label="t('common.app.rules.wizard.securityHeaderSniff')">
                <el-switch v-model="wizardForm.security_headers_x_content_type_options" active-value="nosniff" inactive-value="off" />
                <FormNote :text="t('common.app.rules.wizard.securityHeaderSniffHint')" />
              </el-form-item>

              <el-form-item :label="t('common.app.rules.wizard.securityHeaderReferrer')">
                <el-switch v-model="wizardForm.security_headers_referrer_policy" active-value="strict-origin-when-cross-origin" inactive-value="off" />
                <FormNote :text="t('common.app.rules.wizard.securityHeaderReferrerHint')" />
              </el-form-item>

              <el-form-item :label="t('common.app.rules.wizard.securityHeaderFrame')">
                <el-select v-model="wizardForm.security_headers_x_frame_options" style="width: var(--form-control-w-short);">
                  <el-option :label="t('common.app.rules.common.off')" value="off" />
                  <el-option :label="t('common.app.rules.wizard.securityHeaderFrameSameOrigin')" value="SAMEORIGIN" />
                  <el-option :label="t('common.app.rules.wizard.securityHeaderFrameDeny')" value="DENY" />
                </el-select>
                <FormNote :text="t('common.app.rules.wizard.securityHeaderFrameHint')" />
              </el-form-item>

              <el-form-item :label="t('common.app.rules.wizard.securityHeaderHsts')">
                <el-switch v-model="wizardForm.security_headers_hsts_enabled" :active-value="1" :inactive-value="0" :disabled="hstsSwitchDisabled(wizardForm.enable_tls, wizardForm.security_headers_hsts_enabled)" @change="onHstsToggle" />
                <FormNote v-if="!wizardForm.enable_tls" :text="t('common.app.rules.wizard.securityHeaderHstsTlsHint')" tone="warning" />
                <FormNote v-else :text="t('common.app.rules.wizard.securityHeaderHstsHint')" />
              </el-form-item>

              <template v-if="wizardForm.security_headers_hsts_enabled === 1">
                <el-form-item :label="t('common.app.rules.wizard.securityHeaderHstsMaxAge')">
                  <el-input-number v-model="wizardForm.security_headers_hsts_max_age" :min="0" :max="63072000" controls-position="right" style="width: var(--form-control-w-short);" :disabled="!wizardForm.enable_tls" />
                  <FormNote :text="t('common.app.rules.wizard.securityHeaderHstsMaxAgeHint')" />
                </el-form-item>
                <el-form-item :label="t('common.app.rules.wizard.securityHeaderHstsInclude')">
                  <el-switch v-model="wizardForm.security_headers_hsts_include_subdomains" :active-value="1" :inactive-value="0" :disabled="!wizardForm.enable_tls" />
                  <FormNote :text="t('common.app.rules.wizard.securityHeaderHstsIncludeHint')" tone="warning" />
                </el-form-item>
              </template>

              <el-form-item label="CSP">
                <el-select v-model="wizardForm.security_headers_csp_mode" style="width: var(--form-control-w-long);">
                  <el-option :label="t('common.app.rules.common.off')" value="off" />
                  <el-option :label="t('common.app.rules.wizard.securityHeaderCspReportOnly')" value="report-only" />
                  <el-option :label="t('common.app.rules.wizard.securityHeaderCspEnforce')" value="enforce" />
                </el-select>
                <FormNote block scope="field">
                  <p>{{ t('common.app.rules.wizard.securityHeaderCspHint') }}</p>
                </FormNote>
              </el-form-item>

              <el-form-item v-if="wizardForm.security_headers_csp_mode !== 'off'" :label="t('common.app.rules.wizard.securityHeaderCspValue')">
                <el-input v-model="wizardForm.security_headers_csp_value" type="textarea" :rows="3" />
                <FormNote block scope="field">
                  <p>{{ t('common.app.rules.wizard.securityHeaderCspValueHint') }}</p>
                </FormNote>
              </el-form-item>
              </template>
            </template>

            <template v-if="wizardForm.protocol === 'http' || wizardForm.protocol === 'tcp'">
              <DialogSectionHeader :title="t('common.app.rules.wizard.connectRetry')" />

              <el-form-item>
                <template #label>{{ t('common.app.rules.wizard.retryWindow') }}
                </template>
                <el-input-number v-model="wizardForm.tcp_try_duration" :min="ntlmOn ? -1 : 0" :max="60000" controls-position="right" style="width: var(--form-control-w-short);" :disabled="ntlmOn" />
                <TakeoverBadge v-if="ntlmOn" />
                <FormNote :text="ntlmOn
                  ? t('common.app.rules.wizard.retryWindowNtlmHint')
                  : (wizardForm.protocol === 'tcp'
                      ? t('common.app.rules.wizard.retryWindowTcpHint')
                      : t('common.app.rules.wizard.retryWindowHint'))" />
              </el-form-item>

              <el-form-item :label="t('common.app.rules.wizard.retryInterval')">
                <el-input-number v-model="wizardForm.tcp_try_interval" :min="(wizardForm.tcp_try_duration || 0) > 0 ? 1 : 0" :max="RULE_NUMERIC_LIMITS.tcpTryIntervalMax" controls-position="right" style="width: var(--form-control-w-short);" :disabled="ntlmOn || (wizardForm.tcp_try_duration || 0) <= 0" />
                <TakeoverBadge v-if="ntlmOn" />
                <FormNote :text="ntlmOn ? t('common.app.rules.wizard.retryDisabledIntervalIgnoredHint') : ((wizardForm.tcp_try_duration || 0) <= 0 ? t('common.app.rules.wizard.retryIntervalOffHint') : t('common.app.rules.wizard.retryIntervalHint'))" />
              </el-form-item>

              <el-form-item v-if="wizardForm.protocol === 'tcp'" label="PROXY V2">
                <el-switch v-model="wizardForm.tcp_proxy_protocol" />
                <!-- 字段级说明块（§27.36.1 说明挂字段）：PROXY v2 采信规则是多句
                     长说明，只解释本开关，不再挂在连接重试分区标题下 -->
                <FormNote block scope="field">
                  <p>{{ t('common.app.rules.wizard.proxyV2Hint') }}</p>
                </FormNote>
              </el-form-item>
            </template>

            <DialogSectionHeader :title="t('common.app.rules.wizard.caddyGlobalOverride')" />

            <el-form-item :label="t('common.app.rules.wizard.bodySize')">
              <el-input-number v-model="wizardForm.request_body_max_size_mb" :min="0" :max="1024" controls-position="right" style="width: var(--form-control-w-short);" />
              <FormNote :text="t('common.app.rules.wizard.bodySizeHint')" />
            </el-form-item>

            <el-form-item :label="t('common.app.rules.wizard.keepaliveTimeout')">
              <!-- 不设上限：后端只拒绝负值（rules.go），带外合法值（API/MCP 写入 7200）
                   在编辑时不得被控件静默夹到 3600 —— 与 ProxyTimeoutFields 同口径。 -->
              <el-input-number v-model="wizardForm.upstream_keepalive_timeout" :min="0" controls-position="right" style="width: var(--form-control-w-short);" :disabled="ntlmOn" />
              <TakeoverBadge v-if="ntlmOn" />
              <FormNote :text="ntlmOn ? t('common.app.rules.wizard.ntlmLockedNote') : t('common.app.rules.wizard.keepaliveTimeoutHint')" />
            </el-form-item>
          </el-form>
        </div>

        <!-- Step 5: 预览保存 -->
        <div v-show="currentStep === WIZARD_STEP.PREVIEW" class="step-content">
          <!-- 副本默认禁用（同域名/同端口启用即被拦）：分区级说明块 -->
          <FormNote v-if="isCopyMode" block>
            <p>{{ t('common.app.rules.wizard.copyStatusTip') }}</p>
          </FormNote>
          <el-descriptions :title="t('common.app.rules.cfg.previewTitle')" :column="1" border>
            <el-descriptions-item :label="t('common.app.rules.common.ruleName')">{{ wizardForm.name }}</el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.common.protocol')">
              <StatusTag :tone="protocolTone(wizardForm.protocol, wizardForm.enable_tls)">
                {{ wizardForm.protocol === 'tcp' ? 'TCP' : (wizardForm.enable_tls ? 'HTTPS' : 'HTTP') }}
              </StatusTag>
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.common.domain')" v-if="wizardForm.protocol === 'http'">{{ wizardForm.domain || '-' }}</el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.listenPort')">{{ wizardForm.listen_port }}</el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.common.lbPolicy')">{{ getStrategyLabel(wizardForm.strategy) }}</el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.ntlmCompat')" v-if="wizardForm.protocol === 'http' && ntlmOn">
              {{ t('common.app.rules.wizard.ntlmLockedSummary') }}
            </el-descriptions-item>
            <!-- 认证网关是上游步可配置项（全部请求先经网关校验）：预览是配置核对面，
                 缺行时「网关开没开、指向哪」只能保存后从查看器核对 -->
            <el-descriptions-item :label="t('common.app.rules.wizard.forwardAuthLabel')" v-if="wizardForm.protocol === 'http'">
              <template v-if="forwardAuthOn">{{ t('common.app.rules.common.on') }} · {{ wizardForm.forward_auth_upstream || '-' }} · {{ wizardForm.forward_auth_uri }}</template>
              <template v-else>{{ t('common.app.rules.common.off') }}</template>
            </el-descriptions-item>
            <!-- 健康检查行取自 utils/healthCheckSummary 单源：主动分支曾只打印
                 path/interval/timeout（HTTP）或探测端口（TCP），失败/恢复阈值只在
                 被动分支出现——预览自称配置核对面，改过的阈值必须同处可见。 -->
            <el-descriptions-item :label="t('common.app.rules.wizard.healthCheck')" v-if="wizardForm.protocol === 'http' || wizardForm.protocol === 'tcp'">
              {{ healthCheckSummary(wizardForm) }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.connectRetry')" v-if="wizardForm.protocol === 'http' || wizardForm.protocol === 'tcp'">
              <template v-if="(wizardForm.tcp_try_duration || 0) > 0">
                {{ t('common.app.rules.wizard.windowInterval', { a: wizardForm.tcp_try_duration || 0, b: wizardForm.tcp_try_interval || 0 }) }}
              </template>
              <template v-else-if="(wizardForm.tcp_try_duration || 0) < 0">{{ t('common.app.rules.wizard.disableRetryNtlm') }}</template>
              <template v-else>{{ wizardForm.protocol === 'tcp' ? t('common.app.rules.list.statusOff') : t('common.app.rules.wizard.defaultWindow5s') }}</template>
            </el-descriptions-item>
            <!-- 访问日志与连接重试都是高级步可编辑项：预览自称配置核对面，
                 漏项会让误配置只能保存后从单规则配置查看器发现 -->
            <el-descriptions-item :label="t('common.app.rules.common.accessLog')" v-if="wizardForm.protocol === 'http'">
              {{ wizardForm.log_enabled ? t('common.app.rules.common.on') : t('common.app.rules.common.off') }}
            </el-descriptions-item>
            <!-- 高级步其余可编辑项同为「配置核对面」成员：口径取自单规则配置
                 查看器与代理超时字段单源（utils/proxyTimeouts.ts），预览不另造
                 第二份文案——漏项会让误配置只能保存后才发现。 -->
            <el-descriptions-item :label="t('common.app.rules.wizard.bodySize')">
              {{ (wizardForm.request_body_max_size_mb || 0) > 0 ? `${wizardForm.request_body_max_size_mb}MB` : t('common.app.rules.common.globalDefault') }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.keepaliveTimeout')">
              {{ (wizardForm.upstream_keepalive_timeout || 0) > 0 ? `${wizardForm.upstream_keepalive_timeout}s` : t('common.app.rules.common.globalDefault') }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.proxyTimeout')" v-if="wizardForm.protocol === 'http'">
              {{ proxyTimeoutSummary(wizardForm) }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.securityHeadersTitle')" v-if="wizardForm.protocol === 'http'">
              {{ securityHeadersSummary(wizardForm) }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.forceHttp11')" v-if="wizardForm.protocol === 'http'">
              {{ wizardForm.upstream_force_http1 ? t('common.app.rules.common.on') : t('common.app.rules.common.off') }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.proxyProtocolV2')" v-if="wizardForm.protocol === 'tcp'">
              {{ wizardForm.tcp_proxy_protocol ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.dnsServers')" v-if="wizardForm.protocol === 'http'">
              <template v-if="wizardForm.enable_dns_server">
                {{ wizardForm.dns_server || t('common.app.rules.wizard.dnsServerDefault') }}
              </template>
              <template v-else>{{ t('common.app.rules.common.disable') }}</template>
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.dynamicUpstreams')" v-if="wizardForm.protocol === 'http'">
              <template v-if="wizardForm.dynamic_dns">
                {{ t('common.app.rules.wizard.dnsStackPrefix') }}{{ (() => { const families = wizardForm.dns_family || []; if (families.length === 2) return 'IPv4/IPv6'; if (families.includes('ipv4')) return 'IPv4'; if (families.includes('ipv6')) return 'IPv6'; return t('common.app.rules.wizard.stackNone'); })() }}）
              </template>
              <template v-else>{{ t('common.app.rules.list.statusOff') }}</template>
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.compression')" v-if="wizardForm.protocol === 'http'">
              {{ wizardForm.enable_compress ? compressType : t('common.app.rules.common.disable') }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.common.customRoutes')" v-if="wizardForm.protocol === 'http'">
              {{ customRoutesPreview() }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.tlsCertificate')" v-if="wizardForm.enable_tls">
              <div v-if="wizardForm.tls_source === 'acme_dns'">{{ certTypeLabels.auto }} ({{ caProviderLabel }})</div>
              <div v-else class="cert-preview-row">
                <span>{{ certTypeLabels.manual }}</span>
                <template v-if="certInfo.valid">
                  <StatusTag :tone="certExpiryTone(certInfo.daysUntilExpiry, certInfo.warning)">{{ certInfo.domain }}</StatusTag>
                  <span class="cert-preview-expiry">{{ t('common.app.rules.wizard.expiresColon') }}{{ certInfo.expiryDate }}</span>
                  <span class="cert-fact-note" :class="certExpiryMood">{{ certExpiryText }}</span>
                </template>
              </div>
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.httpRedirect')" v-if="wizardForm.enable_tls">
              {{ wizardForm.tls_http_redirect ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.common.status')">
              <StatusTag :tone="boolTone(wizardForm.enabled)">{{ wizardForm.enabled ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}</StatusTag>
            </el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.upstreamServers')" :span="1">
              <el-table class="ds-table" :data="wizardForm.upstreams" size="small" border>
                <el-table-column prop="host" :label="t('common.app.rules.wizard.host')" />
                <el-table-column prop="port" :label="t('common.app.rules.common.port')" width="80" />
                <el-table-column prop="protocol" :label="t('common.app.rules.common.protocol')" width="80">
                  <template #default="{ row }">
                    {{ row.protocol || 'http' }}
                  </template>
                </el-table-column>
                <el-table-column :label="t('common.app.rules.common.weight')" width="70">
                  <template #default="{ row }">{{ row.enabled ? `${weightPercent(wizardForm.upstreams, row)}%` : t('common.app.rules.list.statusOff') }}</template>
                </el-table-column>
                <el-table-column prop="max_connections" :label="wizardForm.protocol === 'http' ? t('common.app.rules.wizard.maxRequests') : t('common.app.rules.wizard.maxConnections')" width="100" />
                <el-table-column v-if="wizardForm.protocol === 'http'" :label="t('common.app.rules.wizard.originHostDomain')" min-width="130">
                  <template #default="{ row }">{{ row.origin_domain || '-' }}</template>
                </el-table-column>
                <el-table-column prop="enabled" :label="t('common.app.rules.common.status')" width="70">
                  <template #default="{ row }">
                    {{ row.enabled ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}
                  </template>
                </el-table-column>
              </el-table>
            </el-descriptions-item>
          </el-descriptions>
        </div>
      </div>

      <template #footer>
        <div class="wizard-footer">
          <el-button size="default" v-if="hasPreviousStep" :disabled="saving" @click="prevStep">
            <el-icon><ArrowLeft /></el-icon>{{ t('common.app.rules.wizard.prevStep') }}
          </el-button>
          <el-button size="default" v-if="hasNextStep" type="primary" :disabled="saving" @click="nextStep">
            {{ t('common.app.rules.wizard.nextStep') }}<el-icon><ArrowRight /></el-icon>
          </el-button>
          <el-button size="default" v-if="currentStep === WIZARD_STEP.PREVIEW" type="primary" :loading="saving" :disabled="tlsDetailError && wizardForm.tls_source === 'manual'" :title="tlsDetailError && wizardForm.tls_source === 'manual' ? t('common.app.rules.msgs.certDetailReloadTitleHint') : ''" @click="submitWizard">
            <span>{{ t('common.app.rules.wizard.saveRule') }}</span><el-icon style="margin-left: 6px;"><Check /></el-icon>
          </el-button>
        </div>
      </template>
    </el-dialog>

    <!-- View Config Dialog -->
    <!-- 查看配置：含表格 + 代码块（复合编辑）→ 960 档；顶边全局 6vh -->
    <el-dialog v-model="configDialogVisible" width="min(960px, 94vw)" :close-on-click-modal="true" @close="onConfigDialogClosed" class="dlg-form">
      <template #header>
        <DialogHeader :icon="Document" :title="t('common.app.rules.cfg.caddyConfig')"
          :subtitle="t('common.app.rules.cfg.previewHint')" />
      </template>
      <div v-if="configLoading" v-loading="configLoading" style="min-height: 200px;"></div>
      <el-result v-else-if="configLoadError" icon="error" :title="t('common.app.rules.cfg.caddyConfigLoadFail')" :sub-title="configLoadError">
        <template #extra><el-button size="default" type="primary" @click="retryViewConfig">{{ t('common.app.rules.common.retry') }}</el-button></template>
      </el-result>
      <div v-else-if="ruleConfig" class="config-view">
        <section class="dialog-panel">
          <DialogSectionHeader :title="t('common.app.rules.cfg.ruleInfo')" />
        <el-descriptions :column="2" border size="small" class="config-info">
          <el-descriptions-item :label="t('common.app.rules.cfg.ruleId')">{{ ruleConfig.caddy_id || '-' }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.common.ruleName')">{{ ruleConfig.name }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.common.domain')">{{ ruleConfig.domain || '-' }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.common.port')">{{ ruleConfig.listen_port }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.common.protocol')">
            <StatusTag :tone="protocolTone(ruleConfig.protocol, ruleConfig.enable_tls)">
              {{ ruleConfig.protocol === 'tcp' ? 'TCP' : (ruleConfig.enable_tls ? 'HTTPS' : 'HTTP') }}
            </StatusTag>
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.common.lbPolicy')">{{ getStrategyLabel(ruleConfig.strategy) }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.dynamicUpstreams')">{{ ruleConfig.dynamic_dns ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.dnsServers')" v-if="ruleConfig.protocol === 'http'">
            {{ ruleConfig.enable_dns_server ? (ruleConfig.dns_server || t('common.app.rules.cfg.dnsNotConfigured')) : t('common.app.rules.common.disable') }}
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.backendDomain')" v-if="ruleConfig.protocol === 'http'">{{ ruleConfig.host_header || '-' }}</el-descriptions-item>
          <el-descriptions-item label="TLS" v-if="ruleConfig.enable_tls">
            {{ ruleConfig.tls_http_redirect ? t('common.app.rules.cfg.tlsRedirectEnabled') : t('common.app.rules.common.enable') }}
            <span v-if="ruleConfig.tls_source === 'manual'">{{ t('common.app.rules.wizard.manualUploadParen') }}</span>
            <span v-else-if="ruleConfig.tls_source === 'acme_dns'">{{ t('common.app.rules.wizard.acmeAutoParen') }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="TLS" v-else>{{ t('common.app.rules.common.disable') }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.compression')" v-if="ruleConfig.protocol === 'http'">
            {{ ruleConfig.enable_compress ? (Array.isArray(ruleConfig.compress_types) ? ruleConfig.compress_types[0] : (ruleConfig.compress_types || 'gzip')) : t('common.app.rules.common.disable') }}
          </el-descriptions-item>
          <!-- 向导里能配的认证网关 / NTLM / 自定义路由 / 访问日志，查看器必须能核：
               缺行时保存后只能从原始 JSON 里找 -->
          <el-descriptions-item :label="t('common.app.rules.wizard.forwardAuthLabel')" v-if="ruleConfig.protocol === 'http'">
            <template v-if="ruleConfig.forward_auth_enabled === 1">{{ t('common.app.rules.common.enable') }} · {{ ruleConfig.forward_auth_upstream || '-' }} · {{ ruleConfig.forward_auth_uri }}</template>
            <template v-else>{{ t('common.app.rules.common.disable') }}</template>
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.ntlmCompat')" v-if="ruleConfig.protocol === 'http'">
            {{ ruleConfig.ntlm_compatible === 1 ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.common.customRoutes')" v-if="ruleConfig.protocol === 'http'">
            <template v-if="ruleConfig.custom_routes_enabled">{{ t('common.app.rules.cfg.pathRuleCount', { n: ruleConfig.path_rules.length }) }}</template>
            <template v-else>{{ t('common.app.rules.common.disable') }}</template>
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.common.accessLog')" v-if="ruleConfig.protocol === 'http'">
            {{ ruleConfig.log_enabled ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}
          </el-descriptions-item>
          <!-- 与向导预览同一份摘要单源（utils/healthCheckSummary）：主动行同样点名
               失败/恢复阈值，被动行只在未启用主动探测时补位。 -->
          <el-descriptions-item :label="t('common.app.rules.wizard.activeHealthCheck')" v-if="ruleConfig.enable_active_health_check">
            {{ activeHealthCheckSummary(ruleConfig) }}
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.activeHealthCheck')" v-else>{{ t('common.app.rules.common.notEnabled') }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.passiveHealthCheck')" v-if="!ruleConfig.enable_active_health_check">
            {{ passiveHealthCheckSummary(ruleConfig) }}
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.connectRetry')" v-if="ruleConfig.protocol === 'http' || ruleConfig.protocol === 'tcp'">
            <template v-if="ruleConfig.tcp_try_duration > 0">
              {{ t('common.app.rules.wizard.windowInterval', { a: ruleConfig.tcp_try_duration, b: ruleConfig.tcp_try_interval }) }}
            </template>
            <template v-else-if="ruleConfig.tcp_try_duration === -1">{{ t('common.app.rules.wizard.disableRetryNtlm') }}</template>
            <template v-else>{{ ruleConfig.protocol === 'tcp' ? t('common.app.rules.list.statusOff') : t('common.app.rules.wizard.defaultWindow5s') }}</template>
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.bodySize')">{{ (ruleConfig.request_body_max_size_mb || 0) > 0 ? ruleConfig.request_body_max_size_mb + 'MB' : t('common.app.rules.common.globalDefault') }}</el-descriptions-item>
            <el-descriptions-item :label="t('common.app.rules.wizard.keepaliveTimeout')">{{ (ruleConfig.upstream_keepalive_timeout || 0) > 0 ? ruleConfig.upstream_keepalive_timeout + 's' : t('common.app.rules.common.globalDefault') }}</el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.wizard.securityHeadersTitle')" v-if="ruleConfig.protocol === 'http'">
            {{ securityHeadersSummary(ruleConfig) }}
          </el-descriptions-item>
          <el-descriptions-item :label="t('common.app.rules.common.status')">
            <StatusTag :tone="boolTone(ruleConfig.enabled)">{{ ruleConfig.enabled ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}</StatusTag>
          </el-descriptions-item>
        </el-descriptions>
        </section>

        <section class="dialog-panel">
          <DialogSectionHeader :title="t('common.app.rules.wizard.upstreamServers')" />
        <el-table class="ds-table" :data="ruleConfig.upstreams" size="small" border v-if="ruleConfig.upstreams?.length">
          <el-table-column prop="host" :label="t('common.app.rules.wizard.hostAddress')" />
          <el-table-column class-name="is-num" prop="port" :label="t('common.app.rules.common.port')" />
          <el-table-column prop="protocol" :label="t('common.app.rules.common.protocol')">
            <template #default="{ row }">
              <StatusTag :tone="upstreamProtocolTone(row.protocol)">{{ row.protocol || 'http' }}</StatusTag>
            </template>
          </el-table-column>
          <el-table-column :label="t('common.app.rules.common.weight')">
            <template #default="{ row }">{{ weightPercent(ruleConfig?.upstreams, row) }}%</template>
          </el-table-column>
          <el-table-column class-name="is-num" prop="max_connections" :label="ruleConfig?.protocol === 'http' ? t('common.app.rules.wizard.maxRequests') : t('common.app.rules.wizard.maxConnections')" />
          <el-table-column v-if="ruleConfig?.protocol === 'http'" :label="t('common.app.rules.wizard.originHostDomain')">
            <template #default="{ row }">{{ row.origin_domain || '-' }}</template>
          </el-table-column>
          <el-table-column prop="enabled" :label="t('common.app.rules.common.status')">
            <template #default="{ row }">
              <StatusTag :tone="boolTone(row.enabled)">{{ row.enabled ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable') }}</StatusTag>
            </template>
          </el-table-column>
        </el-table>
        </section>

        <section class="dialog-panel">
          <DialogSectionHeader :title="t('common.app.rules.cfg.caddyConfigJson')" />
          <EmptyState v-if="ruleConfig.config_not_exists" :description="t('common.app.rules.msgs.configMissing')" :image-size="60" />
          <SyntaxHighlight v-else :content="JSON.stringify(ruleConfig.config, null, 2)" language="json" />
        </section>
      </div>
      <div v-else class="config-empty">
        <EmptyState :description="t('common.app.rules.cfg.noRuleConfig')" :image-size="60" />
      </div>
    </el-dialog>

    <!-- 访问日志：以表格/终端与统计为主（数据控制台）→ 1200 档；顶边全局 6vh -->
    <el-dialog
      v-model="ruleLogDialogVisible"
      width="min(1200px, 94vw)"
      destroy-on-close
      @opened="onRuleLogDialogOpened"
      @close="onRuleLogDialogClosed"
     class="dlg-form">
      <template #header>
        <DialogHeader :icon="Tickets" :title="t('common.app.rules.cfg.accessLogDialogTitle', { ruleName: ruleLogRuleName })" :subtitle="t('common.app.rules.list.accessLogTitle')" />
      </template>
      <div class="log-toolbar">
        <el-switch v-model="ruleLogAutoRefresh" :active-text="t('common.app.rules.cfg.autoRefresh')" />
        <LogToolbarActions :text="ruleLogContent" :paused="!ruleLogAutoRefresh" @update:paused="ruleLogAutoRefresh = !$event" />
        <el-button type="primary" :loading="ruleLogLoading" size="small" @click="refreshRuleLogs">
          <el-icon><RefreshRight /></el-icon>{{ t('common.app.rules.common.refresh') }}
        </el-button>
      </div>
      <el-tabs v-model="ruleLogTab" @tab-change="onRuleLogTabChange">
        <el-tab-pane :label="t('common.app.rules.common.log')" name="log">
          <div ref="ruleLogContainerRef" class="log-viewer" v-html="ruleLogHtml" />
        </el-tab-pane>
        <el-tab-pane :label="t('common.app.rules.common.stats')" name="stats">
          <div v-if="ruleLogStatsLoading || (!ruleLogStats && !ruleLogStatsError)" class="stats-state" aria-live="polite">
            <el-text type="info">{{ t('common.app.rules.cfg.statsLoading') }}</el-text>
            <el-skeleton :rows="6" animated />
          </div>
          <el-result
            v-else-if="ruleLogStatsError"
            icon="error"
            :title="t('common.app.rules.cfg.logStatsLoadFail')"
            :sub-title="ruleLogStatsError"
>
            <template #extra>
              <el-button size="default" type="primary" @click="startLogStats">{{ t('common.app.rules.common.retry') }}</el-button>
            </template>
          </el-result>
          <template v-else-if="ruleLogStats">
            <div class="stats-summary">
              <StatusTag tone="info">{{ t('common.app.rules.cfg.totalRequests', { n: ruleLogStats.total }) }}</StatusTag>
              <el-text type="info" size="small" style="margin-left: 8px;">{{ t('common.app.rules.cfg.logCoverageNote', { since: ruleLogStats.started_at }) }}</el-text>
            </div>
            <div class="stats-grid">
              <section class="dialog-panel stats-card">
                <DialogSectionHeader :title="t('common.app.rules.cfg.ipTop')" />
                <el-table class="ds-table" :data="ruleLogStats.top_ips" size="small" :show-header="false">
                  <el-table-column prop="value" show-overflow-tooltip />
                  <el-table-column class-name="is-num" prop="count" width="70">
                    <template #default="{ row }"><span class="stats-count">{{ row.count }}</span></template>
                  </el-table-column>
                  <template #empty><EmptyState :description="t('common.app.rules.common.noData')" :image-size="40" /></template>
                </el-table>
              </section>
              <section class="dialog-panel stats-card">
                <DialogSectionHeader :title="t('common.app.rules.cfg.clientTop')" />
                <el-table class="ds-table" :data="ruleLogStats.top_uas" size="small" :show-header="false">
                  <el-table-column prop="value" show-overflow-tooltip />
                  <el-table-column class-name="is-num" prop="count" width="70">
                    <template #default="{ row }"><span class="stats-count">{{ row.count }}</span></template>
                  </el-table-column>
                  <template #empty><EmptyState :description="t('common.app.rules.common.noData')" :image-size="40" /></template>
                </el-table>
              </section>
              <section class="dialog-panel stats-card">
                <DialogSectionHeader :title="t('common.app.rules.cfg.uriTop')" />
                <el-table class="ds-table" :data="ruleLogStats.top_uris" size="small" :show-header="false">
                  <el-table-column prop="value" show-overflow-tooltip />
                  <el-table-column class-name="is-num" prop="count" width="70">
                    <template #default="{ row }"><span class="stats-count">{{ row.count }}</span></template>
                  </el-table-column>
                  <template #empty><EmptyState :description="t('common.app.rules.common.noData')" :image-size="40" /></template>
                </el-table>
              </section>
            </div>
          </template>
        </el-tab-pane>
      </el-tabs>
      <template #footer>
        <div style="display: flex; align-items: center;">
          <LogStorageBar log-key="rule_access" :caddy-id="ruleLogCaddyId" style="margin-right: auto" />
          <el-button size="default" @click="ruleLogDialogVisible = false">{{ t('common.app.rules.common.close') }}</el-button>
        </div>
      </template>
    </el-dialog>

    <!-- NTLM 开关确认（参照更新迁移预演范式）：开启=接管清单确认；关闭=恢复默认告知 -->
    <el-dialog v-model="ntlmConfirmVisible" class="dlg-form" width="min(520px, 94vw)" :close-on-click-modal="false">
      <template #header>
        <DialogHeader :icon="ntlmConfirmMode === 'on' ? WarningFilled : CircleCheckFilled"
          :title="ntlmConfirmMode === 'on' ? t('common.app.rules.wizard.ntlmEnableConfirmTitle') : t('common.app.rules.wizard.ntlmOffNote')"
          :subtitle="ntlmConfirmMode === 'on' ? t('common.app.rules.wizard.ntlmHint') : t('common.app.rules.wizard.ntlmOffSubtitle')" />
      </template>
      <div v-if="ntlmConfirmMode === 'on'" class="ntlm-confirm-body">
        <div class="ntlm-confirm-title">{{ t('common.app.rules.wizard.ntlmTakeoverListTitle') }}</div>
        <ul class="ntlm-confirm-list">
          <li>{{ t('common.app.rules.wizard.ntlmLoadPolicyLockedTo') }} <b>{{ t('common.app.rules.wizard.cookieAffinity') }}</b></li>
          <li>{{ t('common.app.rules.wizard.ntlmTakeoverDisableRetry') }}</li>
          <li>{{ t('common.app.rules.wizard.ntlmPassThroughItem') }}</li>
          <li>{{ t('common.app.rules.wizard.ntlmKeepaliveItem') }}</li>
          <li>{{ t('common.app.rules.wizard.ntlmHealthDisabledItem') }}</li>
          <li>{{ t('common.app.rules.wizard.ntlmTransportItem') }}</li>
        </ul>
        <FormNote block><p>{{ t('common.app.rules.wizard.ntlmResetNote') }}</p></FormNote>
      </div>
      <div v-else class="ntlm-confirm-body">
        <ul class="ntlm-confirm-list">
          <li>{{ t('common.app.rules.wizard.ntlmPolicyUnlockRoundRobin') }}</li>
          <li>{{ t('common.app.rules.wizard.ntlmRetryWindowResetHint') }}</li>
          <li>{{ t('common.app.rules.wizard.ntlmPassthroughResetHint') }}</li>
          <li>{{ t('common.app.rules.wizard.ntlmHealthOffItem') }}</li>
        </ul>
      </div>
      <template #footer>
        <el-button size="default" v-if="ntlmConfirmMode === 'on'" @click="ntlmConfirmVisible = false">{{ t('common.app.rules.common.cancel') }}</el-button>
        <el-button size="default" v-if="ntlmConfirmMode === 'on'" type="warning" @click="confirmNtlmToggle">{{ t('common.app.rules.common.turnOn') }}</el-button>
        <el-button size="default" v-else type="primary" @click="confirmNtlmToggle">{{ t('common.app.rules.msgs.closeConfirm') }}</el-button>
      </template>
    </el-dialog>
    <!-- 认证网关开关确认（NTLM 同款范式）：开启=行为披露；关闭=确认 -->
    <el-dialog v-model="faConfirmVisible" class="dlg-form" width="min(520px, 94vw)" :close-on-click-modal="false">
      <template #header>
        <DialogHeader :icon="faConfirmMode === 'on' ? WarningFilled : CircleCheckFilled"
          :title="faConfirmMode === 'on' ? t('common.app.rules.wizard.faEnableConfirmTitle') : t('common.app.rules.wizard.faOffConfirmTitle')"
          :subtitle="faConfirmMode === 'on' ? t('common.app.rules.wizard.faOnState') : t('common.app.rules.wizard.faOffState')" />
      </template>
      <div v-if="faConfirmMode === 'on'" class="ntlm-confirm-body">
        <div class="ntlm-confirm-title">{{ t('common.app.rules.wizard.faChangesListTitle') }}</div>
        <ul class="ntlm-confirm-list">
          <li>{{ t('common.app.rules.wizard.authGatewayGetItem') }}</li>
          <li>{{ t('common.app.rules.wizard.faUnauthResponseItem') }}</li>
          <li>{{ t('common.app.rules.wizard.faUnauthBypassItem') }}</li>
          <li>{{ t('common.app.rules.wizard.faRejectedNotCountedHint') }}</li>
          <li>{{ t('common.app.rules.wizard.faInjectIdentityHeadersHint') }}</li>
          <li>{{ t('common.app.rules.wizard.faSubrequestExemptHint') }}</li>
          <li>{{ t('common.app.rules.wizard.authGatewayPathExclusiveItem') }}</li>
          <li>{{ t('common.app.rules.wizard.authGatewayNtlmItem') }}</li>
        </ul>
        <FormNote block><p>{{ t('common.app.rules.wizard.faHostRewriteNote') }}</p></FormNote>
      </div>
      <div v-else class="ntlm-confirm-body">
        <ul class="ntlm-confirm-list">
          <li>{{ t('common.app.rules.wizard.faDirectForwardHint') }}</li>
          <li>{{ t('common.app.rules.wizard.faAddressKeptHint') }}</li>
        </ul>
      </div>
      <template #footer>
        <el-button size="default" v-if="faConfirmMode === 'on'" @click="faConfirmVisible = false">{{ t('common.app.rules.common.cancel') }}</el-button>
        <el-button size="default" v-if="faConfirmMode === 'on'" type="warning" @click="confirmForwardAuthToggle">{{ t('common.app.rules.common.turnOn') }}</el-button>
        <el-button size="default" v-else type="primary" @click="confirmForwardAuthToggle">{{ t('common.app.rules.msgs.closeConfirm') }}</el-button>
      </template>
    </el-dialog>
    <SecurityBindingEditor
      v-model="bindDialogVisible"
      mode="rule"
      :rule="bindDialogRule"
      :policies="securityPolicies"
      :bindings="securityBindings"
      :rules="rules"
      @saved="fetchSecurityBindings"
    />

    <RuleFlowDialog v-model="flowDialogVisible" :target="flowDialogTarget" :model="flowDialogModel" :policies="securityPolicies" :ip-lists="ipLists" />
  </div>
</template>

<script setup lang="ts">
import TablePager from '@/components/common/TablePager.vue'
import EmptyState from '@/components/common/EmptyState.vue'
import LogToolbarActions from '@/components/common/LogToolbarActions.vue'
import { ref, reactive, onMounted, onUnmounted, computed, watch, h } from 'vue'
import { useWindowSize } from '@vueuse/core'
import { useAuthStore } from '@/stores/auth'
import { request, mfaAwareSuccess, ApiRequestError } from '@/utils/api'
import { showSaveResult } from '@/utils/saveResult'
import { isRuleVersionConflict } from '@/utils/ruleConflict'
import { isCaddyApplyDegraded } from '@/utils/bulkApplyResult'
import { Plus, Operation, Delete, InfoFilled, Lock, Connection, Guide, Check, ArrowLeft, ArrowRight, Document, CircleCheckFilled, CircleCloseFilled, Setting, RefreshRight, Search, WarningFilled, Location, Link, Tickets } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import { generalizeUA } from '@/utils/uaGeneralize'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import AccessibleLink from '@/components/common/AccessibleLink.vue'
import FieldHelpIcon from '@/components/common/FieldHelpIcon.vue'
import TakeoverBadge from '@/components/common/TakeoverBadge.vue'
import FormNote from '@/components/common/FormNote.vue'
import { ElMessageBox } from 'element-plus'
import axios from 'axios'
import { ansiToHtml } from '@/utils/ansi'
import { useLogTailPolling } from '@/composables/useLogTailPolling'
import { storedMessageText } from '@/utils/storedMessage'
import { updaterName } from '@/utils/updaterName'
import { DEEP_LINK_PARAMS } from '@/utils/deepLink'
import { formatDate, parseDbTimeMs } from '@/utils/date'
import LogStorageBar from '@/components/LogStorageBar.vue'
import RuleFlowDialog from '@/components/RuleFlowDialog.vue'
import SecurityBindingEditor from '@/components/SecurityBindingEditor.vue'
import { builtinBlockPageLabel } from '@/utils/builtinBlockPages'
import { buildStageModel } from '@/utils/securityStages'
import { defaultPresetRowLabel } from '@/utils/defaultPresets'
import type {
  RuleFlowTarget,
  RuleStageModel,
  SecurityStageBinding,
  SecurityStageBlockPage,
  SecurityStageIPList,
  SecurityStagePolicy,
} from '@/utils/securityStages'
import type {
  APIResponse,
  CertJobListItem,
  CreateRuleRequest,
  PathRule,
  ProxyTimeoutConfig,
  PathRuleUpstream,
  Rule,
  RuleProtocol,
  SecurityHeadersConfig,
  UpdateRuleRequest,
  Upstream,
  UpstreamInput,
  UpstreamProtocol,
  UserListItem,
} from '@/types'
import SyntaxHighlight from '@/components/SyntaxHighlight.vue'
import PathRulesEditor from '@/components/rules/PathRulesEditor.vue'
import ProxyTimeoutFields from '@/components/rules/ProxyTimeoutFields.vue'
import { proxyTimeoutSummary } from '@/utils/proxyTimeouts'
import { activeHealthCheckSummary, healthCheckSummary, passiveHealthCheckSummary } from '@/utils/healthCheckSummary'
import { activateOnce } from '@/utils/keyboardActivate'
import { nextRadioValue, rovingTabindex } from '@/utils/rovingRadio'
import { isValidHostName, validatePathRules, RULE_NUMERIC_LIMITS } from '@/utils/ruleValidation'
import { getStrategyLabel, strategyCardsForProtocol, strategyValuesForProtocol } from '@/utils/strategyLabels'
import { selectableReferencedOptions, referencedOptionLabel } from '@/utils/caProviderOptions'
import { popperViewportSafe } from '@/utils/popper'
import { hostPortKey, upstreamDedupeKey } from '@/utils/upstreamKeys'
import { RULE_HEALTH_LABEL_KEY, ruleHealthLevel, type RuleHealthSummary } from '@/utils/ruleHealth'
import { certExpiryConclusion, type CertExpiryConclusion } from '@/utils/certExpiry'
import { MAX_UPSTREAM_ROWS, normalizeWeights, payloadWeight, redistributeWeight, weightPercent } from '@/utils/upstreamWeights'
import { projectRuleFlowPath } from '@/utils/ruleFlow'
import {
  applyDynamicUpstreamLimit,
  clampPassiveHealthCheckTimeout,
  copyRuleDomain,
  copyRuleHostHeader,
  createWizardDraftTracker,
  dnsServerAfterToggle,
  dynamicUpstreamSurplus,
  resetNtlmTakeover,
} from '@/utils/ruleWizard'
import { createLogStatBuckets, recordLogStatEntry, type LogStatBuckets } from '@/utils/logStatCap'
import { certJobStatusLabel } from '@/utils/certJobStatus'
import type { CertJobStatus } from '@/utils/certJobStatus'
import { usePollingTask } from '@/composables/usePollingTask'
import { useClampedPagination } from '@/composables/useClampedPagination'
import { usePollingErrorState } from '@/composables/usePollingErrorState'
import { useI18n } from 'vue-i18n'
import PageHeader from '@/components/common/PageHeader.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { autoColumnWidth } from '@/utils/autoColumnWidth'
import { boolTone, certExpiryTone, certSourceTone, dynamicDnsTone, protocolTone, ruleHealthSummaryTone, tlsTone, upstreamProtocolTone } from '@/utils/statusTone'
import { toast } from '@/utils/feedback'
import { rulesTableColumnWidths, rulesTableTier } from '@/utils/rulesTableLayout'
import {
  SECURITY_HEADER_DEFAULTS,
  applySecurityHeaderBaseline as applyBaseline,
  clearSecurityHeaders,
  deriveSecurityHeaderMode,
  hstsMaxAgeAfterToggle,
  hstsSwitchDisabled,
  securityHeadersSummary,
  securityHeaderValues,
  validateSecurityHeaders,
  type SecurityHeaderMode,
  type SecurityHeaderValidationError,
} from '@/utils/securityHeaders'

const { t, locale } = useI18n()
const isEn = computed(() => locale.value === 'en')

// 规则表列宽三档（宽 / 中 / 紧凑，DESIGN_SPEC §27.41 DS-TB-26）：预算表与断点单源在
// utils/rulesTableLayout.ts，按视口与语言取档；时间列另按内容自适应（updatedAtColumnWidth）。
// 档位同时写到表格根节点 data-tier，供 check:layout 取弹性列基准（TB-23）与按档判定（TB-26）。
const { width: viewportWidth } = useWindowSize()
const tableTier = computed(() => rulesTableTier(viewportWidth.value, isEn.value))
const colW = computed(() => rulesTableColumnWidths(tableTier.value, isEn.value))

// 更新时间列按内容自适应（2026-11-26 用户裁定）：只给「表头/完整时间戳的自然宽 +
// 单元格内边距」，不再用 min-width 让它在表格剩余宽度里继续变宽（实测 218px 里
// 有 ~85px 是纯留白）；省下的宽度由域名列（min-width，吸收 ≥60% 剩余）与规则名吸收。
const updatedAtColumnWidth = computed(() => autoColumnWidth(
  [t('common.app.rules.list.updatedAt'), '2026-12-31 23:59:59'],
  { min: 128 },
))

interface RuleForm extends Omit<CreateRuleRequest, 'dns_family' | 'upstreams' | 'acme_config_id' | 'ca_provider_id' | 'compress_types' | 'host_header'> {
  dns_family: string[]
  upstreams: UpstreamInput[]
  acme_config_id?: number
  ca_provider_id?: number
  compress_types: string[]
  enabled: boolean
  // 编辑手动证书规则时 GetRule 回传的「私钥已隐藏」标记
  tlsKeySet: boolean
}

interface CertificateConfig {
  id: number
  name: string
  dns_provider: string
  dns_credentials: string
  enabled: boolean
  created_at: string
  updated_at: Rule['updated_at']
}

interface CAProvider {
  id: number
  name: string
  provider: string
  directory_url: string
  credentials?: string
  max_concurrent: number
  min_interval_ms: number
  enabled: boolean
  created_at: string
  updated_at: string
}

interface UpstreamHealthDetail {
  healthy: boolean
  unknown: boolean
  dynamic?: boolean
  degraded: boolean
  num_requests: number
  fails: number
}

type UpstreamHealthResponse = Record<string, Record<string, UpstreamHealthDetail>>

interface CertificateParseResult {
  valid: boolean
  domain: string
  issuer: string
  not_before: string
  not_after: string
  days_until_expiry: number
  warning?: string
  error?: string
}

interface RuleCaddyConfigResponse {
  caddy_id: string
  enabled: boolean
  config?: object | null
  config_not_exists?: boolean
}

interface RuleConfigView extends SecurityHeadersConfig {
  host_header: string
  id: number
  caddy_id: string
  name: string
  domain: string
  listen_port: number
  protocol: RuleProtocol
  strategy: string
  dynamic_dns: boolean
  enable_dns_server: boolean
  dns_server: string
  health_check_host: string
  enable_tls: boolean
  tls_source: string
  tls_http_redirect: boolean
  enable_compress: boolean
  compress_types: string[]
  health_check_path: string
  health_check_interval: number
  health_check_timeout: number
  health_check_healthy_threshold: number
  health_check_unhealthy_threshold: number
  enable_active_health_check: boolean
  tcp_health_check_port: number
  tcp_try_duration: number
  tcp_try_interval: number
  request_body_max_size_mb: number
  upstream_keepalive_timeout: number
  server_tokens_hidden: number
  // 向导可配但查看器曾缺的核对面：认证网关四件套 / NTLM / 自定义路由 / 访问日志
  ntlm_compatible: number
  forward_auth_enabled: number
  forward_auth_upstream: string
  forward_auth_uri: string
  log_enabled: boolean
  custom_routes_enabled: boolean
  path_rules: PathRule[]
  upstreams: Upstream[]
  enabled: boolean
  config: object | null
  config_not_exists: boolean
}

interface RuleLogData {
  content: string
  offset: number
}

interface RuleLogStreamData {
  offset: number
  lines: string[]
}

interface CaddyLogRequest {
  client_ip?: string
  src_ip?: string
  src?: string
  remote_ip?: string
  uri?: string
  uri_path?: string
  user_agent?: string
  headers?: Record<string, string[] | undefined>
}

interface CaddyLogEntry {
  request?: CaddyLogRequest
}

interface LogStatItem {
  value: string
  count: number
}

interface RuleLogStats {
  total: number
  started_at: string
  top_ips: LogStatItem[]
  top_uas: LogStatItem[]
  top_uris: LogStatItem[]
}

const authStore = useAuthStore()
const isReadOnly = computed(() => authStore.readOnlyReason !== null)
// 只读原因文案（从节点只读/非管理员只读/加载中）——操作列禁用 tooltip 统一口径
const readOnlyMessage = computed(() => authStore.readOnlyMessage)
let disposed = false

const certTypeLabels = {
  auto: t('common.app.rules.wizard.acmeAutoCert'),
  manual: t('common.app.rules.wizard.certManual'),
}

const caProviderLabel = computed(() => {
  const id = wizardForm.ca_provider_id
  if (id === undefined || id === null || id === 0) return t('common.app.rules.common.systemDefault')
  return caProviders.value.find(p => p.id === id)?.name || t('common.app.rules.wizard.certCaUnknown')
})

interface CertInfo {
  caddy_id: string
  source: string
  domains: string
  issuer: string
  not_before: string
  not_after: string
  days_remaining: number
  status: string
  error?: string
}

// 证书任务精简视图：types/index.ts CertJobListItem（后端 certJobListItem 投影
// 单源）的 Pick 子集——后端字段增改时只动一处。
type CertJob = Pick<CertJobListItem, 'id' | 'rule_id' | 'domain' | 'status' | 'message' | 'expires_at' | 'ca_available_after'>

class CertInfoRefreshError extends Error {
  readonly name = 'CertInfoRefreshError'

  constructor() {
    super(t('common.app.rules.msgs.certJobRefreshFail'))
  }
}

const rules = ref<Rule[]>([])
// v2.2.0：一规则可绑多策略——/security/bindings 返回 rule_caddy_id → 绑定数组（rank 序=提交序=执行序；policy_id 仅作遗留 rank=0 行的并列兜底）。

const securityBindings = ref<Record<string, SecurityStageBinding[]>>({})
// 策略摘要 / IP 名单 / 拦截页类型与投影模型统一定义在 utils/securityStages.ts——
// 锁弹框、向导安全步骤、流程抽屉三处共用同一数据源，禁止在本文件另起第二份口径。
const securityPolicies = ref<SecurityStagePolicy[]>([])
const ipLists = ref<SecurityStageIPList[]>([])
const blockPages = ref<SecurityStageBlockPage[]>([])
// 内置页名称多语言（自定义页回退库内原文）
const blockPagesLocalized = computed(() => blockPages.value.map((p) => ({ ...p, name: builtinBlockPageLabel(p, 'name', t) })))

const rulesLoadError = ref(false)
const securityBindingsError = ref(false)
// 绑定数据未就绪时禁止打开编辑器：组件预选空集 + 全量替换语义会把
// 「加载失败/未完成」保存成「解除全部绑定」。
const securityBindingsLoading = ref(true)
const fetchSecurityBindings = async (includeSecurityCatalog = false) => {
  securityBindingsLoading.value = true
  try {
    const [bindingsRes, policiesRes, ipListRes, blockPagesRes] = await Promise.all([
      request.get<APIResponse<typeof securityBindings.value>>('/security/bindings'),
      includeSecurityCatalog ? request.get<APIResponse<SecurityStagePolicy[]>>('/security/policies') : Promise.resolve(null),
      includeSecurityCatalog ? request.get<APIResponse<SecurityStageIPList[]>>('/security/ip-lists') : Promise.resolve(null),
      includeSecurityCatalog ? request.get<APIResponse<SecurityStageBlockPage[]>>('/security/block-pages') : Promise.resolve(null),
    ])
    if (bindingsRes.data) securityBindings.value = bindingsRes.data
    if (policiesRes?.data) securityPolicies.value = policiesRes.data
    if (ipListRes?.data) ipLists.value = ipListRes.data
    if (blockPagesRes?.data) blockPages.value = blockPagesRes.data
    securityBindingsError.value = false
  } catch {
    // 首屏/显式重试时任一安全端点失败都必须显性化：保持的数据可能为空，
    // 静默会把加载失败伪装成「未绑定」。常规规则写后只刷新 bindings，不再
    // 重拉与本次写无关的策略、名单和拦截页目录。
    securityBindingsError.value = true
  } finally {
    securityBindingsLoading.value = false
  }
}
const retrySecurityBindings = (): void => { void fetchSecurityBindings(true) }

// 锁摘要 popover 实例登记（el-popover 组件公开 hide() 方法，其实例类型未导出——
// 命名校验后落登记表；跳转流程弹框前显式关闭，防 popover 残留遮挡）
const lockPopovers: Record<string, { hide: () => void }> = {}
const setLockPopover = (caddyId: string, el: unknown): void => {
  if (el && typeof el === 'object' && 'hide' in el && typeof (el as { hide: unknown }).hide === 'function') {
    lockPopovers[caddyId] = el as { hide: () => void }
  } else delete lockPopovers[caddyId]
}

// 历史（用户反馈）：表格 hover 弹框（锁摘要/TLS/健康）在靠底或靠顶行会被视口裁切
// popperViewportSafe 已提取至 utils/popper 共享（/5 家族：四处弹框统一
// 视口安全回退——flip 多向回退含水平 + preventOverflow padding 8）。
// 弹框内容超高时由 .rule-lock-popper 的 max-height + overflow-y 内部滚动承接。
const openFlowFromLock = (rule: Rule): void => {
  lockPopovers[rule.caddy_id]?.hide()
  openFlowDialog(rule)
}

const ruleStageModel = (rule: Rule): RuleStageModel =>
  ruleStageModelMap.value.get(rule.caddy_id) ?? buildStageModel([], securityPolicies.value, ipLists.value, blockPagesLocalized.value, rule, rule.enabled)

const searchQuery = ref('')
const currentPage = ref(1)
const pageSize = ref(10)

const filteredRules = computed(() => {
  const query = searchQuery.value.trim().toLowerCase()
  const base = query
    ? rules.value.filter((rule) => {
        const name = (rule.name || '').toLowerCase()
        const domain = (rule.domain || '').toLowerCase()
        const port = String(rule.listen_port || '')
        const caddyId = (rule.caddy_id || '').toLowerCase()
        return name.includes(query) || domain.includes(query) || port.includes(query) || caddyId.includes(query)
      })
    : rules.value
  return [...base].sort((a, b) => ruleUpdatedAtMs(b) - ruleUpdatedAtMs(a))
})


// 墙钟串统一经 parseDbTimeMs 的 +Z 规范化——裸 new Date 在 Safari 对
// 空格分隔格式返回 NaN，曾致排序比较恒 0 退化。
const ruleUpdatedAtMs = (rule: Rule): number => parseDbTimeMs(rule.updated_at) ?? 0

// 分页夹紧+切片：useClampedPagination 单一范式
const { pagedItems: pagedRules } = useClampedPagination(filteredRules, currentPage, pageSize)

watch(searchQuery, () => {
  currentPage.value = 1
})

// 每条规则的四阶段分组投影缓存（规则/绑定/策略/名单/拦截页任一变化即整体重算）。
// 只投影当前页可见规则（原实现对全部规则重算，绑定/策略/名单任一
// 变化即 O(R×阶段数) 全量重建）。流程弹框的目标行恒来自表格行；非可见行经
// ruleStageModel 的兜底分支即时构建。
const ruleStageModelMap = computed<Map<string, RuleStageModel>>(() => {
  const map = new Map<string, RuleStageModel>()
  for (const rule of pagedRules.value) {
    map.set(rule.caddy_id, buildStageModel(
      securityBindings.value[rule.caddy_id] || [],
      securityPolicies.value,
      ipLists.value,
      blockPagesLocalized.value,
      rule,
      rule.enabled,
    ))
  }
  return map
})



const users = ref<UserListItem[]>([])
const certInfoMap = ref<Record<string, CertInfo | null>>({})
// 证书详情加载失败显性化——原实现仅 console，TLS 列回落「未签发/手动」
// 且页面无任何提示（与同页证书任务轮询的错误横幅不一致）。
const certInfoError = ref(false)
const certJobMap = ref<Record<string, CertJob>>({})
const pendingCertInfoRefresh = new Set<string>()
const ruleTogglePending = ref<Record<string, boolean>>({})
const certInfoGenerations = new Map<string, number>()
let certInfoGeneration = 0
let rulesRequestSeq = 0

// 更新者显示名走 utils/updaterName 单源
const getUpdaterName = (userId?: number) => updaterName(users.value, userId)

const fetchRules = async (includeSecurityCatalog = false) => {
  if (disposed) return
  const requestSeq = ++rulesRequestSeq
  loading.value = true
  try {
    const res = await request.get<APIResponse<Rule[]>>('/rules', { signal: healthPolling.signal })
    if (disposed || requestSeq !== rulesRequestSeq) return
    rules.value = res.data || []
    rulesLoadError.value = false
    void fetchSecurityBindings(includeSecurityCatalog)
    // Fetch health status after rules are loaded
    void healthPolling.run()
    // Fetch certificate info for TLS-enabled rules
    void fetchCertInfo()
    // Fetch cert job statuses for ACME rules
    void certJobsPolling.run()
  } catch (error: unknown) {
    if (axios.isCancel(error) || disposed || requestSeq !== rulesRequestSeq) return
    // Error toast is already shown by the global axios interceptor; swallow here
    // so fire-and-forget refresh calls don't surface as unhandled rejections.
    console.error('Failed to fetch rules:', error)
    rulesLoadError.value = true
  } finally {
    if (!disposed && requestSeq === rulesRequestSeq) loading.value = false
  }
}

const fetchCertInfo = async (caddyIds?: readonly string[]): Promise<boolean> => {
  if (disposed) return false
  const requestedIds = caddyIds ? new Set(caddyIds) : null
  const tlsRules = rules.value.filter(r => r.enable_tls && (!requestedIds || requestedIds.has(r.caddy_id)))
  const targetIds = tlsRules.map(r => r.caddy_id)
  const targetIdSet = new Set(targetIds)
  const generation = ++certInfoGeneration
  if (!requestedIds) {
    for (const id of certInfoGenerations.keys()) {
      if (!targetIdSet.has(id)) certInfoGenerations.delete(id)
    }
  }
  const generationIds = requestedIds ? [...requestedIds] : targetIds
  generationIds.forEach(id => certInfoGenerations.set(id, generation))
  if (!requestedIds) {
    certInfoMap.value = Object.fromEntries(Object.entries(certInfoMap.value).filter(([id]) => targetIdSet.has(id)))
  } else {
    requestedIds.forEach(id => {
      if (!targetIdSet.has(id)) delete certInfoMap.value[id]
    })
  }
  if (tlsRules.length === 0) {
    certInfoError.value = false
    return true
  }
  try {
    const certInfo: Record<string, CertInfo | null> = {}
    for (let index = 0; index < targetIds.length; index += 200) {
      const batchIds = targetIds.slice(index, index + 200)
      const res = await request.post<APIResponse<Record<string, CertInfo | null>>>('/rules/cert-info', {
        caddy_ids: batchIds,
      }, { signal: healthPolling.signal })
      if (disposed) return false
      Object.assign(certInfo, res.data || {})
    }
    if (disposed) return false
    const patch: Record<string, CertInfo | null> = {}
    targetIds.forEach(id => {
      if (certInfoGenerations.get(id) === generation) patch[id] = certInfo[id] ?? null
    })
    certInfoMap.value = { ...certInfoMap.value, ...patch }
    certInfoError.value = false
    return true
  } catch (error: unknown) {
    if (!axios.isCancel(error) && !disposed && generation === certInfoGeneration) {
      console.error('Failed to fetch certificate info:', error)
      certInfoError.value = true
    }
    return false
  }
}

// 证书详情重试入口（横幅按钮）——重试全量 TLS 规则详情。
const certInfoRetryLoading = ref(false)
const retryCertInfo = async (): Promise<void> => {
  if (certInfoRetryLoading.value) return
  certInfoRetryLoading.value = true
  try {
    await fetchCertInfo()
  } finally {
    certInfoRetryLoading.value = false
  }
}

const fetchCertJobs = async (roundSignal?: AbortSignal): Promise<void> => {
  if (disposed) return
  const requestedRuleIds = pagedRules.value.map((rule) => rule.caddy_id)
  const requestedRuleIdSet = new Set(requestedRuleIds)
  const res = await request.post<APIResponse<Record<string, CertJob | null>>>('/certificates/jobs/current', {
    rule_ids: requestedRuleIds,
  }, { signal: roundSignal ?? certJobsPolling.signal, silent: true })
  if (!res.data) throw new TypeError(t('common.app.rules.msgs.certTaskMissingData'))
  if (disposed) return
  const nextMap = { ...certJobMap.value }
  requestedRuleIds.forEach((ruleId) => delete nextMap[ruleId])
  Object.entries(res.data).forEach(([ruleId, job]) => {
    if (job === null) return
    if (!requestedRuleIdSet.has(ruleId) || job.rule_id !== ruleId) {
      throw new TypeError(t('common.app.rules.msgs.certTaskUnexpectedRule', { ruleId: ruleId }))
    }
    nextMap[ruleId] = job
  })
  const newlyIssuedRuleIds = Object.entries(res.data)
    .filter(([ruleId, job]) => {
      if (job === null) return false
      const previousStatus = certJobMap.value[ruleId]?.status
      return previousStatus !== undefined && previousStatus !== 'issued' && job.status === 'issued'
    })
    .map(([ruleId]) => ruleId)
  if (disposed) return
  certJobMap.value = nextMap
  newlyIssuedRuleIds.forEach((ruleId) => pendingCertInfoRefresh.add(ruleId))
  if (pendingCertInfoRefresh.size === 0) return
  const refreshRuleIds = [...pendingCertInfoRefresh]
  const refreshed = await fetchCertInfo(refreshRuleIds)
  if (!refreshed && !disposed) throw new CertInfoRefreshError()
  if (refreshed) refreshRuleIds.forEach((ruleId) => pendingCertInfoRefresh.delete(ruleId))
}

// （用户裁定，对齐后端 HasRunningJobForRule）：waiting_ca（CA 限流冷却）不算
// 活动态——不阻塞规则启停与删除；downloaded（部署退避窗）仍按活动态保留。
const isCertJobActive = (status?: CertJobStatus) => {
  if (!status) return false
  return !['issued', 'failed', 'disabled', 'waiting_ca'].includes(status)
}

// 编辑锁与后端 ruleEditBlockingCertJobStatuses 同口径：只有 worker 真正在跑的
// 状态阻止编辑。waiting_ca（CA 限流冷却 1–3h，无 worker）与 downloaded（部署
// 退避重试，无 worker）不阻断——此前一律锁定，冷却期内连改名称/上游都 409，
// 与删除/禁用口径矛盾；改域风险由后端提交后迁移与退役补偿覆盖。
const isCertJobEditLocked = (status?: CertJobStatus) => {
  if (!status) return false
  return !['issued', 'failed', 'disabled', 'waiting_ca', 'downloaded'].includes(status)
}

const certJobStatusOf = (row: Rule): CertJobStatus | undefined =>
  certJobMap.value[row.caddy_id]?.status

// 冷却/退避期不锁编辑：文案点名「签发在后台重试，编辑不受限」，
// 避免旧文案（「证书申请中…」「编辑暂锁定」）误报必败提交。
const certJobLockTooltip = (row: Rule, activeText: string): string => {
  if (isReadOnly.value) return authStore.readOnlyMessage
  const status = certJobStatusOf(row)
  if (status === 'waiting_ca') {
    return t('common.app.rules.list.caCooldownNote')
  }
  if (status === 'downloaded') {
    return t('common.app.rules.list.certDeployBackoffTooltip')
  }
  return activeText
}

const canEditRule = (row: Rule) => {
  if (isReadOnly.value) return false
  if (row.tls_source === 'acme_dns' && isCertJobEditLocked(certJobMap.value[row.caddy_id]?.status)) {
    return false
  }
  return true
}

const canDeleteRule = (row: Rule) => {
  if (isReadOnly.value) return false
  if (row.tls_source === 'acme_dns' && isCertJobActive(certJobMap.value[row.caddy_id]?.status)) {
    return false
  }
  return true
}

const tlsTagLabel = (row: Rule) => {
  const cert = certInfoMap.value[row.caddy_id]
  if (certInfoError.value && cert === undefined) return t('common.app.rules.list.certLoadFailBadge')
  const jobStatus = certJobMap.value[row.caddy_id]?.status
  // 活动签发态（含限流冷却）优先用任务阶段性短标签（certJobStatusLabel 2-4 字，
  // 适配 106px 列宽）——重新签发/切 CA 期间每个阶段实时可见。
  if (row.tls_source === 'acme_dns' && jobStatus && (isCertJobActive(jobStatus) || jobStatus === 'waiting_ca')) {
    return certJobStatusLabel(jobStatus)
  }
  if (cert?.status === 'expired') return t('common.app.rules.list.certExpired')
  // 临期态只给固定短标签（2026-11-30 用户裁定：列宽 106，带天数会把表头挤成两行）；
  // 剩余天数与确切过期时间在悬停气泡里（证书信息 → 剩余天数 / 过期时间）。
  if (cert?.status === 'expiring') return t('common.app.rules.list.certExpiringBadge')
  if (cert?.status === 'valid') return row.tls_source === 'acme_dns' ? t('common.app.rules.list.certIssued') : t('common.app.rules.common.manual')
  if (row.tls_source === 'acme_dns') {
    return (jobStatus ? certJobStatusLabel(jobStatus) : '') || t('common.app.rules.list.certNotIssued')
  }
  return t('common.app.rules.common.manual')
}

const isCurrentRuleLocked = computed(() => {
  if (!editingRule.value) return false
  return editingRule.value.tls_source === 'acme_dns' && isCertJobEditLocked(certJobMap.value[editingRule.value.caddy_id]?.status)
})

const loading = ref(false)
const wizardVisible = ref(false)
const saving = ref(false)
const editingRule = ref<Rule | null>(null)
// 打开编辑表单时该行 updated_at 的基线（乐观并发前置条件）：保存时随
// expected_updated_at 回传，服务端在事务内比对——他人已提交时返回 409，
// 而不是让陈旧表单静默覆盖（含 enabled 翻转与上游/路径规则整组替换）。
const editingRuleVersion = ref('')
const isCopyMode = ref(false)
// 复制源规则（openCopyWizard 带入）——POST /rules 不携带策略绑定，副本创建后
// 经 PUT /security/rules/:id/policies 从源快照复制（submitWizard 复制分支消费）
const copySourceRuleId = ref<string | null>(null)
// 复制走 POST /rules 重建，Create 无 nil=保留语义——规则级回源 Host
// 必须显式随载荷携带，否则副本静默丢失 Host 覆盖（编辑路径不受影响）。
const copySourceHostHeader = ref('')
const WIZARD_STEP = {
  BASIC: 0,
  TLS: 1,
  UPSTREAMS: 2,
  CUSTOM_ROUTES: 3,
  ADVANCED: 4,
  PREVIEW: 5,
} as const
type WizardStep = (typeof WIZARD_STEP)[keyof typeof WIZARD_STEP]
const currentStep = ref<WizardStep>(WIZARD_STEP.BASIC)
// EP label-width auto 已知缺陷:弹框/步骤切换后不重算 label 宽度→Custom routes
// 等误折。步骤切换/弹框开启后触发 resize 驱动 EP 重算。
watch(currentStep, () => window.dispatchEvent(new Event('resize')))
watch(wizardVisible, (v) => { if (v) setTimeout(() => window.dispatchEvent(new Event('resize')), 80) })
const upstreamTouched = ref<boolean[]>([])
const certConfigs = ref<CertificateConfig[]>([])
const caProviders = ref<CAProvider[]>([])
// 启用项 ∪ 当前选中项（存量规则指向已禁用项时回显「名称（已禁用）」灰态选项，
// 不再显示裸数字 id——原口径会让用户以为未设置而实际仍引用旧值）。CA 与 DNS
// 配置两个同类下拉共用同一 helper（utils/caProviderOptions）。
const wizardCAProviderOptions = computed(() => selectableReferencedOptions(caProviders.value, Number(wizardForm.ca_provider_id || 0)))
const wizardCertConfigOptions = computed(() => selectableReferencedOptions(certConfigs.value, Number(wizardForm.acme_config_id || 0)))
const healthStatus = ref<Record<string, { healthy: number; unhealthy: number; degraded: number; unknown: number; na: number; total: number; upstreams: Record<string, { healthy: boolean; unknown: boolean; dynamic?: boolean; degraded?: boolean; num_requests?: number; fails?: number }> }>>({})
// Config viewing
const configDialogVisible = ref(false)
const configLoading = ref(false)
const configLoadError = ref('')
const configTargetRule = ref<Rule | null>(null)
let configRequestSeq = 0

const ruleLogDialogVisible = ref(false)
const ruleLogRuleName = ref('')
const ruleLogCaddyId = ref('')
const ruleLogContent = ref('')
// ruleLogLoading 由 ruleLogTail.loading 承载
const ruleLogAutoRefresh = ref(true)
const ruleLogContainerRef = ref<HTMLElement | null>(null)
let ruleLogPollTimer: ReturnType<typeof setInterval> | null = null
let ruleLogRequestSeq = 0

const ruleLogHtml = computed(() => ansiToHtml(ruleLogContent.value || t('common.app.rules.cfg.noLogs')))
const ruleConfig = ref<RuleConfigView | null>(null)

// 结构性简化（D 域 2(e)）：上游启用行的完整性门谓词单源化——红框、常驻警告、
// 步进门、提交门四腿共用同一谓词（提交门先全量置 touched 再判定，与步进门口径
// 一致）。host 与 port 缺一即无效：载荷过滤按 host+port 身份剔除行，端口被
// el-input-number 清空的行不会报错也不会进载荷——保存「成功」但规则少了上游。
const upstreamRowMissingHost = (u: UpstreamInput, i: number): boolean =>
  !u.host && u.enabled !== false && upstreamTouched.value[i]

const upstreamRowMissingPort = (u: UpstreamInput, i: number): boolean =>
  !(Number(u.port) > 0) && u.enabled !== false && upstreamTouched.value[i]

const upstreamRowInvalid = (u: UpstreamInput, i: number): boolean =>
  upstreamRowMissingHost(u, i) || upstreamRowMissingPort(u, i)

// 逐行点名缺哪一列（全局 toast 只能给一句话，字段级定位靠这里）
const upstreamFieldWarning = computed(() => {
  const missingHost: number[] = []
  const missingPort: number[] = []
  wizardForm.upstreams.forEach((u, i) => {
    if (upstreamRowMissingHost(u, i)) missingHost.push(i + 1)
    else if (upstreamRowMissingPort(u, i)) missingPort.push(i + 1)
  })
  const parts: string[] = []
  if (missingHost.length) parts.push(t('common.app.rules.msgs.rowHostMissing', { rows: missingHost.join('、') }))
  if (missingPort.length) parts.push(t('common.app.rules.msgs.rowPortMissing', { rows: missingPort.join('、') }))
  return parts.length ? t('common.app.rules.msgs.requiredIncomplete', { fields: parts.join('，') }) : ''
})

// 混合回源域名 + 主动健康检查警告谓词（2026-10-10 用户裁定）：HTTP 规则 +
// 主动检查开启 + 未设统一健康检查域名 + 任一启用上游配置了回源域名。
// 已设健康检查域名=用户已做统一探测旁路，不再警告。
// 谓词从「≥2 去重值」放宽到「任一启用上游配了回源域名」——
// 单值形态（仅一个回源域名+主动检查+健康检查域名空）同样分裂：代理流量
// Host=回源域名、探测 Host=上游地址/后端域名，无警告会静默误摘后端。
const mixedOriginActiveCheckWarn = computed(() => {
  if (wizardForm.protocol !== 'http' || !wizardForm.enable_active_health_check) return false
  if ((wizardForm.health_check_host || '').trim() !== '') return false
  return wizardForm.upstreams
    .filter(u => u.enabled !== false)
    .some(u => (u.origin_domain || '').trim() !== '')
})

type HealthSummary = RuleHealthSummary

const getEnabledUpstreams = (rule: Rule): Upstream[] =>
  rule.upstreams?.filter((upstream) => upstream.enabled !== false) || []

// 健康 hover 的路径规则自定义上游（2026-09-21 用户裁定）：仅自定义路由开启时展示，主上游之后
// 按路径规则分组；后端 GetUpstreamHealthDetailed 已含路径规则代理上游（键同 host:port，直达命中）
const healthPathRules = (rule: Rule): PathRule[] => (rule.custom_routes_enabled ? rule.path_rules || [] : [])
// PathRuleUpstream.address 即主机（该类型无 enabled 标志，列出即生效上游），适配既有健康/指标查询入参
const pathUpstreamRef = (upstream: PathRuleUpstream): { host: string; port: number } => ({ host: upstream.address, port: upstream.port })


const getHealthLabel = (status: HealthSummary): string => t(RULE_HEALTH_LABEL_KEY[ruleHealthLevel(status)])

// hostPortKey 提取至 utils/upstreamKeys（Dashboard 共用）。

interface UpstreamHealthView {
  healthy: boolean
  unknown: boolean
  dynamic?: boolean
  degraded: boolean
}
const getUpstreamHealthStatus = (ruleId: string, upstream: Upstream | UpstreamInput | { host: string; port: number }): UpstreamHealthView => {
  const status = healthStatus.value[ruleId]
  if (!status || !status.upstreams) return { healthy: false, unknown: true, degraded: false }
  const upstreamKey = hostPortKey(upstream.host, upstream.port)
  const upstreamData = status.upstreams[upstreamKey]
  return upstreamData
    ? { healthy: upstreamData.healthy, unknown: upstreamData.unknown, dynamic: upstreamData.dynamic, degraded: upstreamData.degraded ?? false }
    : { healthy: false, unknown: true, degraded: false }
}

const getUpstreamMetrics = (ruleId: string, upstream: Upstream | UpstreamInput | { host: string; port: number }) => {
  const status = healthStatus.value[ruleId]
  if (!status || !status.upstreams) return { num_requests: 0, fails: 0 }
  const upstreamKey = hostPortKey(upstream.host, upstream.port)
  const upstreamData = status.upstreams[upstreamKey]
  return {
    num_requests: upstreamData?.num_requests || 0,
    fails: upstreamData?.fails || 0
  }
}

const formatUpdatedTime = (updatedAt: Rule['updated_at']): string => {
  if (!updatedAt) return '-'
  return formatDate(updatedAt) || '-'
}

const fetchHealthStatus = async (roundSignal?: AbortSignal) => {
  if (disposed) return
  try {
    const res = await request.get<APIResponse<UpstreamHealthResponse>>('/config/health', { signal: roundSignal ?? healthPolling.signal, silent: true })
    if (disposed) return
    const healthData = res.data || {}
    // 扁平索引（host:port → detail）一次构建——原 probeUpstream 对每个
    // 上游再遍历全部 server 映射（O(R×S×U) → O(S+U)）。首见优先（与原扫描顺序等价）。
    const healthDetailIndex = new Map<string, { healthy: boolean; unknown: boolean; dynamic?: boolean; degraded?: boolean; num_requests?: number; fails?: number }>()
    for (const serverHealth of Object.values(healthData)) {
      if (!serverHealth || typeof serverHealth !== 'object') continue
      for (const [key, detail] of Object.entries(serverHealth)) {
        if (!healthDetailIndex.has(key)) healthDetailIndex.set(key, detail)
      }
    }
    const mapped: Record<string, { healthy: number; unhealthy: number; degraded: number; unknown: number; na: number; total: number; upstreams: Record<string, { healthy: boolean; unknown: boolean; dynamic?: boolean; degraded?: boolean; num_requests?: number; fails?: number }> }> = {}
    for (const rule of rules.value) {
      const enabledUpstreams = getEnabledUpstreams(rule)
      if (enabledUpstreams.length > 0) {
        let healthy = 0
        let unhealthy = 0
        let degraded = 0
        let unknown = 0
        let na = 0
        const upstreamStatus: Record<string, { healthy: boolean; unknown: boolean; dynamic?: boolean; degraded?: boolean; num_requests?: number; fails?: number }> = {}
        // TCP 被动健康(未开主动探测)为结构性 N/A——caddy-l4 无
        // admin 端点,被动熔断不产指标(gauge 仅主动检查写),与动态 DNS 同口径。
        const tcpPassive = rule.protocol === 'tcp' && !rule.enable_active_health_check
        const probeUpstream = (upstreamKey: string) => {
          let isHealthy = false
          let isUnknown = true
          let isDegraded = false
          let isDynamic = false
          let numRequests = 0
          let fails = 0
          const detail = healthDetailIndex.get(upstreamKey)
          if (detail) {
            isUnknown = detail.unknown === true
            isDynamic = detail.dynamic === true
            if (!isUnknown) {
              isHealthy = detail.healthy !== false
              isDegraded = detail.degraded === true
            }
            numRequests = detail.num_requests || 0
            fails = detail.fails || 0
          }
          return { healthy: isHealthy, unknown: isUnknown, dynamic: isDynamic, degraded: isDegraded, num_requests: numRequests, fails }
        }
        for (const upstream of enabledUpstreams) {
          const upstreamKey = hostPortKey(upstream.host, upstream.port)
          const entry = probeUpstream(upstreamKey)
          upstreamStatus[upstreamKey] = entry
          if (entry.unknown && (entry.dynamic || tcpPassive)) na++
          else if (entry.unknown) unknown++
          else if (!entry.healthy) unhealthy++
          else if (entry.degraded) degraded++
          else healthy++
        }
        // 自定义路由上游并入映射（2026-09-21 用户报障：路径规则上游从不入映射，
        // 健康浮层对它们恒回落 unknown 问号）：仅补 upstreams 查询键空间供浮层
        // 与流程弹框按 host:port 直查，规则级计数与 total 保持主上游口径不变；
        // 与主上游同键视为同一上游，去重跳过
        if (rule.custom_routes_enabled) {
          for (const pathRule of healthPathRules(rule)) {
            for (const pathUpstream of pathRule.upstreams || []) {
              const upstreamKey = hostPortKey(pathUpstream.address, pathUpstream.port)
              if (upstreamKey in upstreamStatus) continue
              upstreamStatus[upstreamKey] = probeUpstream(upstreamKey)
            }
          }
        }
        if (rule.caddy_id) {
          mapped[rule.caddy_id] = { healthy, unhealthy, degraded, unknown, na, total: enabledUpstreams.length, upstreams: upstreamStatus }
        }
      }
    }
    if (!disposed) {
      healthStatus.value = mapped
      healthPollingError.clear()
    }
  } catch (error: unknown) {
    // pause/stop/卸载触发的取消不是失败（不得弹错误横幅）
    if (!disposed && !axios.isCancel(error)) {
      console.error('Failed to fetch health status:', error)
      healthPollingError.recordError(error)
    }
  }
}

const defaultUpstream = (protocol: UpstreamProtocol = 'http'): UpstreamInput => ({
  host: '',
  port: protocol === 'tcp' ? 8080 : 80,
  weight: 100,
  dynamic_dns: false,
  enabled: true,
  protocol,
  max_connections: 0,
  origin_domain: '',
})

const pathRuleUpstreamsToPercent = (upstreams: readonly PathRuleUpstream[] | null | undefined): PathRuleUpstream[] | null => {
  if (!upstreams) return null
  const normalized = upstreams.map((upstream) => ({
    ...upstream,
    protocol: upstream.protocol || 'http',
  }))
  normalizeWeights(normalized)
  return normalized
}

const certInfo = reactive({
  valid: false,
  domain: '',
  expiryDate: '',
  daysUntilExpiry: 0,
  warning: '',
  error: ''
})
let certValidationSeq = 0
let certValidationSessionSeq = 0
// 手动 TLS 详情加载失败：列表行不含证书正文（rule_features
// 直取时省略），详情 GET 失败若仅 console，表单会以空证书快照静默继续——保存
// 后把既有证书覆盖为空。失败即阻断 TLS 步/保存，并提供重试。
const tlsDetailError = ref(false)
const tlsDetailLoading = ref(false)
const tlsDetailRuleId = ref('')
// 证书详情重试的会话序号：关闭向导/换表单即失效，在途响应不得把旧规则的
// 证书与私钥写进新表单（与 openWizard 的 wizardOpenSeq 同范式）。
let tlsDetailSeq = 0

function markTlsDetailFailed(caddyId: string): void {
  tlsDetailError.value = true
  tlsDetailRuleId.value = caddyId
  toast.warning(t('common.app.rules.msgs.certDetailBlockSaveReloadHint'))
}

/** TLS 步重试：只回填证书相关字段（不重水合整表单，避免覆盖用户已改内容）。 */
async function retryTlsDetail(): Promise<void> {
  const caddyId = tlsDetailRuleId.value
  if (!caddyId || tlsDetailLoading.value) return
  // 会话快照：响应回填前三者必须仍一致，否则说明向导已关闭或已换到另一表单，
  // 回填会把旧规则的证书材料写进新规则（manual 私钥校验还会被 tlsKeySet 放行）。
  const sessionSeq = ++tlsDetailSeq
  const openSeq = wizardOpenSeq
  // 目标规则取 tlsDetailRuleId（失败时由 markTlsDetailFailed 记下源规则 id）——
  // 复制流程有意清空 editingRule（新建语义），用编辑态判定会让复制态的重试恒被
  // 丢弃：回填与提示都在守卫之后，tlsDetailError 永不清除 → TLS 步/保存永久卡死。
  const sessionAlive = (): boolean =>
    sessionSeq === tlsDetailSeq &&
    openSeq === wizardOpenSeq &&
    wizardVisible.value &&
    tlsDetailRuleId.value === caddyId
  tlsDetailLoading.value = true
  try {
    const resp = await request.get<APIResponse<Rule>>(`/rules/${encodeURIComponent(caddyId)}`)
    if (!sessionAlive()) return
    if (resp.code !== 0 || !resp.data) {
      toast.warning(t('common.app.rules.msgs.certDetailStillUnavailable'))
      return
    }
    wizardForm.tls_cert = resp.data.tls_cert || ''
    wizardForm.tls_key = resp.data.tls_key || ''
    // 掩码私钥标记——已配置且回显空串时允许沿用原值
    wizardForm.tlsKeySet = resp.data.tls_key_set === true
    tlsDetailError.value = false
    // 回填后复现正常加载路径的派生效果：certInfo 只由 textarea 的 blur 触发解析，
    // 不回读会让 TLS 步的验证块与预览域名/有效期保持空（用户误判材料不可用）。
    // validateCertificate 自带 certValidationSeq/会话序号守卫，换表单/关向导后
    // 的迟到响应不会写回。
    void validateCertificate()
    toast.success(t('common.app.rules.msgs.certDetailReloaded'))
  } catch (error: unknown) {
    if (!sessionAlive()) return
    console.warn('[retryTlsDetail] failed', error)
    toast.warning(t('common.app.rules.msgs.certDetailLoadFailRetry'))
  } finally {
    // 仅当前会话负责收尾 loading；会话已被新一代接管时由新一代自行管理
    if (sessionSeq === tlsDetailSeq) tlsDetailLoading.value = false
  }
}

const resetCertInfo = (): void => {
  Object.assign(certInfo, {
    valid: false,
    domain: '',
    expiryDate: '',
    daysUntilExpiry: 0,
    warning: '',
    error: '',
  })
}

// 证书有效期结论——预览行、TLS 步骤提示框与列表 TLS 列证书提示共用单源
// （utils/certExpiry）：过期「已过期 N 天」、当天「今天到期」、否则「N 天后」；
// 带符号的剩余天数不直接上屏。
const certExpiryText = computed(() => certExpiryConclusion(certInfo.daysUntilExpiry).text)
const certExpiryMood = computed(() => certExpiryConclusion(certInfo.daysUntilExpiry).tone)
// 后端警告按「；」拆成条目逐行列出；过期类警告尾部的「(过期时间: …)」与上方已展示的
// 过期时间重复，上屏前去掉。
const certWarnings = computed(() => certInfo.warning
  .split(/[;；]/)
  .map((item) => item.replace(/\s*[（(]\s*(过期时间|expired(?:\s+at)?|expiry(?:\s+date)?)\s*[:：]\s*[^()（）]*[)）]\s*$/i, '').trim())
  .filter(Boolean))

/** 列表 TLS 列证书提示的有效期结论；天数不可得（解析失败）时返回 null。 */
const certDaysConclusion = (cert: CertInfo | null): CertExpiryConclusion | null =>
  Number.isFinite(cert?.days_remaining) ? certExpiryConclusion(cert?.days_remaining ?? 0, cert?.status === 'expired') : null

const wizardForm = reactive<RuleForm>({
  name: '',
  description: '',
  protocol: 'http',
  domain: '',
  listen_port: 80,
  strategy: 'weighted_round_robin',
  dynamic_dns: false,
  enable_dns_server: false,
  dns_server: '',
  dns_family: ['ipv4'],
  health_check_path: '',
  health_check_interval: 10,
  health_check_timeout: 2,
  health_check_healthy_threshold: 2,
  health_check_unhealthy_threshold: 3,
  enable_active_health_check: true,
  tcp_health_check_port: 0,
  tcp_proxy_protocol: false,
  tcp_try_duration: 0,
  tcp_try_interval: 250,
  health_check_host: '',
  upstreams: [],
  enable_tls: false,
  tls_source: 'manual',
  acme_config_id: 0,
  ca_provider_id: undefined as number | undefined,
  tls_cert: '',
  tls_key: '',
  tlsKeySet: false,
  tls_http_redirect: false,
  enable_compress: false,
  compress_types: ['gzip'],
  request_body_max_size_mb: 0,
  upstream_keepalive_timeout: 0,
  server_tokens_hidden: 0,
  ...SECURITY_HEADER_DEFAULTS,
  ntlm_compatible: 0,
  upstream_force_http1: 0,
  forward_auth_enabled: 0,
  forward_auth_upstream: '',
  forward_auth_uri: '/api/authz/forward-auth',
  forward_auth_copy_headers: 'Remote-User,Remote-Groups,Remote-Email,Remote-Name',
  enabled: true,
  log_enabled: false,
  custom_routes_enabled: false,
  path_rules: [],
  proxy_dial_timeout: 0,
  proxy_response_header_timeout: 0,
  proxy_read_timeout: 0,
  proxy_write_timeout: 0,
  proxy_stream_timeout: 0,
  proxy_flush_interval: 0,
  proxy_stream_close_delay: 0,
})

let hydratingWizard = false
// 向导打开序列号——丢弃编辑/复制在途 GET 的过期返回，防止覆盖新建表单。
let wizardOpenSeq = 0
// TLS/端口提示去重：3 秒内最多一条，连续拨动不堆叠 toast。
let lastTlsHintAt = 0
const showTlsHint = (message: string) => {
  const now = Date.now()
  if (now - lastTlsHintAt <= 3000) return
  lastTlsHintAt = now
  toast.info(message)
}
// 用户是否显式/已提交过监听端口：置位后停止 80↔443/8080 的自动联动，避免静默改回默认端口。
// 编辑态打开即置位（DB 中的 listen_port 就是用户已提交的显式配置）；联动仅保留 create/复制流的默认便捷。
const userExplicitPort = ref(false)
// http→tcp 迁移前的 HTTP 态快照：回转 http 时判断「是否实际改过端口 / 是否被强制关闭过 TLS」。
let preTcpSnapshot: { listenPort: number; enableTls: boolean } | null = null

// Watch for enable_tls toggle to adjust default listen port
// （用户裁定）：启用 TLS 时端口直接默认 443（不仅是提示）——
// 编辑态与创建态统一，开启分支必须先于 userExplicitPort 短路（2026-10-13
// 生产实证：短路前置导致编辑态拨 TLS 永不改端口）。用户随后手动改端口即置
// userExplicitPort，关闭方向的自动回 80 仍受其约束（既有语义）。
watch(() => wizardForm.enable_tls, (newVal, oldVal) => {
  if (hydratingWizard) return
  if (wizardForm.protocol !== 'http') return
  if (newVal && !oldVal) {
    if (wizardForm.listen_port !== 443) {
      wizardForm.listen_port = 443
      showTlsHint(t('common.app.rules.msgs.switchedToPort443'))
    }
    return
  }
  if (!newVal && oldVal && userExplicitPort.value && wizardForm.listen_port === 443) {
    showTlsHint(t('common.app.rules.wizard.tlsOffPortHint'))
  }
  if (userExplicitPort.value) return
  if (!newVal && oldVal) {
    // Disabling HTTPS: revert to 80 if currently 443
    if (wizardForm.listen_port === 443) {
      wizardForm.listen_port = 80
    }
  }
}, { flush: 'sync' })

const securityHeaderMode = ref<SecurityHeaderMode>('off')
let applyingSecurityHeaderMode = false

const onSecurityHeaderModeChange = (mode: string | number | boolean | undefined): void => {
  if (mode !== 'off' && mode !== 'baseline' && mode !== 'custom') return
  applyingSecurityHeaderMode = true
  if (mode === 'off') clearSecurityHeaders(wizardForm)
  if (mode === 'baseline') applyBaseline(wizardForm)
  securityHeaderMode.value = mode
  applyingSecurityHeaderMode = false
}

const markSecurityHeadersCustom = (): void => {
  if (hydratingWizard || applyingSecurityHeaderMode) return
  securityHeaderMode.value = 'custom'
}

watch(() => [
  wizardForm.security_headers_x_content_type_options,
  wizardForm.security_headers_referrer_policy,
  wizardForm.security_headers_x_frame_options,
  wizardForm.security_headers_hsts_enabled,
  wizardForm.security_headers_hsts_max_age,
  wizardForm.security_headers_hsts_include_subdomains,
  wizardForm.security_headers_csp_mode,
  wizardForm.security_headers_csp_value,
], markSecurityHeadersCustom, { flush: 'sync' })

const onHstsToggle = (enabled: string | number | boolean): void => {
  wizardForm.security_headers_hsts_max_age = hstsMaxAgeAfterToggle(Number(enabled), wizardForm.security_headers_hsts_max_age, hydratingWizard)
}

// Watch for protocol changes to adjust defaults for TCP rules
watch(() => wizardForm.protocol, (newVal, oldVal) => {
  if (hydratingWizard) return
  if (newVal !== 'tcp') wizardForm.tcp_proxy_protocol = false
  if (newVal === 'tcp') {
    // 快照进入 TCP 前的 HTTP 态（须先于下方端口/ enable_tls 变更），供回转提示判断
    preTcpSnapshot = { listenPort: wizardForm.listen_port, enableTls: wizardForm.enable_tls }
    // Switching to TCP: use a neutral high port and plain TCP upstreams.
    // 无条件迁移：DB 中不存在 TCP:80/443 存量规则（后端无条件拒绝），编辑态无需保留该值
    if (wizardForm.listen_port === 80 || wizardForm.listen_port === 443) {
      wizardForm.listen_port = 8080
      toast.info(t('common.app.rules.msgs.switchedToTcpPort8080'))
    }
    wizardForm.enable_tls = false
    if (wizardForm.strategy === 'cookie') wizardForm.strategy = 'weighted_round_robin'
    // NTLM 兼容是 HTTP 语义：切 TCP 开关自动关 + 接管字段恢复默认（静默，设计定稿）
    if (wizardForm.ntlm_compatible === 1) {
      wizardForm.ntlm_compatible = 0
      resetNtlmTakeover(wizardForm)
    }
    // 认证网关同为 HTTP 语义：切 TCP 自动关 + 清空网关地址（路径/身份头保留
    // 默认值，回转 HTTP 无需重填）
    if (wizardForm.forward_auth_enabled === 1) {
      wizardForm.forward_auth_enabled = 0
      wizardForm.forward_auth_upstream = ''
    }
    // 上游强制 HTTP/1.1 同为 HTTP 传输语义——切 TCP 一并弃置
    wizardForm.upstream_force_http1 = 0
    clearSecurityHeaders(wizardForm)
    securityHeaderMode.value = 'off'
    wizardForm.custom_routes_enabled = false
    wizardForm.health_check_host = ''
    wizardForm.path_rules = []
    // 动态上游与 DNS 服务发现同为 HTTP 语义：TCP 下这两组控件整段不渲染，
    // 但载荷仍无条件上送——残留值会被后端「TCP 规则不支持…」门恒拒，
    // 且用户没有可见控件可关闭（与上方 HTTP-only 字段同族清理）。
    wizardForm.dynamic_dns = false
    wizardForm.enable_dns_server = false
    wizardForm.dns_server = ''
    wizardForm.upstreams.forEach(u => {
      // 回源域名是 HTTP-only 语义——切换即弃置，
      // 否则隐藏残留字段被后端「回源域名仅 HTTP 规则支持」门恒拒，卡死保存
      u.origin_domain = ''
      if (u.protocol === 'http') u.protocol = 'tcp'
      if (u.protocol === 'https') u.protocol = 'tls'
    })
  } else if (newVal === 'http' && oldVal === 'tcp') {
    // 回转判断基于快照而非 userExplicitPort：编辑态（userExplicitPort=true）进 TCP 同样被
    // 无条件迁移 80/443→8080，回转不还原会保存即静默改写 DB 端口
    const portChanged =
      wizardForm.listen_port === 8080 &&
      (preTcpSnapshot?.listenPort === 80 || preTcpSnapshot?.listenPort === 443)
    const tlsWasOn = preTcpSnapshot?.enableTls === true
    if (portChanged && preTcpSnapshot) wizardForm.listen_port = preTcpSnapshot.listenPort
    wizardForm.upstreams.forEach(u => {
      if (u.protocol === 'tcp') u.protocol = 'http'
      if (u.protocol === 'tls') u.protocol = 'https'
    })
    // 回转提示：仅在实际改端口 / 曾强制关 TLS 时给出，走 showTlsHint 去重通道
    const notes: string[] = []
    if (portChanged && preTcpSnapshot) notes.push(t('common.app.rules.msgs.listenPortAdjusted', { port: preTcpSnapshot.listenPort }))
    if (tlsWasOn) notes.push(t('common.app.rules.msgs.tlsClosedInTcp'))
    if (notes.length > 0) showTlsHint(t('common.app.rules.msgs.switchedHttp', { notes: notes.join('；') }))
  }
}, { flush: 'sync' })

// 水合 false 配置时保留已存 dns_server；仅用户主动关闭才清空。
watch(() => wizardForm.enable_dns_server, (newVal) => {
  wizardForm.dns_server = dnsServerAfterToggle(wizardForm.dns_server, newVal, hydratingWizard)
}, { flush: 'sync' })

// Watch for enable_active_health_check toggle to set default path.
// TCP 探测端口保持用户值——0=按各上游自身端口探测（后端仅在 >0
// 时发射 active.port）；自动填首上游端口会静默改变多端口上游的探测语义。
watch(() => wizardForm.enable_active_health_check, (newVal) => {
  if (!newVal) return
  if (!wizardForm.health_check_path) {
    wizardForm.health_check_path = '/'
  }
})

// 默认部署的管理端口（面板 :8000 / Caddy admin :2019）——仅作前端即时提示。
// 真实判据在服务端（validateRuleListenPortForSave 校验本进程面板端口 +
// caddy_admin_url 端口 + 2019）：自定义部署（如面板 8443、admin 不落 2019）时
// 这里可能漏拦/误拦，保存结果以服务端 400 为准（下方提示文案已声明）。
const DEFAULT_DEPLOYMENT_ADMIN_PORTS: readonly number[] = [8000, 2019]
const httpReservedPorts = [80, 443]

const showTlsStep = computed(() => wizardForm.protocol === 'http' && wizardForm.enable_tls)
const showCustomRoutesStep = computed(() => wizardForm.protocol === 'http' && wizardForm.custom_routes_enabled)
const visibleWizardSteps = computed<readonly WizardStep[]>(() => [
  WIZARD_STEP.BASIC,
  ...(showTlsStep.value ? [WIZARD_STEP.TLS] : []),
  WIZARD_STEP.UPSTREAMS,
  ...(showCustomRoutesStep.value ? [WIZARD_STEP.CUSTOM_ROUTES] : []),
  WIZARD_STEP.ADVANCED,
  WIZARD_STEP.PREVIEW,
])

const visualStepIndex = computed(() => {
  const index = visibleWizardSteps.value.indexOf(currentStep.value)
  return index >= 0 ? index : 0
})

const hasPreviousStep = computed(() => visualStepIndex.value > 0)
const hasNextStep = computed(() => visualStepIndex.value < visibleWizardSteps.value.length - 1)

// 步骤可点击快跳(镜像 SecurityPolicies.vue 向导先例,同口径):仅编辑态开放——
// 新建/复制时基本配置步骤的协议/TLS/自定义路由选择决定可见步骤集,且表单尚未水合,
// 跳过前置步骤会绕过步进校验。快跳本身不执行校验(与策略向导一致:步进校验只作用于上一页/下一页按钮)。
// 保存中一律不可跳步：请求在途时改到的字段不进本次载荷，成功关窗即静默丢弃。
const stepsClickable = computed(() => editingRule.value !== null && !saving.value)

const jumpToStep = (step: WizardStep): void => {
  if (!stepsClickable.value) return
  currentStep.value = step
}

const portWarning = computed(() => {
  // Get existing ports (excluding current editing rule)
  const currentRule = editingRule.value
  // 与后端 validatePortFromDB 的 enabled-only 语义对齐：禁用规则不占端口（管理端口拦截保持无条件）
  const existingRules = (currentRule
    ? rules.value.filter(r => r.caddy_id !== currentRule.caddy_id)
    : rules.value).filter(r => r.enabled)
  const httpPorts = existingRules.filter(r => r.protocol === 'http').map(r => r.listen_port)
  const tcpPorts = existingRules.filter(r => r.protocol === 'tcp').map(r => r.listen_port)
  
  if (wizardForm.protocol === 'http') {
    // HTTP rules cannot use admin ports and cannot share a port with any TCP rule.
    if (DEFAULT_DEPLOYMENT_ADMIN_PORTS.includes(wizardForm.listen_port)) {
      return t('common.app.rules.msgs.portReserved', { port: wizardForm.listen_port })
    }
    if (tcpPorts.includes(wizardForm.listen_port)) {
      return t('common.app.rules.msgs.portTakenByTcp')
    }
    // 80 端口 + TLS 跳转自环（跳转目标 https://host:80 与来源同端口）：
    // 后端保存门同判据，前端先拦并在端口行内提示。
    if (wizardForm.listen_port === 80 && wizardForm.enable_tls && wizardForm.tls_http_redirect) {
      return t('common.app.rules.msgs.port80TlsRedirect')
    }
  } else if (wizardForm.protocol === 'tcp') {
    // TCP rules cannot use admin ports, 80/443, or share a port with any other rule.
    if (httpReservedPorts.includes(wizardForm.listen_port)) {
      return t('common.app.rules.msgs.portHttpReservedForTcp', { port: wizardForm.listen_port })
    }
    if (DEFAULT_DEPLOYMENT_ADMIN_PORTS.includes(wizardForm.listen_port)) {
      return t('common.app.rules.msgs.portReserved', { port: wizardForm.listen_port })
    }
    if (httpPorts.includes(wizardForm.listen_port) || tcpPorts.includes(wizardForm.listen_port)) {
      return t('common.app.rules.msgs.portTakenByOther')
    }
  }
  return ''
})

// 策略文案映射提取至 utils/strategyLabels（Dashboard 共用，
// 死键 header 已删）。

// 三个辅助端点（更新者列/ACME DNS 配置/CA 提供商）失败必须显性化——
// 原仅 console.error：「更新者」列全列回落「-」与「无更新者」不可区分、
// ACME 规则编辑时 DNS 配置下拉空白（用户被「请选择 DNS 提供商配置」拦住却
// 无法判断是未配置还是加载失败）、CA 选择器只剩「系统默认」。
const usersLoadError = ref(false)
const certConfigsLoadError = ref(false)
const caProvidersLoadError = ref(false)
const auxDataLoadFailed = computed(() => usersLoadError.value || certConfigsLoadError.value || caProvidersLoadError.value)
const auxDataRetryLoading = ref(false)

const fetchUsers = async () => {
  try {
  const res = await request.get<APIResponse<UserListItem[]>>('/users')
    users.value = res.data || []
    usersLoadError.value = false
  } catch (e) {
    console.error('Failed to fetch users:', e)
    usersLoadError.value = true
  }
}

const fetchCertConfigs = async () => {
  try {
    const res = await request.get<APIResponse<CertificateConfig[]>>('/certificate-configs')
    certConfigs.value = res.data || []
    certConfigsLoadError.value = false
  } catch (e) {
    console.error('Failed to fetch cert configs:', e)
    certConfigsLoadError.value = true
  }
}

const fetchCAProviders = async () => {
  try {
    const res = await request.get<APIResponse<CAProvider[]>>('/ca-providers')
    caProviders.value = res.data || []
    caProvidersLoadError.value = false
  } catch (e) {
    console.error('Failed to load CA providers:', e)
    caProvidersLoadError.value = true
  }
}

const retryAuxData = async (): Promise<void> => {
  if (auxDataRetryLoading.value) return
  auxDataRetryLoading.value = true
  try {
    const retries: Promise<void>[] = []
    if (usersLoadError.value) retries.push(fetchUsers())
    if (certConfigsLoadError.value) retries.push(fetchCertConfigs())
    if (caProvidersLoadError.value) retries.push(fetchCAProviders())
    await Promise.all(retries)
  } finally {
    auxDataRetryLoading.value = false
  }
}

const validateCertificate = async () => {
  const validationSeq = ++certValidationSeq
  const sessionSeq = certValidationSessionSeq
  resetCertInfo()

  const certPEM = wizardForm.tls_cert?.trim() || ''
  const keyPEM = wizardForm.tls_key?.trim() || ''

  if (!certPEM && !keyPEM) return

  if (!certPEM) {
    certInfo.error = t('common.app.rules.msgs.provideCertPem')
    return
  }

  if (!keyPEM) {
    // 掩码私钥（后端 tls_key 空 + tls_key_set=true）：沿用已保存私钥，
    // 不误报「请提供私钥」（保存门已按同一契约放行）。
    if (wizardForm.tlsKeySet) return
    certInfo.error = t('common.app.rules.msgs.providePrivKey')
    return
  }

  // Validate certificate format
  if (!certPEM.includes('-----BEGIN CERTIFICATE-----') || !certPEM.includes('-----END CERTIFICATE-----')) {
    certInfo.error = t('common.app.rules.msgs.certFormatInvalid')
    return
  }

  // Validate private key format
  // 旧哨兵串 $$PRIVATEKEY_* 全仓零产生方（后端现行掩码=tls_key 空+
  // tls_key_set），真实 PEM 曾被误判「私钥格式无效」致 /certificates/parse
  // 永不发起——改认真实 PEM 头（RSA/EC/PKCS#8/OPENSSH/ENCRYPTED 等
  // * PRIVATE KEY 形态）；本门仅 advisory，终裁仍由后端 parseTLSCertificate
  // （tls.X509KeyPair）判定。
  if (!/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/.test(keyPEM)) {
    certInfo.error = t('common.app.rules.msgs.privateKeyInvalid')
    return
  }

  // Call backend API to parse certificate
  try {
    const res = await request.post<APIResponse<CertificateParseResult>>('/certificates/parse', {
      cert_pem: certPEM,
      key_pem: keyPEM
    })
    if (validationSeq !== certValidationSeq || sessionSeq !== certValidationSessionSeq) return
    
    if (res.code === 0 && res.data) {
      const data = res.data
      certInfo.valid = data.valid
      certInfo.domain = data.domain || t('common.app.rules.common.unknown')
      certInfo.expiryDate = data.not_after || ''
      certInfo.daysUntilExpiry = data.days_until_expiry || 0
      certInfo.warning = data.warning || ''
      certInfo.error = ''
    } else {
      certInfo.error = res.message || t('common.app.rules.msgs.certVerifyFail')
    }
  } catch (error: unknown) {
    if (validationSeq !== certValidationSeq || sessionSeq !== certValidationSessionSeq) return
    certInfo.error = error instanceof Error ? error.message : t('common.app.rules.msgs.certVerifyRequestFail')
  }
}

const selectedCompressTypes = (value: string | string[]): string[] => {
  if (Array.isArray(value)) return value.length > 0 ? value : ['gzip']
  if (typeof value === 'string' && value.trim()) return value.split(',').map(s => s.trim()).filter(Boolean)
  return ['gzip']
}

const wizardFormFromRule = (fullRule: Rule): Partial<RuleForm> => ({
  name: fullRule.name,
  description: fullRule.description || '',
  protocol: fullRule.protocol,
  domain: fullRule.domain || '',
  listen_port: fullRule.listen_port,
  strategy: fullRule.strategy || 'weighted_round_robin',
  dynamic_dns: fullRule.dynamic_dns || false,
  enable_dns_server: fullRule.enable_dns_server || false,
  dns_server: fullRule.dns_server || '',
  dns_family: selectedDnsFamilies(fullRule.dns_family),
  health_check_path: fullRule.health_check_path || '',
  health_check_interval: fullRule.health_check_interval || 10,
  health_check_timeout: fullRule.health_check_timeout || 2,
  health_check_healthy_threshold: fullRule.health_check_healthy_threshold || 2,
  health_check_unhealthy_threshold: fullRule.health_check_unhealthy_threshold || 3,
  enable_active_health_check: fullRule.enable_active_health_check === true,
  tcp_health_check_port: fullRule.tcp_health_check_port || 0,
  tcp_proxy_protocol: fullRule.tcp_proxy_protocol === true,
  tcp_try_duration: fullRule.tcp_try_duration || 0,
  tcp_try_interval: fullRule.tcp_try_interval ?? 250,
  health_check_host: fullRule.health_check_host || '',
  upstreams: fullRule.upstreams?.map(u => ({
    ...u,
    dynamic_dns: false,
    protocol: u.protocol || 'http',
    max_connections: u.max_connections ?? 0,
    origin_domain: u.origin_domain || '',
  })) || [],
  enable_tls: fullRule.enable_tls || false,
  tls_source: fullRule.tls_source || 'manual',
  acme_config_id: fullRule.acme_config_id || undefined,
  ca_provider_id: fullRule.ca_provider_id ?? 0,
  tls_cert: fullRule.tls_cert || '',
  tls_key: fullRule.tls_key || '',
  // GetRule 掩码私钥时仅回 tls_key_set：区分「未配置」与「已隐藏」，
  // 提交空 tls_key 时后端保留原值。
  tlsKeySet: fullRule.tls_key_set === true,
  tls_http_redirect: fullRule.tls_http_redirect || false,
  enable_compress: fullRule.enable_compress !== false,
  compress_types: fullRule.compress_types ? selectedCompressTypes(fullRule.compress_types) : ['gzip'],
  request_body_max_size_mb: fullRule.request_body_max_size_mb || 0,
  upstream_keepalive_timeout: fullRule.upstream_keepalive_timeout || 0,
  server_tokens_hidden: fullRule.server_tokens_hidden || 0,
  security_headers_x_content_type_options: fullRule.security_headers_x_content_type_options ?? 'off',
  security_headers_referrer_policy: fullRule.security_headers_referrer_policy ?? 'off',
  security_headers_x_frame_options: fullRule.security_headers_x_frame_options ?? 'off',
  security_headers_hsts_enabled: fullRule.security_headers_hsts_enabled ?? 0,
  security_headers_hsts_max_age: fullRule.security_headers_hsts_max_age ?? 0,
  security_headers_hsts_include_subdomains: fullRule.security_headers_hsts_include_subdomains ?? 0,
  security_headers_csp_mode: fullRule.security_headers_csp_mode ?? 'off',
  security_headers_csp_value: fullRule.security_headers_csp_value ?? '',
  // NTLM 接管态原样回填；编辑/复制均保留实际接管字段。
  ntlm_compatible: fullRule.ntlm_compatible === 1 ? 1 : 0,
  upstream_force_http1: fullRule.upstream_force_http1 === 1 ? 1 : 0,
  // 认证网关态原样回填（后端对空 uri/身份头已回填确定默认，这里兜底空串→默认
  // 仅为防御旧快照）。
  forward_auth_enabled: fullRule.forward_auth_enabled === 1 ? 1 : 0,
  forward_auth_upstream: fullRule.forward_auth_upstream || '',
  forward_auth_uri: fullRule.forward_auth_uri || '/api/authz/forward-auth',
  forward_auth_copy_headers: fullRule.forward_auth_copy_headers || 'Remote-User,Remote-Groups,Remote-Email,Remote-Name',
  enabled: fullRule.enabled,
  log_enabled: fullRule.log_enabled || false,
  custom_routes_enabled: fullRule.custom_routes_enabled === true,
  path_rules: [...(fullRule.path_rules || [])]
    .sort((left, right) => left.sort_order - right.sort_order)
    .map((pathRule) => ({
      ...pathRule,
      // UI 哨兵：空串模式映射为 forward；提交时归一回空串。
      response_mode: pathRule.response_mode || 'forward',
      upstreams: pathRuleUpstreamsToPercent(pathRule.upstreams),
    })),
  proxy_dial_timeout: fullRule.proxy_dial_timeout || 0,
  proxy_response_header_timeout: fullRule.proxy_response_header_timeout || 0,
  proxy_read_timeout: fullRule.proxy_read_timeout || 0,
  proxy_write_timeout: fullRule.proxy_write_timeout || 0,
  proxy_stream_timeout: fullRule.proxy_stream_timeout || 0,
  proxy_flush_interval: fullRule.proxy_flush_interval || 0,
  proxy_stream_close_delay: fullRule.proxy_stream_close_delay || 0,
})

const buildRuleConfigView = (
  rule: Rule,
  caddyId: string,
  config: object | null,
  configNotExists: boolean,
  compressTypes?: string[],
): RuleConfigView => ({
  id: rule.id || 0,
  caddy_id: caddyId,
  name: rule.name || '',
  domain: rule.domain || '',
  listen_port: rule.listen_port || 0,
  protocol: rule.protocol || 'http',
  strategy: rule.strategy || 'weighted_round_robin',
  dynamic_dns: rule.dynamic_dns || false,
  enable_dns_server: rule.enable_dns_server || false,
  dns_server: rule.dns_server || '',
  host_header: rule.host_header || '',
  health_check_host: rule.health_check_host || '',
  enable_tls: rule.enable_tls || false,
  tls_source: rule.tls_source || 'manual',
  tls_http_redirect: rule.tls_http_redirect || false,
  enable_compress: rule.enable_compress !== false,
  compress_types: compressTypes ?? (rule.compress_types ? selectedCompressTypes(rule.compress_types) : ['gzip']),
  health_check_path: rule.health_check_path || '',
  health_check_interval: rule.health_check_interval || 10,
  health_check_timeout: rule.health_check_timeout || 2,
  health_check_healthy_threshold: rule.health_check_healthy_threshold || 2,
  health_check_unhealthy_threshold: rule.health_check_unhealthy_threshold || 3,
  enable_active_health_check: rule.enable_active_health_check === true,
  tcp_health_check_port: rule.tcp_health_check_port || 0,
  tcp_try_duration: rule.tcp_try_duration || 0,
  tcp_try_interval: rule.tcp_try_interval ?? 250,
  request_body_max_size_mb: rule.request_body_max_size_mb || 0,
  upstream_keepalive_timeout: rule.upstream_keepalive_timeout || 0,
  server_tokens_hidden: rule.server_tokens_hidden || 0,
  security_headers_x_content_type_options: rule.security_headers_x_content_type_options ?? 'off',
  security_headers_referrer_policy: rule.security_headers_referrer_policy ?? 'off',
  security_headers_x_frame_options: rule.security_headers_x_frame_options ?? 'off',
  security_headers_hsts_enabled: rule.security_headers_hsts_enabled ?? 0,
  security_headers_hsts_max_age: rule.security_headers_hsts_max_age ?? 0,
  security_headers_hsts_include_subdomains: rule.security_headers_hsts_include_subdomains ?? 0,
  security_headers_csp_mode: rule.security_headers_csp_mode ?? 'off',
  security_headers_csp_value: rule.security_headers_csp_value ?? '',
  ntlm_compatible: rule.ntlm_compatible === 1 ? 1 : 0,
  forward_auth_enabled: rule.forward_auth_enabled === 1 ? 1 : 0,
  forward_auth_upstream: rule.forward_auth_upstream || '',
  forward_auth_uri: rule.forward_auth_uri || '',
  log_enabled: rule.log_enabled === true,
  custom_routes_enabled: rule.custom_routes_enabled === true,
  path_rules: rule.path_rules || [],
  upstreams: rule.upstreams || [],
  enabled: rule.enabled !== false,
  config,
  config_not_exists: configNotExists,
})

const compressType = computed<string>({
  get: () => wizardForm.compress_types[0] ?? 'gzip',
  set: (v: string) => { wizardForm.compress_types = [v] },
})

const selectedDnsFamilies = (value: string | string[]): string[] => {
  if (Array.isArray(value)) return value
  if (value === 'both') return ['ipv4', 'ipv6']
  if (value === 'ipv4') return ['ipv4']
  if (value === 'ipv6') return ['ipv6']
  return ['ipv4']
}

// 证书/私钥「从文件读取」：证书文件体积有合理上限（1 MiB 足以容纳任何 PEM
// 链），超限直接拒绝——整份超大文本会进 textarea 并触发后续解析/高亮，主线程
// 卡顿且无收益。读取失败只在 FileReader.onerror 可达（同步 try/catch 包不住
// 异步读），旧实现的 catch 恒为死代码、失败则静默无反馈。
const CERT_FILE_MAX_BYTES = 1024 * 1024

const pasteFromFile = (type: 'cert' | 'key'): void => {
  const input = document.createElement('input')
  input.type = 'file'
  // 不放开 `,*`：它让选择器默认展示任意文件，误选二进制后 readAsText 会把
  // 一堆替换字符写进证书/私钥表单
  input.accept = '.pem,.crt,.key,.txt'

  input.onchange = (e: Event) => {
    const file = (e.target as HTMLInputElement).files?.[0]
    if (!file) return
    if (file.size > CERT_FILE_MAX_BYTES) {
      toast.error(t('common.app.rules.msgs.fileTooLargePaste', { maxKb: Math.round(CERT_FILE_MAX_BYTES / 1024) }))
      return
    }

    const reader = new FileReader()
    reader.onload = (event) => {
      const content = event.target?.result
      if (typeof content !== 'string') {
        toast.error(t('common.app.rules.msgs.fileReadFail'))
        return
      }
      if (type === 'cert') {
        wizardForm.tls_cert = content
      } else {
        wizardForm.tls_key = content
      }
      toast.success(t('common.app.rules.msgs.fileReadSuccess'))
      // 写入后必须重算校验：原实现只由 textarea @blur 触发（点击按钮本身会让
      // textarea 失焦、以旧内容校验一次），新内容不回填结论会让校验块与预览
      // 停留在上一份证书的域名/到期日。validateCertificate 自带
      // certValidationSeq/会话守卫并先 resetCertInfo，换表单后的迟到响应不会写回。
      void validateCertificate()
    }
    reader.onerror = () => {
      toast.error(t('common.app.rules.msgs.fileReadFail'))
    }
    reader.readAsText(file)
  }

  input.click()
}

const openWizard = async (rule?: Rule) => {
  if (isReadOnly.value || saving.value) return
  // 向导打开序列号（同 viewConfig 的 configRequestSeq 模式）——
  // 编辑/复制手动 TLS 规则时在途 GET 期间用户再点「新建」，首个返回会覆盖
  // 新建表单并把保存语义从 create 翻成 PUT。过期返回直接丢弃。
  const openSeq = ++wizardOpenSeq
  hydratingWizard = true
  preTcpSnapshot = null
  userExplicitPort.value = false
  certValidationSessionSeq++
  certValidationSeq++
  resetCertInfo()
  wizardForm.tlsKeySet = false // 掩码态随向导重置
  tlsDetailError.value = false
  // 证书详情重试会话换新：在途响应随旧会话失效
  tlsDetailSeq++
  tlsDetailLoading.value = false
  tlsDetailRuleId.value = ''
  upstreamTouched.value = []
  isCopyMode.value = false
  copySourceRuleId.value = null
  copySourceHostHeader.value = ''
  if (rule) {
    // 编辑态一律保留已存端口：DB 中的 listen_port 即用户显式配置，TLS/协议切换不再静默迁移端口
    userExplicitPort.value = true
    let fullRule: Rule = rule
    if (rule.enable_tls && rule.tls_source === 'manual') {
      try {
        const resp = await request.get<APIResponse<Rule>>(`/rules/${rule.caddy_id}`)
        // 过期返回直接 return，且不得在此复位 hydratingWizard——复位归属
        // 最新一次打开调用的生命周期（新建/无 GET 编辑同步复位；带 GET 的编辑/复制
        // 由自身新鲜请求走到函数尾部复位）。此处代为复位会拆掉在途新调用的
        // hydration 守卫，sync watch 会在半水合表单上误触发端口迁移。
        if (openSeq !== wizardOpenSeq) return
        if (resp.code === 0 && resp.data) {
          fullRule = resp.data
        }
    } catch (error: unknown) {
      // 与 try 路径同款 seq 守卫——过期请求的失败分支同样不得触碰
      // 在途表单（否则「新建」被过期 fullRule 覆盖，保存语义翻转为 PUT 更新既有规则）。
      // 过期分支同样不复位 hydratingWizard（归属最新调用的生命周期）。
      if (openSeq !== wizardOpenSeq) return
      console.warn('[openWizard] Failed to fetch cert data for', rule.caddy_id, error)
      markTlsDetailFailed(rule.caddy_id)
    }
    }
    editingRule.value = fullRule
    // 版本基线取水合用的那份行（手动 TLS 编辑时是 GET 的新鲜行）。
    editingRuleVersion.value = fullRule.updated_at || ''
    Object.assign(wizardForm, wizardFormFromRule(fullRule))
    weightsToPercent(wizardForm.upstreams)
    if (wizardForm.dynamic_dns) onDynamicDnsToggle(true)
  } else {
    editingRule.value = null
    editingRuleVersion.value = ''
    Object.assign(wizardForm, {
      name: '',
      description: '',
      protocol: 'http',
      domain: '',
      listen_port: 80,
      strategy: 'weighted_round_robin',
      dynamic_dns: false,
      health_check_path: '',
      health_check_interval: 10,
      health_check_timeout: 2,
      health_check_healthy_threshold: 2,
      health_check_unhealthy_threshold: 3,
      enable_active_health_check: true,
      tcp_health_check_port: 0,
      tcp_proxy_protocol: false,
      tcp_try_duration: 0,
      tcp_try_interval: 250,
      health_check_host: '',
      dns_server: '',
      dns_family: ['ipv4'],
      upstreams: [defaultUpstream()],
      enable_tls: false,
      tls_source: 'manual',
      acme_config_id: undefined as number | undefined,
      ca_provider_id: 0,
      tls_cert: '',
      tls_key: '',
      tlsKeySet: false, // 私钥掩码态随表单重置（stale true 曾致新建/复制误显「已配置」）
      tls_http_redirect: false,
      enable_compress: false,
      compress_types: ['gzip'],
      request_body_max_size_mb: 0,
      upstream_keepalive_timeout: 0,
      server_tokens_hidden: 0,
      ...SECURITY_HEADER_DEFAULTS,
      ntlm_compatible: 0,
      upstream_force_http1: 0,
      forward_auth_enabled: 0,
      forward_auth_upstream: '',
      forward_auth_uri: '/api/authz/forward-auth',
      forward_auth_copy_headers: 'Remote-User,Remote-Groups,Remote-Email,Remote-Name',
      enable_dns_server: false,
      log_enabled: false,
      enabled: true,
      custom_routes_enabled: false,
      path_rules: [],
      proxy_dial_timeout: 0,
      proxy_response_header_timeout: 0,
      proxy_read_timeout: 0,
      proxy_write_timeout: 0,
      proxy_stream_timeout: 0,
      proxy_flush_interval: 0, // 此前重置族缺失：NTLM 开启后 flush=-1 为可达态，防 stale 泄漏进新建表单
      proxy_stream_close_delay: 0,
    })
  }
  securityHeaderMode.value = deriveSecurityHeaderMode(wizardForm)
  hydratingWizard = false
  currentStep.value = WIZARD_STEP.BASIC
  wizardVisible.value = true
}

// 未保存检查的草稿跟踪：基线不能在打开的同一拍取——el-input-number 在 modelValue
// watch 里把越界值钳写回表单（禁用行权重 0 → 1），而上游表格的单元格要到
// el-table 挂载后的下一拍才渲染。基线时点与 touched 语义见 utils/ruleWizard。
const wizardDraft = createWizardDraftTracker(() => wizardForm)

const resetWizard = () => {
  preTcpSnapshot = null
  wizardDraft.clear()
  userExplicitPort.value = false
  certValidationSessionSeq++
  certValidationSeq++
  resetCertInfo()
  wizardForm.tlsKeySet = false // 掩码态随向导重置
  // 关闭即作废证书详情重试会话（在途响应不得回填下一次打开的表单）
  tlsDetailSeq++
  tlsDetailLoading.value = false
  tlsDetailRuleId.value = ''
  // 关闭向导即清空私钥/证书明文（对齐 MFA secret 关闭即清先例）——
  // 两次打开之间不留明文于响应式状态/DevTools。
  wizardForm.tls_cert = ''
  wizardForm.tls_key = ''
  upstreamTouched.value = []
  editingRule.value = null
  editingRuleVersion.value = ''
  isCopyMode.value = false
  copySourceRuleId.value = null
  copySourceHostHeader.value = ''
  wizardForm.enable_dns_server = false
  wizardForm.dns_server = ''
  Object.assign(wizardForm, SECURITY_HEADER_DEFAULTS)
  securityHeaderMode.value = 'off'
  currentStep.value = WIZARD_STEP.BASIC
}

const beforeWizardClose = (done: () => void): void => {
  if (saving.value) return
  // 用户没碰过表单（只看过 / 切过步骤）就直接关闭，不打扰
  if (!wizardDraft.isDirty()) {
    done()
    return
  }
  void ElMessageBox.confirm(t('common.app.rules.msgs.unsavedConfirm'), t('common.app.rules.msgs.discard'), {
    type: 'warning', confirmButtonText: t('common.app.rules.msgs.discard'), cancelButtonText: t('common.app.rules.msgs.keepEditing'),
  }).then(() => done()).catch(() => { /* 继续编辑：保留弹框与全部草稿 */ })
}

// Weights are shown and edited as percentages of enabled upstreams; the
// interlock keeps the enabled total at 100 so values stay meaningful.
const onWeightChange = (changedIdx: number): void => redistributeWeight(wizardForm.upstreams, changedIdx)

const weightsToPercent = (upstreams: UpstreamInput[]): void => normalizeWeights(upstreams)

const onDynamicDnsToggle = (enabled: string | number | boolean): void => {
  if (!Boolean(enabled)) return
  // 开启即只保留首个启用上游（动态 DNS 从单条目解析出多个 IP）。会禁用第 2..n 个
  // 启用上游时先列清单确认：用户配好的上游不得被零提示清掉。水合/回填路径
  // （规则本就是动态上游）不经确认，照旧归一。
  const surplus = dynamicUpstreamSurplus(wizardForm.upstreams)
  if (surplus.length > 0 && !hydratingWizard) {
    void ElMessageBox.confirm(
      h('div', [
        h('div', t('common.app.rules.msgs.dynamicUpstreamDisableLead')),
        h('ul', { class: 'confirm-scope-list' }, surplus.map((upstream) => h('li', hostPortKey(upstream.host, upstream.port)))),
      ]),
      t('common.app.rules.msgs.dynamicUpstreamConfirmTitle'),
      { type: 'warning', confirmButtonText: t('common.app.rules.common.confirm'), cancelButtonText: t('common.app.rules.common.cancel') },
    ).then(
      () => applyDynamicUpstreamLimit(wizardForm.upstreams),
      // 取消：开关回滚，启用状态与权重一概不动
      () => { wizardForm.dynamic_dns = false },
    )
    return
  }
  applyDynamicUpstreamLimit(wizardForm.upstreams)
}

// 返回 null=通过；否则给出提示文案与出错字段所在步骤（协议栈在高级步选择，
// 其余三项都在上游步——失败出口要回到改得了的那一步）。
const validateEnabledUpstreams = (): { message: string; step: WizardStep } | null => {
  const enabledUpstreams = wizardForm.upstreams.filter((upstream) => upstream.enabled !== false)
  if (enabledUpstreams.length === 0) return { message: t('common.app.rules.msgs.upstreamEnabledRequired'), step: WIZARD_STEP.UPSTREAMS }
  if (wizardForm.dynamic_dns && enabledUpstreams.length !== 1) return { message: t('common.app.rules.msgs.dynamicUpstreamLimit'), step: WIZARD_STEP.UPSTREAMS }
  if (wizardForm.dynamic_dns && wizardForm.dns_family.length === 0) return { message: t('common.app.rules.msgs.duStackRequired'), step: WIZARD_STEP.ADVANCED }
  const totalWeight = enabledUpstreams.reduce((total, upstream) => total + (upstream.weight || 0), 0)
  if (totalWeight !== 100) return { message: t('common.app.rules.msgs.weightTotalInvalid', { totalWeight: totalWeight }), step: WIZARD_STEP.UPSTREAMS }
  return null
}



const addUpstream = () => {
  if (wizardForm.upstreams.length >= MAX_UPSTREAM_ROWS) return
  const upstream = defaultUpstream(wizardForm.protocol === 'tcp' ? 'tcp' : 'http')
  upstream.weight = 0
  wizardForm.upstreams.push(upstream)
  // touched 与行数组等长（removeUpstream 已同步 splice）：新增行按「未触达」补齐，
  // 否则进入过上游步（touched 全 true）后新增行读 touched[i]=undefined → 空 host 不显红框。
  while (upstreamTouched.value.length < wizardForm.upstreams.length) upstreamTouched.value.push(false)
  redistributeWeight(wizardForm.upstreams, wizardForm.upstreams.length - 1)
}

const customRoutesPreview = (): string => {
  if (!wizardForm.custom_routes_enabled || wizardForm.path_rules.length === 0) return t('common.app.rules.list.statusOff')
  const paths = wizardForm.path_rules.slice(0, 3).map((rule) => rule.path || '/').join('、')
  const suffix = wizardForm.path_rules.length > 3 ? t('common.app.rules.wizard.customRoutesEtcSuffix') : ''
  return t('common.app.rules.wizard.pathRulesSummary', { n: wizardForm.path_rules.length, paths: paths, suffix: suffix })
}

const removeUpstream = (index: number) => {
  upstreamTouched.value.splice(index, 1) // touched 数组同步重排(防行索引漂移)
  wizardForm.upstreams.splice(index, 1)
  const lastEnabled = wizardForm.upstreams.findIndex(u => u.enabled)
  if (lastEnabled >= 0) {
    onWeightChange(lastEnabled)
  }
}

const onCustomRoutesToggle = (enabled: string | number | boolean): void => {
  // 开启时不再在此 mint 临时 id 播种——默认规则与临时 id 生成单源在 PathRulesEditor
  // （挂载时空清单自动播种一条），杜绝父级平行计数器与编辑器计数器撞 key。
  if (enabled) return
  // 关闭即清空是后端有意语义（关闭后保存显式提交空集，渲染零路径规则）；但已
  // 配置的路径规则不得零提示蒸发——镜像 dynamic_dns 上游清理形态：列条数与清单
  // 确认，取消回弹开关。
  if (wizardForm.path_rules.length === 0) return
  void ElMessageBox.confirm(
    h('div', [
      h('div', t('common.app.rules.msgs.customRoutesOffLead', { n: wizardForm.path_rules.length })),
      h('ul', { class: 'confirm-scope-list' }, wizardForm.path_rules.map((rule) => h('li', rule.path || '/'))),
    ]),
    t('common.app.rules.msgs.customRoutesOffConfirmTitle'),
    { type: 'warning', confirmButtonText: t('common.app.rules.common.confirm'), cancelButtonText: t('common.app.rules.common.cancel') },
  ).then(
    () => { wizardForm.path_rules = [] },
    // 取消：开关回弹，路径规则原样保留
    () => { wizardForm.custom_routes_enabled = true },
  )
}

const updateRuleProxyTimeout = (field: keyof ProxyTimeoutConfig, value: number): void => {
  wizardForm[field] = value
}

// ── NTLM 兼容开关（2026-10-12 用户定稿）：开启=UI 修改器，7 字段全落库；
// 关闭/切 TCP=恢复默认（原值不保留记忆）。被接管控件呈灰态 + 「NTLM 接管」徽标 ──
const ntlmOn = computed(() => wizardForm.protocol === 'http' && wizardForm.ntlm_compatible === 1)

// 卡片集与提交白名单（allowedStrategies）同源——utils/strategyLabels 的
// STRATEGY_CARD_OPTIONS 与后端 validateStrategyForProtocol 白名单逐协议对齐
//（含 random/first；cookie 仅 HTTP）。曾各自维护：白名单放行的 random/first
// 在向导内无卡片高亮，点任意卡片即静默改写策略。
const strategyCardOptions = computed(() => strategyCardsForProtocol(wizardForm.protocol))

// 策略卡片图标：仅作视觉分区，语义以标题为准（六种策略一一对应，
// 新增策略必须同时补图标，缺失时回落到轮询图标而不是渲染空白）。
const STRATEGY_ICONS: Record<string, typeof Connection> = {
  weighted_round_robin: RefreshRight,
  least_conn: Connection,
  ip_hash: Location,
  random: Operation,
  first: Guide,
  cookie: Link,
}
const strategyIcon = (strategy: string) => STRATEGY_ICONS[strategy] ?? RefreshRight

// 策略卡片是自定义单选组（role=radiogroup + role=radio）：整组只留一个 tab stop
// （roving tabindex），方向键在可选项间移动并切换——与原生 radio 组/APG 一致，
// 不再要求逐张 Tab 且方向键无效。
const strategyLocked = (value: string): boolean => ntlmOn.value && value !== 'cookie'

const strategyCardRefs = new Map<string, HTMLElement>()
const setStrategyCardRef = (value: string, el: unknown): void => {
  if (el instanceof HTMLElement) strategyCardRefs.set(value, el)
  else strategyCardRefs.delete(value)
}

const strategyTabindex = (value: string): number =>
  rovingTabindex(strategyCardOptions.value.map((card) => card.value), wizardForm.strategy, strategyLocked, value)

const onStrategyKeydown = (event: KeyboardEvent): void => {
  if (event.repeat) return
  const next = nextRadioValue(strategyCardOptions.value.map((card) => card.value), wizardForm.strategy, strategyLocked, event.key)
  if (next === null) return
  event.preventDefault()
  selectStrategy(next)
  strategyCardRefs.get(next)?.focus()
}

const selectStrategy = (strategy: string): void => {
  if (ntlmOn.value || saving.value) return // NTLM 接管：策略锁定 cookie，其余卡片置灰不可选；保存中冻结选择
  wizardForm.strategy = strategy
}

const applyNtlmTakeover = (): void => {
  wizardForm.strategy = 'cookie'
  wizardForm.proxy_flush_interval = -1
  wizardForm.upstream_keepalive_timeout = 300
  wizardForm.upstream_force_http1 = 1
  wizardForm.tcp_try_duration = -1
  wizardForm.enable_active_health_check = false
}
// NTLM 开关确认弹框（参照安全策略「更新迁移预演」范式：DialogHeader+分区清单+footer）
const ntlmConfirmVisible = ref(false)
const ntlmConfirmMode = ref<'on' | 'off'>('on')

const onNtlmToggle = (enabled: string | number | boolean): void => {
  ntlmConfirmMode.value = Boolean(enabled) ? 'on' : 'off'
  ntlmConfirmVisible.value = true // 开关由 model-value 驱动：取消则自动回弹零改动
}

const confirmNtlmToggle = (): void => {
  if (ntlmConfirmMode.value === 'on') {
    wizardForm.ntlm_compatible = 1
    applyNtlmTakeover()
  } else {
    wizardForm.ntlm_compatible = 0
    // 恢复默认的字段面与「切 TCP 时的清理」同源（utils/ruleWizard）
    resetNtlmTakeover(wizardForm)
  }
  ntlmConfirmVisible.value = false
}

// ── 认证网关开关（forward_auth，NTLM 同款开关形态）：开启=弹框披露行为后
// 落 1；关闭=落 0（网关地址保留）。路径/身份头为常驻默认值，开启后展示配置区 ──
const forwardAuthOn = computed(() => wizardForm.protocol === 'http' && wizardForm.forward_auth_enabled === 1)

const faConfirmVisible = ref(false)
const faConfirmMode = ref<'on' | 'off'>('on')

const onForwardAuthToggle = (enabled: string | number | boolean): void => {
  faConfirmMode.value = Boolean(enabled) ? 'on' : 'off'
  faConfirmVisible.value = true // 开关由 model-value 驱动：取消则自动回弹零改动
}

const confirmForwardAuthToggle = (): void => {
  wizardForm.forward_auth_enabled = faConfirmMode.value === 'on' ? 1 : 0
  faConfirmVisible.value = false
}

// 代理超时区被接管字段（仅刷新间隔）：灰态 + 徽标 + 「立即透传」显示值
const proxyTimeoutFieldOverrides = computed(() => ntlmOn.value
  ? { proxy_flush_interval: { disabled: true, badge: t('common.app.rules.wizard.ntlmTakeover'), note: t('common.app.rules.wizard.flushImmediateNote') } }
  : undefined)

const moveToAdjacentWizardStep = (direction: -1 | 1): void => {
  // 保存中冻结步骤前进/后退：请求在途时的编辑不会进入本次载荷
  if (saving.value) return
  const currentIndex = visibleWizardSteps.value.indexOf(currentStep.value)
  const targetStep = visibleWizardSteps.value[currentIndex + direction]
  if (targetStep !== undefined) currentStep.value = targetStep
}

// M33：与后端 handlers.go 同口径的 host:port 查重——不分启用状态（禁用行也会
// 随规则提交，重复行在保存时会被后端整单拒绝），空行按提交口径先行剔除。
const findDuplicateUpstream = (): { rowIndex: number; key: string } | null => {
  const seen = new Set<string>()
  for (const [index, upstream] of wizardForm.upstreams.entries()) {
    if (!upstream.host || !upstream.port) continue
    // 与后端 upstreamDedupeHost 同口径（IP 按地址语义归一、主机名 lower+trim）：
    // 2001:db8::1 与 2001:0db8:0:0:0:0:0:1 是同一个后端，漏判会让权重翻倍。
    const key = upstreamDedupeKey(upstream.host, upstream.port)
    if (seen.has(key)) return { rowIndex: index + 1, key }
    seen.add(key)
  }
  return null
}

// M34：主动健康检查路径必须以 / 开头——对齐后端按提交原串的校验（空串回退
// '/' 的既有逻辑不受影响；纯空白或非斜杠开头都会被后端拒绝，前端先拦）。
const hasInvalidActiveHealthCheckPath = (): boolean =>
  wizardForm.enable_active_health_check && !(wizardForm.health_check_path || '/').startsWith('/')

// 校验失败的统一出口：先把向导切到出错字段所在步骤再提示。提交门都在预览步
// 触发（编辑态还能点步标题跳步）——只弹一条 toast 不切步，用户不知道回哪一步改。
const failStep = (step: WizardStep, message: string, level: 'warning' | 'error' = 'warning'): void => {
  currentStep.value = step
  if (level === 'error') toast.error(message)
  else toast.warning(message)
}

const securityHeaderValidationMessage = (error: SecurityHeaderValidationError): string => {
  if (error === 'hstsRange') return t('common.app.rules.msgs.securityHeaderHstsMaxAge')
  if (error === 'cspRequired') return t('common.app.rules.msgs.securityHeaderCspRequired')
  if (error === 'cspTooLong') return t('common.app.rules.msgs.securityHeaderCspTooLong')
  return t('common.app.rules.msgs.securityHeaderCspControl')
}

const nextStep = (): void => {
  if (currentStep.value === WIZARD_STEP.BASIC) {
    if (!wizardForm.name) {
      failStep(WIZARD_STEP.BASIC, t('common.app.rules.wizard.ruleNamePlaceholder'))
      return
    }
    if (wizardForm.protocol === 'http' && !wizardForm.domain) {
      failStep(WIZARD_STEP.BASIC, t('common.app.rules.msgs.httpDomainRequired'))
      return
    }
    if (!wizardForm.listen_port) {
      failStep(WIZARD_STEP.BASIC, t('common.app.rules.wizard.listenPortPlaceholder'))
      return
    }
    if (portWarning.value) {
      failStep(WIZARD_STEP.BASIC, portWarning.value)
      return
    }
    moveToAdjacentWizardStep(1)
    return
  }
  if (currentStep.value === WIZARD_STEP.TLS) {
    // 详情失败只影响「手动 TLS」的证书材料：切到 ACME 后证书正文不再参与保存，
    // 无条件的门会把用户钉死在 TLS 步（横幅文案本身也自述「手动 TLS 配置」）。
    if (tlsDetailError.value && wizardForm.tls_source === 'manual') {
      failStep(WIZARD_STEP.TLS, t('common.app.rules.msgs.certDetailReloadFirstHint'))
      return
    }
    if (wizardForm.tls_source === 'acme_dns' && !wizardForm.acme_config_id) {
      failStep(WIZARD_STEP.TLS, t('common.app.rules.msgs.dnsConfigRequired'))
      return
    }
    // 掩码私钥（tlsKeySet=true）且未粘贴新私钥时允许通过——后端保留原值
    if (wizardForm.tls_source === 'manual' && (!wizardForm.tls_cert.trim() || (!wizardForm.tls_key.trim() && !wizardForm.tlsKeySet))) {
      failStep(WIZARD_STEP.TLS, wizardForm.tls_cert.trim() ? t('common.app.rules.msgs.uploadCertAndKeyReplace') : t('common.app.rules.msgs.uploadCertAndKey'))
      return
    }
    moveToAdjacentWizardStep(1)
    return
  }
  if (currentStep.value === WIZARD_STEP.UPSTREAMS) {
    upstreamTouched.value = wizardForm.upstreams.map(() => true)
    // 完整性门与提交口径对齐（只检查启用行；此处 touched 已全置 true，
    // 故与红框/警告共用同一谓词）：host 与 port 缺一不放过——提交侧按
    // host+port 过滤身份，端口清空行会被静默剔除。
    if (wizardForm.upstreams.some((u, i) => upstreamRowInvalid(u, i))) {
      failStep(WIZARD_STEP.UPSTREAMS, upstreamFieldWarning.value || t('common.app.rules.msgs.upHostsRequired'))
      return
    }
    const validUpstreams = wizardForm.upstreams.filter(u => u.host && u.port)
    if (validUpstreams.length === 0) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upstreamValidRequired'))
      return
    }
    // Check if at least one upstream is enabled
    const upstreamError = validateEnabledUpstreams()
    if (upstreamError) {
      failStep(upstreamError.step, upstreamError.message)
      return
    }
    // M33/M34：上游 host:port 查重与健康检查路径门在此步前置拦截（提交侧同款双保险）
    const duplicated = findDuplicateUpstream()
    if (duplicated) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upRowDuplicate', { row: duplicated.rowIndex, key: duplicated.key }), 'error')
      return
    }
    if (hasInvalidActiveHealthCheckPath()) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.healthPathSlash'), 'error')
      return
    }
    moveToAdjacentWizardStep(1)
    return
  }
  if (currentStep.value === WIZARD_STEP.CUSTOM_ROUTES) {
    if (wizardForm.path_rules.length === 0) {
      failStep(WIZARD_STEP.CUSTOM_ROUTES, t('common.app.rules.msgs.pathRuleRequired'))
      return
    }
    const pathRuleError = validatePathRules(wizardForm.path_rules)
    if (pathRuleError) {
      failStep(WIZARD_STEP.CUSTOM_ROUTES, pathRuleError)
      return
    }
  }
  if (currentStep.value === WIZARD_STEP.ADVANCED) {
    if (wizardForm.dynamic_dns && wizardForm.dns_family.length === 0) {
      failStep(WIZARD_STEP.ADVANCED, t('common.app.rules.msgs.duStackRequired'))
      return
    }
    const securityHeaderError = validateSecurityHeaders(wizardForm)
    if (securityHeaderError) {
      failStep(WIZARD_STEP.ADVANCED, securityHeaderValidationMessage(securityHeaderError))
      return
    }
  }
  moveToAdjacentWizardStep(1)
}

const prevStep = (): void => {
  moveToAdjacentWizardStep(-1)
}

const submitWizard = async () => {
  if (isReadOnly.value || saving.value) return
  saving.value = true
  if (!wizardForm.name) {
    failStep(WIZARD_STEP.BASIC, t('common.app.rules.wizard.ruleNamePlaceholder'))
    saving.value = false
    return
  }
  // step 标题可点击跳步绕过步进校验——提交前镜像 BASIC 步
  // 的 domain/端口前置（后端 400 兜底仍在，但报错晚且不带定位）。
  if (wizardForm.protocol === 'http' && !wizardForm.domain) {
    failStep(WIZARD_STEP.BASIC, t('common.app.rules.msgs.httpDomainRequired'))
    saving.value = false
    return
  }
  if (!wizardForm.listen_port) {
    failStep(WIZARD_STEP.BASIC, t('common.app.rules.wizard.listenPortPlaceholder'))
    saving.value = false
    return
  }
  if (portWarning.value) {
    failStep(WIZARD_STEP.BASIC, portWarning.value)
    saving.value = false
    return
  }
  // TLS 步校验镜像（跳步绕过 nextStep 时提交前兜底）
  if (wizardForm.enable_tls && wizardForm.protocol === 'http') {
    // ACME 引用门同镜像——后端 validateRuleACMEReferences 在
    // enable_tls+acme_dns 且 acme_config_id=0 时返回 400；不在此前置拦截时
    // 从 TLS 步直接跳预览保存才报错，晚且无定位。
    if (wizardForm.tls_source === 'acme_dns' && !wizardForm.acme_config_id) {
      failStep(WIZARD_STEP.TLS, t('common.app.rules.msgs.dnsConfigRequired'))
      saving.value = false
      return
    }
    // 补 tlsKeySet 豁免(与 nextStep TLS 步同款条件——掩码私钥未粘贴
    // 新私钥时允许通过, 契约:空 key+tlsKeySet=保留原私钥)
    if (!wizardForm.tls_cert?.trim() || (!wizardForm.tls_key?.trim() && !wizardForm.tlsKeySet)) {
      if (wizardForm.tls_source === 'manual') {
        failStep(WIZARD_STEP.TLS, t('common.app.rules.msgs.tlsManualNeedsPair'))
        saving.value = false
        return
      }
    }
  }
  if (wizardForm.upstreams.length === 0) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upstreamRequired'))
    saving.value = false
    return
  }
  if (wizardForm.upstreams.length > MAX_UPSTREAM_ROWS) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upstreamRowLimit', { maxRows: MAX_UPSTREAM_ROWS }))
    saving.value = false
    return
  }
  // 启用上游完整性门（host+port；与步进门同谓词镜像——编辑态可点步标题跳步
  // 绕过 nextStep 的 UPSTREAMS 分支；缺此门时空 host/port 行被载荷过滤静默
  // 剔除，保存「成功」但规则少了上游）。touched 全置与步进门口径对齐，
  // 同时让红框标出待补行。
  upstreamTouched.value = wizardForm.upstreams.map(() => true)
  if (wizardForm.upstreams.some((u, i) => upstreamRowInvalid(u, i))) {
    failStep(WIZARD_STEP.UPSTREAMS, upstreamFieldWarning.value || t('common.app.rules.msgs.upHostsRequired'))
    saving.value = false
    return
  }
  if (wizardForm.protocol === 'http' && wizardForm.custom_routes_enabled) {
    // 提交门镜像步进门（nextStep 的 CUSTOM_ROUTES 分支同文案）：启用自定义路由
    // 却没有路径规则时，载荷会落 custom_routes_enabled=1 + path_rules=[]，
    // 预览却按空数组显示「禁用」——字段与文案相反的死配置。
    if (wizardForm.path_rules.length === 0) {
      failStep(WIZARD_STEP.CUSTOM_ROUTES, t('common.app.rules.msgs.pathRuleRequired'))
      saving.value = false
      return
    }
    const pathRuleError = validatePathRules(wizardForm.path_rules)
    if (pathRuleError) {
      failStep(WIZARD_STEP.CUSTOM_ROUTES, pathRuleError)
      saving.value = false
      return
    }
  }

  const upstreamError = validateEnabledUpstreams()
  if (upstreamError) {
    failStep(upstreamError.step, upstreamError.message)
    saving.value = false
    return
  }
  // M33：上游 host:port 查重（不分启用状态，同后端口径）
  const duplicated = findDuplicateUpstream()
  if (duplicated) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upRowDuplicate', { row: duplicated.rowIndex, key: duplicated.key }), 'error')
    saving.value = false
    return
  }
  // M34：主动健康检查路径必须以 / 开头
  if (hasInvalidActiveHealthCheckPath()) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.healthPathSlash'), 'error')
    saving.value = false
    return
  }
  // 被动模式不展示超时输入，但校验与提交载荷
  // 不区分主动/被动——存量数据 timeout >= interval 时会被下面 历史 校验拦下，
  // 而输入框不可见=无处修改。保存前在被动模式把越界值钳到合法区间并显性提示
  // （后端不变式保留；主动模式仍走原校验与提示）。
  if (!wizardForm.enable_active_health_check) {
    const clampedTimeout = clampPassiveHealthCheckTimeout(wizardForm.health_check_interval, wizardForm.health_check_timeout)
    if (clampedTimeout.clamped) {
      toast.info(t('common.app.rules.msgs.passiveCheckTimeoutAdjusted', { healthCheckInterval: wizardForm.health_check_interval, healthCheckTimeout: wizardForm.health_check_timeout, clampedTimeout: clampedTimeout.timeout }))
      wizardForm.health_check_timeout = clampedTimeout.timeout
    }
  }
  // health_check_timeout >= health_check_interval 校验——
  // 与后端 validateRuleFeatures同口径，不区分主动/被动场景。
  if (wizardForm.health_check_interval > 0
      && wizardForm.health_check_timeout > 0
      && wizardForm.health_check_timeout >= wizardForm.health_check_interval) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.healthTimeoutInvalid', { healthTimeout: wizardForm.health_check_timeout, healthInterval: wizardForm.health_check_interval }))
    saving.value = false
    return
  }
  const allowedProtocols: readonly UpstreamProtocol[] = wizardForm.protocol === 'tcp' ? ['tcp', 'tls'] : ['http', 'https']
  if (wizardForm.upstreams.some(u => !allowedProtocols.includes(u.protocol))) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.protoFamilyUpstream', { protocol: wizardForm.protocol.toUpperCase() }))
    saving.value = false
    return
  }
  // 混布门：HTTP 规则启用上游 http/https 混布
  // 会在 Caddy 池级 TLS 传输下使 http 上游静默全灭——保存前拦截
  if (wizardForm.protocol === 'http') {
    const enabledProtos = new Set(wizardForm.upstreams.filter(u => u.enabled !== false).map(u => u.protocol || 'http'))
    if (enabledProtos.has('http') && enabledProtos.has('https')) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upstreamProtocolMismatch'))
      saving.value = false
      return
    }
  }
  // 逐上游回源域名（2026-10-10）：与后端 validateRulePayloadBeforeSave 同口径——
  // 纯主机名不带端口（端口已有独立配置列）、仅 HTTP 静态上游可用
  // 正则双份收敛为共享 isValidHostName（标签首尾 alnum、63/253 与后端对齐）
  for (const [index, upstream] of wizardForm.upstreams.entries()) {
    const origin = (upstream.origin_domain || '').trim()
    if (origin === '') continue
    if (wizardForm.protocol !== 'http') {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upstreamOriginHttpOnly', { upstreamIndex: index + 1 }))
      saving.value = false
      return
    }
    if (wizardForm.dynamic_dns) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upstreamDynamicOriginUnsupported', { upstreamIndex: index + 1 }))
      saving.value = false
      return
    }
    if (!isValidHostName(origin)) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.upOriginHostInvalid', { index: index + 1, origin }))
      saving.value = false
      return
    }
  }
  // 健康检查域名：probe Host 头，纯主机名不带端口（与后端同口径）
  const healthCheckHost = (wizardForm.health_check_host || '').trim()
  if (healthCheckHost !== '' && wizardForm.protocol === 'http' && !isValidHostName(healthCheckHost)) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.healthHostInvalid', { host: healthCheckHost }))
    saving.value = false
    return
  }
  const allowedStrategies = strategyValuesForProtocol(wizardForm.protocol)
  if (!allowedStrategies.includes(wizardForm.strategy)) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.protoFamilyPolicy', { protocol: wizardForm.protocol.toUpperCase() }))
    saving.value = false
    return
  }
  // NTLM 兼容预校验（与后端 validateRuleFeatures 同口径；正常交互不可达，
  // 兜直改 DB/导入产生的失配态）
  if (wizardForm.protocol === 'http' && wizardForm.ntlm_compatible === 1 && wizardForm.strategy !== 'cookie') {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.ntlmRequiresCookie'))
    saving.value = false
    return
  }
  if (wizardForm.protocol === 'tcp' && wizardForm.ntlm_compatible === 1) {
    failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.ntlmHttpOnly'))
    saving.value = false
    return
  }
  // 认证网关预校验（与后端 validateRuleFeatures 同口径；正常交互不可达，
  // 兜直改 DOM/导入产生的失配态）
  if (wizardForm.protocol === 'http' && wizardForm.forward_auth_enabled === 1) {
    if (!/^https?:\/\/.+/.test(wizardForm.forward_auth_upstream.trim())) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.forwardAuthAddressFormat'))
      saving.value = false
      return
    }
    if (!(wizardForm.forward_auth_uri || '').startsWith('/') || /[\r\n]/.test(wizardForm.forward_auth_uri)) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.forwardAuthPathFormat'))
      saving.value = false
      return
    }
    const faHeaders = wizardForm.forward_auth_copy_headers.split(',').map((item) => item.trim()).filter(Boolean)
    if (faHeaders.length === 0 || faHeaders.length > 16 || faHeaders.some((item) => /[\s:]/.test(item))) {
      failStep(WIZARD_STEP.UPSTREAMS, t('common.app.rules.msgs.forwardAuthHeaderListFormat'))
      saving.value = false
      return
    }
  }

  const securityHeaderError = validateSecurityHeaders(wizardForm)
  if (securityHeaderError) {
    failStep(WIZARD_STEP.ADVANCED, securityHeaderValidationMessage(securityHeaderError))
    saving.value = false
    return
  }

  // 复制向导确认框双保存按钮（用户裁定）：「含安全策略」=副本携带源规则全部策略绑定；
  // 「仅负载规则」=副本不含任何安全策略绑定（需后绑定）。普通新建/编辑不受影响
  let copyWithBindings = false
  if (!editingRule.value && isCopyMode.value) {
    if (securityBindingsLoading.value || securityBindingsError.value) {
      toast.warning(securityBindingsLoading.value ? t('common.app.rules.msgs.securityBindingsCopyWait') : t('common.app.rules.msgs.securityBindingsCopyFailFirst'))
      saving.value = false
      return
    }
    const sourceBoundCount = copySourceRuleId.value ? (securityBindings.value[copySourceRuleId.value] || []).length : 0
    try {
      await ElMessageBox.confirm(
        t('common.app.rules.msgs.copyBody', { name: wizardForm.name, count: sourceBoundCount }),
        t('common.app.rules.msgs.copyConfirmTitle'),
        { type: 'warning', confirmButtonText: t('common.app.rules.msgs.copyWithSecurityBtn'), cancelButtonText: t('common.app.rules.msgs.copyRulesOnlyBtn'), distinguishCancelAndClose: true }
      )
      copyWithBindings = true
    } catch (e) {
      if (e === 'cancel') {
        copyWithBindings = false
      } else {
        // 关闭/ESC：放弃本次复制
        saving.value = false
        return
      }
    }
  } else {
    const action = editingRule.value ? t('common.app.rules.common.update') : t('common.app.rules.common.create')
    try {
      await ElMessageBox.confirm(
        t('common.app.rules.msgs.ruleActionConfirm', { action, name: wizardForm.name }),
        t('common.app.rules.msgs.actionConfirmTitle', { action: action }),
        { type: 'warning', confirmButtonText: t('common.app.rules.common.confirm'), cancelButtonText: t('common.app.rules.common.cancel') }
      )
    } catch (e) {
      saving.value = false
      return
    }
  }

  try {
    const validUpstreams = wizardForm.upstreams.filter(u => u.host && u.port).map(u => ({
      ...u,
      // 禁用行草稿权重为 0（变异契约），载荷边界经 payloadWeight
      // 送 1（后端 weight<1 已响亮 400，0→1 静默归一废除）。
      weight: payloadWeight(u),
      dynamic_dns: wizardForm.dynamic_dns,
      max_connections: u.max_connections ?? 0,
      // 动态上游模式回源域名不可用（后端同口径 400；UI 列已禁用，此处防 stale 值外泄）
      origin_domain: wizardForm.dynamic_dns ? '' : (u.origin_domain || ''),
    }))

    const data: UpdateRuleRequest = {
      name: wizardForm.name,
      // 编辑保存的乐观并发前置条件（仅编辑态有基线；新建/复制为空）。
      // 省略键=后端不校验（API/MCP 兼容），编辑态恒回传打开时基线。
      ...(editingRule.value && !isCopyMode.value && editingRuleVersion.value
        ? { expected_updated_at: editingRuleVersion.value }
        : {}),
      // 复制重建规则时必须显式携带源规则级回源 Host（省略=落空串）；
      // 编辑/新建不带该键——Update 的 nil=保留语义不需要，新建本就无覆盖。
      ...(isCopyMode.value ? { host_header: copySourceHostHeader.value } : {}),
      description: wizardForm.description,
      protocol: wizardForm.protocol,
      domain: wizardForm.domain,
      listen_port: wizardForm.listen_port,
      strategy: wizardForm.strategy,
      dynamic_dns: wizardForm.dynamic_dns,
      enable_dns_server: wizardForm.enable_dns_server,
      dns_server: wizardForm.dns_server,
      dns_family: wizardForm.dns_family.length === 2 ? 'both' : wizardForm.dns_family[0],
      health_check_path: wizardForm.enable_active_health_check ? (wizardForm.health_check_path || '/') : '',
      health_check_interval: wizardForm.health_check_interval,
      health_check_timeout: wizardForm.health_check_timeout,
      health_check_healthy_threshold: wizardForm.health_check_healthy_threshold,
      health_check_unhealthy_threshold: wizardForm.health_check_unhealthy_threshold,
      enable_active_health_check: wizardForm.enable_active_health_check,
      tcp_health_check_port: wizardForm.tcp_health_check_port || 0,
      tcp_proxy_protocol: wizardForm.protocol === 'tcp' && wizardForm.tcp_proxy_protocol,
      tcp_try_duration: wizardForm.tcp_try_duration || 0,
      tcp_try_interval: wizardForm.tcp_try_interval ?? 250,
      health_check_host: wizardForm.health_check_host || '',
      upstreams: validUpstreams,
      enable_tls: wizardForm.enable_tls,
      tls_source: wizardForm.tls_source,
      acme_config_id: wizardForm.acme_config_id || 0,
      ca_provider_id: Number(wizardForm.ca_provider_id || 0),
      tls_cert: wizardForm.tls_source === 'manual' ? wizardForm.tls_cert : '',
      tls_key: wizardForm.tls_source === 'manual' ? wizardForm.tls_key : '',
      tls_http_redirect: wizardForm.tls_http_redirect,
      enable_compress: wizardForm.enable_compress,
      compress_types: wizardForm.compress_types.join(',') || 'gzip',
      request_body_max_size_mb: wizardForm.request_body_max_size_mb || 0,
      upstream_keepalive_timeout: wizardForm.upstream_keepalive_timeout || 0,
      server_tokens_hidden: wizardForm.server_tokens_hidden || 0,
      ...(wizardForm.protocol === 'http' ? securityHeaderValues(wizardForm) : SECURITY_HEADER_DEFAULTS),
      // NTLM 兼容：HTTP 规则显式 0/1（Update nil 合并语义下 undefined=保留原值，
      // 关闭 NTLM 必须落 0）；TCP 规则不上送 ntlm（设计定稿，后端恒归零兜底）
      ntlm_compatible: wizardForm.protocol === 'http' ? (wizardForm.ntlm_compatible === 1 ? 1 : 0) : undefined,
      upstream_force_http1: wizardForm.upstream_force_http1 === 1 ? 1 : 0,
      // 认证网关四件套：HTTP 规则显式 0/1（关闭必须落 0）；TCP 规则不上送
      // （后端自愈归零）。显式 0 走 Update 语义落库关闭。
      forward_auth_enabled: wizardForm.protocol === 'http' ? (wizardForm.forward_auth_enabled === 1 ? 1 : 0) : undefined,
      forward_auth_upstream: wizardForm.forward_auth_upstream.trim(),
      forward_auth_uri: wizardForm.forward_auth_uri,
      forward_auth_copy_headers: wizardForm.forward_auth_copy_headers.split(',').map((item) => item.trim()).filter(Boolean).join(','),
      enabled: wizardForm.enabled,
      log_enabled: wizardForm.log_enabled || false,
      custom_routes_enabled: wizardForm.protocol === 'http' && wizardForm.custom_routes_enabled,
      path_rules: wizardForm.protocol === 'http' && wizardForm.custom_routes_enabled
        ? wizardForm.path_rules.map((pathRule, index) => ({
            ...(pathRule.id !== undefined && pathRule.id > 0 ? { id: pathRule.id } : {}),
            match_type: pathRule.match_type,
            path: pathRule.path,
            upstream_path: pathRule.upstream_path || '',
            sort_order: index,
            // 直接返回/301 跳转（2026-10-10）：'forward' 为 UI 哨兵（el-select 空串选项不显示标签），提交归一 ''
            ...(() => {
              const mode: '' | 'static' | 'redirect' = pathRule.response_mode === 'static' || pathRule.response_mode === 'redirect' ? pathRule.response_mode : ''
              return {
                response_mode: mode,
                response_status: mode === 'static' ? (pathRule.response_status || 200) : 200,
                response_body: mode === 'static' ? (pathRule.response_body || '') : '',
                response_content_type: mode === 'static' ? (pathRule.response_content_type || '') : '',
                redirect_to: mode === 'redirect' ? (pathRule.redirect_to || '') : '',
                upstreams: mode ? null : (pathRule.upstreams?.map((upstream) => ({ ...upstream })) || null),
              }
            })(),
          }))
        : [],
      proxy_dial_timeout: wizardForm.protocol === 'http' ? wizardForm.proxy_dial_timeout : 0,
      proxy_response_header_timeout: wizardForm.protocol === 'http' ? wizardForm.proxy_response_header_timeout : 0,
      proxy_read_timeout: wizardForm.protocol === 'http' ? wizardForm.proxy_read_timeout : 0,
      proxy_write_timeout: wizardForm.protocol === 'http' ? wizardForm.proxy_write_timeout : 0,
      proxy_stream_timeout: wizardForm.protocol === 'http' ? wizardForm.proxy_stream_timeout : 0,
      proxy_flush_interval: wizardForm.protocol === 'http' ? wizardForm.proxy_flush_interval : 0,
      proxy_stream_close_delay: wizardForm.protocol === 'http' ? wizardForm.proxy_stream_close_delay : 0,
    }

    let submitWarnings: string[] = []
    const wasEditing = Boolean(editingRule.value)
    if (editingRule.value) {
      const updateRes = await request.put<APIResponse<{ warnings?: string[] }>>(`/rules/${editingRule.value.caddy_id}`, data)
      mfaAwareSuccess(t('common.app.rules.msgs.updateSuccess'))
      // 后端把「本次保存造成的可用性变化」放在 data.warnings（如 ACME 改域：
      // 旧证书已弃用、新证书签发完成前 HTTPS 不可用）。只弹 toast 等于没告知
      // ——这些披露描述的正是「保存成功后马上会遇到的故障」。
      submitWarnings = updateRes.data?.warnings ?? []

    } else {
      const createRes = await request.post<APIResponse<{ caddy_id: string; warnings?: string[] }>>('/rules', data)
      // 创建同样携带证书材料：「域名不匹配/链不完整」这类握手失败警告由后端放在
      // data.warnings（过期/未生效只进审计），与更新同口径弹框披露——否则用户
      // 只看到「创建成功」，站点 TLS 实际不可用。
      submitWarnings = createRes.data?.warnings ?? []
      // 复制路径（openCopyWizard 带入的源规则）：POST /rules 不经 /duplicate、不携带绑定——
      // 源绑定从 bindings 快照取经 PUT 复制到新规则；绑定失败不回滚副本（口径同策略绑定失败）
      let createMessage = createRes.message || t('common.app.rules.msgs.createSuccess')
      const sourceId = isCopyMode.value ? copySourceRuleId.value : null
      const sourcePolicyIds = sourceId && copyWithBindings ? (securityBindings.value[sourceId] || []).map((b) => b.policy_id) : []
      const newCaddyId = createRes.data?.caddy_id
      if (sourceId && sourcePolicyIds.length > 0) {
        if (!newCaddyId) {
          console.error('copy bindings failed: create response missing caddy_id')
          toast.error(t('common.app.rules.msgs.copyPartialFail'))
        } else {
          try {
            const bindRes = await request.put<APIResponse>(`/security/rules/${encodeURIComponent(newCaddyId)}/policies`, { policy_ids: sourcePolicyIds })
            // 退化 200（Caddy 重载失败但 DB 已提交）必须即时披露常驻警告，
            // 与同族端点（SecurityPolicies 绑定保存）同口径——不得当成功吞掉。
            if (isCaddyApplyDegraded(bindRes)) {
              showSaveResult(bindRes, '')
            } else {
              createMessage += t('common.app.rules.msgs.copyBoundSuffix', { n: sourcePolicyIds.length })
            }
          } catch (bindError: unknown) {
            console.error('copy bindings failed', bindError)
            toast.error(t('common.app.rules.msgs.copyPartialFail'))
          }
        }
      }
      mfaAwareSuccess(createMessage)
    }
    wizardVisible.value = false
    fetchRules()
    if (submitWarnings.length > 0) {
      // DESIGN_SPEC §20：披露清单统一 .confirm-scope-list 逐条独立成行，用户必须
      // 确认后才消失（可用性变化/握手失败不是可忽略的提示条）；创建与更新同口径。
      await ElMessageBox.alert(
        h('ul', { class: 'confirm-scope-list' }, submitWarnings.map((warning) => h('li', warning))),
        t(wasEditing ? 'common.app.rules.msgs.ruleUpdatedNotice' : 'common.app.rules.msgs.ruleCreatedNotice'),
        { confirmButtonText: t('common.app.rules.common.gotIt'), type: 'warning' },
      ).catch(() => undefined)
    }
  } catch (error: unknown) {
    // 版本前置条件冲突：他人已提交该规则，本表单是陈旧快照。刷新列表并
    // 提示重开——继续用旧表单重试只会重复 409（或在不带版本时静默覆盖）。
    if (error instanceof ApiRequestError && isRuleVersionConflict(error.status, error.messageKey, error.message)) {
      fetchRules()
      toast.warning(t('common.app.rules.msgs.ruleConflictReloadHint'))
    }
    // Error message is already shown by the global axios interceptor.
    console.error('submit wizard failed', error)
  } finally {
    saving.value = false
  }
}

// ── 规则处理流程弹框：唯一入口 = 锁图标点击（已绑策略时显示） ──
const flowDialogVisible = ref(false)
const flowDialogTarget = ref<RuleFlowTarget | null>(null)
const flowDialogModel = ref<RuleStageModel | null>(null)


const upstreamSummaryForRule = (rule: Rule): string => {
  const count = getEnabledUpstreams(rule).length
  const health = healthStatus.value[rule.caddy_id]
  if (health && health.total > 0) return t('common.app.rules.wizard.upCountHealth', { count: count, healthy: health.healthy, total: health.total })
  return t('common.app.rules.wizard.upCount', { count: count })
}

const openFlowDialog = (rule: Rule): void => {
  const health = healthStatus.value[rule.caddy_id]
  const upstreamHealth: RuleFlowTarget['upstreamHealth'] = {}
  if (health?.upstreams) {
    for (const [key, status] of Object.entries(health.upstreams)) {
      upstreamHealth[key] = { healthy: status.healthy, unknown: status.unknown, degraded: status.degraded, dynamic: status.dynamic }
    }
  }
  flowDialogTarget.value = {
    caddyId: rule.caddy_id,
    name: rule.name || rule.caddy_id,
    protocol: rule.protocol,
    listenPort: rule.listen_port,
    enableTls: rule.enable_tls,
    tlsSource: rule.tls_source,
    acmeConfigName: rule.tls_source === 'acme_dns' ? certConfigs.value.find((c) => c.id === rule.acme_config_id)?.name : undefined,
    // 全部域名（逗号分隔逐个 chip；TCP/空域名回落空数组，接入卡显示「-」）
    domains: (rule.domain || '').split(',').map((d) => d.trim()).filter((d) => d !== ''),
    hostHeader: rule.host_header || '',
    upstreamSummary: upstreamSummaryForRule(rule),
    upstreams: (rule.upstreams || []).map((u) => ({
      host: u.host,
      port: u.port,
      protocol: u.protocol,
      weight: u.weight,
      max_connections: u.max_connections ?? 0,
      enabled: u.enabled !== false,
    })),
    // 路由分发节点数据源：与健康浮层 healthPathRules 同门（仅 custom_routes_enabled）。
    // 静态返回 / 301 跳转的路径规则也投影（此前按「有上游」过滤，
    // 与预览「全部 path_rules 计数」口径分叉，且这两类路由在唯一呈现处完全不可见）；
    // PathRuleUpstream 无 enabled 概念，列出即生效
    // upstreams=null 原样保留，流程弹框据此显示「跟随主路由上游」。
    pathRules: healthPathRules(rule).map(projectRuleFlowPath),
    health: health ? { healthy: health.healthy, unhealthy: health.unhealthy, degraded: health.degraded, unknown: health.unknown, na: health.na, total: health.total } : undefined,
    upstreamHealth,
  }
  // TCP（阶段 0/1）与 HTTP 同构传模型：弹框按协议渲染阶段 2/3 灰态
  flowDialogModel.value = ruleStageModel(rule)
  flowDialogVisible.value = true
}

// ── 规则安全策略绑定（行「安全」按钮）——编辑交互在共享组件 SecurityBindingEditor 内
//（与策略页「绑定规则」同一组件，勿造第二份）；本页仅持有打开态
const bindDialogVisible = ref(false)
const bindDialogRule = ref<Rule | null>(null)
// 打开就绪门：打开前重取快照期间禁止重入（按钮 disabled 同步消费）
const bindDialogOpening = ref(false)

const openBindDialog = async (rule: Rule): Promise<void> => {
  if (securityBindingsLoading.value || securityBindingsError.value || bindDialogOpening.value) {
    toast.warning(securityBindingsLoading.value
      ? t('common.app.rules.msgs.securityBindingsRetryWait')
      : securityBindingsError.value ? t('common.app.rules.msgs.securityBindingsReloadFirst') : t('common.app.rules.msgs.securityBindingsRefreshWait'))
    return
  }
  bindDialogOpening.value = true
  try {
    // 打开前重取快照（与策略页 openBindRulesDialog 同门）：securityBindings 是
    // 锁 popover/流程弹框/本弹框的单一数据源，但只靠挂载/保存后刷新——策略页
    // 向导或他标签页在页面加载后产生的绑定变更，必须在此刻到达，否则编辑器
    // 以旧快照预选与计算整集替换 delta，锁 popover/流程弹框也停在旧投影。
    // 含策略目录（true）：编辑器的阶段门与流程投影依赖策略摘要。
    await fetchSecurityBindings(true)
    if (securityBindingsError.value) {
      toast.error(t('common.app.rules.msgs.securityBindingsRefreshFailCancelled'))
      return
    }
    bindDialogRule.value = rule
    bindDialogVisible.value = true
  } finally {
    bindDialogOpening.value = false
  }
}

// 绑定快照的可见性刷新（单一数据源的到达时机）：本页不轮询绑定（有意）。
// 策略页向导/绑定规则弹框或其他标签页产生的绑定变更，经标签页切回
// （visibilitychange）到达本页——锁 popover/流程弹框/绑定弹框预选同源即时
// 可见，无需刷新页面。任一安全弹框打开期间跳过：编辑器按打开时快照计算
// 整集替换 delta，中途换快照会干扰行内摘要与预选（流程弹框同口径）。
const onSecurityVisibilityChange = (): void => {
  if (document.visibilityState !== 'visible') return
  if (bindDialogVisible.value || flowDialogVisible.value) return
  void fetchSecurityBindings()
}
document.addEventListener('visibilitychange', onSecurityVisibilityChange)

const toggleRule = async (rule: Rule) => {
  if (isReadOnly.value) return
  if (ruleTogglePending.value[rule.caddy_id]) return
  const nextEnabled = rule.enabled
  const action = rule.enabled ? t('common.app.rules.common.enable') : t('common.app.rules.common.disable')
  ruleTogglePending.value[rule.caddy_id] = true
  try {
    // DESIGN_SPEC §20：禁用同样是对外可用性的不可逆变更（流量立即中断），
    // 确认框必须披露影响面，不得只问「确定要禁用吗」。
    // 注意开关 v-model 先行翻转：进入本函数时 rule.enabled 已是**目标状态**
    // （nextEnabled）——目标是「禁用」才披露影响面。按当前态判断会把条件写反
    // （浏览器实测抓到过：禁用时只弹一句话、启用时反而弹影响清单）。
    const toggleBody = !nextEnabled
      ? h('div', [
          h('div', t('common.app.rules.msgs.ruleActionConfirm', { action, name: rule.name })),
          h('p', { class: 'confirm-scope-lead' }, t('common.app.rules.msgs.ruleDisableScopeLead')),
          h('ul', { class: 'confirm-scope-list' }, [
            h('li', t('common.app.rules.msgs.ruleDisableScopeTraffic')),
            h('li', t('common.app.rules.msgs.ruleDisableScopeProtection')),
          ]),
        ])
      : t('common.app.rules.msgs.ruleActionConfirm', { action, name: rule.name })
    await ElMessageBox.confirm(toggleBody, t('common.app.rules.msgs.actionConfirmTitle', { action: action }), { type: 'warning' })
    if (rule.enabled) {
      await request.post<APIResponse>(`/rules/${rule.caddy_id}/enable`)
    } else {
      await request.post<APIResponse>(`/rules/${rule.caddy_id}/disable`)
    }
    mfaAwareSuccess(t('common.app.rules.msgs.actionSuccess', { action: action }))
    await fetchRules()
  } catch (e) {
    // 回滚开关后必须回读列表：写其实已生效但响应丢失（网关 5xx/超时）时，
    // 只拨回本地状态会让页面与服务端长期相反——规则列表没有轮询可以兜底，
    // 回读是唯一能收敛到服务端事实的路径（与 Users 启停失败同口径）。
    rule.enabled = !nextEnabled
    // 用户取消确认框不是失败：服务端状态未变，回滚本地开关即闭环；此时
    // 再发全量 GET 纯属多余请求（且会让「取消」看起来像发生了写操作）。
    if (e === 'cancel' || e === 'close') return
    void fetchRules()
  } finally {
    ruleTogglePending.value[rule.caddy_id] = false
  }
}

const deletingRuleId = ref<string | null>(null)
const deleteRule = async (rule: Rule) => {
  if (isReadOnly.value) return
  // 重入守卫（同 SecurityPolicies deletingPolicyId 范式）：快速双击
  // 不再叠加双确认框→双 DELETE 误报
  if (deletingRuleId.value !== null) return
  deletingRuleId.value = rule.caddy_id
  try {
    // DESIGN_SPEC §20：删除确认必须列出后端真实级联删除的对象（DELETE FROM
    // cert_jobs / security_policy_bindings / upstreams / path_rules / lb_rules +
    // metrics_history），用户必须看见这次删除会带走什么。
    const deleteScopeItems: string[] = []
    const upstreamCount = rule.upstreams?.length ?? 0
    if (upstreamCount > 0) deleteScopeItems.push(t('common.app.rules.msgs.ruleDeleteScopeUpstreams', { n: upstreamCount }))
    const pathRuleCount = rule.path_rules?.length ?? 0
    if (pathRuleCount > 0) deleteScopeItems.push(t('common.app.rules.msgs.ruleDeleteScopePathRules', { n: pathRuleCount }))
    const bindingCount = (securityBindings.value[rule.caddy_id] || []).length
    if (bindingCount > 0) deleteScopeItems.push(t('common.app.rules.msgs.ruleDeleteScopeBindings', { n: bindingCount }))
    if (rule.tls_source === 'acme_dns') deleteScopeItems.push(t('common.app.rules.msgs.ruleDeleteScopeCertJobs'))
    // 证书文件与日志文件同样被删除（removeRuleCertFiles / RemoveRuleLogFiles /
    // RemoveCertJobLogFiles），历史日志与已上传的 crt/key 事后不可恢复。
    if (rule.enable_tls) deleteScopeItems.push(t('common.app.rules.msgs.ruleDeleteScopeCertFiles'))
    deleteScopeItems.push(t('common.app.rules.msgs.ruleDeleteScopeLogFiles'))
    deleteScopeItems.push(t('common.app.rules.msgs.ruleDeleteScopeMetrics'))
    await ElMessageBox.confirm(
      h('div', [
        h('div', t('common.app.rules.msgs.ruleDeleteConfirm', { name: rule.name })),
        h('p', { class: 'confirm-scope-lead' }, t('common.app.rules.msgs.ruleDeleteScopeLead')),
        h('ul', { class: 'confirm-scope-list' }, deleteScopeItems.map((item) => h('li', item))),
      ]),
      t('common.app.rules.msgs.deleteConfirmTitle'),
      { type: 'warning' },
    )
    await request.delete<APIResponse>(`/rules/${rule.caddy_id}`)
    mfaAwareSuccess(t('common.app.rules.msgs.deleteSuccess'))
    fetchRules()
  } catch (error: unknown) {
    if (error === 'cancel' || error === 'close') return
    console.error('delete rule failed', error)
  } finally {
    deletingRuleId.value = null
  }
}

const duplicateRule = (rule: Rule): void => {
  if (isReadOnly.value) return
  // 进入前不再确认：复制向导保存路径已有「含安全策略 / 仅负载规则」确认框，
  // 连弹两次只会在第一次就让用户以为已经复制。
  void openCopyWizard(rule)
}

const openCopyWizard = async (rule: Rule) => {
  if (saving.value) return
  // 同 openWizard 的序列号守卫——复制在途 GET 过期返回丢弃。
  const openSeq = ++wizardOpenSeq
  hydratingWizard = true
  preTcpSnapshot = null
  userExplicitPort.value = false
  certValidationSessionSeq++
  certValidationSeq++
  resetCertInfo()
  wizardForm.tlsKeySet = false // 掩码态随向导重置
  tlsDetailError.value = false
  // 证书详情重试会话换新：在途响应随旧会话失效
  tlsDetailSeq++
  tlsDetailLoading.value = false
  tlsDetailRuleId.value = ''
  upstreamTouched.value = []
  isCopyMode.value = true
  copySourceRuleId.value = rule.caddy_id
  // 复制是新建路径：显式清空编辑目标（submitWizard 以 editingRule 判定 PUT/POST，
  // 依赖调用前状态会在新入口出现时静默变成「改源规则」）。
  editingRule.value = null
  // 复制走 POST /rules（新建），不存在版本前置条件。
  editingRuleVersion.value = ''
  let fullRule: Rule = rule
  if (rule.enable_tls && rule.tls_source === 'manual') {
    try {
      const resp = await request.get<APIResponse<Rule>>(`/rules/${rule.caddy_id}`)
      // 同 openWizard——过期返回不复位 hydratingWizard（归属最新调用生命周期）。
      if (openSeq !== wizardOpenSeq) return
      if (resp.code === 0 && resp.data) fullRule = resp.data
    } catch (error: unknown) {
      // 与 try 路径同款 seq 守卫（详见 openWizard catch 处注释）。
      if (openSeq !== wizardOpenSeq) return
      // 不允许静默回退列表快照（证书记载缺失 → 保存会写空证书）
      console.warn('[openCopyWizard] Failed to fetch cert data for', rule.caddy_id, error)
      markTlsDetailFailed(rule.caddy_id)
    }
  }
  copySourceHostHeader.value = copyRuleHostHeader(fullRule)
  Object.assign(wizardForm, wizardFormFromRule(fullRule), {
    name: t('common.app.rules.msgs.copyName', { name: fullRule.name }),
    // 副本默认禁用；HTTP 副本不继承源域名——同域名同端口的副本一启用就撞冲突，
    // 而冲突要到启用时才报，故进向导即留空（域名行有说明）。
    enabled: false,
    domain: copyRuleDomain(fullRule),
  })
  weightsToPercent(wizardForm.upstreams)
  if (wizardForm.dynamic_dns) onDynamicDnsToggle(true)
  securityHeaderMode.value = deriveSecurityHeaderMode(wizardForm)
  hydratingWizard = false
  currentStep.value = WIZARD_STEP.BASIC
  wizardVisible.value = true
}

const viewConfig = async (rule: Rule) => {
  const targetId = rule.caddy_id
  const requestSeq = ++configRequestSeq
  configTargetRule.value = rule
  configDialogVisible.value = true
  configLoading.value = true
  configLoadError.value = ''
  ruleConfig.value = null
  try {
    // Get rule-specific Caddy config from API
    const res = await request.get<APIResponse<RuleCaddyConfigResponse>>(`/rules/${targetId}/caddy-config`)
    if (requestSeq !== configRequestSeq || !configDialogVisible.value) return
     
    ruleConfig.value = buildRuleConfigView(
      rule,
      res.data?.caddy_id || '',
      res.data?.config ?? null,
      res.data?.config_not_exists === true,
    )
  } catch (error: unknown) {
    if (requestSeq !== configRequestSeq || !configDialogVisible.value) return
    // Error message is already shown by the global axios interceptor; the dialog
    // keeps an independent visible error instead of presenting synthetic JSON.
    console.error('view config failed', error)
    configLoadError.value = error instanceof Error ? error.message : t('common.app.rules.cfg.configLoadFail')
  } finally {
    if (requestSeq === configRequestSeq) configLoading.value = false
  }
}
const retryViewConfig = (): void => {
  if (configTargetRule.value) void viewConfig(configTargetRule.value)
}

const onConfigDialogClosed = (): void => {
  configRequestSeq++
  configLoading.value = false
  configTargetRule.value = null
}

const openRuleLogDialog = (rule: Rule) => {
  ruleLogRequestSeq++
  ruleLogRuleName.value = rule.name || rule.caddy_id
  ruleLogCaddyId.value = rule.caddy_id
  ruleLogDialogVisible.value = true
}

const ruleLogTab = ref('log')
const ruleLogStats = ref<RuleLogStats | null>(null)
const ruleLogStatsLoading = ref(false)
const ruleLogStatsError = ref('')
const logStatsOffset = ref(0)
interface LogStatMaps extends LogStatBuckets {
  startedAt: string
}
const logStatsMaps = ref<LogStatMaps | null>(null)
const logStatsInFlight = ref(false)
const LOG_STAT_CHUNK_SIZE = 200

const consumeLogLine = (maps: LogStatBuckets, line: string) => {
  let entry: CaddyLogEntry
  try {
    entry = JSON.parse(line)
  } catch {
    return
  }
  const req = entry?.request
  if (!req) return
  let uri = req.uri || req.uri_path || '-'
  const qi = uri.indexOf('?')
  if (qi >= 0) uri = uri.slice(0, qi)
  let ua = req.user_agent || ''
  if (!ua && req.headers) {
    const list = req.headers['User-Agent']
    if (Array.isArray(list) && list.length) ua = list[0]
  }
  // total 与三桶的推进由 util 单点维护（recordLogStatEntry），不再手写 total++
  recordLogStatEntry(maps, {
    ip: req.client_ip || req.src_ip || req.src || req.remote_ip || '-',
    uri,
    ua: generalizeUA(ua),
  })
}

const consumeLogLinesChunked = async (
  lines: readonly string[],
  maps: LogStatBuckets,
  isCurrent: () => boolean,
): Promise<boolean> => {
  for (let start = 0; start < lines.length; start += LOG_STAT_CHUNK_SIZE) {
    if (!isCurrent()) return false
    const end = Math.min(start + LOG_STAT_CHUNK_SIZE, lines.length)
    for (let index = start; index < end; index++) {
      const line = lines[index]
      if (line?.trim()) consumeLogLine(maps, line)
    }
    if (end < lines.length) {
      await new Promise<void>((resolve) => setTimeout(resolve, 0))
      if (!isCurrent()) return false
    }
  }
  return isCurrent()
}

const topN = (m: Record<string, number>, n: number) =>
  Object.entries(m).map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))
    .slice(0, n)

// parseLogLineTimestamp 取访问日志行的 ts（秒，浮点）；非 JSON/缺失返回 null。
const parseLogLineTimestamp = (line: string): number | null => {
  try {
    const ts = JSON.parse(line)?.ts
    return typeof ts === 'number' && ts > 0 ? ts : null
  } catch {
    return null
  }
}

const rebuildStatsView = (m: LogStatMaps) => {
  ruleLogStats.value = {
    total: m.total,
    started_at: m.startedAt,
    top_ips: topN(m.ip, 20),
    top_uas: topN(m.ua, 20),
    top_uris: topN(m.uri, 20),
  }
}

const fetchLogStream = async () => {
  if (disposed || !ruleLogCaddyId.value || ruleLogStatsLoading.value || logStatsInFlight.value) return
  const targetId = ruleLogCaddyId.value
  const targetMaps = logStatsMaps.value
  const targetOffset = logStatsOffset.value
  const requestSeq = ++ruleLogRequestSeq
  if (!targetMaps) return
  logStatsInFlight.value = true
  try {
    const res = await request.get<APIResponse<RuleLogStreamData>>(`/rules/${targetId}/log-stream`, { params: { offset: targetOffset }, signal: healthPolling.signal, timeout: 8000, silent: true })
    if (disposed || requestSeq !== ruleLogRequestSeq || !ruleLogDialogVisible.value || ruleLogTab.value !== 'stats' || ruleLogCaddyId.value !== targetId) return
    const lines: string[] = res.data?.lines || []
    if (lines.length) {
      const completed = await consumeLogLinesChunked(lines, targetMaps, () => (
        !disposed
        && requestSeq === ruleLogRequestSeq
        && ruleLogDialogVisible.value
        && ruleLogTab.value === 'stats'
        && ruleLogCaddyId.value === targetId
      ))
      if (!completed) return
      rebuildStatsView(targetMaps)
    }
    logStatsOffset.value = res.data?.offset ?? targetOffset
    ruleLogStatsError.value = ''
  } catch (error: unknown) {
    if (disposed || axios.isCancel(error) || requestSeq !== ruleLogRequestSeq || !ruleLogDialogVisible.value || ruleLogTab.value !== 'stats' || ruleLogCaddyId.value !== targetId) return
    console.error('Failed to fetch log stream:', error)
    ruleLogStatsError.value = error instanceof Error ? error.message : t('common.app.rules.common.retryLater')
  } finally {
    if (!disposed && requestSeq === ruleLogRequestSeq) logStatsInFlight.value = false
  }
}

const startLogStats = async () => {
  if (disposed) return
  // 激活去重：加载中的重复激活（重复 emit/快速切 tab）直接合并到在途轮，
  // 避免「第二次激活重置 offset=0 → 第一次响应被守卫丢弃 → 统计从全量历史重灌」。
  if (ruleLogStatsLoading.value) return
  const targetId = ruleLogCaddyId.value
  if (!targetId) return
  // 单飞锁随本轮请求所有权移交：错误态「重试」会自增 ruleLogRequestSeq，
  // 若此刻恰有流请求在途，其 finally 因 seq 失配跳过释放——不在此清锁则锁
  // 永久为 true，统计轮询此后每 tick 早退（面板静默冻结、无 loading/错误）。
  // 在途的旧请求同理因 seq/maps 失配不会写回。
  logStatsInFlight.value = false
  const requestSeq = ++ruleLogRequestSeq
  // 统计起始时间走 formatDate（配置时区口径），与页面其他时间戳一致，
  // 不再用浏览器本地时区的 toLocaleString（started_at 为直接渲染的预格式化文本）
  const maps: LogStatMaps = { ...createLogStatBuckets(), startedAt: formatDate(new Date().toISOString()) }
  logStatsMaps.value = maps
  ruleLogStats.value = null
  ruleLogStatsLoading.value = true
  ruleLogStatsError.value = ''
  logStatsOffset.value = 0
  try {
    const res = await request.get<APIResponse<RuleLogData>>(`/rules/${targetId}/logs`, { signal: healthPolling.signal, timeout: 8000, silent: true })
    if (disposed || requestSeq !== ruleLogRequestSeq || !ruleLogDialogVisible.value || ruleLogTab.value !== 'stats' || ruleLogCaddyId.value !== targetId) return
    // 打开即统计已有最近 ≤1000 行历史（2026-10-30 用户裁定，取代旧的
    // 「只借 offset 不消费历史」口径）：content 为完整行（EOF 行对齐），
    // 消费后 offset=EOF，流式增量与之零重叠。
    const historyLines = (res.data?.content || '').split('\n').filter((line) => line.trim())
    if (historyLines.length) {
      const firstTs = parseLogLineTimestamp(historyLines[0])
      if (firstTs !== null) maps.startedAt = formatDate(new Date(firstTs * 1000).toISOString())
      const completed = await consumeLogLinesChunked(historyLines, maps, () => (
        !disposed && requestSeq === ruleLogRequestSeq && ruleLogDialogVisible.value && ruleLogTab.value === 'stats' && ruleLogCaddyId.value === targetId
      ))
      if (!completed) return
    }
    rebuildStatsView(maps)
    logStatsOffset.value = res.data?.offset ?? 0
  } catch (error: unknown) {
    if (disposed || requestSeq !== ruleLogRequestSeq || !ruleLogDialogVisible.value || ruleLogTab.value !== 'stats' || ruleLogCaddyId.value !== targetId) return
    console.error('Failed to init log stats:', error)
    ruleLogStatsError.value = error instanceof Error ? error.message : t('common.app.rules.common.retryLater')
  } finally {
    if (!disposed && requestSeq === ruleLogRequestSeq) ruleLogStatsLoading.value = false
  }
}

// el-tabs 的 tab-change 载荷是 TabPaneName（string | number），这里只按名字比较，
// 参数类型跟随组件声明以免与组件的 emit 契约冲突。
const onRuleLogTabChange = (name: string | number) => {
  const tab = String(name)
  ruleLogRequestSeq++
  ruleLogTail.invalidate()
  logStatsInFlight.value = false
  ruleLogStatsLoading.value = false
  ruleLogStatsError.value = ''
  if (tab === 'stats') {
    startLogStats()
  } else {
    ruleLogContent.value = ''
    refreshRuleLogs()
  }
}

const onRuleLogDialogOpened = () => {
  ruleLogRequestSeq++
  ruleLogTab.value = 'log'
  refreshRuleLogs()
  startRuleLogPolling()
}

const onRuleLogDialogClosed = () => {
  ruleLogRequestSeq++
  // 关闭即停本地 5s 定时器——原实现只停 tail，定时器继续空转
  //（refreshRuleLogs 被 isActive/空 caddyId 挡掉，仍每 5s 白跑分发链）。
  stopRuleLogPolling()
  ruleLogTail.stop()
  ruleLogContent.value = ''
  ruleLogCaddyId.value = ''
  logStatsMaps.value = null
  ruleLogStats.value = null
  ruleLogStatsLoading.value = false
  ruleLogStatsError.value = ''
  logStatsOffset.value = 0
  logStatsInFlight.value = false
}

// 日志尾轮询收敛 useLogTailPolling 单源（取数/写回/滚底/单飞/会话
// 序号守卫）；定时器保留在本地——log/stats 双 tab 分支由 refreshRuleLogs 分发。
const ruleLogTail = useLogTailPolling({
  interval: 5000,
  content: ruleLogContent,
  container: ruleLogContainerRef,
  isActive: () => !disposed && ruleLogDialogVisible.value && ruleLogTab.value === 'log' && ruleLogCaddyId.value !== '',
  fetch: async () => {
    const targetId = ruleLogCaddyId.value
    if (!targetId) return null
    const res = await request.get<APIResponse<RuleLogData>>(`/rules/${targetId}/logs`, { signal: healthPolling.signal, silent: true })
    if (disposed || !ruleLogDialogVisible.value || ruleLogTab.value !== 'log' || ruleLogCaddyId.value !== targetId) return null
    return res.data?.content || ''
  },
  onError: (error) => { console.error('Failed to fetch rule logs:', error) },
})
const ruleLogLoading = ruleLogTail.loading

const startRuleLogPolling = () => {
  stopRuleLogPolling()
  if (ruleLogAutoRefresh.value) {
    ruleLogPollTimer = setInterval(refreshRuleLogs, 5000)
  }
}

const stopRuleLogPolling = () => {
  if (ruleLogPollTimer) {
    clearInterval(ruleLogPollTimer)
    ruleLogPollTimer = null
  }
}

const refreshRuleLogs = () => {
  // 后台标签页暂停轮询：定时器空转跳过，回到可见后的下一个 tick 立即补拉
  if (disposed || document.hidden) return
  if (ruleLogTab.value === 'stats') {
    fetchLogStream()
    return
  }
  void ruleLogTail.refresh()
}

watch(ruleLogAutoRefresh, (val) => {
  if (!ruleLogDialogVisible.value) return
  if (val) startRuleLogPolling()
  else stopRuleLogPolling()
})

// 健康轮询错误态（复用 usePollingErrorState，与证书任务轮询同口径）——
// 原实现仅 console，/config/health 失败时健康列回落「-」且无任何提示。
const healthPollingError = usePollingErrorState()
const healthPolling = usePollingTask(async (task) => {
  // 接入退避门（与 certJobsPolling 同口径）——横幅「自动重试已退避」
  // 与实际轮询一致；fetchHealthStatus 内部捕获并 recordError 不抛出，
  // 原轮询错误回调永不可达（死代码已删除）。
  if (!healthPollingError.canRun()) return
  await fetchHealthStatus(task.signal)
}, {
  interval: 15000,
})
const healthPollingErrorDescription = computed(() => {
  const lastError = formatDate(healthPollingError.lastErrorAt.value)
  const retryAt = formatDate(healthPollingError.retryAt.value)
  return retryAt ? t('common.app.rules.cfg.lastErrorBackoff', { lastError: lastError, retryAt: retryAt }) : t('common.app.rules.cfg.lastError', { lastError: lastError })
})
const healthRetryLoading = ref(false)
const retryHealthPolling = async (): Promise<void> => {
  if (healthRetryLoading.value) return
  healthRetryLoading.value = true
  try {
    healthPollingError.resetBackoff()
    await healthPolling.run()
  } finally {
    healthRetryLoading.value = false
  }
}
const certPollingError = usePollingErrorState()
const certPollingErrorDescription = computed(() => {
  const lastError = formatDate(certPollingError.lastErrorAt.value)
  const retryAt = formatDate(certPollingError.retryAt.value)
  return retryAt
    ? t('common.app.rules.cfg.lastErrorBackoff', { lastError: lastError, retryAt: retryAt })
    : t('common.app.rules.cfg.lastError', { lastError: lastError })
})
const certJobsPolling = usePollingTask(async (task) => {
  if (!certPollingError.canRun()) return
  if (rules.value.some((rule) => rule.tls_source === 'acme_dns') || pendingCertInfoRefresh.size > 0) {
    await fetchCertJobs(task.signal)
  }
  certPollingError.clear()
}, {
  interval: 5000,
  onError: (error) => {
    console.error('Failed to poll certificate jobs:', error)
    certPollingError.recordError(error)
  },
})

const certRetryLoading = ref(false)
const retryCertPolling = async (): Promise<void> => {
  if (certRetryLoading.value) return
  certRetryLoading.value = true
  try {
    certPollingError.resetBackoff()
    await certJobsPolling.run()
  } finally {
    certRetryLoading.value = false
  }
}

watch(
  () => pagedRules.value.map((rule) => rule.caddy_id).join('\u0000'),
  () => void certJobsPolling.run(),
)

onMounted(() => {
  // 安全事件/策略页的「查看规则」交接改走 URL query（rs 参数），
  // 消费后 replaceState 清除——localStorage 通道在多标签/隐私模式下错乱。
  const rs = new URLSearchParams(window.location.search).get(DEEP_LINK_PARAMS.ruleSearch)
  if (rs) {
    searchQuery.value = rs
    window.history.replaceState(null, '', window.location.pathname)
  }
  void fetchRules(true)
  void fetchUsers()
  void fetchCertConfigs()
  void fetchCAProviders()
  void healthPolling.run()
  healthPolling.start()
  certJobsPolling.start()
})

onUnmounted(() => {
  disposed = true
  rulesRequestSeq++
  configRequestSeq++
  ruleLogRequestSeq++
  certInfoGeneration++
  // 弹框 OPEN 时 SPA 切页不会触发 @close——必须在此显式停 tail，
  // 否则 5s 定时器与整份组件闭包永久存活（isActive 已 false，轮次空转）。
  stopRuleLogPolling()
  ruleLogTail.stop()
  document.removeEventListener('visibilitychange', onSecurityVisibilityChange)
})
</script>

<style scoped>
/* .table-toolbar 已收敛 main.css（DS-FT 单源：右对齐工具行）。 */
/* 表格密度（列宽重排 2026-09-21）：.cell 水平内边距 12→8px，12 列合计省 96px——
   总最小宽收敛进典型容器宽（消除横向滚动条）的前提项 */
/* 规则表密度：单元格左右内边距 6（紧凑 12 列）；选择器必须落到 el-table 自身
   渲染出的 .cell（原写法 :deep(.el-table .cell) 要求表内再嵌一层 .el-table，
   永不命中——操作列因此实际是 16px 内边距，英文 5 个动作被裁 17px）。 */
.rules-table :deep(td.el-table__cell > .cell) { padding: 0 6px; }
.rules-table :deep(th.el-table__cell > .cell) { padding: 0 6px; }
/* 窄档操作列 fixed="right"：不透明背景 + 左侧投影，横滚时与内容分层；
   列宽 120 时英文 5 个动作换行（行高自适应），全部动作仍可见。 */
.rules-table :deep(.el-table-fixed-column--right) { background: var(--surface-card); }
.rules-table :deep(.el-table-fixed-column--right::before) { box-shadow: -6px 0 6px -6px var(--border); }
.rules-table :deep(td .row-actions) { flex-wrap: wrap; row-gap: 2px; height: auto; }
.search-input { width: var(--form-control-w-mid); }
/* .rules-pagination 已收敛 styles/main.css（四处逐字重复单源化） */
/* .polling-error-alert 已收敛 main.css（三处 scoped 逐字重复删除） */
/* .polling-error-title/.polling-error-meta 已收敛 main.css*/
/* .mode-row 自管标签行族已全量退役（2026-10-11 用户裁定：对齐统一走原生
 * el-form-item）——.mode-row-label/.mode-row-content/.required-mark 死 CSS 一并删除 */
/* .page-header/.header-left/.page-title/.title-icon/.page-desc 与
 * styles/main.css 全局定义逐字等价(字面值=对应 CSS 变量解析值),已删除 */


.rule-name-cell { display: flex; align-items: center; flex-wrap: nowrap; gap: 6px; white-space: nowrap; min-height: 24px; }
/* 点击区 24×24：图标仍 14px，::after 向外扩 5px 且不占位。单元格 overflow:hidden 会裁掉
   行盒外的部分，名称行因此至少 24px 高（状态列的开关更高，行高不变）；z-index 让外扩区
   压过名称链接左扩的内边距（重叠 2px） */
.acl-lock-icon { flex: 0 0 auto; cursor: pointer; position: relative; z-index: 1; }
.acl-lock-icon::after { content: ''; position: absolute; inset: -5px; }
/* 键盘焦点可见：锁图标是流程弹框的键盘入口（Enter/Space），默认 el-icon 无焦点环 */
/* 焦点环走 main.css 全局单源（DS-ST-2）。 */
.acl-lock-icon.is-allow { color: var(--el-color-success); }
.acl-lock-icon.is-unbound { color: var(--el-color-warning); }
.rule-name-link { 
  font-weight: 500; 
  color: var(--text-primary); 
  cursor: pointer;
  text-decoration: none;
}
.rule-name-link:hover {
  color: var(--primary);
}
.domain { font-family: monospace; color: var(--text-regular); }
.port { font-family: monospace; color: var(--text-regular); }
.tls-tag {
  min-width: 44px;
}
/* .port-warning 已收敛 styles/main.css（Rules/SecurityRules 两视图共用警示色；
   scoped 定义对跨组件引用不生效） */

/* 页内其余表格（日志统计等）单元格 padding——主规则表由更特异的
   .rules-table :deep(.el-table .cell)（0 6px）覆盖，两套密度为有意分层
   （主表 12 列宽收敛 vs 次表宽松，历史 B3 裁定保留并注明）*/
:deep(.el-table .cell) {
  padding: 0 12px;
}

/* Updater column */
.updater-name {
  color: var(--text-regular);
  font-size: 13px;
}

.updated-time {
  color: var(--text-secondary);
  font-size: 12px;
}

/* Health tag */
.health-tag {
  cursor: pointer;
}

/* Health tooltip */
.health-tooltip {
  font-size: 12px !important;
  padding: 0 !important;
  margin: 0 !important;
  width: 100% !important;
}

.upstream-item {
  display: flex !important;
  flex-direction: row !important;
  align-items: center !important;
  justify-content: space-between !important;
  padding: 2px 0 !important;
  margin: 0 !important;
  gap: 4px !important;
  box-sizing: border-box !important;
  border-bottom: 1px solid var(--surface-hover);
}

.upstream-item > * {
  flex-shrink: 0 !important;
}

.upstream-address {
  color: var(--text-regular);
  font-family: monospace;
  font-size: 12px;
  line-height: 1;
  flex: 1 !important;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.upstream-degraded {
  color: var(--el-color-warning);
}
.upstream-na {
  font-size: 11px;
  color: var(--el-text-color-secondary);
}


.upstream-item:last-child {
  border-bottom: none;
}

/* 路径规则自定义上游分组（健康 hover，2026-09-21 用户裁定） */
.path-rule-health-title { font-size: 11px; color: var(--text-muted); margin: 6px 0 2px; }

.upstream-item-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.upstream-status {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-shrink: 0;
}

.upstream-fails {
  font-size: 11px;
  color: var(--danger);
  font-weight: 500;
  line-height: 1;
}

.upstream-healthy {
  color: var(--success);
  font-size: 14px;
}

.upstream-unhealthy {
  color: var(--danger);
  font-size: 14px;
}


/* Status switch */
.status-switch :deep(.el-switch__core) {
  margin: 0;
}

/* Operation buttons */
/* 操作列版式走全局 .row-actions（DESIGN_SPEC §26-16，表格行内垂直居中标准）；
   组件内不再自定义操作列间距/高度。 */

/* Description input */
.description-input :deep(.el-textarea__inner) {
  min-height: 80px !important;
}

/* Certificate input */
.cert-input-wrapper {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: 100%;
}
.cert-textarea :deep(.el-textarea__inner) {
  min-height: 160px !important;
  font-family: monospace;
  font-size: 12px;
}
.paste-btn {
  align-self: flex-end;
}

.cert-info-container {
  margin: 8px 20px;
  max-width: calc(100% - 40px);
}

.cert-info-alert {
  margin-bottom: 8px;
  word-break: break-word;
}

.cert-info-alert.is-warn {
  background: var(--el-color-warning-light-9);
  border-color: var(--el-color-warning-light-5);
}

/* 证书事实：标签—值成对、一行排开；有效期结论（已过期 N 天 / N 天后）紧随其后 */
.cert-facts {
  display: flex;
  flex-wrap: wrap;
  gap: 4px 24px;
  margin: 6px 0 0;
}

.cert-fact {
  display: flex;
  align-items: baseline;
  gap: 8px;
  margin: 0;
}

.cert-fact dt {
  font-weight: 400;
  color: var(--text-secondary);
}

.cert-fact dd {
  margin: 0;
  color: var(--text-regular);
}

.cert-fact-note {
  margin-left: 6px;
  font-weight: 600;
}

.cert-fact-note.is-danger { color: var(--el-color-danger); }
.cert-fact-note.is-warning { color: var(--el-color-warning); }
.cert-fact-note.is-success { color: var(--el-color-success); }

.cert-warn-list {
  margin: 6px 0 0;
  padding: 0;
  list-style: none;
  color: var(--el-color-warning-dark-2);
}

/* 预览行：证书类型、域名标签、过期时间同一行对齐，项间留间距 */
.cert-preview-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
}

.cert-preview-expiry {
  color: var(--el-text-color-regular);
}


.wizard-steps { margin-bottom: var(--form-section-gap); }
.wizard-steps.is-clickable :deep(.el-step) { cursor: pointer; }

/* 步骤正文不再自写视口限高公式（§26-2）：弹框体由全局 max-height 单源滚动，
   此处只保留步骤间高度稳定所需的最小高度。 */
/* 高级选项：单列（2026-11-26 用户裁定：双列与过多大标题占高度 → 单列 + 分区合并）。
 * 节奏：行距 12、分区间距 24；分区标题与首条字段之间 8（标题自带上边距）。
 * 说明行内优先：控件右侧剩余宽度足够时同一行，不再被双列压成窄柱；
 * FormNote 仍按实测行数决定是否下置。 */
.advanced-grid { display: block; }
.advanced-grid > .el-form-item { margin-bottom: 12px; min-width: 0; }
.advanced-grid > .el-form-item:last-child { margin-bottom: 0; }
.advanced-grid > .dsh-head { margin-top: 24px; margin-bottom: 8px; }
.advanced-grid > .dsh-head:first-child { margin-top: 0; }
.advanced-grid .el-form-item__content { min-width: 0; flex-wrap: wrap; }
.advanced-grid .form-hint-inline { flex: 0 1 auto; min-width: 240px; }

/* 弹框正文左右留白已由 .el-dialog__body（24/24 单源）承担；此处不得再给右侧加
   8/12px（曾让弹框内容右缘比左缘多缩 12px——上游服务器/高级选项实测左右不一致）。 */
.wizard-content { min-height: 320px; }

/* 步骤正文的纵向节奏由弹框正文留白（16）与字段行距承担；此处不再加内边距，
   否则弹框顶部会变成 24（16+8）的双倍留白（§27.28 DS-DG-3）。 */
.step-content { padding: 0; }

/* 表单行左右内缩由 .dlg-form 正文的 24px 单源承担（§26-5：禁止各行自写间距）。 */
.step-content :deep(.el-form-item) {
  padding: 0;
}

.upstream-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin: 0 0 var(--form-note-gap);
}

.upstream-table { width: 100%; margin-bottom: var(--form-note-gap); }
/* 上游表紧凑行高：列宽收窄后仍需让两行上游 + 负载策略卡落在首屏内，
   减少纵向滚动条出现概率。 */
.upstream-table :deep(.el-table__cell) { padding: 4px 0; }
.upstream-table :deep(.el-table__header th .cell) { padding: 0 6px; }
.upstream-table :deep(.el-table__body td .cell) { padding: 0 6px; }

.upstream-input { width: 100%; }
/* 上游列红框由 main.css 全局 .el-input.is-error/.el-input-number.is-error 规则承担 */
.upstream-input-small { width: 100%; }
/* 数字输入框左侧空白收敛（2026-10-10 两轮用户反馈，根因实证）：EP
   el-input-number 的 .el-input__wrapper 恒 padding 42px 双侧（为侧排 +/- 预留），
   controls-position=right 时左侧 42px 纯浪费——窄值居中/贴边都救不了，须收
   wrapper 层；右 31px 保留给右侧 spinner。内层同时左对齐。 */
.upstream-input-small :deep(.el-input__wrapper) { padding-left: 6px; padding-right: 24px; }
.upstream-input-small :deep(.el-input__inner) { padding-left: 0; text-align: left; }
/* 上游表列标题不换行（列宽按内容精修后防止标题折行） */
.upstream-table :deep(.el-table__header th .cell) { white-space: nowrap; }

/* 策略卡片：3 列紧凑网格。六张卡占两行（约 140px），比原先的整卡
   两行描述省出近 70px，避免弹框过早出现纵向滚动条；标题/描述统一基线，
   选中态用主色描边 + 图标底色 + 右上勾选，锁定态灰化。 */
.strategy-cards {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: var(--form-row-gap);
  width: 100%;
  padding: 0;
  box-sizing: border-box;
}

@media (max-width: 960px) {
  .strategy-cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
}

@media (max-width: 560px) {
  .strategy-cards { grid-template-columns: minmax(0, 1fr); }
}

.strategy-card {
  min-width: 0;
  /* 高度按内容自适应（§27.33 禁截断）：固定 64px + 说明 nowrap/ellipsis 会把英文说明
     截成省略号。栅格默认 stretch，同排卡片仍然等高。 */
  min-height: 64px;
  padding: var(--form-note-gap) 12px;
  border: 1px solid var(--el-border-color);
  background: var(--el-fill-color-blank);
  cursor: pointer;
  transition: border-color 0.18s ease, background-color 0.18s ease, box-shadow 0.18s ease;
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 2px;
  box-sizing: border-box;
}

.strategy-card-head {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.strategy-card-icon {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  flex: 0 0 16px;
  background: var(--el-fill-color-light);
  color: var(--el-text-color-secondary);
  font-size: 16px;
  transition: background-color 0.18s ease, color 0.18s ease;
}

.strategy-card-title {
  flex: 1;
  min-width: 0;
  font-weight: 500;
  color: var(--el-text-color-primary);
  font-size: 13px;
  line-height: 18px;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.strategy-card-mark {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 16px;
  height: 16px;
  flex: 0 0 16px;
}

.strategy-check-icon {
  color: var(--el-color-primary);
  font-size: 14px;
}

.strategy-card-desc {
  font-size: 12px;
  color: var(--text-muted);
  line-height: 16px;
  /* 说明允许折行、不截断（D-4）；最长 EN 说明 2 行。 */
  white-space: normal;
  overflow-wrap: anywhere;
}

.strategy-card:hover {
  border-color: var(--el-color-primary-light-5);
  background-color: var(--el-color-primary-light-9);
}

.strategy-card.active {
  border-color: var(--el-color-primary);
  background-color: var(--el-color-primary-light-9);
  box-shadow: 0 0 0 1px var(--el-color-primary) inset;
}

.strategy-card.active .strategy-card-icon {
  background: var(--el-color-primary-light-8);
  color: var(--el-color-primary);
}

/* NTLM 接管：非 cookie 策略卡片置灰禁点 */
.strategy-card.locked {
  opacity: 0.45;
  cursor: not-allowed;
}

.strategy-card.locked:hover {
  border-color: var(--el-border-color);
  background: var(--el-fill-color-blank);
}

.strategy-lock-icon {
  color: var(--el-color-primary);
  font-size: 14px;
}

.active-check-control {
  display: flex;
  align-items: center;
  gap: 8px;
}
/* 该行已由 flex gap 提供 8px：接管注释与行内说明都不再叠 margin（否则相距 16px）。 */
.active-check-control > :deep(.takeover-badge) { margin-left: 0; }
.active-check-control > .form-hint-inline { margin-left: 0; }
/* 该行 gap 8 已提供下置说明与控件的间距：不再叠 margin-top（否则本轮 12px 判违例）。 */
.active-check-control > .form-hint-below { margin-top: 0; }

.wizard-footer {
  display: flex;
  justify-content: flex-end;
  gap: 12px;
}

/* Config view dialog */
.config-view {
  font-size: 13px;
  width: 100%;
}

/* 2026-09-19 用户反馈:JSON 代码框沿用组件默认 max-height:70vh,弹框整体
   超出屏幕;收窄至 30vh(70→50→40→30 三次收窄),仅作用于本弹框,组件默认不变。 */
.config-view :deep(.prism-code) {
  max-height: 30vh;
}

.config-info {
  width: 100% !important;
}

.config-info :deep(.el-descriptions__table) {
  table-layout: fixed;
  width: 100% !important;
}

.config-info :deep(.el-descriptions__cell) {
  width: auto !important;
}

.config-info :deep(.el-descriptions__label) {
  width: 30% !important;
}

.config-info :deep(.el-descriptions__content) {
  width: 70% !important;
}

.stats-summary { margin-bottom: 16px; display: flex; align-items: center; }
.stats-state { min-height: 280px; display: flex; flex-direction: column; gap: 16px; padding: 12px 4px; }
.stats-grid { display: grid; grid-template-columns: 1fr 1.5fr 1.5fr; gap: 16px; }
.stats-grid > .dialog-panel + .dialog-panel { margin-top: 0; }
@media (max-width: 767px) {
  .stats-grid { grid-template-columns: 1fr; }
}
.stats-card { min-width: 0; }
.stats-count { color: var(--el-color-primary); font-weight: 600; }
/* 日志查看器几何/色彩/等宽字体收敛 main.css（DS-LG 单源）：容器 .log-viewer、
   工具条 .log-toolbar；本页不再持有日志面板样式。 */
.config-empty {
  padding: 20px 0;
}


.cert-row {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  margin-bottom: 6px;
  font-size: 13px;
  line-height: 1.4;
  gap: 8px;
}

.cert-label {
  color: var(--text-secondary);
  flex-shrink: 0;
}

.cert-value {
  color: var(--text-primary);
  text-align: right;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 170px;
}

.cert-days {
  font-weight: 500;
}

/* 有效期色阶与向导证书事实框同一套修饰类（结论单源 utils/certExpiry） */
.cert-days.is-success {
  color: var(--success);
}

.cert-days.is-warning {
  color: var(--warning);
  font-weight: 600;
}

.cert-days.is-danger {
  color: var(--danger);
  font-weight: 600;
}

.cert-days.is-unknown {
  color: var(--text-muted);
}

.cert-error {
  color: var(--danger);
  text-align: right;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  max-width: 170px;
}
</style>

<!-- el-popover popper 挂载到 body，scoped 样式无法命中，单独非 scoped 块
     （阴影沿用 el-popover 默认 box-shadow token，与健康/证书 hover 框一致） -->
<style>

/* 锁 hover 阶段摘要：卡片化分组 + 阶段色阶标题行 */
.rule-lock-popper { padding: 12px 12px !important; max-height: 62vh; overflow-y: auto; }
.rule-lock-popper .lock-summary { display: flex; flex-direction: column; gap: 8px; }
.rule-lock-popper .lock-stage { border: 1px solid var(--border); padding: 6px 12px; background: var(--surface-card); }
.rule-lock-popper .lock-stage-head { font-size: 12px; font-weight: 600; margin-bottom: 4px; }
.rule-lock-popper .lock-stage-head--s0 { color: var(--el-color-success); }
.rule-lock-popper .lock-stage-head--s1 { color: var(--el-color-primary); }
.rule-lock-popper .lock-stage-head--s2 { color: var(--el-color-warning); }
.rule-lock-popper .lock-stage-head--s3 { color: var(--el-color-danger); }
.rule-lock-popper .lock-stage-line { font-size: 12px; color: var(--text-regular); line-height: 1.8; }
.rule-lock-popper .lock-stage-empty { color: var(--text-muted); }
/* 策略小组：多策略同阶段时框式分区；单策略（is-compact）免框保持紧凑不加重层级 */
.rule-lock-popper .lock-policy-group { border: 1px solid var(--surface-hover); padding: 4px 8px; }
.rule-lock-popper .lock-policy-group + .lock-policy-group { margin-top: 6px; }
.rule-lock-popper .lock-policy-group.is-compact { border: none; padding: 0; }
.rule-lock-popper .lock-policy-group.is-disabled { opacity: 0.45; }
.rule-lock-popper .lock-policy-head { display: flex; align-items: center; gap: 6px; margin-bottom: 1px; }
.rule-lock-popper .lock-policy-name { font-size: 12px; font-weight: 500; color: var(--text-primary); }
.rule-lock-popper .lock-stage-row { display: flex; align-items: baseline; gap: 6px; font-size: 12px; color: var(--text-regular); line-height: 1.7; }
.rule-lock-popper .lock-row-label { flex: 0 0 auto; color: var(--text-muted); }
.rule-lock-popper .lock-row-detail { min-width: 0; color: var(--text-regular); word-break: break-all; }
.rule-lock-popper .lock-summary-hint { font-size: 12px; color: var(--text-muted); border-top: 1px dashed var(--border); padding-top: 6px; }
/* NTLM 帮助 tooltip：popper 挂 body，须非 scoped */
.ntlm-help-popper .ntlm-help-line { font-size: 12px; line-height: 1.7; }
.ntlm-confirm-body { padding: 2px 4px; }
.ntlm-confirm-title { font-size: 13px; color: var(--el-text-color-regular); margin-bottom: 6px; }
.ntlm-confirm-list { margin: 0 0 4px; padding-left: 16px; font-size: 13px; line-height: 2; color: var(--el-text-color-regular); }
.ntlm-confirm-list b { color: var(--el-text-color-primary); }
</style>
