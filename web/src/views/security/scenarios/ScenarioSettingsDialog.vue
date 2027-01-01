<template>
  <el-dialog :model-value="visible" :class="['dlg-form scenario-settings-dialog', has('regions') && !has('entries') ? 'scenario-dialog-region' : '']" width="fit-content" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="Setting" :title="t('app.security.scenarios.settings.dialogTitle', { name: name })" tone="primary" />
    </template>

    <div ref="settingsScrollRef" class="scenario-settings-scroll">
    <el-form label-position="left" label-width="auto" class="scenario-stable-label-form" :style="stableLabelFormStyle">
      <div ref="labelMeasureRef" class="scenario-label-measure" aria-hidden="true">
        <span v-for="(txt, idx) in measurableLabels" :key="idx">{{ txt }}</span>
      </div>
      <!-- 分区 1：档位与处置（强度档位 + 处置模式 + 触发动作 + 跟档可编辑参数） -->
      <div v-if="hasLevelSection" class="scenario-form-section">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.step.levelAction')" />
        <el-form-item v-if="hasLevel" :label="t('app.security.scenarios.settings.label.level')">
          <el-radio-group :model-value="isLevelCustom ? 'custom' : draftLevel" @update:model-value="onLevelChange">
            <el-radio-button v-for="levelKey in SCENARIO_STRENGTH_LEVELS" :key="levelKey" :value="levelKey">{{ strengthLevelLabel(levelKey) }}</el-radio-button>
            <el-radio-button v-if="levelParamKeys.length > 0" value="custom" data-test="level-custom">{{ t('app.security.scenarios.card.statusCustomized') }}</el-radio-button>
          </el-radio-group>
          <FormNote :text="levelNoteWithThresholdDefaults" />
        </el-form-item>
        <el-form-item v-if="props.entry.has_mode" :label="t('app.security.scenarios.settings.label.mode')">
          <el-radio-group v-model="draftMode">
            <el-radio-button v-for="modeOption in SCENARIO_MODES" :key="modeOption" :value="modeOption">{{ scenarioModeLabel(modeOption) }}</el-radio-button>
          </el-radio-group>
          <FormNote :text="t('app.security.scenarios.settings.note.mode')" />
        </el-form-item>
        <el-form-item v-if="has('trigger_action')" :label="t('app.security.scenarios.settings.label.trigger_action')">
          <el-select v-model="draft.trigger_action" style="width: var(--form-control-w-short)">
            <el-option v-for="action in SCENARIO_ACTIONS" :key="action" :value="action" :label="actionLabel(action)" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.trigger_action')" />
        </el-form-item>
        <el-form-item v-if="has('human_verify_type') && draft.trigger_action === 'challenge'" :label="t('app.security.scenarios.settings.label.human_verify_type')">
          <el-radio-group v-model="draft.human_verify_type">
            <el-radio value="slider">{{ t('app.security.policies.human.typeSlider') }}</el-radio>
            <el-radio value="js">{{ t('app.security.policies.human.typeJs') }}</el-radio>
          </el-radio-group>
          <FormNote :text="t('app.security.scenarios.settings.note.human_verify_type')" />
        </el-form-item>

        <!-- 跟档可编辑参数：初值取后端 level_defaults_by_level，切档重置为对应档推荐值。 -->
        <el-form-item v-if="levelParamKeys.includes('anomaly_threshold')" :label="t('app.security.scenarios.settings.label.anomaly_threshold')">
          <el-select v-model="levelDraft.anomaly_threshold" style="width: var(--form-control-w-short)" :aria-label="t('app.security.scenarios.settings.label.anomaly_threshold')">
            <el-option v-for="opt in anomalyThresholdOptions" :key="opt" :value="opt" :label="String(opt)" />
          </el-select>
          <FormNote :text="anomalyThresholdNote" />
        </el-form-item>
        <el-form-item v-if="levelParamKeys.includes('cc_multiplier')" :label="t('app.security.scenarios.settings.label.cc_multiplier')">
          <el-input-number v-model="levelDraft.cc_multiplier" :min="0.5" :max="10" :step="0.25" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.cc_multiplier_unit')" />
        </el-form-item>
        <template v-if="isCcFamily">
          <el-form-item :label="t('app.security.scenarios.settings.label.scaleMode')">
            <el-radio-group v-model="scaleModeDraft" data-test="cc-scale-mode-group" @change="onCCScaleContextChange">
              <el-radio value="off">{{ t('app.security.scenarios.settings.note.scaleModeOff') }}</el-radio>
              <el-radio value="manual">{{ t('app.security.scenarios.settings.note.scaleModeManual') }}</el-radio>
              <el-radio value="smart" :disabled="!autotuneAllowed" data-test="scale-mode-smart">{{ t('app.security.scenarios.settings.note.scaleModeSmart') }}</el-radio>
            </el-radio-group>
            <FormNote :text="scaleModeNoteText" />
            <FormNote v-if="scaleModeDraft === 'smart'" :text="t('app.security.scenarios.settings.note.ccSmartThresholdLocked')" data-test="cc-smart-locked-note" />
            <FormNote v-if="scaleEffectiveSummaryText" :text="scaleEffectiveSummaryText" data-test="cc-scale-effective-summary" />
          </el-form-item>
          <el-form-item v-if="scaleModeDraft === 'manual'" :label="t('app.security.scenarios.settings.label.manualScale')">
            <el-select v-model="manualScaleDraft" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.manualScale')" @change="onCCScaleContextChange">
              <el-option v-for="sk in scaleOptionKeys" :key="sk" :value="sk" :label="scenarioScaleLabel(sk)" />
            </el-select>
            <FormNote :text="t('app.security.scenarios.settings.note.manualScaleTierNote')" />
          </el-form-item>
          <template v-if="entry.key === 'cc'">
            <el-form-item :label="t('app.security.scenarios.settings.label.cc_window_sec')" data-test="cc-window-field">
              <el-input-number v-model="levelDraft.cc_window_sec" :min="1" :max="300" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" @change="markCCThresholdDirty('cc_window_sec')" />
              <FormNote :text="t('app.security.scenarios.settings.note.cc_window_sec_unit')" />
            </el-form-item>
            <el-form-item :label="t('app.security.scenarios.settings.label.cc_queue_wait_sec')" data-test="cc-queue-field">
              <el-input-number v-model="draft.cc_queue_wait_sec" :min="0" :max="300" :step="1" :precision="0" :disabled="draft.trigger_action !== 'queue'" controls-position="right" style="width: var(--form-control-w-short)" @change="onCcQueueManualChange" />
              <FormNote :text="queueFieldNote" />
            </el-form-item>
          </template>
        </template>

        <!-- 智能流量预估面板（traffic_autotune）：纯自动状态摘要 + 默认收起的 7 天曲线（规则说明只在上方规模方式一处）。 -->
        <div v-if="entry.key === 'cc' && scaleModeDraft === 'smart'" class="traffic-autotune-panel" data-testid="traffic-autotune-panel">
          <div class="autotune-head">
            <strong class="autotune-title">{{ t('app.security.scenarios.settings.label.autotuneTitle') }}</strong>
            <StatusTag :tone="stateTone(autotuneTagState)">{{ autotuneStatusLabel }}</StatusTag>
            <el-button size="small" link type="primary" class="autotune-chart-toggle scenario-inline-link" data-test="autotune-chart-toggle" :aria-expanded="autotuneChartOpen" @click="toggleAutotuneChart">
              {{ t(autotuneChartOpen ? 'app.security.scenarios.settings.note.autotuneHideChart' : 'app.security.scenarios.settings.note.autotuneShowChart') }}
            </el-button>
          </div>
          <FormNote v-if="autotuneData?.license_fallback" :text="t('app.security.scenarios.settings.note.autotuneFallbackNote')" />
          <FormNote v-if="lockedAutotuneSiteCount > 0" :text="t('app.security.scenarios.settings.note.autotuneLockedSummary', { n: lockedAutotuneSiteCount })" />

          <div v-if="autotuneChartOpen" class="autotune-detail-body" data-test="autotune-chart-body">
            <div class="autotune-site-row">
              <span class="autotune-inline-label">{{ t('app.security.scenarios.settings.label.autotuneSite') }}</span>
              <el-select v-model="autotuneSelectedCaddy" filterable style="width: var(--form-control-w-mid)" @change="onAutotuneSiteChange">
                <el-option v-for="s in autotuneData?.sites ?? []" :key="s.caddy_id" :value="s.caddy_id" :label="s.name" />
              </el-select>
            </div>
            <FormNote :text="t('app.security.scenarios.settings.note.autotuneChartLegend')" />
            <div class="autotune-chart-box">
              <svg v-if="(autotuneData?.timeline?.points ?? []).length > 0" viewBox="0 0 640 160" class="autotune-svg" role="img" :aria-label="t('app.security.scenarios.settings.note.autotuneChartLegend')">
                <line x1="36" x2="604" :y1="autotuneCurY" :y2="autotuneCurY" class="autotune-line-current" />
                <line x1="36" x2="604" :y1="autotuneSugY" :y2="autotuneSugY" class="autotune-line-suggest" stroke-dasharray="5 4" />
                <polyline :points="autotunePolylinePoints" fill="none" class="autotune-polyline" />
              </svg>
              <FormNote v-else :text="t('app.security.scenarios.settings.note.autotuneNoPoints')" />
            </div>
          </div>
        </div>
        <el-form-item v-if="levelParamKeys.includes('login_failures')" :label="t('app.security.scenarios.settings.label.login_failures')">
          <el-input-number v-model="levelDraft.login_failures" :min="1" :max="100000" :step="1" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.login_failures_unit')" />
        </el-form-item>

        <!-- 统一 CC 与异常防护判据主区：输入框常显当前强度档与规模档的真实生效数值，切档自动刷新；手动改动与建议不同时记为覆盖。 -->
        <template v-if="entry.key === 'cc'">
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_rps_limit')" data-test="cc-rps-limit-field">
            <el-input-number v-model="levelDraft.cc_rps_limit" :min="1" :max="100000" :step="1" :precision="0" :disabled="scaleModeDraft === 'smart'" controls-position="right" style="width: var(--form-control-w-short)" @change="markCCThresholdDirty('cc_rps_limit')" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_rps_limit_unit')" />
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_4xx_ratio')" data-test="cc-ratio-field">
            <el-input-number v-model="levelDraft.cc_4xx_ratio" :min="0" :max="100" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" @change="markCCThresholdDirty('cc_4xx_ratio')" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_4xx_ratio_unit')" />
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_4xx_count')">
            <el-input-number v-model="levelDraft.cc_4xx_count" :value-on-clear="0" :min="0" :max="500" :step="1" :precision="0" :disabled="scaleModeDraft === 'smart'" controls-position="right" style="width: var(--form-control-w-short)" @change="onCC4xxCountChange" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_4xx_count_unit')" />
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_min_requests')" data-test="cc-min-req-field">
            <el-input-number v-model="levelDraft.cc_min_requests" :min="5" :max="500" :step="1" :precision="0" :disabled="scaleModeDraft === 'smart'" controls-position="right" style="width: var(--form-control-w-short)" @change="markCCThresholdDirty('cc_min_requests')" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_min_requests_unit')" />
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_session_anomaly')">
            <el-switch v-model="levelDraft.cc_session_anomaly" :disabled="scaleModeDraft === 'smart'" @change="markCCThresholdDirty('cc_session_anomaly')" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_session_anomaly')" />
          </el-form-item>
          <el-form-item v-if="levelDraft.cc_session_anomaly" :label="t('app.security.scenarios.settings.label.cc_ua_threshold')" data-test="cc-ua-field">
            <el-input-number v-model="levelDraft.cc_ua_threshold" :min="1" :max="1000" :step="1" :precision="0" :disabled="scaleModeDraft === 'smart'" controls-position="right" style="width: var(--form-control-w-short)" @change="markCCThresholdDirty('cc_ua_threshold')" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_ua_threshold_unit')" />
          </el-form-item>
        </template>

        <el-form-item v-if="levelParamKeys.includes('max_active')" :label="t('app.security.scenarios.settings.label.max_active')">
          <el-input-number v-model="levelDraft.max_active" :min="1" :max="100000" :value-on-clear="1" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.max_active_unit')" />
        </el-form-item>
        <el-form-item v-if="levelParamKeys.includes('capacity')" :label="t('app.security.scenarios.settings.label.capacity')">
          <el-input-number v-model="levelDraft.capacity" :min="1" :max="100000" :value-on-clear="1" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.capacity_unit')" />
        </el-form-item>
        <el-form-item v-if="entry.key === 'waitingRoom'" :label="t('app.security.scenarios.settings.label.queueDetailLabel')">
          <el-button type="primary" plain size="small" data-test="settings-queue-live-entry" @click="queueLiveDialogOpen = true">{{ t('app.security.scenarios.settings.note.queueLiveEntry') }}</el-button>
          <FormNote :text="t('app.security.scenarios.settings.note.queueLiveHint')" />
        </el-form-item>
        <el-form-item v-if="has('ttl_minutes')" :label="t('app.security.scenarios.settings.label.ttl_minutes')">
          <el-input-number v-model="draft.ttl_minutes" :min="0" :max="1440" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.ttl_minutes_unit')" />
        </el-form-item>
        <el-form-item v-if="levelParamKeys.includes('autoban_threshold')" :label="t('app.security.scenarios.settings.label.autoban_threshold')">
          <el-input-number v-model="levelDraft.autoban_threshold" :min="1" :max="10000" :step="1" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.autoban_threshold_unit')" />
        </el-form-item>
        <el-form-item v-if="levelParamKeys.includes('autoban_duration_minutes')" :label="t('app.security.scenarios.settings.label.autoban_duration_minutes')">
          <el-select v-model="levelDraft.autoban_duration_minutes" style="width: var(--form-control-w-short)">
            <el-option v-for="m in AUTOBAN_DURATION_MINUTE_OPTIONS" :key="m" :value="m" :label="String(m)" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.autoban_duration_minutes_unit')" />
        </el-form-item>
        <el-form-item v-if="levelParamKeys.includes('autoban_window_minutes')" :label="t('app.security.scenarios.settings.label.autoban_window_minutes')">
          <el-input-number v-model="levelDraft.autoban_window_minutes" :min="1" :max="60" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.autoban_window_minutes_unit')" />
        </el-form-item>
        <el-form-item v-if="levelParamKeys.includes('autoban_escalation')" :label="t('app.security.scenarios.settings.label.autoban_escalation')">
          <el-select v-model="levelDraft.autoban_escalation" style="width: var(--form-control-w-mid)">
            <el-option value="off" :label="t('app.security.events.escalationOff')" />
            <el-option value="standard" :label="t('app.security.events.escalationStandard')" />
            <el-option value="aggressive" :label="t('app.security.events.escalationAggressive')" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.autoban_escalation')" />
        </el-form-item>

        <template v-if="levelParamKeys.includes('hsts_enabled') || levelParamKeys.includes('csp_mode')">
          <el-form-item v-if="levelParamKeys.includes('hsts_enabled')" :label="t('app.security.scenarios.settings.label.hsts_enabled')">
            <el-switch v-model="levelDraft.hsts_enabled" />
            <FormNote :text="t('app.security.scenarios.settings.note.hsts_enabled')" />
          </el-form-item>
          <el-form-item v-if="levelParamKeys.includes('hsts_max_age')" :label="t('app.security.scenarios.settings.label.hsts_max_age')">
            <el-select v-model="levelDraft.hsts_max_age" :disabled="levelDraft.hsts_enabled !== true" style="width: var(--form-control-w-short)">
              <el-option v-for="opt in hstsOptions ?? []" :key="opt.seconds" :value="opt.seconds" :label="String(opt.days)" />
            </el-select>
            <FormNote :text="t('app.security.scenarios.settings.note.hsts_max_age_days')" />
          </el-form-item>
          <el-form-item v-if="levelParamKeys.includes('csp_mode')" :label="t('app.security.scenarios.settings.label.csp_mode')">
            <el-select v-model="levelDraft.csp_mode" style="width: var(--form-control-w-mid)">
              <el-option value="off" :label="t('app.security.scenarios.settings.cspMode.off')" />
              <el-option value="report-only" :label="t('app.security.scenarios.settings.cspMode.report-only')" />
              <el-option value="enforce" :label="t('app.security.scenarios.settings.cspMode.enforce')" />
            </el-select>
            <FormNote :text="t('app.security.scenarios.settings.note.csp_mode')" />
          </el-form-item>
          <el-form-item v-if="levelParamKeys.includes('x_frame_options')" :label="t('app.security.scenarios.settings.label.x_frame_options')">
            <el-select v-model="levelDraft.x_frame_options" style="width: var(--form-control-w-mid)">
              <el-option value="SAMEORIGIN" :label="t('app.security.scenarios.settings.xfoSameOrigin')" />
              <el-option value="DENY" :label="t('app.security.scenarios.settings.xfoDeny')" />
            </el-select>
            <FormNote :text="t('app.security.scenarios.settings.note.x_frame_options')" />
          </el-form-item>
          <el-form-item v-if="levelParamKeys.includes('x_content_type_options')" :label="t('app.security.scenarios.settings.label.x_content_type_options')">
            <el-select v-model="levelDraft.x_content_type_options" style="width: var(--form-control-w-mid)">
              <el-option value="nosniff" :label="t('app.security.scenarios.panelGuardState.on')" />
              <el-option value="off" :label="t('app.security.scenarios.panelGuardState.off')" />
            </el-select>
            <FormNote :text="t('app.security.scenarios.settings.note.x_content_type_options')" />
          </el-form-item>
          <el-form-item v-if="levelParamKeys.includes('hsts_include_subdomains')" :label="t('app.security.scenarios.settings.label.hsts_include_subdomains')">
            <el-switch v-model="levelDraft.hsts_include_subdomains" />
            <FormNote :text="t('app.security.scenarios.settings.note.hsts_include_subdomains')" />
          </el-form-item>
          <el-form-item v-if="levelParamKeys.includes('referrer_policy')" :label="t('app.security.scenarios.settings.label.referrer_policy')">
            <el-select v-model="levelDraft.referrer_policy" style="width: var(--form-control-w-mid)">
              <el-option v-for="opt in ['off', 'strict-origin-when-cross-origin', 'no-referrer']" :key="opt" :value="opt" :label="opt" />
            </el-select>
            <FormNote :text="t('app.security.scenarios.settings.note.referrer_policy')" />
          </el-form-item>
        </template>

        <el-form-item v-if="has('site_type')" :label="t('app.security.scenarios.settings.label.cspTemplate')">
          <el-radio-group v-model="draft.site_type">
            <el-radio-button v-for="option in scenarioSiteTypeOptions" :key="option.value" :value="option.value">{{ option.label }}</el-radio-button>
          </el-radio-group>
          <FormNote :text="cspTemplateNote" />
        </el-form-item>
      </div>

      <!-- 分区 2：防护选项（业务参数、地域级联、管理后台保护、受信代理请求参数） -->

      <div v-if="hasBizSection" class="scenario-form-section">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.section.biz')" />
        <el-form-item v-if="levelParamKeys.includes('hide_server_tokens')" :label="t('app.security.scenarios.settings.label.hide_server_tokens')">
          <el-switch v-model="levelDraft.hide_server_tokens" />
          <FormNote :text="t('app.security.scenarios.settings.note.hide_server_tokens')" />
        </el-form-item>
        <el-form-item v-if="has('waf_check_response')" :label="t('app.security.scenarios.settings.label.waf_check_response')">
          <el-switch v-model="draft.waf_check_response" />
          <FormNote :text="t('app.security.scenarios.settings.note.waf_check_response')" />
        </el-form-item>
        <el-form-item v-if="has('detection_only')" :label="t('app.security.scenarios.settings.label.detection_only')">
          <el-switch v-model="draft.detection_only" />
          <FormNote :text="t('app.security.scenarios.settings.note.detection_only')" />
        </el-form-item>
        <el-form-item v-if="has('protected_extensions')" :label="t('app.security.scenarios.settings.label.protected_extensions')">
          <el-select v-model="draft.protected_extensions" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.extensions')" style="width: var(--form-control-w-mid)" />
          <FormNote :text="t('app.security.scenarios.settings.note.protected_extensions')" />
        </el-form-item>
        <el-form-item v-if="has('allowed_origins')" :label="t('app.security.scenarios.settings.label.allowed_origins')">
          <el-select v-model="draft.allowed_origins" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.origins')" style="width: var(--form-control-w-mid)" />
          <FormNote :text="t(entry.key === 'csrf' ? 'app.security.scenarios.settings.note.csrf_allowed_origins' : 'app.security.scenarios.settings.note.allowed_origins')" />
        </el-form-item>
        <el-form-item v-if="has('methods')" :label="t('app.security.scenarios.settings.label.methods')">
          <el-select v-model="draft.methods" multiple :placeholder="t('app.security.scenarios.settings.ph.methods')" style="width: var(--form-control-w-mid)">
            <el-option v-for="method in SCENARIO_HTTP_METHODS" :key="method" :value="method" :label="method" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.methods')" />
          <FormNote v-if="entry.key === 'csrf' && !draft.methods.includes('POST')" tone="warning" scope="field" :text="t('app.security.scenarios.settings.note.csrfMethodsNoPost')" />
        </el-form-item>
        <el-form-item v-if="has('strictness')" :label="t('app.security.scenarios.settings.label.strictness')">
          <el-radio-group v-model="draft.strictness">
            <el-radio-button value="session_cookie">{{ t('app.security.scenarios.settings.strictnessOption.session_cookie') }}</el-radio-button>
            <el-radio-button value="all_requests">{{ t('app.security.scenarios.settings.strictnessOption.all_requests') }}</el-radio-button>
          </el-radio-group>
          <FormNote :text="t('app.security.scenarios.settings.note.strictness')" />
        </el-form-item>
        <el-form-item v-if="has('login_paths')" :label="t('app.security.scenarios.settings.label.login_paths')">
          <el-select v-model="draft.login_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.paths')" style="width: var(--form-control-w-mid)" />
          <FormNote :text="t('app.security.scenarios.settings.note.login_paths')" />
        </el-form-item>
        <el-form-item v-if="has('exempt_paths')" :label="t('app.security.scenarios.settings.label.exempt_paths')">
          <el-select v-model="draft.exempt_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.paths')" style="width: var(--form-control-w-mid)" />
          <FormNote :text="t(entry.key === 'csrf' ? 'app.security.scenarios.settings.note.csrf_exempt_paths' : 'app.security.scenarios.settings.note.exempt_paths')" />
        </el-form-item>

        <el-form-item v-if="has('fp_categories')" :label="t('app.security.scenarios.settings.label.fp_categories')">
          <div class="scenario-cat-grid">
            <template v-for="cat in fpCategories" :key="cat.key">
              <div class="scenario-cat-name-cell"><el-checkbox v-model="draft.fp_categories[cat.key]" :value="true">{{ t(`app.security.scenarios.fpCategory.${cat.key}.name`) }}</el-checkbox></div>
              <FormNote block scope="field" :text="t(`app.security.scenarios.fpCategory.${cat.key}.desc`)" />
            </template>
          </div>
          <FormNote block scope="field" :text="t('app.security.scenarios.settings.note.fpNote')" />
        </el-form-item>
        <el-form-item v-if="has('sf_categories')" :label="t('app.security.scenarios.settings.label.sf_categories')">
          <div class="scenario-cat-grid">
            <template v-for="cat in sfCategories" :key="cat.key">
              <div class="scenario-cat-name-cell"><el-checkbox v-model="draft.sf_categories[cat.key]" :value="true">{{ t(`app.security.scenarios.sfCategory.${cat.key}.name`) }}</el-checkbox></div>
              <FormNote block scope="field" :text="t(`app.security.scenarios.sfCategory.${cat.key}.desc`)" />
            </template>
          </div>
          <FormNote block scope="field" :text="t('app.security.scenarios.settings.note.sfNote')" />
        </el-form-item>

        <el-form-item v-if="has('regions')" :label="t('app.security.scenarios.settings.label.geo_mode')">
          <el-select v-model="draft.geo_mode" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.geo_mode')">
            <el-option value="deny" :label="t('app.security.policies.geo.modeDeny')" />
            <el-option value="allow" :label="t('app.security.policies.geo.modeAllow')" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.geo_mode')" />
        </el-form-item>
        <el-form-item v-if="has('regions')" :label="t('app.security.scenarios.settings.label.regions')">
          <el-tree-select
            v-model="draft.regions"
            :data="regionOptions"
            :props="{ label: 'label', children: 'children' }"
            node-key="value"
            multiple
            show-checkbox
            filterable
            clearable
            collapse-tags
            :max-collapse-tags="2"
            :placeholder="t('app.security.policies.geo.regionPlaceholder')"
            style="width: var(--form-control-w-mid)"
            @check="onGeoTreeCheck"
          />
          <FormNote :text="t('app.security.scenarios.settings.note.regions_cascader')" />
          <FormNote v-if="regionsLoadFailed" block scope="field" tone="error">
            <p>{{ t('app.security.policies.geo.loadFailed') }} <el-button size="small" link type="primary" @click="loadRegions">{{ t('app.security.scenarios.common.retry') }}</el-button></p>
          </FormNote>
        </el-form-item>
        <el-form-item v-if="has('crawler_exempt')" :label="t('app.security.scenarios.settings.label.crawler_exempt')">
          <el-switch v-model="draft.crawler_exempt" />
          <el-select
            v-if="draft.crawler_exempt"
            v-model="draft.crawler_engines"
            multiple
            class="scenario-crawler-engines"
            :placeholder="t('app.security.scenarios.settings.ph.crawler_engines')"
            :aria-label="t('app.security.scenarios.settings.label.crawler_engines')"
          >
            <el-option v-for="engine in SCENARIO_CRAWLER_ENGINE_OPTIONS" :key="engine.id" :value="engine.id" :label="crawlerEngineOptionLabel(engine)" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.crawler_exempt')" />
        </el-form-item>
        <el-form-item v-if="has('trust_detection')" :label="t('app.security.scenarios.settings.label.trust_detection')">
          <el-switch v-model="draft.trust_detection" />
          <FormNote :text="t('app.security.scenarios.settings.note.trust_detection')" />
        </el-form-item>

        <el-form-item v-if="has('allowed_addresses')" :label="t('app.security.scenarios.settings.label.allowed_addresses')">
          <el-select v-model="draft.allowed_addresses" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.addresses')" style="width: var(--form-control-w-mid)" />
          <FormNote :text="t('app.security.scenarios.settings.note.allowed_addresses')" />
        </el-form-item>
        <el-form-item v-if="has('mfa_write_guard')" class="scenario-mfa-item" :label="t('app.security.scenarios.settings.label.mfa_write_guard')">
          <el-switch v-model="draft.mfa_write_guard" :disabled="props.sceneEnabled === false" />
          <FormNote :text="props.sceneEnabled === false ? t('app.settings.basic.tls.sceneControlledOff') : t('app.security.scenarios.settings.note.mfa_write_guard')" />
          <el-button v-if="props.sceneEnabled !== false" size="small" link type="primary" class="scenario-inline-link" @click="mfaScopeVisible = true">{{ t('app.settings.basic.security.mfaScopeLink') }}</el-button>
        </el-form-item>
        <el-form-item v-if="has('mfa_lockout_enabled')" :label="t('app.security.scenarios.settings.label.mfa_lockout_enabled')">
          <el-switch v-model="draft.mfa_lockout_enabled" :disabled="props.sceneEnabled === false" />
          <FormNote :text="props.sceneEnabled === false ? t('app.settings.basic.tls.sceneControlledOff') : t('app.security.scenarios.settings.note.mfa_lockout_enabled')" />
        </el-form-item>

        <el-form-item v-if="has('tp_strict')" :label="t('app.security.scenarios.settings.label.tp_strict')">
          <el-switch v-model="draft.tp_strict" />
          <FormNote :text="t('app.security.scenarios.settings.note.tp_strict')" />
        </el-form-item>
        <el-form-item v-if="has('tp_headers')" :label="t('app.security.scenarios.settings.label.tp_preset')">
          <el-select v-model="proxyPresetLabel" clearable :placeholder="t('app.security.scenarios.settings.ph.tpPreset')" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.tp_preset')" @change="onProxyCdnPreset">
            <el-option v-for="preset in CDN_PRESETS" :key="preset.label" :value="preset.label" :label="preset.label" />
          </el-select>
          <FormNote :text="proxyPresetNoteText" />
        </el-form-item>
        <el-form-item v-if="has('tp_headers')" :label="t('app.security.scenarios.settings.label.tp_headers')">
          <el-select v-model="draft.tp_headers" multiple filterable allow-create default-first-option style="width: var(--form-control-w-mid)" placeholder="X-Forwarded-For">
            <el-option v-for="h in TP_HEADER_OPTIONS" :key="h" :value="h" :label="h" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.tp_headers')" />
        </el-form-item>
        <PanelTlsSettings v-if="entry.key === 'adminProtect'" ref="panelTlsRef" :scene-enabled="sceneEnabled" />
      </div>

      <!-- 分路径限流卡片式编辑（DS-SN-55）：每条一张紧凑卡片，不再在窄列表格里堆叠多选 tag。 -->
      <div v-if="has('entries')" class="scenario-form-section">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.label.entries')" />
        <FormNote block scope="section" :text="t('app.security.scenarios.settings.note.entries')" />
        <div class="scenario-rate-cards">
          <div v-for="(row, index) in draft.entries" :key="index" class="scenario-rate-card" data-test="rate-limit-card">
            <div class="scenario-rate-card-head">
              <span class="scenario-rate-card-title">{{ t('app.security.scenarios.settings.entry.ruleTitle', { n: index + 1 }) }}</span>
              <el-button size="small" link type="danger" @click="removeEntry(index)">{{ t('app.security.scenarios.settings.entry.remove') }}</el-button>
            </div>
            <div class="scenario-rate-card-body">
              <el-form-item :label="t('app.security.scenarios.settings.entry.prefix')">
                <el-select v-model="row.path_prefixes" multiple filterable allow-create default-first-option collapse-tags collapse-tags-tooltip :max-collapse-tags="3" :placeholder="t('app.security.scenarios.settings.ph.prefix')" style="width: var(--form-control-w-long)" />
              </el-form-item>
              <el-form-item :label="t('app.security.scenarios.settings.entry.methods')">
                <el-checkbox-group v-model="row.methods" class="scenario-rate-methods">
                  <el-checkbox-button v-for="method in SCENARIO_HTTP_METHODS" :key="method" :value="method" size="small">{{ method }}</el-checkbox-button>
                </el-checkbox-group>
              </el-form-item>
              <div class="scenario-rate-grid">
                <el-form-item :label="t('app.security.scenarios.settings.entry.window')">
                  <el-input-number v-model="row.window_sec" :min="1" :max="86400" :value-on-clear="1" controls-position="right" style="width: var(--form-control-w-short)" />
                </el-form-item>
                <el-form-item :label="t('app.security.scenarios.settings.entry.count')">
                  <el-input-number v-model="row.max_requests" :min="1" :max="100000" :value-on-clear="1" controls-position="right" style="width: var(--form-control-w-short)" />
                </el-form-item>
                <el-form-item :label="t('app.security.scenarios.settings.entry.codes')">
                  <el-select v-model="row.status_codes" multiple filterable allow-create collapse-tags collapse-tags-tooltip :max-collapse-tags="1" :placeholder="t('app.security.scenarios.settings.ph.codes')" style="width: var(--form-control-w-short)">
                    <el-option v-for="codeOption in SCENARIO_STATUS_CODE_OPTIONS" :key="codeOption" :value="codeOption" :label="String(codeOption)" />
                  </el-select>
                </el-form-item>
                <el-form-item :label="t('app.security.scenarios.settings.entry.action')">
                  <el-select v-model="row.action" style="width: var(--form-control-w-short)">
                    <el-option v-for="action in SCENARIO_ACTIONS" :key="action" :value="action" :label="actionLabel(action)" />
                  </el-select>
                </el-form-item>
              </div>
            </div>
          </div>
        </div>
        <div class="scenario-entry-toolbar">
          <el-button size="small" type="primary" plain :disabled="draft.entries.length >= SCENARIO_ENTRY_LIMIT" @click="addEntry">{{ t('app.security.scenarios.settings.entry.add') }}</el-button>
          <StatusTag tone="info" disable-transitions>{{ draft.entries.length }}/{{ SCENARIO_ENTRY_LIMIT }}</StatusTag>
        </div>
      </div>

      <!-- 威胁情报「引用名单」分区：6 张名单卡（2 列网格，固定两行结构防错位）。 -->
      <div v-if="has('list_refs')" class="scenario-form-section">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.label.list_refs')" />
        <el-checkbox-group v-model="draft.list_refs" class="scenario-ti-list-grid">
          <div v-for="card in threatListCards" :key="card.nameKey || card.listId" class="scenario-ti-item">
            <div class="scenario-ti-list-row">
              <el-checkbox :value="card.listId" :disabled="card.disabled || card.listId <= 0">{{ defaultPresetLabel(card.nameKey, 'name', t, card.nameKey) }}</el-checkbox>
              <StatusTag v-if="card.lazy" tone="info" class="scenario-ti-badge">{{ t('app.security.scenarios.settings.threatProTag') }}</StatusTag>
              <span v-else class="scenario-ti-list-count">{{ t('app.security.scenarios.settings.threatListCount', { count: card.count }) }}</span>
            </div>
            <div v-if="card.reasonKey && (card.disabled || card.listId <= 0)" class="scenario-ti-reason">{{ t(card.reasonKey) }}</div>
          </div>
        </el-checkbox-group>
        <FormNote :text="t('app.security.scenarios.settings.note.list_refs')" />
      </div>

      <!-- 固定名单分区：信任地址 / 受信代理网段（全宽，无额外标签缩进）。 -->
      <div v-if="has('trust_entries')" class="scenario-form-section">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.trust.sectionTitle')" />
        <ScenarioIpListEditor ref="trustEditorRef" :list-id="trustListId" :empty-text="t('app.security.scenarios.settings.trust.empty')" />
      </div>
      <div v-if="has('tp_ranges')" class="scenario-form-section">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.trustedProxy.sectionTitle')" />
        <ScenarioIpListEditor ref="trustEditorRef" :list-id="trustListId" :empty-text="t('app.security.scenarios.settings.trustedProxy.empty')" />
      </div>

      <!-- 威胁情报「黑名单」分区：与 IP 快捷处置加黑共用同一份固定名单。 -->
      <div v-if="has('list_refs')" class="scenario-form-section">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.section.blacklist')" />
        <ScenarioIpListEditor ref="blacklistEditorRef" :list-id="blacklistListId ?? 0" />
        <FormNote block scope="section" :text="t('app.security.scenarios.settings.note.blacklistShared')" />
      </div>

      <!-- 拦截响应与拦截页：非 stage2 拦截类统一三按钮 + 场景过滤后的拦截页下拉。 -->
      <div v-if="hasResponseSection" class="scenario-form-section">
        <DialogSectionHeader :title="responseSectionTitle" />
        <el-form-item v-if="showBlockResponseMode" :label="t('app.security.policies.bp.responseLabel')">
          <el-radio-group v-model="draft.block_response_mode">
            <el-radio-button value="auto">{{ t('app.security.policies.bp.responseAuto') }}</el-radio-button>
            <el-radio-button value="html">{{ t('app.security.policies.bp.responseHtml') }}</el-radio-button>
            <el-radio-button value="json">{{ t('app.security.policies.bp.responseJson') }}</el-radio-button>
          </el-radio-group>
          <FormNote :text="t('app.security.scenarios.settings.note.block_response_mode_short')" />
        </el-form-item>
        <el-form-item v-if="has('block_status_code')" :label="t('app.security.scenarios.settings.label.block_status_code')">
          <el-select v-model="draft.block_status_code" style="width: var(--form-control-w-short)">
            <el-option :value="0" label="403" />
            <el-option v-for="code in [400, 401, 404, 503]" :key="code" :value="code" :label="String(code)" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.block_status_code')" />
        </el-form-item>
        <el-form-item v-if="has('block_page')" :label="t('app.security.scenarios.settings.label.block_page')">
          <el-select v-model="draft.block_page" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.block_page')">
            <el-option :value="0" :label="t('app.security.scenarios.settings.inheritBlockPage')" />
            <el-option v-for="page in blockPageOptions" :key="page.id" :value="page.id" :label="blockPageLabelOf(page)" />
          </el-select>
          <div v-if="blockPagesLoadFailed" class="scenario-blockpage-fail">
            <el-button size="small" link type="danger" @click="loadBlockPages">{{ t('app.security.scenarios.page.loadFailed') }} · {{ t('app.security.scenarios.common.retry') }}</el-button>
          </div>
          <FormNote v-if="blockPageIncompatible" tone="warning" :text="t('app.security.scenarios.settings.note.block_page_incompatible')" />
          <FormNote v-else :text="blockPageShortNote" :title="t(`app.security.scenarios.settings.note.${blockPageNoteKey}`, { name: defaultBlockPageName })" />
        </el-form-item>
      </div>
    </el-form>
      <FormNote v-if="entry.key === 'autoban'" block :text="t('app.security.scenarios.settings.note.autobanScopeUsage')" />
    </div>

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
      <el-button size="default" type="primary" @click="confirmSettings">{{ t('app.security.scenarios.common.confirm') }}</el-button>
    </template>
  </el-dialog>
  <QueueLiveDialog v-if="entry.key === 'waitingRoom'" v-model="queueLiveDialogOpen" />

  <el-dialog v-model="mfaScopeVisible" append-to-body class="dlg-form" width="min(640px, 94vw)">
    <template #header>
      <DialogHeader :icon="Setting" :title="t('app.settings.basic.mfaScope.title')" :subtitle="t('app.settings.basic.mfaScope.subtitle')" tone="primary" />
    </template>
    <FormNote block><p>{{ t('app.settings.basic.mfaScope.note') }}</p></FormNote>
    <div class="mfa-scope-list">
      <div v-for="group in MFA_SCOPE_GROUPS" :key="group.title" class="dialog-panel mfa-scope-row">
        <DialogSectionHeader :title="group.title" />
        <div class="mfa-scope-items">{{ mfaScopeJoin(group.items) }}</div>
      </div>
    </div>
    <template #footer>
      <el-button size="default" @click="mfaScopeVisible = false">{{ t('app.settings.basic.actions.close') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 场景设置弹框（单页分区 2026-12-28）：本地草稿编辑，「确定」只写回 intent.params[key]
// 并提交档位与处置覆盖；固定名单条目编辑器走名单 API 立即生效，不进 params。
import { computed, nextTick, reactive, ref, watch } from 'vue'
import { ElMessageBox } from 'element-plus'
import { toast } from '@/utils/feedback'
import { useI18n } from 'vue-i18n'
import { hasOwn } from '@/utils/hasOwn'
import { defaultPresetLabel } from '@/utils/defaultPresets'
import { builtinBlockPageLabel } from '@/utils/builtinBlockPages'
import { Setting } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import { stateTone } from '@/utils/statusTone'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import PanelTlsSettings from '@/components/security/PanelTlsSettings.vue'
import ScenarioIpListEditor from './ScenarioIpListEditor.vue'
import { buildGeoRegionOptions, toGeoTreeModel, fromGeoTreeModel, collapseGeoTreeChecked } from '@/utils/geoRegions.ts'
import type { GeoRegionTree } from '@/utils/geoRegions.ts'
import { request } from '@/utils/api'
import { CDN_PRESETS } from '@/utils/caddyDefaults'
import type { APIResponse } from '@/types'
import { cidrContains, isValidCidr } from '@/utils/ipAddress'
import { MFA_SCOPE_GROUPS } from '@/utils/mfaScopeGroups'
import { previewScenarioScale } from '@/api/securityScenarios'
import type { SecurityScenarioCatalogEntry, ScenarioThreatListOption, SecurityScenarioSite } from '@/api/securityScenarios'
import {
  SCENARIO_ACTIONS,
  SCENARIO_CRAWLER_ENGINE_OPTIONS,
  SCENARIO_MODES,
  SCENARIO_STRENGTH_LEVELS,
  SCENARIO_OWNED_LIST_NAME_KEYS,
  scenarioThreatListCards,
  scenarioThreatDefaultRefs,
  scenarioThreatSelectionParam,
  SCENARIO_HTTP_METHODS,
  SCENARIO_STATUS_CODE_OPTIONS,
  crawlerEngineOptionLabel,
  scenarioModeLabel,
  scenarioScaleLabel,
  scenarioSiteTypeOptions,
  scenarioInitialLevelParams,
  scenarioCommitLevelParams,
  CC_ACCURATE_PARAM_KEYS,
  isCcAccurateParamKey,
  applyCCAccurateRowToDraft,
  hasCCAccurateCustom,
  ccAccurateCommitParams,
  scenarioNameLabel,
  scenarioWord,
  strengthLevelLabel,
} from './scenarioVocabulary.ts'
import type { ScenarioStrengthLevelItem, ScenarioScaleEffectiveItem, ScenarioScaleKeyItem, ScenarioHeadersEffectiveItem } from './scenarioVocabulary.ts'
import QueueLiveDialog from '@/components/security/QueueLiveDialog.vue'
import { applySplitCardOverrides, CC_CARD_OVERRIDE_KEYS, normalizeCC4xxCountInput, isCC4xxCountValid, ccDominantManualScale, ccDominantScaleKey } from './scenarioSplitCards.ts'
import type { ScenarioSettingsExtra } from './scenarioSplitCards.ts'
import { getTrafficAutotune, updateTrafficAutotuneMode } from '@/api/securityScenarios'
import type { TrafficAutotuneView } from '@/api/securityScenarios'

/** 拦截页目录条目（GET /security/block-pages；content 供组件占位符过滤）。 */
interface BlockPageOption { id: number; name: string; name_key?: string; is_default: boolean; content?: string }
/** 名单目录项（GET /security/ip-lists 用于解析场景拥有的固定名单 id）。 */
interface TrustListOption { id: number; name: string; system?: boolean; name_key?: string }

interface ScenarioEntryDraft {
  path_prefixes: string[]
  methods: string[]
  window_sec: number
  max_requests: number
  status_codes: number[]
  action: string
}

interface ScenarioSettingsDraft {
  protected_extensions: string[]
  allowed_origins: string[]
  methods: string[]
  strictness: string
  trigger_action: string
  human_verify_type: string
  entries: ScenarioEntryDraft[]
  login_paths: string[]
  cc_window_sec: number | null
  cc_4xx_ratio: number | null
  cc_ua_threshold: number | null
  cc_session_anomaly: boolean
  ttl_minutes: number
  regions: string[]
  geo_mode: 'deny' | 'allow'
  crawler_exempt: boolean
  crawler_engines: string[]
  exempt_paths: string[]
  block_page: number
  allowed_addresses: string[]
  site_type: string
  fp_categories: Record<string, boolean>
  sf_categories: Record<string, boolean>
  tp_strict: boolean
  tp_headers: string[]
  mfa_write_guard: boolean
  mfa_lockout_enabled: boolean
  list_refs: number[]
  block_response_mode: string
  block_status_code: number
  trust_detection: boolean
  waf_check_response: boolean
  detection_only: boolean
  cc_min_requests: number | null
  cc_4xx_count: number | null
  cc_queue_wait_sec: number | null
  status_rate_limit_enabled: boolean
}

/** 条目上限：路径规则 50 条、单条前缀 1–8 个。 */
const SCENARIO_ENTRY_LIMIT = 50
const SCENARIO_PREFIX_LIMIT = 8

/** 「拦截响应」三按钮显隐由后端目录 settings 的 block_response_mode 声明单源决定。 */

/** 补拦截页下拉的策略/规则类场景（含防盗链/CSRF/登录防爆破/4xx 限流；不依赖目录 Settings 时序，adminProtect 除外）。 */

/** 封禁时长合法纯分钟选项（与后端白名单 0/10/30/60/360/720/1440 一一对应，0 = 永久）。 */
const AUTOBAN_DURATION_MINUTE_OPTIONS: readonly number[] = [0, 10, 30, 60, 360, 720, 1440]

/** 异常评分阈值枚举（后端 1/3/5/10/15/20）。 */
const anomalyThresholdOptions = [1, 3, 5, 10, 15, 20]

/**
 * 拦截页候选过滤（纯函数）：
 * - 非挑战/排队场景（cc / pathRateLimit 之外）：不含组件占位符的页才可作为候选；
 * - cc：challenge 只列当前验证方式组件页与普通页（无组件占位符），queue 只列排队组件页，reject 只列无组件页；
 * - pathRateLimit：按条目动作并集过滤；
 * 已选中但不兼容的页由 blockPageOptions 保留显示，不静默清空 draft.block_page。
 */
function blockPageCandidates(
  pages: BlockPageOption[],
  scenarioKey: string,
  action: string,
  humanVerifyType: string,
  pathActions: string[] = [],
): BlockPageOption[] {
  const hasWidget = (content: string): boolean =>
    content.includes('{{queue_widget}}') || content.includes('{{human_verify_widget}}') || content.includes('{{human_js_widget}}')
  if (scenarioKey === 'cc') {
    if (action === 'queue') return pages.filter((p) => (p.content ?? '').includes('{{queue_widget}}'))
    if (action === 'reject') return pages.filter((p) => !hasWidget(p.content ?? ''))
    const widget = humanVerifyType === 'js' ? '{{human_js_widget}}' : '{{human_verify_widget}}'
    return pages.filter((p) => {
      const content = p.content ?? ''
      if (content.includes('{{queue_widget}}')) return false
      return content.includes(widget) || !hasWidget(content)
    })
  }
  if (scenarioKey === 'pathRateLimit') {
    // 拒绝（reject）条目使用所选普通拦截页；挑战/排队动作条目仍走各自组件页，不拿普通页当组件页。
    void pathActions
    return pages.filter((p) => !hasWidget(p.content ?? ''))
  }
  return pages.filter((p) => !hasWidget(p.content ?? ''))
}

const props = defineProps<{
  visible: boolean
  entry: SecurityScenarioCatalogEntry
  params: Record<string, unknown>
  level: string
  levels: ScenarioStrengthLevelItem[]
  scales: ScenarioScaleKeyItem[]
  scaleEffective: ScenarioScaleEffectiveItem[]
  mode: string
  headersEffective: ScenarioHeadersEffectiveItem
  threatLists: ScenarioThreatListOption[]
  /** 威胁情报共用的「手动黑名单」固定名单 id（视图 scenarios[].blacklist_list_id）。 */
  blacklistListId?: number
  levelDefaults?: Record<string, Record<string, unknown>>
  hstsOptions?: Array<{ days: number; seconds: number }>
  currentParams?: Record<string, unknown>
  sceneEnabled?: boolean
  sites?: SecurityScenarioSite[]
  autotuneAllowed?: boolean
  nodeCount?: number
  sharedCcParams?: Record<string, unknown>
  ccLevelDefaults?: Record<string, Record<string, unknown>>
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  save: [params: Record<string, unknown>, level: string, mode: string]
  'cc-extras': [extra?: ScenarioSettingsExtra]
  'autotune-changed': []
}>()

const { t, locale } = useI18n()
const mfaScopeVisible = ref(false)
const panelTlsRef = ref<InstanceType<typeof PanelTlsSettings> | null>(null)
const mfaScopeJoin = (arr: string[]): string => arr.join(locale.value === 'en' ? ', ' : '、')
const settingsScrollRef = ref<HTMLElement | null>(null)
const trustEditorRef = ref<InstanceType<typeof ScenarioIpListEditor> | null>(null)
const blacklistEditorRef = ref<InstanceType<typeof ScenarioIpListEditor> | null>(null)
const trustListId = ref(0)
const proxyPresetLabel = ref('')
const TP_HEADER_OPTIONS = ['X-Forwarded-For', 'X-Real-IP', 'CF-Connecting-IP', 'True-Client-IP', 'Ali-Real-Client-IP', 'EO-Connecting-IP', 'CloudFront-Viewer-Address']
const selectedCdnPreset = computed(() => CDN_PRESETS.find((p) => p.label === proxyPresetLabel.value) ?? null)
const proxyPresetNoteText = computed(() => {
  const base = t('app.security.scenarios.settings.note.tp_preset')
  const p = selectedCdnPreset.value
  if (!p) return base
  return `${base} ${p.note}${p.rangesDoc ? ` · ${p.rangesDoc}` : ''}`
})
const onProxyCdnPreset = (label: string): void => {
  const found = CDN_PRESETS.find((p) => p.label === label)
  if (!found) return
  draft.tp_headers = [...found.headers]
}

const name = computed(() => scenarioNameLabel(props.entry.key))
const has = (key: string): boolean => props.entry.settings.includes(key)
const hasLevel = computed(() => props.entry.has_strength)
const levelParamKeys = computed(() => props.entry.level_param_keys ?? [])
const hasBlockPage = computed(() => has('block_page'))
const showBlockResponseMode = computed(() => has('block_response_mode'))

// 条件显隐表单的标签列宽稳定：隐藏量宽器只渲染随场景/档位键变化的可能标签（不含运行草稿值），
// 一次测出最大标签宽度并经 CSS 变量固定 label 宽度，切换触发动作等条件项时整表不偏移。
const labelMeasureRef = ref<HTMLElement | null>(null)
const stableLabelWidthPx = ref(0)
const LEVEL_PARAM_LABEL_KEYS = new Set([
  'anomaly_threshold', 'cc_multiplier', 'login_failures', 'status_codes', 'window_sec', 'max_requests',
  'max_active', 'capacity', 'autoban_threshold', 'autoban_duration_minutes', 'autoban_window_minutes',
  'autoban_escalation', 'hsts_enabled', 'hsts_max_age', 'csp_mode', 'x_frame_options', 'x_content_type_options',
  'hsts_include_subdomains', 'referrer_policy', 'hide_server_tokens',
])
const MEASURABLE_OTHER_KEYS = [
  'trigger_action', 'human_verify_type', 'ttl_minutes', 'protected_extensions',
  'allowed_origins', 'methods', 'strictness', 'login_paths', 'exempt_paths', 'fp_categories', 'sf_categories',
  'regions', 'crawler_exempt', 'allowed_addresses', 'mfa_write_guard', 'mfa_lockout_enabled',
  'tp_strict', 'block_page', 'block_status_code', 'trust_detection', 'waf_check_response', 'detection_only',
]
const measurableLabels = computed(() => {
  const out: string[] = []
  if (hasLevel.value) out.push(t('app.security.scenarios.settings.label.level'))
  if (props.entry.has_mode) out.push(t('app.security.scenarios.settings.label.mode'))
  for (const k of LEVEL_PARAM_LABEL_KEYS) {
    if (!levelParamKeys.value.includes(k)) continue
    const txt = t(`app.security.scenarios.settings.label.${k}`)
    if (txt && !txt.startsWith('app.security')) out.push(txt)
  }
  for (const k of MEASURABLE_OTHER_KEYS) {
    if (!has(k)) continue
    const txt = t(`app.security.scenarios.settings.label.${k}`)
    if (txt && !txt.startsWith('app.security')) out.push(txt)
  }
  if (has('regions')) out.push(t('app.security.scenarios.settings.label.geo_mode'))
  if (has('entries')) {
    for (const k of ['prefix', 'methods', 'window', 'count', 'codes', 'action']) {
      out.push(t(`app.security.scenarios.settings.entry.${k}`))
    }
  }
  if (has('tp_headers')) out.push(t('app.security.scenarios.settings.label.tp_preset'))
  if (props.entry.key === 'cc') {
    for (const k of [...CC_CARD_OVERRIDE_KEYS, 'cc_rps_limit', 'cc_window_sec', 'cc_4xx_ratio', 'cc_4xx_count', 'cc_min_requests', 'cc_session_anomaly', 'cc_ua_threshold']) {
      out.push(t(`app.security.scenarios.settings.label.${k}`))
    }
    out.push(t('app.security.scenarios.settings.label.scaleMode'))
    out.push(t('app.security.scenarios.settings.label.manualScale'))
  }
  if (showBlockResponseMode.value) out.push(t('app.security.policies.bp.responseLabel'))
  return out
})
const stableLabelFormStyle = computed(() => (stableLabelWidthPx.value > 0 ? { '--scenario-stable-label-w': `${stableLabelWidthPx.value}px` } : {}))
const onGeoTreeCheck = (_node: unknown, info?: { checkedKeys?: string[] }): void => {
  const keys = info?.checkedKeys
  if (Array.isArray(keys)) draft.regions = collapseGeoTreeChecked(keys, regionTree.value)
}
const remeasureStableLabels = (): void => {
  void nextTick(() => {
    const box = labelMeasureRef.value
    if (!box) return
    let maxW = 0
    box.querySelectorAll('span').forEach((el) => {
      const w = (el as HTMLElement).getBoundingClientRect().width
      if (w > maxW) maxW = w
    })
    if (maxW > 0) stableLabelWidthPx.value = Math.ceil(maxW) + 16
  })
}
watch([measurableLabels, () => props.visible, locale], remeasureStableLabels, { immediate: true, flush: 'post' })

const hasLevelSection = computed(() => hasLevel.value || props.entry.has_mode || has('trigger_action') || levelParamKeys.value.length > 0 || has('site_type'))
const BIZ_SECTION_KEYS = [
  'hide_server_tokens', 'protected_extensions', 'allowed_origins', 'methods', 'strictness', 'login_paths', 'exempt_paths',
  'fp_categories', 'sf_categories', 'regions', 'crawler_exempt', 'allowed_addresses', 'mfa_write_guard',
  'mfa_lockout_enabled',   'tp_strict', 'tp_headers', 'waf_check_response', 'detection_only', 'trust_detection',
]
const hasBizSection = computed(() => BIZ_SECTION_KEYS.some((key) => has(key)) || props.entry.key === 'adminProtect')
const hasResponseSection = computed(() => showBlockResponseMode.value || hasBlockPage.value)
const responseSectionTitle = computed(() => {
  if (showBlockResponseMode.value && hasBlockPage.value) return t('app.security.scenarios.settings.section.blockResponsePage')
  return showBlockResponseMode.value ? t('app.security.policies.bp.responseLabel') : t('app.security.scenarios.settings.label.block_page')
})

const draft = reactive<ScenarioSettingsDraft>({
  protected_extensions: [],
  allowed_origins: [],
  methods: [],
  strictness: 'session_cookie',
  trigger_action: 'reject',
  human_verify_type: 'slider',
  entries: [],
  login_paths: [],
  cc_window_sec: null,
  cc_4xx_ratio: null,
  cc_ua_threshold: null,
  cc_session_anomaly: true,
  ttl_minutes: 0,
  regions: [],
  geo_mode: 'deny',
  crawler_exempt: false,
  crawler_engines: [],
  exempt_paths: [],
  block_page: 0,
  allowed_addresses: [],
  site_type: 'general',
  fp_categories: {},
  sf_categories: {},
  tp_strict: false,
  tp_headers: [],
  mfa_write_guard: false,
  mfa_lockout_enabled: false,
  list_refs: [],
  block_response_mode: 'auto',
  block_status_code: 0,
  trust_detection: false,
  waf_check_response: false,
  detection_only: false,
  cc_min_requests: null,
  cc_4xx_count: null,
  cc_queue_wait_sec: null,
  status_rate_limit_enabled: false,
})
const threatListCards = computed(() => scenarioThreatListCards(props.threatLists))

// 档位草稿：初值与切档重置只取后端 level_defaults_by_level。
const draftLevel = ref(props.level)
const draftMode = ref(props.mode)
interface LevelParamsDraft {
  anomaly_threshold?: number
  hide_server_tokens?: boolean
  cc_multiplier?: number
  login_failures?: number
  autoban_threshold?: number
  autoban_duration_minutes?: number
  autoban_window_minutes?: number
  autoban_escalation?: string
  max_active?: number
  capacity?: number
  hsts_enabled?: boolean
  hsts_max_age?: number
  csp_mode?: string
  x_frame_options?: string
  x_content_type_options?: string
  hsts_include_subdomains?: boolean
  referrer_policy?: string
  status_codes?: number[]
  window_sec?: number
  max_requests?: number
  cc_window_sec?: number
  cc_4xx_ratio?: number
  cc_4xx_count?: number
  cc_session_anomaly?: boolean
  cc_min_requests?: number
  cc_ua_threshold?: number
  cc_rps_limit?: number
  [key: string]: unknown
}
const levelDraft = reactive<LevelParamsDraft>({})
const ccDirty = reactive<Record<string, boolean>>({})
const ccCleanValues = reactive<Record<string, unknown>>({})
const currentLevelDefaults = computed(() => props.levelDefaults?.[draftLevel.value || props.level] ?? {})
/** 档位参数是否偏离当前基准档推荐值（只比 level_param_keys，业务项偏离不算自定义）。 */
const isCcFamily = computed(() => props.entry.key === 'cc')
const ccMultiplierDefault = computed(() => {
  const v = props.ccLevelDefaults?.[draftLevel.value]?.cc_multiplier ?? currentLevelDefaults.value.cc_multiplier
  return typeof v === 'number' && Number.isFinite(v) ? v : 1
})
const isLevelCustom = computed(() =>
  levelParamKeys.value.length > 0 &&
  (Object.keys(scenarioCommitLevelParams(levelParamKeys.value.filter((k) => !isCcAccurateParamKey(k)), levelDraft, currentLevelDefaults.value)).length > 0 ||
    hasCCAccurateCustom(ccDirty, levelDraft, ccCleanValues))
)
const onLevelChange = (value: string | number | boolean | undefined): void => {
  const next = String(value ?? '')
  // 点「自定义」按钮不重置参数（保持当前手调值）；点五档之一恢复该档推荐值并退出自定义。
  if (next === 'custom' || !SCENARIO_STRENGTH_LEVELS.includes(next)) return
  draftLevel.value = next
  const defs = (isCcFamily.value ? props.ccLevelDefaults?.[next] : undefined) ?? props.levelDefaults?.[next] ?? {}
  for (const k of levelParamKeys.value) {
    const v = defs[k]
    if (v === undefined) continue
    levelDraft[k] = Array.isArray(v) ? [...(v as unknown[])] : (v && typeof v === 'object' ? JSON.parse(JSON.stringify(v)) : v)
  }
  if (isCcFamily.value) {
    levelDraft.cc_multiplier = Number(props.ccLevelDefaults?.[next]?.cc_multiplier ?? props.levelDefaults?.[next]?.cc_multiplier ?? 1)
    resetCCDirtyAndRefresh()
  }
}

const scaleModeDraft = ref<'off' | 'manual' | 'smart'>('manual')
const manualScaleDraft = ref('business')
const initialScaleMode = ref<'off' | 'manual' | 'smart'>('manual')
const initialManualScale = ref('business')
const scaleOptionKeys = computed(() => {
  // DS-SN-34：api 属业务形态选择器，不在流量规模手动档中平铺。
  const keys = props.scales.map((s) => s.key).filter((k) => k !== 'api')
  return keys.length > 0 ? keys : ['personal', 'business', 'heavy']
})
const scaleModeNoteText = computed(() => {
  if (scaleModeDraft.value === 'off') return t('app.security.scenarios.settings.note.scaleModeOffNote')
  if (scaleModeDraft.value === 'smart') return t('app.security.scenarios.settings.note.scaleModeSmartNote')
  return t('app.security.scenarios.settings.note.manualScaleNodeNote', { n: props.nodeCount || 1 })
})

// ---- 智能流量预估面板状态与动作（CC 卡内嵌；独立接口读写并即时生效） ----
const autotuneData = ref<TrafficAutotuneView | null>(null)
const autotuneModeDraft = ref<string>('off')
const autotuneSelectedCaddy = ref('')
const autotuneBusy = ref(false)
const autotuneChartOpen = ref(false)

const lockedAutotuneSiteCount = computed(() => (autotuneData.value?.sites ?? []).filter((s) => s.locked).length)
const hasWarmingUpSite = computed(() => (autotuneData.value?.sites ?? []).some((s) => s.status === 'warming_up'))

const autotuneStatusLabel = computed(() => {
  if (autotuneData.value?.license_fallback) return t('app.security.scenarios.settings.note.autotuneModeOff')
  if (hasWarmingUpSite.value) return t('app.security.scenarios.settings.note.autotuneWarmingTag')
  return t('app.security.scenarios.settings.note.autotuneModeAuto')
})
const autotuneTagState = computed(() => {
  if (autotuneData.value?.license_fallback) return 'expired'
  if (hasWarmingUpSite.value) return 'pending'
  return 'active'
})

const toggleAutotuneChart = (): void => {
  autotuneChartOpen.value = !autotuneChartOpen.value
  if (autotuneChartOpen.value) void onAutotuneSiteChange()
}

const autotuneScaleMax = computed(() => {
  const pts = autotuneData.value?.timeline?.points ?? []
  const cur = autotuneData.value?.timeline?.current_rps_limit ?? 0
  const sug = autotuneData.value?.timeline?.suggested_rps_limit ?? 0
  let maxV = Math.max(cur, sug, 10)
  for (const p of pts) if (p.rps > maxV) maxV = p.rps
  return maxV * 1.1
})
const autotunePolylinePoints = computed(() => {
  const pts = autotuneData.value?.timeline?.points ?? []
  if (pts.length === 0) return ''
  const maxV = autotuneScaleMax.value
  const coords = pts.map((p, i) => {
    const x = 36 + (i * 568) / Math.max(1, pts.length - 1)
    const y = 144 - (p.rps / maxV) * 128
    return `${x.toFixed(1)},${y.toFixed(1)}`
  })
  return coords.join(' ')
})
const autotuneCurY = computed(() => {
  const cur = autotuneData.value?.timeline?.current_rps_limit ?? 0
  return (144 - (cur / autotuneScaleMax.value) * 128).toFixed(1)
})
const autotuneSugY = computed(() => {
  const sug = autotuneData.value?.timeline?.suggested_rps_limit ?? 0
  return (144 - (sug / autotuneScaleMax.value) * 128).toFixed(1)
})

const loadAutotuneData = async (): Promise<void> => {
  if (props.entry.key !== 'cc') return
  try {
    const first = await getTrafficAutotune()
    autotuneData.value = first
    autotuneModeDraft.value = first.mode
    if (!autotuneSelectedCaddy.value && (first.sites ?? []).length > 0) {
      autotuneSelectedCaddy.value = first.sites[0].caddy_id
    }
  } catch {
    // 读取失败保留空面板由全局错误提示告知，不阻塞弹框其它设置项使用。
  }
}

const onAutotuneSiteChange = async (): Promise<void> => {
  if (!autotuneSelectedCaddy.value) return
  try {
    autotuneData.value = await getTrafficAutotune(autotuneSelectedCaddy.value)
  } catch {
    // 保留上一次站点数据，不闪空曲线。
  }
}


const onAutotuneModeChange = async (val: string | number | boolean | undefined): Promise<void> => {
  const mode = String(val ?? '')
  if (autotuneBusy.value) return
  autotuneBusy.value = true
  try {
    autotuneData.value = await updateTrafficAutotuneMode(mode)
    autotuneModeDraft.value = autotuneData.value.mode
    emit('autotune-changed')
  } catch {
    autotuneModeDraft.value = autotuneData.value?.mode ?? 'off'
  } finally {
    autotuneBusy.value = false
  }
}

// 草稿阈值预览数值只取后端按当前草稿算回的结果，前端不重复实现阈值公式（直接填入窗口/排队/建议说明）。
const previewItems = ref<ScenarioScaleEffectiveItem[]>(props.scaleEffective)
const previewMultiplier = computed(() => Number(levelDraft.cc_multiplier ?? 1))
const queueLiveDialogOpen = ref(false)
let previewTimer: ReturnType<typeof setTimeout> | undefined
let previewSeq = 0

const previewScenarioKey = computed(() => 'cc')

const buildCCPreviewParams = (): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  for (const k of CC_CARD_OVERRIDE_KEYS) {
    const v = draft[k]
    if (v !== null && v !== undefined) out[k] = v
  }
  Object.assign(out, scenarioCommitLevelParams(levelParamKeys.value.filter((k) => !isCcAccurateParamKey(k)), levelDraft, currentLevelDefaults.value))
  if (isCcFamily.value) {
    out.cc_multiplier = Number(levelDraft.cc_multiplier ?? previewMultiplier.value)
    out.scale_mode = scaleModeDraft.value
    // 只传手改覆盖键：未手改的准确默认不进 params，避免切规模时被当成固定覆盖。
    for (const k of CC_ACCURATE_PARAM_KEYS) {
      if (ccDirty[k] !== true) continue
      if (k === 'cc_4xx_count') {
        const n = normalizeCC4xxCountInput(levelDraft.cc_4xx_count)
        if (n !== null) out[k] = n
      } else if (levelDraft[k] !== undefined && levelDraft[k] !== null) {
        out[k] = levelDraft[k]
      }
    }
  }
  return out
}

const previewScaleKey = computed(() => {
  if (scaleModeDraft.value === 'off') return 'business'
  if (scaleModeDraft.value === 'manual') return manualScaleDraft.value
  return ccDominantScaleKey(props.sites ?? [], manualScaleDraft.value, 'smart')
})
const suggestedRow = computed(() => {
  const order = ['personal', 'business', 'heavy', 'api']
  const idx = Math.max(0, order.indexOf(previewScaleKey.value))
  return (previewItems.value[idx] ?? previewItems.value[1] ?? null) as ScenarioScaleEffectiveItem | null
})
const ccQueueManual = ref(false)
const queueFieldNote = computed(() => t('app.security.scenarios.settings.note.cc_queue_wait_sec_unit'))
const onCcQueueManualChange = (): void => { ccQueueManual.value = true }
watch(suggestedRow, (row) => {
  if (!row) return
  if (!ccQueueManual.value) draft.cc_queue_wait_sec = (row.queue_wait_sec ?? 0) > 0 ? (row.queue_wait_sec as number) : (row.window ?? 10)
  applyCCAccurateRowToDraft(row as unknown as Record<string, unknown>, ccDirty, levelDraft, ccCleanValues)
}, { immediate: true })
watch([scaleModeDraft, manualScaleDraft, draftLevel], () => {
  ccQueueManual.value = false
})

function markCCThresholdDirty(key: string): void {
  if (isCcAccurateParamKey(key)) ccDirty[key] = true
}
const resetCCDirtyAndRefresh = (): void => {
  for (const k of Object.keys(ccDirty)) delete ccDirty[k]
  if (previewTimer) clearTimeout(previewTimer)
  const seq = ++previewSeq
  if (props.visible) void requestScalePreviewNow(seq)
}
function onCCScaleContextChange(): void {
  resetCCDirtyAndRefresh()
}

const onCC4xxCountChange = (): void => {
  markCCThresholdDirty('cc_4xx_count')
  if (levelDraft.cc_4xx_count === undefined || levelDraft.cc_4xx_count === null) return
  const n = normalizeCC4xxCountInput(levelDraft.cc_4xx_count)
  if (n !== null) levelDraft.cc_4xx_count = n
}
const scaleEffectiveSummaryText = computed(() => {
  const row = suggestedRow.value
  if (!row) return ''
  return t('app.security.scenarios.settings.note.scaleEffectiveSummary', {
    scale: scenarioScaleLabel(previewScaleKey.value),
    rps: row.rps_limit,
    win: row.window,
  })
})

const requestScalePreviewNow = async (seq: number): Promise<void> => {
  try {
    const items = await previewScenarioScale({
      key: previewScenarioKey.value,
      level: draftLevel.value || props.level,
      params: buildCCPreviewParams(),
    })
    if (seq === previewSeq && props.visible) {
      previewItems.value = items
      applyCCAccurateRowToDraft(suggestedRow.value as unknown as Record<string, unknown> | null, ccDirty, levelDraft, ccCleanValues)
    }
  } catch {
    // 输入过程中的临时越界值由后端校验拒绝（400），保留上一次合法生效值，不弹错误 toast。
  }
}

const scheduleScalePreview = (): void => {
  if (props.entry.key !== 'cc' || !props.visible) return
  if (previewTimer) clearTimeout(previewTimer)
  const seq = ++previewSeq
  previewTimer = setTimeout(() => { void requestScalePreviewNow(seq) }, 250)
}

watch(
  () => [draftLevel.value, scaleModeDraft.value, manualScaleDraft.value, levelDraft.cc_multiplier, levelDraft.cc_rps_limit, levelDraft.cc_window_sec, levelDraft.cc_4xx_ratio, levelDraft.cc_ua_threshold, levelDraft.cc_min_requests, levelDraft.cc_4xx_count, draft.cc_queue_wait_sec, levelDraft.cc_session_anomaly],
  scheduleScalePreview,
)
watch(() => props.visible, (open) => {
  if (!open && previewTimer) clearTimeout(previewTimer)
})
const cspTemplateNote = computed(() => {
  const base = t('app.security.scenarios.settings.note.cspTemplate', { mode: t('app.security.scenarios.siteTypeNote.' + (draft.site_type || 'general')) })
  return levelDraft.csp_mode === 'off' ? `${base} ${t('app.security.scenarios.settings.note.cspTemplateOffHint')}` : base
})
const anomalyLevelDefaultsNote = computed(() => props.levels.map((l) => `${strengthLevelLabel(l.level)} ${l.waf_anomaly_threshold}`).join(' · '))
const anomalyThresholdNote = computed(() => t('app.security.scenarios.settings.note.anomaly_threshold_brief'))
const levelNoteWithThresholdDefaults = computed(() => (props.entry.key === 'webAttack' || props.entry.key === 'dataLeak')
  ? `${t('app.security.scenarios.settings.note.level')} ${t('app.security.scenarios.settings.note.anomalyLevelDefaults', { values: anomalyLevelDefaultsNote.value })}`
  : t('app.security.scenarios.settings.note.level'))

// 地区级联数据（策略页同源接口 + buildGeoRegionOptions）。
const regionTree = ref<GeoRegionTree>({ provinces: [], cities: {}, countries: [], country_names_cn: {} })
const regionsLoadFailed = ref(false)
const regionOptions = computed(() => buildGeoRegionOptions(regionTree.value, { locale: locale.value, t }))
const loadRegions = async (): Promise<void> => {
  regionsLoadFailed.value = false
  try {
    const res = await request.get<APIResponse<GeoRegionTree>>('/security/ip2region/regions', { silent: true })
    regionTree.value = res.data ?? { provinces: [], cities: {} }
    draft.regions = toGeoTreeModel(draft.regions, regionTree.value)
  } catch {
    regionsLoadFailed.value = true
  }
}

const blockPages = ref<BlockPageOption[]>([])
const blockPagesLoadFailed = ref(false)
const blockPageLabelOf = (page: BlockPageOption): string => builtinBlockPageLabel(page, 'name', (key: string) => t(key))
const defaultBlockPageName = computed(() => {
  const def = blockPages.value.find((page) => page.is_default)
  return def ? blockPageLabelOf(def) : '—'
})
const filteredBlockPages = computed(() => blockPageCandidates(
  blockPages.value,
  props.entry.key,
  draft.trigger_action,
  draft.human_verify_type,
  draft.entries.map((entry) => entry.action),
))
/** 候选页列表；已选中但当前不兼容的页一并保留在下拉里（显示原名 + 警告说明），不静默重置为 0。 */
const blockPageOptions = computed(() => {
  const list = filteredBlockPages.value
  if (draft.block_page !== 0 && !list.some((p) => p.id === draft.block_page)) {
    const selected = blockPages.value.find((p) => p.id === draft.block_page)
    if (selected) return [selected, ...list]
  }
  return list
})
const blockPageIncompatible = computed(() => hasBlockPage.value && draft.block_page !== 0 && !filteredBlockPages.value.some((p) => p.id === draft.block_page))
const blockPageNoteKey = computed(() => (props.entry.key === 'cc' ? 'block_page_cc' : props.entry.key === 'pathRateLimit' ? 'block_page_path_rate_reject' : 'block_page'))
// 拦截页右侧短说明（≤14 字保证行内不折行），完整口径放悬停 title。
const blockPageShortNote = computed(() => {
  if (props.entry.key === 'pathRateLimit' || props.entry.key === 'loginProtect') {
    return t('app.security.scenarios.settings.note.blockPageRateShort')
  }
  if (props.entry.key === 'cc') {
    if (draft.block_page > 0) return t('app.security.scenarios.settings.note.blockPageCustomShort')
    if (draft.trigger_action === 'challenge') {
      return t(draft.human_verify_type === 'js' ? 'app.security.scenarios.settings.note.blockPageCcJsShort' : 'app.security.scenarios.settings.note.blockPageCcSliderShort')
    }
    if (draft.trigger_action === 'queue') return t('app.security.scenarios.settings.note.blockPageCcQueueShort')
  }
  return t('app.security.scenarios.settings.note.blockPageDefaultShort', { name: defaultBlockPageName.value })
})

const loadBlockPages = async (): Promise<void> => {
  blockPagesLoadFailed.value = false
  try {
    const res = await request.get<APIResponse<BlockPageOption[]>>('/security/block-pages', { silent: true })
    blockPages.value = res.data ?? []
  } catch {
    blockPages.value = []
    blockPagesLoadFailed.value = true
  }
}

const loadTrustLists = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<TrustListOption[]>>('/security/ip-lists', { silent: true })
    const nameKey = hasOwn(SCENARIO_OWNED_LIST_NAME_KEYS, props.entry.key) ? SCENARIO_OWNED_LIST_NAME_KEYS[props.entry.key] : ''
    const owned = nameKey === '' ? undefined : (res.data ?? []).find((list) => list.name_key === nameKey)
    trustListId.value = owned?.id ?? 0
  } catch {
    trustListId.value = 0
  }
}

const actionLabel = (action: string): string => scenarioWord(`app.security.scenarios.settings.action.${action}`, action)

const asStringList = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string' && item.trim() !== '').map((item) => item.trim()) : []

const asNumberList = (value: unknown): number[] =>
  Array.isArray(value)
    ? value.map((item) => (typeof item === 'number' ? item : Number(item))).filter((item) => Number.isInteger(item) && item >= 400 && item <= 499)
    : []

const fpCategories = computed(() => props.entry.false_positive_categories ?? [])
const sfCategories = computed(() => props.entry.sensitive_file_categories ?? [])
const defaultValue = (key: string): number => {
  const v = props.entry.default_params?.[key]
  return typeof v === 'number' && Number.isFinite(v) ? v : 0
}
const asNumber = (value: unknown, fallback: number): number => (typeof value === 'number' && Number.isFinite(value) ? value : fallback)

const asEntries = (value: unknown): ScenarioEntryDraft[] => {
  if (!Array.isArray(value)) return []
  return value.slice(0, SCENARIO_ENTRY_LIMIT).map((raw) => {
    const item = (raw ?? {}) as Record<string, unknown>
    return {
      path_prefixes: asStringList(item.path_prefixes),
      methods: asStringList(item.methods),
      window_sec: asNumber(item.window_sec, 600),
      max_requests: asNumber(item.max_requests, 60),
      status_codes: asNumberList(item.status_codes),
      action: typeof item.action === 'string' && item.action !== '' ? item.action : 'reject',
    }
  })
}

watch(
  () => props.visible,
  (open) => {
    if (!open) return
    const params = props.params ?? {}
    const cur = props.currentParams ?? {}
    draft.protected_extensions = asStringList(params.protected_extensions)
    draft.allowed_origins = asStringList(params.allowed_origins)
    draft.methods = asStringList(params.methods)
    draft.strictness = (params.strictness ?? props.entry.default_params?.strictness) === 'all_requests' ? 'all_requests' : 'session_cookie'
    draft.trigger_action = typeof params.trigger_action === 'string' && params.trigger_action !== '' ? params.trigger_action : (props.entry.key === 'cc' ? 'challenge' : 'reject')
    draft.human_verify_type = params.human_verify_type === 'js' ? 'js' : 'slider'
    draftLevel.value = props.level
    draftMode.value = props.mode
    draft.entries = asEntries(params.entries)
    draft.login_paths = asStringList(params.login_paths)
    draft.cc_window_sec = typeof params.cc_window_sec === 'number' ? params.cc_window_sec : null
    draft.cc_4xx_ratio = typeof params.cc_4xx_ratio === 'number' ? params.cc_4xx_ratio : null
    draft.cc_ua_threshold = typeof params.cc_ua_threshold === 'number' ? params.cc_ua_threshold : null
    draft.cc_session_anomaly = typeof params.cc_session_anomaly === 'boolean' ? params.cc_session_anomaly : true
    draft.ttl_minutes = asNumber(params.ttl_minutes, defaultValue('ttl_minutes'))
    const rawRegions = Array.isArray(params.regions) ? asStringList(params.regions) : asStringList(cur.regions ?? props.entry.default_params?.regions)
    draft.regions = toGeoTreeModel(rawRegions, regionTree.value)
    draft.block_status_code = asNumber(params.block_status_code, 0)
    draft.trust_detection = params.trust_detection === true
    draft.waf_check_response = params.waf_check_response === true
    draft.detection_only = params.detection_only === true
    draft.cc_min_requests = typeof params.cc_min_requests === 'number' ? params.cc_min_requests : null
    draft.cc_4xx_count = typeof params.cc_4xx_count === 'number' ? params.cc_4xx_count : null
    draft.cc_queue_wait_sec = typeof params.cc_queue_wait_sec === 'number' ? params.cc_queue_wait_sec : null
    draft.status_rate_limit_enabled = typeof params.status_rate_limit_enabled === 'boolean' ? params.status_rate_limit_enabled : false
    previewItems.value = props.scaleEffective
    ccQueueManual.value = false
    previewSeq += 1
    const gm = typeof params.mode === 'string' ? params.mode : (typeof params.geo_mode === 'string' ? params.geo_mode : 'deny')
    draft.geo_mode = gm === 'allow' ? 'allow' : 'deny'
    draft.crawler_exempt = params.crawler_exempt === true
    draft.crawler_engines = asStringList(params.crawler_engines)
    draft.exempt_paths = asStringList(params.exempt_paths)
    draft.block_page = typeof params.block_page === 'number' && Number.isInteger(params.block_page) && params.block_page >= 0 ? params.block_page : 0
    draft.allowed_addresses = asStringList(params.allowed_addresses)
    draft.site_type = typeof params.site_type === 'string' && params.site_type !== '' ? params.site_type : 'general'
    draft.tp_strict = typeof params.strict === 'boolean' ? params.strict : cur.strict !== false
    draft.tp_headers = Array.isArray(params.tp_headers) ? asStringList(params.tp_headers) : asStringList(cur.tp_headers)
    draft.mfa_write_guard = typeof params.mfa_write_guard === 'boolean' ? params.mfa_write_guard : cur.mfa_write_guard === true
    draft.mfa_lockout_enabled = typeof params.mfa_lockout_enabled === 'boolean' ? params.mfa_lockout_enabled : cur.mfa_lockout_enabled === true
    draft.fp_categories = {}
    const chosen = Array.isArray(params.categories) ? (params.categories as string[]) : null
    for (const cat of fpCategories.value) {
      draft.fp_categories[cat.key] = chosen ? chosen.includes(cat.key) : cat.default
    }
    draft.sf_categories = {}
    const sfChosen = Array.isArray(params.categories) ? (params.categories as string[]) : null
    for (const cat of sfCategories.value) {
      draft.sf_categories[cat.key] = sfChosen ? sfChosen.includes(cat.key) : true
    }
    draft.list_refs = scenarioThreatDefaultRefs(props.threatLists, params.list_refs)
    draft.block_response_mode = params.block_response_mode === 'html' || params.block_response_mode === 'json' ? params.block_response_mode : 'auto'
    for (const k of Object.keys(levelDraft)) delete levelDraft[k]
    Object.assign(levelDraft, scenarioInitialLevelParams(levelParamKeys.value, params, currentLevelDefaults.value))
    if (isCcFamily.value) {
      const curMult = typeof params.cc_multiplier === 'number'
        ? params.cc_multiplier
        : (typeof props.sharedCcParams?.cc_multiplier === 'number' ? props.sharedCcParams.cc_multiplier : ccMultiplierDefault.value)
      levelDraft.cc_multiplier = curMult
    }
    const sitesList = props.sites ?? []
    const autoCount = sitesList.filter((s) => (s as unknown as Record<string, unknown>).scale_source === 'auto').length
    const rawScaleMode = props.entry.key === 'cc' ? params.scale_mode : props.sharedCcParams?.scale_mode
    const initMode: 'off' | 'manual' | 'smart' = rawScaleMode === 'off' ? 'off' : rawScaleMode === 'smart' && props.autotuneAllowed === true ? 'smart' : rawScaleMode === 'manual' ? 'manual' : (autoCount > 0 && props.autotuneAllowed === true ? 'smart' : 'manual')
    scaleModeDraft.value = initMode
    initialScaleMode.value = initMode
    const initManual = ccDominantManualScale(sitesList)
    manualScaleDraft.value = initManual
    initialManualScale.value = initManual
    for (const k of Object.keys(ccDirty)) delete ccDirty[k]
    for (const k of Object.keys(ccCleanValues)) delete ccCleanValues[k]
    if (isCcFamily.value) {
      for (const k of CC_ACCURATE_PARAM_KEYS) {
        if (hasOwn(params, k) && params[k] !== null && params[k] !== undefined) {
          ccDirty[k] = true
          ;(levelDraft as Record<string, unknown>)[k] = k === 'cc_session_anomaly' ? params[k] === true : Number(params[k])
        }
      }
      applyCCAccurateRowToDraft(suggestedRow.value as unknown as Record<string, unknown> | null, ccDirty, levelDraft, ccCleanValues)
      scheduleScalePreview()
    }
    proxyPresetLabel.value = ''
    if (hasBlockPage.value) void loadBlockPages()
    if (has('regions')) void loadRegions()
    if (props.entry.key === 'cc' && props.autotuneAllowed === true) void loadAutotuneData()
    if (has('trust_entries') || has('tp_ranges')) {
      void loadTrustLists().then(() => nextTick(() => trustEditorRef.value?.reload()))
    }
    if (has('list_refs')) void nextTick(() => blacklistEditorRef.value?.reload())
  },
  { immediate: true },
)

const addEntry = (): void => {
  draft.entries.push({ path_prefixes: [], methods: [], window_sec: 600, max_requests: 60, status_codes: [], action: 'reject' })
  void nextTick(() => {
    const rows = settingsScrollRef.value?.querySelectorAll('.scenario-rate-card')
    const last = rows && rows.length > 0 ? (rows[rows.length - 1] as HTMLElement) : null
    last?.scrollIntoView({ block: 'nearest' })
    ;(last?.querySelector('input') as HTMLInputElement | null)?.focus()
  })
}
const removeEntry = (index: number): void => {
  draft.entries.splice(index, 1)
}

const sameValue = (a: unknown, b: unknown): boolean => {
  const canon = (v: unknown): string => {
    if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`
    if (v && typeof v === 'object') return `{${Object.keys(v as Record<string, unknown>).sort().map((k) => `${JSON.stringify(k)}:${canon((v as Record<string, unknown>)[k])}`).join(',')}}`
    return JSON.stringify(v)
  }
  return canon(a) === canon(b)
}
const writeIfChanged = (params: Record<string, unknown>, key: string, value: unknown, initial: unknown): void => {
  if (!sameValue(value, initial)) params[key] = value
  else delete params[key]
}

const confirmSettings = async (): Promise<void> => {
  if (props.entry.key === 'adminProtect' && props.sceneEnabled !== false && draft.allowed_addresses.some((item) => item.trim() !== '')) {
    // 保存前现取当前会话来源 IP（与面板守卫同源 c.ClientIP()）：回环恒放行或已在名单内不打扰；
    // 不在名单内才弹含当前 IP 的确认；获取失败时保守沿用通用确认兜底。
    let currentIp = ''
    try {
      const res = await request.get<APIResponse<{ client_ip?: string }>>('/users/me', { silent: true })
      currentIp = (res.data?.client_ip ?? '').trim()
    } catch {
      currentIp = ''
    }
    const addrs = draft.allowed_addresses.map((item) => item.trim()).filter((item) => item !== '')
    const isLoopback = currentIp === '::1' || currentIp.startsWith('127.')
    const inAllowed = currentIp !== '' && addrs.some((item) => item === currentIp || (isValidCidr(item) && cidrContains(item, currentIp)))
    if (!isLoopback && !inAllowed) {
      try {
        await ElMessageBox.confirm(
          currentIp !== ''
            ? t('app.security.scenarios.settings.note.adminProtectLockoutIpWarning', { ip: currentIp })
            : t('app.security.scenarios.settings.note.adminProtectLockoutWarning'),
          t('app.security.scenarios.settings.note.adminProtectLockoutTitle'),
          { type: 'warning', confirmButtonText: t('app.security.scenarios.bar.preview') },
        )
      } catch {
        return
      }
    }
  }
  let ccSaveCount4xx = 0
  if (props.entry.key === 'cc') {
    const n = normalizeCC4xxCountInput(levelDraft.cc_4xx_count)
    if (!isCC4xxCountValid(n)) {
      toast.warning(t('app.security.scenarios.settings.note.cc4xxCountInvalid'))
      return
    }
    ccSaveCount4xx = n
    levelDraft.cc_4xx_count = n
  }
  if (has('sf_categories') && sfCategories.value.filter((cat) => draft.sf_categories[cat.key]).length === 0) {
    toast.warning(t('app.security.scenarios.settings.note.sfAtLeastOne'))
    return
  }
  if (levelParamKeys.value.includes('status_codes') && !(props.entry.key === 'cc' && !draft.status_rate_limit_enabled) && (!Array.isArray(levelDraft.status_codes) || levelDraft.status_codes.length === 0)) {
    toast.warning(t('app.security.scenarios.settings.note.statusCodesRequired'))
    return
  }
  if (has('regions') && draft.geo_mode === 'allow' && draft.regions.length === 0) {
    toast.warning(t('app.security.scenarios.settings.note.geoAllowEmptyRegions'))
    return
  }
  if (has('entries')) {
    const badPrefix = draft.entries.some((row) => {
      const list = row.path_prefixes.map((item) => item.trim()).filter((item) => item !== '')
      return list.length < 1 || list.length > 8 || list.some((item) => !item.startsWith('/'))
    })
    if (badPrefix) {
      toast.warning(t('app.security.scenarios.settings.note.entriesPrefixInvalid'))
      return
    }
    const badCodes = draft.entries.some((row) => row.status_codes.some((code) => !(Number.isInteger(Number(code)) && Number(code) >= 400 && Number(code) <= 499)))
    if (badCodes) {
      toast.warning(t('app.security.scenarios.settings.note.entriesCodesInvalid'))
      return
    }
  }
  if (has('exempt_paths')) {
    const cleaned = draft.exempt_paths.map((item) => item.trim()).filter((item) => item !== '')
    if (cleaned.length > 8) {
      toast.warning(t('app.security.scenarios.settings.note.exemptPathsTooMany'))
      return
    }
    if (cleaned.some((item) => !item.startsWith('/'))) {
      toast.warning(t('app.security.scenarios.settings.note.exemptPathsInvalid'))
      return
    }
  }
  const params: Record<string, unknown> = { ...(props.params ?? {}) }
  const cur = props.currentParams ?? {}
  const levelKeys = levelParamKeys.value
  for (const k of levelKeys) delete params[k]
  if (props.entry.key === 'responseHeaders') { delete params.csp; delete params.hsts }
  // 旧字符串时长键由整数分钟键取代，避免残留旧覆盖干扰后端优先级。
  if (levelKeys.includes('autoban_duration_minutes')) delete params.autoban_duration

  for (const key of props.entry.settings) {
    if (levelKeys.includes(key)) continue
    if (key === 'protected_extensions') params.protected_extensions = draft.protected_extensions.map((item) => item.trim()).filter((item) => item !== '')
    else if (key === 'allowed_origins') params.allowed_origins = draft.allowed_origins.map((item) => item.trim()).filter((item) => item !== '')
    else if (key === 'methods') params.methods = [...draft.methods]
    else if (key === 'strictness') params.strictness = draft.strictness
    else if (key === 'trigger_action') params.trigger_action = draft.trigger_action
    else if (key === 'human_verify_type') params.human_verify_type = draft.human_verify_type
    else if (key === 'entries') {
      params.entries = draft.entries.map((row) => ({
        path_prefixes: row.path_prefixes.map((item) => item.trim()).filter((item) => item !== '').slice(0, SCENARIO_PREFIX_LIMIT),
        methods: [...row.methods],
        window_sec: row.window_sec,
        max_requests: row.max_requests,
        status_codes: row.status_codes.map((code) => Number(code)),
        action: row.action,
      }))
    } else if (key === 'login_paths') params.login_paths = draft.login_paths.map((item) => item.trim()).filter((item) => item.startsWith('/'))
    else if (key === 'exempt_paths') {
      params.exempt_paths = draft.exempt_paths.map((item) => item.trim()).filter((item) => item !== '')
    }
    else if (key === 'regions') {
      params.regions = fromGeoTreeModel(draft.regions, regionTree.value)
      params.mode = draft.geo_mode
      delete params.geo_mode
    }
    else if (key === 'ttl_minutes') {
      if (draft.ttl_minutes > 0) params.ttl_minutes = draft.ttl_minutes
      else delete params.ttl_minutes
    }
    else if (key === 'block_page') {
      if (draft.block_page > 0) params.block_page = draft.block_page
      else delete params.block_page
    }
    else if (key === 'list_refs') {
      const next = scenarioThreatSelectionParam(draft.list_refs, props.threatLists)
      if (next === null) delete params.list_refs
      else params.list_refs = next
    }
    else if (key === 'crawler_exempt') params.crawler_exempt = draft.crawler_exempt
    else if (key === 'crawler_engines') params.crawler_engines = [...draft.crawler_engines]
    else if (key === 'allowed_addresses') params.allowed_addresses = draft.allowed_addresses.map((item) => item.trim()).filter((item) => item !== '')
    else if (key === 'fp_categories') {
      const selected = fpCategories.value.filter((cat) => draft.fp_categories[cat.key]).map((cat) => cat.key)
      const isDefault = fpCategories.value.every((cat) => (draft.fp_categories[cat.key] ?? false) === cat.default)
      if (isDefault) delete params.categories
      else params.categories = selected
    }
    else if (key === 'sf_categories') {
      const selected = sfCategories.value.filter((cat) => draft.sf_categories[cat.key]).map((cat) => cat.key)
      if (selected.length === sfCategories.value.length) delete params.categories
      else params.categories = selected
    }
    else if (key === 'block_status_code') writeIfChanged(params, 'block_status_code', draft.block_status_code, 0)
    else if (key === 'trust_detection') writeIfChanged(params, 'trust_detection', draft.trust_detection, false)
    else if (key === 'waf_check_response') writeIfChanged(params, 'waf_check_response', draft.waf_check_response, false)
    else if (key === 'detection_only') writeIfChanged(params, 'detection_only', draft.detection_only, false)
    else if (key === 'tp_strict') {
      const init = typeof cur.strict === 'boolean' ? cur.strict : true
      writeIfChanged(params, 'strict', draft.tp_strict, init)
    }
    else if (key === 'tp_headers') {
      const init = Array.isArray(cur.tp_headers) ? cur.tp_headers : []
      writeIfChanged(params, 'tp_headers', draft.tp_headers.map((h) => h.trim()).filter(Boolean), init)
    }
    else if (key === 'mfa_write_guard') {
      writeIfChanged(params, 'mfa_write_guard', draft.mfa_write_guard, cur.mfa_write_guard === true)
    }
    else if (key === 'mfa_lockout_enabled') {
      writeIfChanged(params, 'mfa_lockout_enabled', draft.mfa_lockout_enabled, cur.mfa_lockout_enabled === true)
    }
    else if (key === 'site_type') {
      if (draft.site_type !== 'general') params.site_type = draft.site_type
      else delete params.site_type
    }
  }
  if (showBlockResponseMode.value) {
    if (draft.block_response_mode !== 'auto') params.block_response_mode = draft.block_response_mode
    else delete params.block_response_mode
  }
  if (props.entry.key === 'cc') {
    const nextParams = applySplitCardOverrides(params, props.entry.key, draft)
    for (const key of Object.keys(params)) delete params[key]
    Object.assign(params, nextParams)
  }
  if (hasBlockPage.value) {
    if (draft.block_page > 0) params.block_page = draft.block_page
    else delete params.block_page
  }
  Object.assign(params, scenarioCommitLevelParams(levelKeys, levelDraft, currentLevelDefaults.value))
  if (props.entry.key === 'cc') Object.assign(params, ccAccurateCommitParams(levelDraft, ccSaveCount4xx))
  if (props.entry.key === 'adminProtect' && panelTlsRef.value) {
    params.panel_tls_enabled = panelTlsRef.value.currentDesiredEnabled()
    if (props.sceneEnabled !== false) {
      const tlsOk = await panelTlsRef.value.saveIfDirty()
      if (!tlsOk) return
    }
  }
  const extra: ScenarioSettingsExtra = {}
  if (isCcFamily.value) {
    extra.ccMultiplier = Number(levelDraft.cc_multiplier ?? ccMultiplierDefault.value)
    extra.scaleMode = scaleModeDraft.value
    if (scaleModeDraft.value !== initialScaleMode.value || (scaleModeDraft.value === 'manual' && manualScaleDraft.value !== initialManualScale.value)) {
      extra.siteScale = { mode: scaleModeDraft.value, manualScale: manualScaleDraft.value }
    }
    const wantAuto = scaleModeDraft.value === 'smart'
    const curAuto = (autotuneData.value?.mode ?? 'off') === 'auto'
    if (props.autotuneAllowed === true && wantAuto !== curAuto) {
      await onAutotuneModeChange(wantAuto ? 'auto' : 'off')
    }
  }
  emit('save', params, draftLevel.value || props.level, draftMode.value)
  emit('cc-extras', Object.keys(extra).length > 0 ? extra : undefined)
  emit('update:visible', false)
}
</script>

<style scoped>
.scenario-settings-dialog { max-width: min(880px, 94vw); }
.scenario-settings-dialog.scenario-dialog-region { max-width: min(640px, 94vw); }
.scenario-settings-scroll { max-height: 72vh; overflow-y: auto; overflow-x: hidden; padding-right: 16px; box-sizing: border-box; width: min(780px, 82vw); }
.scenario-dialog-region .scenario-settings-scroll { width: min(540px, 80vw); }
.traffic-autotune-panel { margin: var(--sp-4) 0 var(--sp-6); padding: var(--sp-8) var(--sp-12); border: 1px solid var(--border-subtle); background: var(--el-bg-color); }
.autotune-head { display: flex; align-items: center; gap: var(--sp-8); flex-wrap: wrap; }
.autotune-title { font-size: var(--fs-body); color: var(--text-primary); }
.autotune-mode-group { margin-left: auto; }
.autotune-site-row { display: flex; align-items: center; gap: var(--sp-8); margin-top: var(--sp-6); flex-wrap: wrap; }
.autotune-inline-label { font-size: var(--fs-body); color: var(--text-primary); }
.autotune-chart-toggle { margin-left: auto; }
.autotune-chart-box { padding: var(--sp-4); border: 1px dashed var(--border-subtle); }
.autotune-svg { width: 100%; height: auto; display: block; }
.autotune-polyline { stroke: var(--el-color-primary); stroke-width: 2; }
.autotune-line-current { stroke: var(--text-secondary); stroke-width: 1; opacity: 0.7; }
.autotune-line-suggest { stroke: var(--el-color-warning); stroke-width: 1.6; }
.cc-preview-stale { margin-top: var(--sp-6); font-size: var(--fs-caption); color: var(--el-color-warning); }
.cc-overrides-box { margin: var(--sp-4) 0 var(--sp-8); border: 1px dashed var(--border-subtle); padding: var(--sp-4) var(--sp-12); }
.cc-overrides-bar { display: flex; align-items: center; gap: var(--sp-12); }
.cc-overrides-state { font-size: var(--fs-caption); color: var(--text-secondary); }
.cc-reset-overrides { margin-left: auto; }
.scenario-form-section { min-width: 0; }
.scenario-form-section + .scenario-form-section { margin-top: var(--sp-16); }
.scenario-inline-link { margin-left: var(--sp-8); }
.scenario-mfa-item :deep(.form-hint-inline) { flex: 0 1 auto; white-space: nowrap; }
.scenario-blockpage-fail { width: 100%; }
.mfa-scope-list { display: flex; flex-direction: column; gap: var(--sp-8); margin-top: var(--sp-8); }
.scenario-ti-list-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--sp-8); width: 100%; font-size: var(--fs-body); margin-bottom: var(--sp-8); }
.scenario-ti-item { border: 1px solid var(--el-border-color-lighter); padding: var(--sp-6) var(--sp-12); }
.scenario-ti-list-row { display: flex; align-items: center; justify-content: space-between; gap: var(--sp-8); min-height: var(--control-h); }
.scenario-ti-list-row :deep(.el-checkbox) { flex: 1 1 auto; min-width: 0; margin-right: 0; height: auto; align-items: center; }
.scenario-ti-list-row :deep(.el-checkbox__label) { white-space: normal; overflow-wrap: anywhere; line-height: 1.4; min-width: 0; }
.scenario-ti-badge { flex-shrink: 0; white-space: nowrap; }
.scenario-ti-list-count { flex-shrink: 0; white-space: nowrap; font-size: var(--fs-note); color: var(--text-secondary); font-variant-numeric: tabular-nums; }
.scenario-ti-reason { font-size: var(--fs-caption); color: var(--text-secondary); margin-left: var(--sp-24); line-height: 1.4; }
.scenario-crawler-engines { width: var(--form-control-w-mid); margin-left: var(--sp-12); }
.scenario-cat-grid {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  column-gap: var(--sp-8);
  row-gap: var(--sp-8);
  align-items: center;
  width: 100%;
}
.scenario-cat-name-cell { min-width: 0; white-space: nowrap; }
.scenario-cat-name-cell :deep(.el-checkbox) { margin-right: 0; }
.scenario-cat-grid :deep(.form-note-block) { margin: 0; }
.scenario-scale-preview { display: flex; flex-direction: column; gap: var(--sp-4); width: 100%; }
.scenario-scale-preview-row { font-size: var(--fs-note); color: var(--text-secondary); font-variant-numeric: tabular-nums; }
.scenario-rate-cards { display: flex; flex-direction: column; gap: var(--sp-12); }
.scenario-rate-card { border: 1px solid var(--el-border-color-lighter); background: var(--el-bg-color); }
.scenario-rate-card-head { display: flex; align-items: center; justify-content: space-between; padding: var(--sp-8) var(--sp-12); border-bottom: 1px solid var(--el-border-color-lighter); background: var(--el-fill-color-lighter); }
.scenario-rate-card-title { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); }
.scenario-rate-card-body { padding: var(--sp-12) var(--sp-12) 0; }
.scenario-rate-methods { display: flex; flex-wrap: wrap; gap: var(--sp-4); }
.scenario-rate-methods :deep(.el-checkbox-button) { margin: 0; }
.scenario-rate-methods :deep(.el-checkbox-button__inner) { border-radius: 0 !important; border: 1px solid var(--el-border-color) !important; box-shadow: none !important; }
.scenario-rate-methods :deep(.el-checkbox-button.is-checked .el-checkbox-button__inner) { border-color: var(--el-color-primary) !important; background: var(--el-color-primary-light-9); color: var(--el-color-primary); }
.scenario-rate-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: var(--sp-16); }
.scenario-rate-grid :deep(.el-input-number),
.scenario-rate-grid :deep(.el-select) { max-width: 100%; }
.scenario-entry-toolbar { display: flex; align-items: center; gap: var(--sp-8); margin-top: var(--sp-12); }
.scenario-entry-toolbar .el-button { margin-left: 0; }
</style>

<style scoped>
.scenario-label-measure {
  position: absolute;
  left: -9999px;
  top: 0;
  height: 0;
  overflow: hidden;
  visibility: hidden;
  pointer-events: none;
  white-space: nowrap;
}
.scenario-label-measure span {
  display: inline-block;
  white-space: nowrap;
  font-size: inherit;
  font-weight: inherit;
}
.scenario-stable-label-form :deep(.el-form-item__label) {
  box-sizing: border-box;
  width: var(--scenario-stable-label-w, auto) !important;
  min-width: var(--scenario-stable-label-w, auto);
  flex: 0 0 var(--scenario-stable-label-w, auto);
}
</style>
