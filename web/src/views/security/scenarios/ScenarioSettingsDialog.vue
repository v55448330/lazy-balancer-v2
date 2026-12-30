<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-settings-dialog" width="min(880px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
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
        <el-form-item v-if="entry.key === 'errorRateLimit'" :label="t('app.security.scenarios.settings.label.cc_multiplier')">
          <el-input-number v-model="levelDraft.cc_multiplier" :min="0.5" :max="10" :step="0.25" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.cc_multiplier_unit')" />
        </el-form-item>
        <!-- 实时生效预览：卡 1 展示速率与窗口/排队，卡 2 展示 4xx 比例/次数、样本与多 UA；数值由后端按当前草稿实时算回。 -->
        <div v-if="entry.key === 'cc' || entry.key === 'errorRateLimit'" class="cc-scale-preview" data-testid="cc-scale-preview">
          <div class="cc-scale-preview-head">
            <span class="cc-scale-preview-title">{{ t('app.security.scenarios.settings.label.scalePreview') }}</span>
            <span class="cc-scale-preview-rule">{{ entry.key === 'errorRateLimit' ? sharedStrategyNoteText : t('app.security.scenarios.settings.note.ccRateSharedRule') }}</span>
            <el-button v-if="ccPreviewCanToggleScope" link type="primary" size="small" @click="showAllScaleCards = !showAllScaleCards">
              {{ showAllScaleCards ? t('app.security.scenarios.settings.note.ccShowActiveScales') : t('app.security.scenarios.settings.note.ccShowAllScales') }}
            </el-button>
          </div>
          <div class="cc-scale-cards">
            <div v-for="card in ccPreviewCards" :key="card.scaleKey" class="cc-scale-card">
              <div class="cc-scale-card-top">
                <span class="cc-scale-card-name">{{ scenarioScaleLabel(card.scaleKey) }}</span>
                <span v-if="card.siteCount > 0" class="cc-scale-card-sites">{{ t('app.security.scenarios.settings.note.ccSitesCount', { n: card.siteCount }) }}</span>
              </div>
              <template v-if="entry.key === 'cc'">
                <div class="cc-scale-card-rps">
                  <strong>{{ card.item.rps_limit }}</strong><span class="cc-scale-card-unit">rps</span>
                  <span class="cc-scale-card-base">{{ t('app.security.scenarios.settings.note.ccBaseFormula', { base: card.item.base_rps_limit ?? card.item.rps_limit, mult: previewMultiplier }) }}</span>
                </div>
                <div class="cc-scale-card-sub">
                  <span :class="{ 'is-override-on': draft.cc_window_sec != null }">{{ t('app.security.scenarios.settings.note.ccPartWin', { win: card.item.window }) }}</span>
                </div>
                <div v-if="draft.trigger_action === 'queue' || (card.item.queue_wait_sec ?? 0) > 0" class="cc-scale-card-sub">
                  <span :class="{ 'is-override-on': draft.cc_queue_wait_sec != null }">{{ t('app.security.scenarios.settings.note.ccPartQueue', { sec: (card.item.queue_wait_sec ?? 0) > 0 ? card.item.queue_wait_sec : card.item.window }) }}</span>
                </div>
              </template>
              <template v-else>
                <div class="cc-scale-card-rps">
                  <strong>{{ card.item.ratio_4xx > 0 ? card.item.ratio_4xx + '%' : '—' }}</strong><span class="cc-scale-card-unit">4xx</span>
                </div>
                <div class="cc-scale-card-sub">
                  <span :class="{ 'is-override-on': draft.cc_4xx_ratio != null }">{{ ratio4xxText(card.item.ratio_4xx) }}</span>
                  <template v-if="card.item.count_4xx > 0">
                    <span class="cc-sep">·</span>
                    <span :class="{ 'is-override-on': draft.cc_4xx_count != null }">{{ t('app.security.scenarios.settings.note.ccPartCnt4xx', { n: card.item.count_4xx }) }}</span>
                  </template>
                </div>
                <div class="cc-scale-card-sub">
                  <span :class="{ 'is-override-on': draft.cc_min_requests != null }">{{ t('app.security.scenarios.settings.note.ccPartMin', { n: card.item.min_requests }) }}</span>
                  <span class="cc-sep">·</span>
                  <span :class="{ 'is-override-on': draft.cc_ua_threshold != null }">{{ t('app.security.scenarios.settings.note.ccPartUa', { ua: card.item.ua_threshold }) }}</span>
                  <span class="cc-sep">·</span>
                  <span :class="{ 'is-override-on': !draft.cc_session_anomaly }">{{ card.item.session_anomaly ? t('app.security.scenarios.settings.note.ccUaOn') : t('app.security.scenarios.settings.note.ccUaOff') }}</span>
                </div>
              </template>
            </div>
          </div>
          <div v-if="ccPreviewStale" class="cc-preview-stale">{{ t('app.security.scenarios.settings.note.ccPreviewStale') }}</div>
        </div>

        <template v-if="isCcFamily">
          <el-form-item :label="t('app.security.scenarios.settings.label.scaleMode')">
            <div>
              <el-radio-group v-model="scaleModeDraft">
                <el-radio value="manual">{{ t('app.security.scenarios.settings.note.scaleModeManual') }}</el-radio>
                <el-radio value="auto" :disabled="!autotuneAllowed">{{ t('app.security.scenarios.settings.note.scaleModeAuto') }}</el-radio>
              </el-radio-group>
              <FormNote :text="scaleModeNoteText" />
            </div>
          </el-form-item>
          <el-form-item v-if="scaleModeDraft === 'manual'" :label="t('app.security.scenarios.settings.label.manualScale')">
            <el-select v-model="manualScaleDraft" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.manualScale')">
              <el-option v-for="sk in scaleOptionKeys" :key="sk" :value="sk" :label="scenarioScaleLabel(sk)" />
            </el-select>
            <FormNote :text="t('app.security.scenarios.settings.note.manualScaleNote')" />
          </el-form-item>
        </template>

        <!-- 智能流量预估面板（traffic_autotune）：净业务 P85/日均算式 + 7 天曲线 + 应用建议/解锁/回退。 -->
        <div v-if="entry.key === 'cc'" class="traffic-autotune-panel" data-testid="traffic-autotune-panel">
          <div class="autotune-head">
            <strong class="autotune-title">{{ t('app.security.scenarios.settings.label.autotuneTitle') }}</strong>
            <StatusTag v-if="autotuneData && !autotuneData.licensed" tone="warning">{{ t('app.security.scenarios.settings.note.autotuneNoLicenseShort') }}</StatusTag>
            <el-radio-group v-model="autotuneModeDraft" size="small" :disabled="autotuneBusy" class="autotune-mode-group" @change="onAutotuneModeChange">
              <el-radio-button value="off">{{ t('app.security.scenarios.settings.note.autotuneModeOff') }}</el-radio-button>
              <el-radio-button value="advise" :disabled="!autotuneData?.licensed">{{ t('app.security.scenarios.settings.note.autotuneModeAdvise') }}</el-radio-button>
              <el-radio-button value="auto" :disabled="!autotuneData?.licensed">{{ t('app.security.scenarios.settings.note.autotuneModeAuto') }}</el-radio-button>
            </el-radio-group>
            <el-button size="small" link type="primary" data-test="autotune-detail-toggle" :aria-expanded="autotuneDetailExpanded" @click="autotuneDetailExpanded = !autotuneDetailExpanded">
              {{ autotuneDetailExpanded ? t('app.security.scenarios.settings.note.autotuneDetailCollapse') : t('app.security.scenarios.settings.note.autotuneDetailExpand') }}
            </el-button>
          </div>
          <FormNote v-if="autotuneData?.license_fallback" :text="t('app.security.scenarios.settings.note.autotuneFallbackNote')" />
          <FormNote v-else-if="autotuneData && !autotuneData.licensed" :text="t('app.security.scenarios.settings.note.autotuneLicenseNote')" />

          <div v-show="autotuneDetailExpanded" class="autotune-detail-body">
          <div class="autotune-site-row">
            <span class="autotune-inline-label">{{ t('app.security.scenarios.settings.label.autotuneSite') }}</span>
            <el-select v-model="autotuneSelectedCaddy" filterable style="width: var(--form-control-w-mid)" @change="onAutotuneSiteChange">
              <el-option v-for="s in autotuneData?.sites ?? []" :key="s.caddy_id" :value="s.caddy_id" :label="s.name" />
            </el-select>
            <FormNote v-if="selectedAutotuneSite" :text="t('app.security.scenarios.settings.note.autotuneScalePair', { cur: scaleLabelOrKey(selectedAutotuneSite.current_scale), sug: scaleLabelOrKey(selectedAutotuneSite.suggested_scale) })" />
          </div>

          <FormNote :text="autotuneRuleSentence" />

          <div class="autotune-chart-box">
            <svg v-if="(autotuneData?.timeline?.points ?? []).length > 0" viewBox="0 0 640 160" class="autotune-svg" role="img" :aria-label="t('app.security.scenarios.settings.note.autotuneChartLegend')">
              <line x1="36" x2="604" :y1="autotuneCurY" :y2="autotuneCurY" class="autotune-line-current" />
              <line x1="36" x2="604" :y1="autotuneSugY" :y2="autotuneSugY" class="autotune-line-suggest" stroke-dasharray="5 4" />
              <polyline :points="autotunePolylinePoints" fill="none" class="autotune-polyline" />
            </svg>
            <FormNote v-else :text="t('app.security.scenarios.settings.note.autotuneNoPoints')" />
            <FormNote :text="t('app.security.scenarios.settings.note.autotuneChartLegend')" />
          </div>

          <div class="autotune-actions-row">
            <el-button size="small" type="primary" :disabled="!autotuneData?.licensed || autotuneBusy" @click="runAutotuneAction('apply_suggested', autotuneSelectedCaddy)">
              {{ t('app.security.scenarios.settings.note.autotuneApplySite') }}
            </el-button>
            <el-button size="small" :disabled="!autotuneData?.licensed || autotuneBusy" @click="runAutotuneAction('apply_suggested')">
              {{ t('app.security.scenarios.settings.note.autotuneApplyAll') }}
            </el-button>
            <el-button v-if="selectedAutotuneSite?.locked" size="small" :disabled="autotuneBusy" @click="runAutotuneAction('unlock_site', autotuneSelectedCaddy)">
              {{ t('app.security.scenarios.settings.note.autotuneUnlock') }}
            </el-button>
            <el-button size="small" :disabled="(autotuneData?.history.length ?? 0) === 0 || autotuneBusy" @click="runAutotuneAction('revert')">
              {{ t('app.security.scenarios.settings.note.autotuneRevert') }}
            </el-button>
          </div>
          <div v-if="(autotuneData?.history.length ?? 0) > 0" class="autotune-history-list">
            <FormNote :text="t('app.security.scenarios.settings.note.autotuneHistoryTitle')" />
            <div v-for="(h, idx) in (autotuneData?.history ?? []).slice().reverse()" :key="idx" class="autotune-history-item">
              <span>{{ h.time.slice(0, 16).replace('T', ' ') }}</span>
              <span>{{ h.source === 'auto' ? t('app.security.scenarios.settings.note.autotuneSrcAuto') : h.source === 'revert' ? t('app.security.scenarios.settings.note.autotuneSrcRevert') : t('app.security.scenarios.settings.note.autotuneSrcManual') }}</span>
              <span>{{ t('app.security.scenarios.settings.note.autotuneHistorySites', { n: h.changed_sites }) }}</span>
            </div>
          </div>
          </div>
        </div>
        <el-form-item v-if="levelParamKeys.includes('login_failures')" :label="t('app.security.scenarios.settings.label.login_failures')">
          <el-input-number v-model="levelDraft.login_failures" :min="1" :max="100000" :step="1" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.login_failures_unit')" />
        </el-form-item>

        <!-- 卡 2（异常行为限制）异常判据主区：4xx 比例/次数、样本下限、多 UA 开关与阈值，留空跟随规模档基准。 -->
        <template v-if="entry.key === 'errorRateLimit'">
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_4xx_ratio')">
            <el-input-number v-model="draft.cc_4xx_ratio" :value-on-clear="null" :placeholder="t('app.security.scenarios.settings.note.followScaleBaseline')" :min="0" :max="100" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="suggestionNoteFor('cc_4xx_ratio', 'app.security.scenarios.settings.note.cc_4xx_ratio_unit')" />
            <el-button v-if="draft.cc_4xx_ratio !== null" size="small" link type="primary" class="scenario-inline-link" @click="draft.cc_4xx_ratio = null">{{ t('app.security.scenarios.settings.note.restoreSuggested') }}</el-button>
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_4xx_count')">
            <el-input-number v-model="draft.cc_4xx_count" :value-on-clear="null" :placeholder="t('app.security.scenarios.settings.note.followScaleBaseline')" :min="0" :max="500" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="suggestionNoteFor('cc_4xx_count', 'app.security.scenarios.settings.note.cc_4xx_count_unit')" />
            <el-button v-if="draft.cc_4xx_count !== null" size="small" link type="primary" class="scenario-inline-link" @click="draft.cc_4xx_count = null">{{ t('app.security.scenarios.settings.note.restoreSuggested') }}</el-button>
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_min_requests')">
            <el-input-number v-model="draft.cc_min_requests" :value-on-clear="null" :placeholder="t('app.security.scenarios.settings.note.followScaleBaseline')" :min="5" :max="500" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="suggestionNoteFor('cc_min_requests', 'app.security.scenarios.settings.note.cc_min_requests_unit')" />
            <el-button v-if="draft.cc_min_requests !== null" size="small" link type="primary" class="scenario-inline-link" @click="draft.cc_min_requests = null">{{ t('app.security.scenarios.settings.note.restoreSuggested') }}</el-button>
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_session_anomaly')">
            <el-switch v-model="draft.cc_session_anomaly" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_session_anomaly')" />
          </el-form-item>
          <el-form-item v-if="draft.cc_session_anomaly" :label="t('app.security.scenarios.settings.label.cc_ua_threshold')">
            <el-input-number v-model="draft.cc_ua_threshold" :value-on-clear="null" :placeholder="t('app.security.scenarios.settings.note.followScaleBaseline')" :min="1" :max="1000" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="suggestionNoteFor('cc_ua_threshold', 'app.security.scenarios.settings.note.cc_ua_threshold_unit')" />
            <el-button v-if="draft.cc_ua_threshold !== null" size="small" link type="primary" class="scenario-inline-link" @click="draft.cc_ua_threshold = null">{{ t('app.security.scenarios.settings.note.restoreSuggested') }}</el-button>
          </el-form-item>
          <!-- 折叠子区：指定状态码限次（独立开关，关闭时不做路径限次拦截） -->
          <div v-if="has('status_rate_limit_enabled')" class="anom-status-sub-section">
            <div class="anom-status-sub-bar">
              <el-button size="small" link type="primary" :aria-expanded="statusSubExpanded" @click="statusSubExpanded = !statusSubExpanded">
                {{ statusSubExpanded ? t('app.security.scenarios.settings.note.ccCollapseSub') : t('app.security.scenarios.settings.note.ccExpandSub') }}
              </el-button>
              <strong class="anom-status-sub-title">{{ t('app.security.scenarios.settings.note.statusSubSection') }}</strong>
              <span class="anom-status-sub-state">{{ draft.status_rate_limit_enabled ? t('app.security.scenarios.settings.note.subEnabled') : t('app.security.scenarios.settings.note.subDisabled') }}</span>
            </div>
            <div v-show="statusSubExpanded" class="anom-status-sub-body">
              <el-form-item :label="t('app.security.scenarios.settings.label.status_rate_limit_enabled')">
                <el-switch v-model="draft.status_rate_limit_enabled" data-test="status-rate-limit-enabled" />
                <FormNote :text="t('app.security.scenarios.settings.note.status_rate_limit_enabled')" />
              </el-form-item>
              <template v-if="draft.status_rate_limit_enabled">
                <el-form-item v-if="levelParamKeys.includes('status_codes')" :label="t('app.security.scenarios.settings.label.status_codes')">
                  <el-select v-model="levelDraft.status_codes" multiple filterable style="width: var(--form-control-w-mid)">
                    <el-option v-for="codeOption in SCENARIO_STATUS_CODE_OPTIONS" :key="codeOption" :value="codeOption" :label="String(codeOption)" />
                  </el-select>
                  <FormNote :text="t('app.security.scenarios.settings.note.status_codes')" />
                </el-form-item>
                <el-form-item v-if="levelParamKeys.includes('window_sec')" :label="t('app.security.scenarios.settings.label.window_sec')">
                  <el-input-number v-model="levelDraft.window_sec" :min="1" :max="86400" :step="1" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote :text="t('app.security.scenarios.settings.note.window_sec_unit')" />
                </el-form-item>
                <el-form-item v-if="levelParamKeys.includes('max_requests')" :label="t('app.security.scenarios.settings.label.max_requests')">
                  <el-input-number v-model="levelDraft.max_requests" :min="1" :max="100000" :step="1" controls-position="right" style="width: var(--form-control-w-short)" />
                  <FormNote :text="t('app.security.scenarios.settings.note.max_requests_unit')" />
                </el-form-item>
              </template>
            </div>
          </div>
        </template>
        <template v-if="entry.key !== 'errorRateLimit'">
          <el-form-item v-if="levelParamKeys.includes('status_codes')" :label="t('app.security.scenarios.settings.label.status_codes')">
            <el-select v-model="levelDraft.status_codes" multiple filterable style="width: var(--form-control-w-mid)">
              <el-option v-for="codeOption in SCENARIO_STATUS_CODE_OPTIONS" :key="codeOption" :value="codeOption" :label="String(codeOption)" />
            </el-select>
            <FormNote :text="t('app.security.scenarios.settings.note.status_codes')" />
          </el-form-item>
          <el-form-item v-if="levelParamKeys.includes('window_sec')" :label="t('app.security.scenarios.settings.label.window_sec')">
            <el-input-number v-model="levelDraft.window_sec" :min="1" :max="86400" :step="1" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="t('app.security.scenarios.settings.note.window_sec_unit')" />
          </el-form-item>
          <el-form-item v-if="levelParamKeys.includes('max_requests')" :label="t('app.security.scenarios.settings.label.max_requests')">
            <el-input-number v-model="levelDraft.max_requests" :min="1" :max="100000" :step="1" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="t('app.security.scenarios.settings.note.max_requests_unit')" />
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

        <!-- CC 非档位可选覆盖收进高级折叠：留空（null）= 各规模行取各自规模基准，填值才统一覆盖四行。 -->
        <div v-if="entry.key === 'cc'" class="cc-overrides-box">
          <div class="cc-overrides-bar">
            <el-button size="small" link type="primary" :aria-expanded="ccOverridesExpanded" @click="ccOverridesExpanded = !ccOverridesExpanded">
              {{ t('app.security.scenarios.settings.note.ccOverridesToggle') }}
            </el-button>
            <span class="cc-overrides-state">{{ hasAnyCCOverride ? t('app.security.scenarios.settings.note.ccOverrideActive') : t('app.security.scenarios.settings.note.ccOverrideAuto') }}</span>
            <el-button v-if="hasAnyCCOverride" size="small" link type="primary" class="cc-reset-overrides" @click="resetCCOverrides">{{ t('app.security.scenarios.settings.note.ccResetAll') }}</el-button>
          </div>
          <div v-show="ccOverridesExpanded" class="cc-overrides-body">
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_window_sec')">
            <el-input-number v-model="draft.cc_window_sec" :value-on-clear="null" :placeholder="t('app.security.scenarios.settings.note.followScaleBaseline')" :min="1" :max="300" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="suggestionNoteFor('cc_window_sec', 'app.security.scenarios.settings.note.cc_window_sec_unit')" />
            <el-button v-if="draft.cc_window_sec !== null" size="small" link type="primary" class="scenario-inline-link" @click="draft.cc_window_sec = null">{{ t('app.security.scenarios.settings.note.restoreSuggested') }}</el-button>
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_queue_wait_sec')">
            <el-input-number v-model="draft.cc_queue_wait_sec" :value-on-clear="null" :disabled="draft.trigger_action !== 'queue'" :placeholder="t('app.security.scenarios.settings.note.followScaleBaseline')" :min="0" :max="300" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="suggestionNoteFor('cc_queue_wait_sec', 'app.security.scenarios.settings.note.cc_queue_wait_sec_unit')" />
            <el-button v-if="draft.cc_queue_wait_sec !== null" size="small" link type="primary" class="scenario-inline-link" @click="draft.cc_queue_wait_sec = null">{{ t('app.security.scenarios.settings.note.restoreSuggested') }}</el-button>
          </el-form-item>
          <FormNote block><p>{{ t('app.security.scenarios.settings.note.ccOverrideTip') }}</p></FormNote>
          </div>
        </div>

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
          <FormNote :text="t('app.security.scenarios.settings.note.allowed_origins')" />
        </el-form-item>
        <el-form-item v-if="has('methods')" :label="t('app.security.scenarios.settings.label.methods')">
          <el-select v-model="draft.methods" multiple :placeholder="t('app.security.scenarios.settings.ph.methods')" style="width: var(--form-control-w-mid)">
            <el-option v-for="method in SCENARIO_HTTP_METHODS" :key="method" :value="method" :label="method" />
          </el-select>
          <FormNote :text="t('app.security.scenarios.settings.note.methods')" />
        </el-form-item>
        <el-form-item v-if="has('login_paths')" :label="t('app.security.scenarios.settings.label.login_paths')">
          <el-select v-model="draft.login_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.paths')" style="width: var(--form-control-w-mid)" />
          <FormNote :text="t('app.security.scenarios.settings.note.login_paths')" />
        </el-form-item>
        <el-form-item v-if="has('exempt_paths')" :label="t('app.security.scenarios.settings.label.exempt_paths')">
          <el-select v-model="draft.exempt_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.paths')" style="width: var(--form-control-w-mid)" />
          <FormNote :text="t('app.security.scenarios.settings.note.exempt_paths')" />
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
          <el-cascader v-model="draft.regions" :options="regionOptions" :props="{ multiple: true, checkStrictly: false, emitPath: false }" filterable clearable collapse-tags :max-collapse-tags="2" :placeholder="t('app.security.policies.geo.regionPlaceholder')" style="width: var(--form-control-w-mid)" />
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
          <el-switch v-model="draft.mfa_write_guard" />
          <FormNote :text="t('app.security.scenarios.settings.note.mfa_write_guard')" />
          <el-button size="small" link type="primary" class="scenario-inline-link" @click="mfaScopeVisible = true">{{ t('app.settings.basic.security.mfaScopeLink') }}</el-button>
        </el-form-item>
        <el-form-item v-if="has('mfa_lockout_enabled')" :label="t('app.security.scenarios.settings.label.mfa_lockout_enabled')">
          <el-switch v-model="draft.mfa_lockout_enabled" />
          <FormNote :text="t('app.security.scenarios.settings.note.mfa_lockout_enabled')" />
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

      <!-- 分路径限流条目表：说明挂分区标题下，表内控件 100% 填格零横滚，工具条在表尾。 -->
      <div v-if="has('entries')" class="scenario-form-section">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.label.entries')" />
        <FormNote block scope="section" :text="t('app.security.scenarios.settings.note.entries')" />
        <el-table class="ds-table scenario-entries-table" :data="draft.entries" stripe>
          <el-table-column :label="t('app.security.scenarios.settings.entry.prefix')" min-width="156">
            <template #default="{ row }">
              <el-select v-model="row.path_prefixes" multiple filterable allow-create default-first-option size="small" :placeholder="t('app.security.scenarios.settings.ph.prefix')" class="scenario-entry-tags" />
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.methods')" width="100">
            <template #default="{ row }">
              <el-select v-model="row.methods" multiple size="small" :placeholder="t('app.security.scenarios.settings.ph.methods')" class="scenario-entry-tags">
                <el-option v-for="method in SCENARIO_HTTP_METHODS" :key="method" :value="method" :label="method" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.window')" width="104">
            <template #default="{ row }">
              <el-input-number v-model="row.window_sec" :min="1" :max="86400" :value-on-clear="1" controls-position="right" size="small" class="scenario-entry-number" />
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.count')" width="104">
            <template #default="{ row }">
              <el-input-number v-model="row.max_requests" :min="1" :max="100000" :value-on-clear="1" controls-position="right" size="small" class="scenario-entry-number" />
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.codes')" width="120">
            <template #default="{ row }">
              <el-select v-model="row.status_codes" multiple filterable allow-create default-first-option size="small" :placeholder="t('app.security.scenarios.settings.ph.codes')" class="scenario-entry-tags">
                <el-option v-for="codeOption in SCENARIO_STATUS_CODE_OPTIONS" :key="codeOption" :value="codeOption" :label="String(codeOption)" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.action')" width="104">
            <template #default="{ row }">
              <el-select v-model="row.action" size="small" class="scenario-entry-action">
                <el-option v-for="action in SCENARIO_ACTIONS" :key="action" :value="action" :label="actionLabel(action)" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.colActions')" width="84">
            <template #default="{ $index }">
              <div class="row-actions">
                <el-button size="small" link type="danger" @click="removeEntry($index)">{{ t('app.security.scenarios.settings.entry.remove') }}</el-button>
              </div>
            </template>
          </el-table-column>
        </el-table>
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
    </div>

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
      <el-button size="default" type="primary" @click="confirmSettings">{{ t('app.security.scenarios.common.confirm') }}</el-button>
    </template>
  </el-dialog>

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
import { toast } from '@/utils/feedback'
import { useI18n } from 'vue-i18n'
import { hasOwn } from '@/utils/hasOwn'
import { defaultPresetLabel } from '@/utils/defaultPresets'
import { builtinBlockPageLabel } from '@/utils/builtinBlockPages'
import { Setting } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import PanelTlsSettings from '@/components/security/PanelTlsSettings.vue'
import ScenarioIpListEditor from './ScenarioIpListEditor.vue'
import { buildGeoRegionOptions, toGeoCascaderModel, fromGeoCascaderModel, OVERSEAS_SENTINEL } from '@/utils/geoRegions.ts'
import type { GeoRegionTree } from '@/utils/geoRegions.ts'
import { request } from '@/utils/api'
import { CDN_PRESETS } from '@/utils/caddyDefaults'
import type { APIResponse } from '@/types'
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
  scenarioNameLabel,
  scenarioWord,
  strengthLevelLabel,
} from './scenarioVocabulary.ts'
import type { ScenarioStrengthLevelItem, ScenarioScaleEffectiveItem, ScenarioScaleKeyItem, ScenarioHeadersEffectiveItem } from './scenarioVocabulary.ts'
import { applySplitCardOverrides, CC_CARD_OVERRIDE_KEYS, buildAutotuneRuleMessage, ccSuggestedValueForKey, ccDominantManualScale, ccDominantScaleKey } from './scenarioSplitCards.ts'
import type { ScenarioSettingsExtra } from './scenarioSplitCards.ts'
import { getTrafficAutotune, updateTrafficAutotuneMode, applyTrafficAutotuneAction } from '@/api/securityScenarios'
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
  'allowed_origins', 'methods', 'login_paths', 'exempt_paths', 'fp_categories', 'sf_categories',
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
  if (has('tp_headers')) out.push(t('app.security.scenarios.settings.label.tp_preset'))
  if (props.entry.key === 'cc') {
    for (const k of CC_CARD_OVERRIDE_KEYS) {
      out.push(t(`app.security.scenarios.settings.label.${k}`))
    }
  }
  if (props.entry.key === 'errorRateLimit') {
    for (const k of ['cc_4xx_ratio', 'cc_4xx_count', 'cc_min_requests', 'cc_session_anomaly', 'cc_ua_threshold', 'status_rate_limit_enabled']) {
      out.push(t(`app.security.scenarios.settings.label.${k}`))
    }
  }
  if (props.entry.key === 'cc' || props.entry.key === 'errorRateLimit') {
    out.push(t('app.security.scenarios.settings.label.scaleMode'))
    out.push(t('app.security.scenarios.settings.label.manualScale'))
  }
  if (showBlockResponseMode.value) out.push(t('app.security.policies.bp.responseLabel'))
  return out
})
const stableLabelFormStyle = computed(() => (stableLabelWidthPx.value > 0 ? { '--scenario-stable-label-w': `${stableLabelWidthPx.value}px` } : {}))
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
  'hide_server_tokens', 'protected_extensions', 'allowed_origins', 'methods', 'login_paths', 'exempt_paths',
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
  [key: string]: unknown
}
const levelDraft = reactive<LevelParamsDraft>({})
const currentLevelDefaults = computed(() => props.levelDefaults?.[draftLevel.value || props.level] ?? {})
/** 档位参数是否偏离当前基准档推荐值（只比 level_param_keys，业务项偏离不算自定义）。 */
const isCcFamily = computed(() => props.entry.key === 'cc' || props.entry.key === 'errorRateLimit')
const ccMultiplierDefault = computed(() => {
  const v = props.ccLevelDefaults?.[draftLevel.value]?.cc_multiplier ?? currentLevelDefaults.value.cc_multiplier
  return typeof v === 'number' && Number.isFinite(v) ? v : 1
})
const isLevelCustom = computed(() => {
  if (isCcFamily.value) {
    const cur = typeof levelDraft.cc_multiplier === 'number' ? levelDraft.cc_multiplier : ccMultiplierDefault.value
    return Math.abs(cur - ccMultiplierDefault.value) > 0.0001
  }
  return levelParamKeys.value.length > 0 &&
    Object.keys(scenarioCommitLevelParams(levelParamKeys.value, levelDraft, currentLevelDefaults.value)).length > 0
})
const onLevelChange = (value: string | number | boolean | undefined): void => {
  const next = String(value ?? '')
  // 点「自定义」按钮不重置参数（保持当前手调值）；点五档之一恢复该档推荐值并退出自定义。
  if (next === 'custom' || !SCENARIO_STRENGTH_LEVELS.includes(next)) return
  draftLevel.value = next
  const defs = props.ccLevelDefaults?.[next] ?? props.levelDefaults?.[next] ?? {}
  for (const k of levelParamKeys.value) levelDraft[k] = Array.isArray(defs[k]) ? [...(defs[k] as unknown[])] : JSON.parse(JSON.stringify(defs[k]))
  if (isCcFamily.value) levelDraft.cc_multiplier = Number(props.ccLevelDefaults?.[next]?.cc_multiplier ?? props.levelDefaults?.[next]?.cc_multiplier ?? 1)
}

const scaleModeDraft = ref<'manual' | 'auto'>('manual')
const manualScaleDraft = ref('business')
const initialScaleMode = ref<'manual' | 'auto'>('manual')
const initialManualScale = ref('business')
const scaleOptionKeys = computed(() => {
  // DS-SN-34：api 属业务形态选择器，不在流量规模手动档中平铺。
  const keys = props.scales.map((s) => s.key).filter((k) => k !== 'api')
  return keys.length > 0 ? keys : ['personal', 'business', 'heavy']
})
const sharedActionLabel = computed(() => {
  const raw = typeof props.sharedCcParams?.trigger_action === 'string' && props.sharedCcParams.trigger_action ? props.sharedCcParams.trigger_action : 'challenge'
  return actionLabel(raw)
})
const sharedStrategyNoteText = computed(() => t('app.security.scenarios.settings.note.anomSharedRuleShort', { action: sharedActionLabel.value }))
const scaleModeNoteText = computed(() => {
  if (scaleModeDraft.value === 'auto') return t('app.security.scenarios.settings.note.scaleAutoOnNote')
  return props.autotuneAllowed ? t('app.security.scenarios.settings.note.scaleManualNote') : t('app.security.scenarios.settings.note.scaleAutoLockedNote')
})

// ---- 智能流量预估面板状态与动作（CC 卡内嵌；独立接口读写并即时生效） ----
const autotuneData = ref<TrafficAutotuneView | null>(null)
const autotuneModeDraft = ref<string>('off')
const autotuneSelectedCaddy = ref('')
const autotuneBusy = ref(false)
const autotuneDetailExpanded = ref(false)

const selectedAutotuneSite = computed(() =>
  (autotuneData.value?.sites ?? []).find((s) => s.caddy_id === autotuneSelectedCaddy.value) ?? null,
)

const autotuneRuleSentence = computed(() => {
  const site = selectedAutotuneSite.value
  if (!site) return t('app.security.scenarios.settings.note.autotuneNoSites')
  const msg = buildAutotuneRuleMessage({
    method: site.method,
    p85: site.p85_rps,
    suggestedRps: site.suggested_rps,
    suggestedBase: Math.max(1, Math.round(site.suggested_rps_limit / (previewMultiplier.value || 1))),
    coveredHours: site.covered_hours,
    sampleEnough: site.sample_enough,
  })
  return t(`app.security.scenarios.settings.note.${msg.key}`, msg.args)
})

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

const scaleLabelOrKey = (key: string): string => {
  const hit = (props.scales ?? []).find((s) => s.key === key)
  return hit ? scenarioScaleLabel(key) : key
}

const loadAutotuneData = async (): Promise<void> => {
  if (props.entry.key !== 'cc') return
  try {
    const first = await getTrafficAutotune(autotuneSelectedCaddy.value || undefined)
    autotuneData.value = first
    autotuneModeDraft.value = first.mode
    if (!autotuneSelectedCaddy.value && (first.sites ?? []).length > 0) {
      autotuneSelectedCaddy.value = first.sites[0].caddy_id
      autotuneData.value = await getTrafficAutotune(autotuneSelectedCaddy.value)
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

const runAutotuneAction = async (action: 'apply_suggested' | 'unlock_site' | 'revert', caddyId?: string): Promise<void> => {
  if (autotuneBusy.value) return
  autotuneBusy.value = true
  try {
    autotuneData.value = await applyTrafficAutotuneAction(action, caddyId)
    emit('autotune-changed')
  } catch {
    // 无授权或参数错误由请求层统一提示，保持原状态。
  } finally {
    autotuneBusy.value = false
  }
}

// 实时生效预览状态与防抖请求：预览数值只取后端按当前草稿算回的结果，前端不重复实现阈值公式。
const ANOMALY_PREVIEW_WATCH_KEYS = ['cc_4xx_ratio', 'cc_ua_threshold', 'cc_min_requests', 'cc_4xx_count'] as const
const previewItems = ref<ScenarioScaleEffectiveItem[]>(props.scaleEffective)
const showAllScaleCards = ref(false)
const ccOverridesExpanded = ref(false)
const statusSubExpanded = ref(false)
let previewTimer: ReturnType<typeof setTimeout> | undefined
let previewSeq = 0

const hasAnyCCOverride = computed(() => CC_CARD_OVERRIDE_KEYS.some((k) => draft[k] !== null && draft[k] !== undefined))
const previewMultiplier = computed(() => Number(levelDraft.cc_multiplier ?? 1))
const previewScenarioKey = computed(() => (props.entry.key === 'errorRateLimit' ? 'errorRateLimit' : 'cc'))

const resetCCOverrides = (): void => {
  for (const k of CC_CARD_OVERRIDE_KEYS) draft[k] = null
}

const ratio4xxText = (ratio_4xx: number): string =>
  ratio_4xx === 0
    ? t('app.security.scenarios.settings.note.ccPartRatioOff')
    : t('app.security.scenarios.settings.note.ccPartRatio', { ratio: ratio_4xx })

const ccSiteCounts = computed<Map<string, number>>(() => {
  const counts = new Map<string, number>()
  for (const s of props.sites ?? []) {
    if (s.protocol === 'tcp' || s.enabled === false) continue
    if (Array.isArray(s.unsupported) && s.unsupported.includes('cc')) continue
    if (s.scale) counts.set(s.scale, (counts.get(s.scale) ?? 0) + 1)
  }
  return counts
})

const ccPreviewCards = computed(() => {
  const scales = props.scales.length > 0 ? props.scales.map((s) => s.key) : ['personal', 'business', 'heavy', 'api']
  const allCards = scales.map((scaleKey, idx) => ({
    scaleKey,
    item: previewItems.value[idx] ?? { window: 10, ratio_4xx: 0, ua_threshold: 0, rps_limit: 0 },
    siteCount: ccSiteCounts.value.get(scaleKey) ?? 0,
  }))
  if (showAllScaleCards.value) return allCards
  const activeOnly = allCards.filter((c) => c.siteCount > 0)
  if (activeOnly.length > 0) return activeOnly
  // 无站点数据时回退展示企业基准档一卡，不铺开四张空卡。
  return allCards.filter((c) => c.scaleKey === 'business')
})
const ccPreviewCanToggleScope = computed(() => {
  let used = 0
  for (const n of ccSiteCounts.value.values()) if (n > 0) used += 1
  return used >= 1 && used < 4
})

const buildCCPreviewParams = (): Record<string, unknown> => {
  const out: Record<string, unknown> = {}
  if (previewScenarioKey.value === 'cc') {
    for (const k of CC_CARD_OVERRIDE_KEYS) {
      const v = draft[k]
      if (v !== null && v !== undefined) out[k] = v
    }
  } else {
    for (const k of ANOMALY_PREVIEW_WATCH_KEYS) {
      const v = draft[k]
      if (v !== null && v !== undefined) out[k] = v
    }
    out.cc_session_anomaly = draft.cc_session_anomaly
  }
  if (isCcFamily.value) out.cc_multiplier = Number(levelDraft.cc_multiplier ?? previewMultiplier.value)
  return Object.assign(out, scenarioCommitLevelParams(levelParamKeys.value, levelDraft, currentLevelDefaults.value))
}

const previewScaleKey = computed(() => ccDominantScaleKey(props.sites ?? [], manualScaleDraft.value, scaleModeDraft.value))
const suggestedRow = computed(() => {
  const keys = scaleOptionKeys.value
  const idx = Math.max(0, keys.indexOf(previewScaleKey.value))
  return (previewItems.value[idx] ?? previewItems.value[1] ?? null) as ScenarioScaleEffectiveItem | null
})
const suggestionNoteFor = (paramKey: string, unitNoteKey: string): string => {
  const base = t(unitNoteKey)
  const sug = ccSuggestedValueForKey(suggestedRow.value, paramKey)
  if (sug === null) return base
  const suffix = t('app.security.scenarios.settings.note.suggestedValueInline', { val: sug })
  const cur = draft[paramKey as keyof ScenarioSettingsDraft]
  const hasCustom = cur !== null && cur !== undefined && typeof cur === 'number' && Math.abs(cur - sug) > 0.0001
  return hasCustom ? `${base} ${suffix} · ${t('app.security.scenarios.settings.note.customOverrideInline')}` : `${base} ${suffix}`
}

const ccPreviewStale = ref(false)
const requestScalePreviewNow = async (seq: number): Promise<void> => {
  try {
    const items = await previewScenarioScale({
      key: previewScenarioKey.value,
      level: draftLevel.value || props.level,
      params: buildCCPreviewParams(),
    })
    if (seq === previewSeq && props.visible) previewItems.value = items
    if (seq === previewSeq && props.visible) ccPreviewStale.value = false
  } catch {
    // 输入过程中的临时越界值由后端校验拒绝（400），保留上一次合法预览并显示提示，不弹错误 toast。
    if (seq === previewSeq && props.visible) ccPreviewStale.value = true
  }
}

const scheduleScalePreview = (): void => {
  if ((props.entry.key !== 'cc' && props.entry.key !== 'errorRateLimit') || !props.visible) return
  if (previewTimer) clearTimeout(previewTimer)
  const seq = ++previewSeq
  previewTimer = setTimeout(() => { void requestScalePreviewNow(seq) }, 250)
}

watch(
  () => [draftLevel.value, levelDraft.cc_multiplier, draft.cc_window_sec, draft.cc_4xx_ratio, draft.cc_ua_threshold, draft.cc_min_requests, draft.cc_4xx_count, draft.cc_queue_wait_sec, draft.cc_session_anomaly],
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
    if (draft.regions.includes(OVERSEAS_SENTINEL)) draft.regions = toGeoCascaderModel(draft.regions, regionTree.value.countries ?? [])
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
  if (props.entry.key === 'pathRateLimit' || props.entry.key === 'loginProtect' || props.entry.key === 'errorRateLimit') {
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
    ccPreviewStale.value = false
    draft.ttl_minutes = asNumber(params.ttl_minutes, defaultValue('ttl_minutes'))
    const rawRegions = Array.isArray(params.regions) ? asStringList(params.regions) : asStringList(cur.regions ?? props.entry.default_params?.regions)
    draft.regions = toGeoCascaderModel(rawRegions, regionTree.value.countries ?? [])
    draft.block_status_code = asNumber(params.block_status_code, 0)
    draft.trust_detection = params.trust_detection === true
    draft.waf_check_response = params.waf_check_response === true
    draft.detection_only = params.detection_only === true
    draft.cc_min_requests = typeof params.cc_min_requests === 'number' ? params.cc_min_requests : null
    draft.cc_4xx_count = typeof params.cc_4xx_count === 'number' ? params.cc_4xx_count : null
    draft.cc_queue_wait_sec = typeof params.cc_queue_wait_sec === 'number' ? params.cc_queue_wait_sec : null
    draft.status_rate_limit_enabled = typeof params.status_rate_limit_enabled === 'boolean' ? params.status_rate_limit_enabled : false
    previewItems.value = props.scaleEffective
    showAllScaleCards.value = false
    autotuneDetailExpanded.value = false
    ccOverridesExpanded.value = hasAnyCCOverride.value
    statusSubExpanded.value = draft.status_rate_limit_enabled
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
    const initMode: 'manual' | 'auto' = autoCount > 0 && props.autotuneAllowed === true ? 'auto' : 'manual'
    scaleModeDraft.value = initMode
    initialScaleMode.value = initMode
    const initManual = ccDominantManualScale(sitesList)
    manualScaleDraft.value = initManual
    initialManualScale.value = initManual
    proxyPresetLabel.value = ''
    if (hasBlockPage.value) void loadBlockPages()
    if (has('regions')) void loadRegions()
    if (props.entry.key === 'cc') void loadAutotuneData()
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
    const rows = settingsScrollRef.value?.querySelectorAll('.scenario-entries-table .el-table__body tr')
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
  if (has('sf_categories') && sfCategories.value.filter((cat) => draft.sf_categories[cat.key]).length === 0) {
    toast.warning(t('app.security.scenarios.settings.note.sfAtLeastOne'))
    return
  }
  if (levelParamKeys.value.includes('status_codes') && !(props.entry.key === 'errorRateLimit' && !draft.status_rate_limit_enabled) && (!Array.isArray(levelDraft.status_codes) || levelDraft.status_codes.length === 0)) {
    toast.warning(t('app.security.scenarios.settings.note.statusCodesRequired'))
    return
  }
  if (has('regions') && draft.geo_mode === 'allow' && draft.regions.length === 0) {
    toast.warning(t('app.security.scenarios.settings.note.geoAllowEmptyRegions'))
    return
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
    else if (key === 'trigger_action') params.trigger_action = draft.trigger_action
    else if (key === 'human_verify_type') params.human_verify_type = draft.human_verify_type
    else if (key === 'entries') {
      params.entries = draft.entries.map((row) => ({
        path_prefixes: row.path_prefixes.map((item) => item.trim()).filter((item) => item.startsWith('/')).slice(0, SCENARIO_PREFIX_LIMIT),
        methods: [...row.methods],
        window_sec: row.window_sec,
        max_requests: row.max_requests,
        status_codes: row.status_codes.map((code) => Number(code)).filter((code) => Number.isInteger(code) && code >= 400 && code <= 499),
        action: row.action,
      }))
    } else if (key === 'login_paths') params.login_paths = draft.login_paths.map((item) => item.trim()).filter((item) => item.startsWith('/'))
    else if (key === 'exempt_paths') {
      params.exempt_paths = draft.exempt_paths.map((item) => item.trim())
    }
    else if (key === 'regions') {
      params.regions = fromGeoCascaderModel(draft.regions, regionTree.value.countries ?? [])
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
  if (props.entry.key === 'cc' || props.entry.key === 'errorRateLimit') {
    const nextParams = applySplitCardOverrides(params, props.entry.key, draft)
    for (const key of Object.keys(params)) delete params[key]
    Object.assign(params, nextParams)
  }
  if (hasBlockPage.value) {
    if (draft.block_page > 0) params.block_page = draft.block_page
    else delete params.block_page
  }
  Object.assign(params, scenarioCommitLevelParams(levelKeys, levelDraft, currentLevelDefaults.value))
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
    if (scaleModeDraft.value !== initialScaleMode.value || (scaleModeDraft.value === 'manual' && manualScaleDraft.value !== initialManualScale.value)) {
      extra.siteScale = { mode: scaleModeDraft.value, manualScale: manualScaleDraft.value }
    }
  }
  emit('save', params, draftLevel.value || props.level, draftMode.value)
  emit('cc-extras', Object.keys(extra).length > 0 ? extra : undefined)
  emit('update:visible', false)
}
</script>

<style scoped>
.scenario-settings-scroll { max-height: 72vh; overflow-y: auto; overflow-x: hidden; }
.cc-scale-preview { margin: var(--sp-4) 0 var(--sp-8); padding: var(--sp-8) var(--sp-12); border: 1px solid var(--border-subtle); background: var(--el-fill-color-light); }
.cc-scale-preview-head { display: flex; align-items: center; gap: var(--sp-8); margin-bottom: var(--sp-6); }
.cc-scale-preview-title { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); white-space: nowrap; }
.cc-scale-preview-rule { font-size: var(--fs-caption); color: var(--text-secondary); }
.cc-scale-preview-head .el-button { margin-left: auto; }
.cc-scale-cards { display: flex; flex-wrap: wrap; gap: var(--sp-8); }
.cc-scale-card { flex: 1 1 150px; min-width: 140px; padding: var(--sp-6) var(--sp-8); border: 1px solid var(--border-subtle); background: var(--el-bg-color); }
.cc-scale-card-top { display: flex; justify-content: space-between; align-items: center; gap: var(--sp-6); }
.cc-scale-card-name { font-size: var(--fs-note); font-weight: 600; color: var(--text-secondary); }
.cc-scale-card-sites { font-size: var(--fs-caption); color: var(--text-secondary); font-variant-numeric: tabular-nums; }
.cc-scale-card-rps { display: flex; align-items: baseline; gap: var(--sp-4); margin: 2px 0; font-variant-numeric: tabular-nums; }
.cc-scale-card-rps strong { font-size: var(--fs-stat); line-height: 1.2; color: var(--el-color-primary); font-weight: 600; }
.cc-scale-card-unit { font-size: var(--fs-caption); color: var(--text-secondary); }
.cc-scale-card-base { margin-left: auto; font-size: var(--fs-caption); color: var(--text-secondary); font-variant-numeric: tabular-nums; white-space: nowrap; }
.cc-scale-card-sub { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; font-size: var(--fs-caption); color: var(--text-secondary); font-variant-numeric: tabular-nums; line-height: 1.45; }
.cc-scale-card-sub .is-override-on { color: var(--el-color-primary); font-weight: 600; }
.cc-sep { color: var(--text-secondary); opacity: 0.6; }
.anom-status-sub-section { margin: var(--sp-4) 0 var(--sp-6); padding: var(--sp-6) var(--sp-8); border: 1px solid var(--border-subtle); }
.anom-status-sub-bar { display: flex; align-items: center; gap: var(--sp-8); }
.anom-status-sub-title { font-size: var(--fs-body); color: var(--text-primary); }
.anom-status-sub-state { margin-left: auto; font-size: var(--fs-caption); color: var(--text-secondary); }
.anom-status-sub-body { margin-top: var(--sp-4); }
.traffic-autotune-panel { margin: var(--sp-4) 0 var(--sp-6); padding: var(--sp-8) var(--sp-12); border: 1px solid var(--border-subtle); background: var(--el-bg-color); }
.autotune-head { display: flex; align-items: center; gap: var(--sp-8); flex-wrap: wrap; }
.autotune-title { font-size: var(--fs-body); color: var(--text-primary); }
.autotune-mode-group { margin-left: auto; }
.autotune-site-row { display: flex; align-items: center; gap: var(--sp-8); margin-top: var(--sp-6); flex-wrap: wrap; }
.autotune-inline-label { font-size: var(--fs-body); color: var(--text-primary); }
.autotune-rule-sentence { margin: var(--sp-6) 0 var(--sp-4); font-size: var(--fs-note); color: var(--text-primary); line-height: 1.5; }
.autotune-chart-box { padding: var(--sp-4); border: 1px dashed var(--border-subtle); }
.autotune-svg { width: 100%; height: auto; display: block; }
.autotune-polyline { stroke: var(--el-color-primary); stroke-width: 2; }
.autotune-line-current { stroke: var(--text-secondary); stroke-width: 1; opacity: 0.7; }
.autotune-line-suggest { stroke: var(--el-color-warning); stroke-width: 1.6; }
.autotune-actions-row { display: flex; align-items: center; flex-wrap: wrap; gap: var(--sp-4); margin-top: var(--sp-6); }
.autotune-history-list { margin-top: var(--sp-6); display: flex; flex-direction: column; gap: var(--sp-2); }
.autotune-history-item { display: flex; gap: var(--sp-8); font-size: var(--fs-caption); color: var(--text-secondary); font-variant-numeric: tabular-nums; }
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
.scenario-entry-tags { width: 100%; max-width: 100%; }
.scenario-entry-action { width: 100%; max-width: 100%; }
.scenario-entry-number { width: 100%; max-width: 100%; }
.scenario-entries-table { width: 100%; }
.scenario-entries-table :deep(.el-input-number),
.scenario-entries-table :deep(.el-select) { width: 100% !important; max-width: 100%; }
.scenario-entry-toolbar { display: flex; align-items: center; gap: var(--sp-8); margin-top: var(--sp-8); }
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
