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
        <el-form-item v-if="levelParamKeys.includes('login_failures')" :label="t('app.security.scenarios.settings.label.login_failures')">
          <el-input-number v-model="levelDraft.login_failures" :min="1" :max="100000" :step="1" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote :text="t('app.security.scenarios.settings.note.login_failures_unit')" />
        </el-form-item>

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

        <!-- CC 非档位可选业务覆盖：等于 default_params 代表默认值时不写键。 -->
        <template v-if="entry.key === 'cc'">
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_window_sec')">
            <el-input-number v-model="draft.cc_window_sec" :min="1" :max="300" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_window_sec_unit')" />
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_4xx_ratio')">
            <el-input-number v-model="draft.cc_4xx_ratio" :min="0" :max="100" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_4xx_ratio_unit')" />
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_ua_threshold')">
            <el-input-number v-model="draft.cc_ua_threshold" :min="1" :max="10000" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_ua_threshold_unit')" />
          </el-form-item>
                  <el-form-item :label="t('app.security.scenarios.settings.label.cc_min_requests')">
            <el-input-number v-model="draft.cc_min_requests" :min="0" :max="100000" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_min_requests_unit')" />
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_4xx_count')">
            <el-input-number v-model="draft.cc_4xx_count" :min="0" :max="1000000" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_4xx_count_unit')" />
          </el-form-item>
          <el-form-item :label="t('app.security.scenarios.settings.label.cc_queue_wait_sec')">
            <el-input-number v-model="draft.cc_queue_wait_sec" :min="0" :max="300" :step="1" :precision="0" controls-position="right" style="width: var(--form-control-w-short)" />
            <FormNote :text="t('app.security.scenarios.settings.note.cc_queue_wait_sec_unit')" />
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
        <el-form-item v-if="entryScalePreviewVisible" :label="t('app.security.scenarios.settings.label.scalePreview')">
          <div class="scale-effective-wrap">
            <table class="scale-effective-table">
              <thead>
                <tr>
                  <th scope="col">{{ t('app.security.scenarios.sites.colScale') }}</th>
                  <th v-for="sc in scales" :key="sc.key" scope="col">{{ scenarioScaleLabel(sc.key) }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="row in scaleMatrixRows" :key="row.key">
                  <th scope="row">{{ row.label }}</th>
                  <td v-for="(cell, idx) in row.cells" :key="idx">{{ cell }}</td>
                </tr>
              </tbody>
            </table>
            <FormNote block scope="field"><p>{{ t('app.security.scenarios.settings.note.scaleMatrixNote') }}</p></FormNote>
          </div>
        </el-form-item>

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
          <FormNote v-else :text="t(`app.security.scenarios.settings.note.${blockPageNoteKey}`, { name: defaultBlockPageName })" />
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
import type { SecurityScenarioCatalogEntry, ScenarioThreatListOption } from '@/api/securityScenarios'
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
  cc_window_sec: number
  cc_4xx_ratio: number
  cc_ua_threshold: number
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
  cc_min_requests: number
  cc_4xx_count: number
  cc_queue_wait_sec: number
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
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  save: [params: Record<string, unknown>, level: string, mode: string]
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
const entryScalePreviewVisible = computed(() => props.scaleEffective.length > 0)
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
    for (const k of ['cc_window_sec', 'cc_4xx_ratio', 'cc_ua_threshold', 'cc_min_requests', 'cc_4xx_count', 'cc_queue_wait_sec']) {
      out.push(t(`app.security.scenarios.settings.label.${k}`))
    }
  }
  if (entryScalePreviewVisible.value) out.push(t('app.security.scenarios.settings.label.scalePreview'))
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
  'mfa_lockout_enabled', 'tp_strict', 'tp_headers',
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
  cc_window_sec: 0,
  cc_4xx_ratio: 0,
  cc_ua_threshold: 0,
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
  cc_min_requests: 20,
  cc_4xx_count: 0,
  cc_queue_wait_sec: 0,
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
const isLevelCustom = computed(() => levelParamKeys.value.length > 0 &&
  Object.keys(scenarioCommitLevelParams(levelParamKeys.value, levelDraft, currentLevelDefaults.value)).length > 0)
const onLevelChange = (value: string | number | boolean | undefined): void => {
  const next = String(value ?? '')
  // 点「自定义」按钮不重置参数（保持当前手调值）；点五档之一恢复该档推荐值并退出自定义。
  if (next === 'custom' || !SCENARIO_STRENGTH_LEVELS.includes(next)) return
  draftLevel.value = next
  const defs = props.levelDefaults?.[next] ?? {}
  for (const k of levelParamKeys.value) levelDraft[k] = Array.isArray(defs[k]) ? [...(defs[k] as unknown[])] : JSON.parse(JSON.stringify(defs[k]))
}

const isScaleParamsOverridden = computed(() =>
  levelDraft.max_active !== undefined && levelDraft.max_active !== currentLevelDefaults.value.max_active ||
  levelDraft.capacity !== undefined && levelDraft.capacity !== currentLevelDefaults.value.capacity,
)
const scaleMatrixRows = computed(() => {
  const cols = props.scales
  const eff = props.scaleEffective
  const countCell = (pick: (e: NonNullable<(typeof eff)[number]>) => number): string[] =>
    cols.map((_, i) => (eff[i] ? String(pick(eff[i]!)) : '—'))
  const activeOverride = isScaleParamsOverridden.value && levelParamKeys.value.includes('max_active')
  const capOverride = isScaleParamsOverridden.value && levelParamKeys.value.includes('capacity')
  return [
    {
      key: 'rate',
      label: t('app.security.scenarios.settings.scaleRow.rate'),
      cells: cols.map((_, i) => (eff[i] ? t('app.security.scenarios.settings.scaleCell.rate', { rps: eff[i]!.rps_limit, win: eff[i]!.window }) : '—')),
    },
    { key: 'ratio4xx', label: t('app.security.scenarios.settings.scaleRow.ratio4xx'), cells: cols.map((_, i) => (eff[i] ? t('app.security.scenarios.settings.scaleCell.percent', { v: eff[i]!.ratio_4xx }) : '—')) },
    { key: 'count4xx', label: t('app.security.scenarios.settings.scaleRow.count4xx'), cells: countCell((e) => e.count_4xx) },
    { key: 'ua', label: t('app.security.scenarios.settings.scaleRow.ua'), cells: countCell((e) => e.ua_threshold) },
    {
      key: 'max_active',
      label: t('app.security.scenarios.settings.label.max_active'),
      cells: cols.map((_, i) => (activeOverride ? String(Number(levelDraft.max_active ?? 0)) : (eff[i] ? String(eff[i]!.max_active) : '—'))),
    },
    {
      key: 'capacity',
      label: t('app.security.scenarios.settings.label.capacity'),
      cells: cols.map((_, i) => (capOverride ? String(Number(levelDraft.capacity ?? 0)) : (eff[i] ? String(eff[i]!.queue_capacity) : '—'))),
    },
  ]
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
    draft.cc_window_sec = asNumber(params.cc_window_sec, defaultValue('cc_window_sec'))
    draft.cc_4xx_ratio = asNumber(params.cc_4xx_ratio, defaultValue('cc_4xx_ratio'))
    draft.cc_ua_threshold = asNumber(params.cc_ua_threshold, defaultValue('cc_ua_threshold'))
    draft.ttl_minutes = asNumber(params.ttl_minutes, defaultValue('ttl_minutes'))
    const rawRegions = Array.isArray(params.regions) ? asStringList(params.regions) : asStringList(cur.regions ?? props.entry.default_params?.regions)
    draft.regions = toGeoCascaderModel(rawRegions, regionTree.value.countries ?? [])
    draft.block_status_code = asNumber(params.block_status_code, 0)
    draft.trust_detection = params.trust_detection === true
    draft.waf_check_response = params.waf_check_response === true
    draft.detection_only = params.detection_only === true
    draft.cc_min_requests = asNumber(params.cc_min_requests, defaultValue('cc_min_requests'))
    draft.cc_4xx_count = asNumber(params.cc_4xx_count, defaultValue('cc_4xx_count'))
    draft.cc_queue_wait_sec = asNumber(params.cc_queue_wait_sec, defaultValue('cc_queue_wait_sec'))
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
    proxyPresetLabel.value = ''
    if (hasBlockPage.value) void loadBlockPages()
    if (has('regions')) void loadRegions()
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
  if (levelParamKeys.value.includes('status_codes') && (!Array.isArray(levelDraft.status_codes) || levelDraft.status_codes.length === 0)) {
    toast.warning(t('app.security.scenarios.settings.note.statusCodesRequired'))
    return
  }
  if (has('regions') && draft.geo_mode === 'allow' && draft.regions.length === 0) {
    toast.warning(t('app.security.scenarios.settings.note.geoAllowEmptyRegions'))
    return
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
    else if (key === 'exempt_paths') params.exempt_paths = draft.exempt_paths.map((item) => item.trim()).filter((item) => item.startsWith('/'))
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
  if (props.entry.key === 'cc') {
    for (const key of ['cc_window_sec', 'cc_4xx_ratio', 'cc_ua_threshold', 'cc_min_requests', 'cc_4xx_count', 'cc_queue_wait_sec'] as const) {
      if (draft[key] !== defaultValue(key)) params[key] = draft[key]
      else delete params[key]
    }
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
  emit('save', params, draftLevel.value || props.level, draftMode.value)
  emit('update:visible', false)
}
</script>

<style scoped>
.scenario-settings-scroll { max-height: 72vh; overflow-y: auto; overflow-x: hidden; }
.scale-effective-wrap { display: flex; flex-direction: column; align-items: flex-start; width: 100%; }
.scale-effective-table { border-collapse: collapse; width: 100%; font-size: var(--fs-note); color: var(--text-primary); }
.scale-effective-table th, .scale-effective-table td { border: 1px solid var(--border-subtle); padding: var(--sp-4, 4px) var(--sp-8); text-align: left; font-weight: 400; white-space: nowrap; }
.scale-effective-table thead th { font-weight: 500; background: var(--el-fill-color-light, var(--surface-hover)); }
.scale-effective-table tbody th { font-weight: 500; color: var(--text-secondary); }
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
