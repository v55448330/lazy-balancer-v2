<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-settings-dialog" width="min(960px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="Setting" :title="t('app.security.scenarios.settings.dialogTitle', { name: name })" tone="primary" />
    </template>

    <!-- 分步弹框（DS-SN-5 四轮裁定 2026-12-28）：顶部页签 + 内容区；页签数按场景动态，
         只有一页时不显示页签栏。一个弹框仍只有一个 el-form（DS-FORM），页签只是可见性分组。
         第一页签「档位与处置」= 强度档位 + 处置模式（拦截/仅观察在弹框配置，卡上只读显示）；
         档位参数只读块放在该页签内容底部，与档位选择器同列。 -->
    <div class="scenario-settings-body">
      <el-tabs v-if="visibleSteps.length > 1" v-model="activeStep" class="scenario-settings-tabs">
        <el-tab-pane v-for="stepItem in visibleSteps" :key="stepItem.key" :name="stepItem.key" :label="t(stepItem.labelKey)" />
      </el-tabs>
      <div class="scenario-settings-main">
    <el-form label-position="left" label-width="auto">
      <!-- 档位与处置页签（DS-SN-4）：强度档位驱动模板缺省；处置模式写该场景的模式覆盖。 -->
      <div v-show="activeStep === 'level'">
      <el-form-item v-if="hasLevel" :label="t('app.security.scenarios.settings.label.level')">
        <el-radio-group :model-value="draftLevel" @update:model-value="onLevelChange">
          <el-radio-button v-for="levelKey in SCENARIO_STRENGTH_LEVELS" :key="levelKey" :value="levelKey">{{ strengthLevelLabel(levelKey) }}</el-radio-button>
        </el-radio-group>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.level')" />
      </el-form-item>
      <el-form-item v-if="props.entry.has_mode" :label="t('app.security.scenarios.settings.label.mode')">
        <el-radio-group v-model="draftMode">
          <el-radio-button v-for="modeOption in SCENARIO_MODES" :key="modeOption" :value="modeOption">{{ scenarioModeLabel(modeOption) }}</el-radio-button>
        </el-radio-group>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.mode')" />
      </el-form-item>
      <!-- 档位参数只读行：复用表单的 el-form-item 标签栅格，标签列与上方字段同一列对齐。 -->
      <template v-if="hasLevel && levelParamKeys.length > 0">
      <DialogSectionHeader :title="t('app.security.scenarios.settings.levelParam.sectionTitle')" />
      <el-form-item v-if="levelParamKeys.includes('anomaly_threshold')" :label="t('app.security.scenarios.settings.label.anomaly_threshold')">
        <el-select v-model="levelDraft.anomaly_threshold" style="width: var(--form-control-w-short)" :aria-label="t('app.security.scenarios.settings.label.anomaly_threshold')">
          <el-option v-for="opt in anomalyThresholdOptions" :key="opt" :value="opt" :label="String(opt)" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.anomaly_threshold')" />
        <FormNote v-if="entry.key === 'dataLeak'" hint-layout="below" :text="dataLeakLevelsText" />
      </el-form-item>
      <el-form-item v-if="levelParamKeys.includes('cc_multiplier')" :label="t('app.security.scenarios.settings.label.cc_multiplier')">
        <el-input-number v-model="levelDraft.cc_multiplier" :min="0.5" :max="10" :step="0.25" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.cc_multiplier')" />
      </el-form-item>
      <el-form-item v-if="levelParamKeys.includes('login_failures')" :label="t('app.security.scenarios.settings.label.login_failures')">
        <el-input-number v-model="levelDraft.login_failures" :min="1" :max="100000" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.login_failures')" />
      </el-form-item>
      <el-form-item v-if="levelParamKeys.includes('autoban_threshold')" :label="t('app.security.scenarios.settings.levelParam.autobanThreshold')">
        <el-input-number v-model="levelDraft.autoban_threshold" :min="1" :max="10000" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.autoban_override')" />
      </el-form-item>
      <el-form-item v-if="levelParamKeys.includes('autoban_duration')" :label="t('app.security.scenarios.settings.levelParam.autobanDuration')">
        <el-select v-model="levelDraft.autoban_duration" style="width: var(--form-control-w-short)">
          <el-option v-for="d in AUTOBAN_DURATIONS" :key="d" :value="d" :label="autobanDurationLabel(d)" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.autoban_override')" />
      </el-form-item>
      <template v-if="entry.key === 'responseHeaders'">
        <el-form-item :label="t('app.security.scenarios.settings.label.hsts_enabled')">
          <el-switch v-model="levelDraft.hsts_enabled" />
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.hsts_enabled')" />
        </el-form-item>
        <el-form-item :label="t('app.security.scenarios.settings.label.hsts_max_age')">
          <el-select v-model="levelDraft.hsts_max_age" :disabled="levelDraft.hsts_enabled !== true" style="width: var(--form-control-w-short)">
            <el-option v-for="opt in hstsOptions ?? []" :key="opt.seconds" :value="opt.seconds" :label="t('app.security.scenarios.summary.hstsDays', { days: opt.days })" />
          </el-select>
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.hsts_max_age')" />
        </el-form-item>
        <el-form-item :label="t('app.security.scenarios.settings.label.csp_mode')">
          <el-select v-model="levelDraft.csp_mode" style="width: var(--form-control-w-mid)">
            <el-option value="off" :label="t('app.security.scenarios.settings.cspMode.off')" />
            <el-option value="report-only" :label="t('app.security.scenarios.settings.cspMode.report-only')" />
            <el-option value="enforce" :label="t('app.security.scenarios.settings.cspMode.enforce')" />
          </el-select>
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.csp_mode')" />
        </el-form-item>
        <el-form-item :label="t('app.security.scenarios.settings.label.x_frame_options')">
          <el-select v-model="levelDraft.x_frame_options" style="width: var(--form-control-w-mid)">
            <el-option value="SAMEORIGIN" :label="t('app.security.scenarios.settings.xfoSameOrigin')" />
            <el-option value="DENY" :label="t('app.security.scenarios.settings.xfoDeny')" />
          </el-select>
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.x_frame_options')" />
        </el-form-item>
        <el-form-item :label="t('app.security.scenarios.settings.label.x_content_type_options')">
          <el-select v-model="levelDraft.x_content_type_options" style="width: var(--form-control-w-mid)">
            <el-option value="nosniff" :label="t('app.security.scenarios.panelGuardState.on')" />
            <el-option value="off" :label="t('app.security.scenarios.panelGuardState.off')" />
          </el-select>
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.x_content_type_options')" />
        </el-form-item>
      </template>
      <template v-if="entry.key === 'errorRateLimit'">
        <el-form-item v-if="has('status_codes')" :label="t('app.security.scenarios.settings.label.status_codes')">
          <el-select v-model="levelDraft.status_codes" multiple filterable allow-create default-first-option style="width: 100%">
            <el-option v-for="codeOption in SCENARIO_STATUS_CODE_OPTIONS" :key="codeOption" :value="codeOption" :label="String(codeOption)" />
          </el-select>
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.status_codes')" />
        </el-form-item>
        <el-form-item v-if="has('window_sec')" :label="t('app.security.scenarios.settings.label.window_sec')">
          <el-input-number v-model="levelDraft.window_sec" :min="1" :max="86400" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.window_sec')" />
        </el-form-item>
        <el-form-item v-if="has('max_requests')" :label="t('app.security.scenarios.settings.label.max_requests')">
          <el-input-number v-model="levelDraft.max_requests" :min="1" :max="100000" controls-position="right" style="width: var(--form-control-w-short)" />
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.max_requests')" />
        </el-form-item>
      </template>
      </template>
      <el-form-item v-if="has('hide_server_tokens')" v-show="activeStep === 'level'" :label="t('app.security.scenarios.settings.label.hide_server_tokens')">
        <el-switch v-model="draft.hide_server_tokens" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.hide_server_tokens')" />
      </el-form-item>
      </div>
      <!-- 攻击类型（按组选规则）已由场景规则弹框接管（DS-SN-10），这里不再重复入口。 -->

      <el-form-item v-if="has('protected_extensions')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.protected_extensions')">
        <el-select v-model="draft.protected_extensions" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.extensions')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.protected_extensions')" />
      </el-form-item>

      <el-form-item v-if="has('allowed_origins')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.allowed_origins')">
        <el-select v-model="draft.allowed_origins" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.origins')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.allowed_origins')" />
      </el-form-item>

      <el-form-item v-if="has('methods')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.methods')">
        <el-select v-model="draft.methods" multiple :placeholder="t('app.security.scenarios.settings.ph.methods')" style="width: 100%">
          <el-option v-for="method in SCENARIO_HTTP_METHODS" :key="method" :value="method" :label="method" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.methods')" />
      </el-form-item>

      <!-- 处置动作 / 人机验证 / 拦截页：处置的组成部分，与处置模式同页签。 -->
      <el-form-item v-if="has('trigger_action')" v-show="activeStep === 'level'" :label="t('app.security.scenarios.settings.label.trigger_action')">
        <el-select v-model="draft.trigger_action" style="width: var(--form-control-w-short)">
          <el-option v-for="action in SCENARIO_ACTIONS" :key="action" :value="action" :label="actionLabel(action)" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.trigger_action')" />
      </el-form-item>

      <!-- 人机验证方式（契约 2026-12-28）：challenge 的子参数，与安全策略页同枚举。 -->
      <el-form-item v-if="has('human_verify_type') && draft.trigger_action === 'challenge'" v-show="activeStep === 'level'" :label="t('app.security.scenarios.settings.label.human_verify_type')">
        <el-radio-group v-model="draft.human_verify_type">
          <el-radio value="slider">{{ t('app.security.policies.human.typeSlider') }}</el-radio>
          <el-radio value="js">{{ t('app.security.policies.human.typeJs') }}</el-radio>
        </el-radio-group>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.human_verify_type')" />
      </el-form-item>

      <!-- 威胁情报（按已批准原型 03/04）：无档位页签的单页 = 名单多选卡 + 高级折叠（名单之外 / 拦截方式 / 拦截页 / 额外地址）。 -->
      <el-form-item v-if="has('list_refs')" :label="t('app.security.scenarios.settings.label.list_refs')">
        <div class="scenario-ti-field-body">
          <el-checkbox-group v-model="draft.list_refs" class="scenario-ti-list-grid">
            <div v-for="card in threatListCards" :key="card.nameKey || card.listId" class="scenario-ti-item" :class="{ 'is-disabled': card.disabled || card.listId <= 0 }">
              <div class="scenario-ti-list-row">
                <el-checkbox :value="card.listId" :disabled="card.disabled || card.listId <= 0">{{ defaultPresetLabel(card.nameKey, 'name', t, card.nameKey) }}</el-checkbox>
                <span v-if="card.lazy" class="scenario-ti-pro-tag">{{ t('app.security.scenarios.settings.threatProTag') }}</span>
                <span v-else class="scenario-ti-list-count">{{ t('app.security.scenarios.settings.threatListCount', { count: card.count }) }}</span>
              </div>
              <div v-if="card.reasonKey" class="scenario-ti-reason">{{ t(card.reasonKey) }}</div>
            </div>
          </el-checkbox-group>
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.list_refs')" />
        </div>
      </el-form-item>
      <el-form-item v-if="has('list_refs')" :label="t('app.security.scenarios.settings.label.custom_lists')">
        <div class="scenario-ti-field-body">
          <el-select :model-value="customListSelection" multiple filterable style="width: 100%" :placeholder="t('app.security.scenarios.settings.label.custom_lists')" :aria-label="t('app.security.scenarios.settings.label.custom_lists')" @update:model-value="onCustomListChange">
            <el-option v-for="opt in customListOptions" :key="opt.id" :value="opt.id" :label="opt.name" />
          </el-select>
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.custom_lists')" />
        </div>
      </el-form-item>
      <div v-if="has('list_refs')" class="scenario-ti-adv-toggle">
        <el-button size="small" link type="primary" @click="threatAdvOpen = !threatAdvOpen">{{ t('app.security.scenarios.settings.headersAdvanced') }}</el-button>
      </div>
      <el-form-item v-if="has('acl_mode')" v-show="threatAdvOpen" :label="t('app.security.scenarios.settings.label.acl_mode')">
        <el-select v-model="draft.acl_mode" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.acl_mode')">
          <el-option value="deny" :label="t('app.security.scenarios.settings.aclModeDeny')" />
          <el-option value="allow" :label="t('app.security.scenarios.settings.aclModeAllow')" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.acl_mode')" />
      </el-form-item>
      <el-form-item v-if="has('block_response_mode')" v-show="threatAdvOpen" :label="t('app.security.scenarios.settings.label.block_response_mode')">
        <el-select v-model="draft.block_response_mode" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.block_response_mode')">
          <el-option value="auto" :label="t('app.security.scenarios.blockMode.auto')" />
          <el-option value="html" :label="t('app.security.scenarios.blockMode.html')" />
          <el-option value="json" :label="t('app.security.scenarios.blockMode.json')" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.block_response_mode')" />
      </el-form-item>

      <!-- 拦截页（契约 2026-12-28）：0 = 继承默认，说明带当前默认页名；数据来自拦截页目录，打开时加载。 -->
      <el-form-item v-if="has('block_page')" v-show="activeStep === 'level' || (has('list_refs') && threatAdvOpen)" :label="t('app.security.scenarios.settings.label.block_page')">
        <el-select v-model="draft.block_page" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.block_page')">
          <el-option :value="0" :label="t('app.security.scenarios.settings.inheritBlockPage')" />
          <el-option
            v-for="row in blockPageRows"
            :key="row.page.id"
            :value="row.page.id"
            :label="row.compatible ? blockPageLabelOf(row.page) : `${blockPageLabelOf(row.page)} · ${t('app.security.scenarios.settings.blockPageMissing', { widget: row.missing })}`"
            :disabled="!row.compatible"
          />
        </el-select>
        <div v-if="blockPagesLoadFailed" class="scenario-blockpage-fail">
          <el-button size="small" link type="danger" @click="loadBlockPages">{{ t('app.security.scenarios.page.loadFailed') }} · {{ t('app.security.scenarios.common.retry') }}</el-button>
        </div>
        <FormNote hint-layout="below" v-if="blockPageIncompatible" tone="warning" :text="t('app.security.scenarios.settings.note.block_page_incompatible')" />
        <FormNote hint-layout="below" v-else :text="t(`app.security.scenarios.settings.note.${blockPageNoteKey}`, { name: defaultBlockPageName })" />
      </el-form-item>

      <!-- 条目表（DS-FM-3；弹性列=路径前缀，其余按内容固定宽，DS-TB-24/31）：
           独立分区整宽渲染——960 档下六列合计超出左标签列内容宽，塞进表单项会出现横向滚动条。 -->
      <div v-if="has('entries')" v-show="activeStep === 'scope'">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.label.entries')" />
        <el-table class="ds-table scenario-entries-table" :data="draft.entries" stripe>
          <el-table-column :label="t('app.security.scenarios.settings.entry.prefix')" min-width="200">
            <template #default="{ row }">
              <el-select v-model="row.path_prefixes" multiple filterable allow-create default-first-option size="small" :placeholder="t('app.security.scenarios.settings.ph.prefix')" class="scenario-entry-tags" />
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.methods')" width="130">
            <template #default="{ row }">
              <el-select v-model="row.methods" multiple size="small" :placeholder="t('app.security.scenarios.settings.ph.methods')" class="scenario-entry-tags">
                <el-option v-for="method in SCENARIO_HTTP_METHODS" :key="method" :value="method" :label="method" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.window')" width="112">
            <template #default="{ row }">
              <el-input-number v-model="row.window_sec" :min="1" :max="86400" :value-on-clear="1" controls-position="right" size="small" style="width: var(--form-control-w-short)" />
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.count')" width="112">
            <template #default="{ row }">
              <el-input-number v-model="row.max_requests" :min="1" :max="100000" :value-on-clear="1" controls-position="right" size="small" style="width: var(--form-control-w-short)" />
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.codes')" width="150">
            <template #default="{ row }">
              <el-select v-model="row.status_codes" multiple filterable allow-create default-first-option size="small" :placeholder="t('app.security.scenarios.settings.ph.codes')" class="scenario-entry-tags">
                <el-option v-for="codeOption in SCENARIO_STATUS_CODE_OPTIONS" :key="codeOption" :value="codeOption" :label="String(codeOption)" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.action')" width="110">
            <template #default="{ row }">
              <el-select v-model="row.action" size="small" class="scenario-entry-action">
                <el-option v-for="action in SCENARIO_ACTIONS" :key="action" :value="action" :label="actionLabel(action)" />
              </el-select>
            </template>
          </el-table-column>
          <el-table-column :label="t('app.security.scenarios.settings.entry.colActions')" width="80">
            <template #default="{ $index }">
              <div class="row-actions">
                <el-button size="small" link type="danger" @click="removeEntry($index)">{{ t('app.security.scenarios.settings.entry.remove') }}</el-button>
              </div>
            </template>
          </el-table-column>
        </el-table>
        <FormNote block :text="t('app.security.scenarios.settings.note.entries')" />
        <el-button size="small" :disabled="draft.entries.length >= SCENARIO_ENTRY_LIMIT" @click="addEntry">{{ t('app.security.scenarios.settings.entry.add') }}</el-button>
      </div>

      <el-form-item v-if="has('login_paths')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.login_paths')">
        <el-select v-model="draft.login_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.paths')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.login_paths')" />
      </el-form-item>

      <!-- 路径豁免（契约 2026-12-28，CC）：命中前缀的请求不计入 CC 统计；形态同登录路径。 -->
      <el-form-item v-if="has('exempt_paths')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.exempt_paths')">
        <el-select v-model="draft.exempt_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.paths')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.exempt_paths')" />
      </el-form-item>

      <el-form-item v-if="has('max_active')" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.label.max_active')">
        <!-- 留空（0）= 跟随规模档 × 强度（后端 >0 才覆盖）；placeholder 显示后端生效值。 -->
        <el-input-number v-model="draft.max_active" :min="0" :max="1000000" :value-on-clear="0" :placeholder="String(waitingRoomEffective('max_active'))" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.max_active')" />
      </el-form-item>

      <el-form-item v-if="has('capacity')" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.label.capacity')">
        <el-input-number v-model="draft.capacity" :min="0" :max="10000000" :value-on-clear="0" :placeholder="String(waitingRoomEffective('capacity'))" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.capacity')" />
      </el-form-item>

      <!-- 地域模式：拦截所选（其他放行）/ 仅允许所选（其他拦截）下拉（DS-SN-14 修订）。放在地区之前——它决定地区清单的含义。 -->
      <el-form-item v-if="has('regions')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.geo_mode')">
        <el-select v-model="draft.geo_mode" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.geo_mode')">
          <el-option value="deny" :label="t('app.security.policies.geo.modeDeny')" />
          <el-option value="allow" :label="t('app.security.policies.geo.modeAllow')" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.geo_mode')" />
      </el-form-item>

      <el-form-item v-if="has('regions')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.regions')">
        <el-select v-model="draft.regions" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.regions')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.regions')" />
      </el-form-item>

      <!-- 爬虫豁免（契约 2026-12-28）：已验证搜索引擎/AI 爬虫跳过地域拦截；引擎清单与安全策略页 GeoIP 豁免同源；
           空选 = 全部引擎（后端口径）。 -->
      <el-form-item v-if="has('crawler_exempt')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.crawler_exempt')">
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
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.crawler_exempt')" />
      </el-form-item>

      <el-form-item v-if="has('allowed_addresses')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.allowed_addresses')">
        <el-select v-model="draft.allowed_addresses" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.addresses')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.allowed_addresses')" />
      </el-form-item>
      <el-form-item v-if="has('mfa_write_guard')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.mfa_write_guard')">
        <el-switch v-model="draft.mfa_write_guard" />
        <el-button size="small" link type="primary" class="scenario-inline-link" @click="mfaScopeVisible = true">{{ t('app.settings.basic.security.mfaScopeLink') }}</el-button>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.mfa_write_guard')" />
      </el-form-item>
      <el-form-item v-if="has('mfa_lockout_enabled')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.mfa_lockout_enabled')">
        <el-switch v-model="draft.mfa_lockout_enabled" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.mfa_lockout_enabled')" />
      </el-form-item>

      <!-- 响应安全头：站点类型决定内容安全策略模板；HSTS / CSP / 嵌入限制由「站点类型 ×
           强度档」给出推荐值（生效参数行直取后端，前端不持有映射）。不进高级、不动 CSP
           时确定不写 csp 键——推荐值由后端模板产出。 -->
      <el-form-item v-if="has('site_type')" v-show="activeStep === 'level'" :label="t('app.security.scenarios.settings.label.siteType')">
        <el-radio-group v-model="draft.site_type">
          <el-radio-button v-for="option in scenarioSiteTypeOptions" :key="option.value" :value="option.value">{{ option.label }}</el-radio-button>
        </el-radio-group>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.siteTypeNote.' + (draft.site_type || 'general'))" />
      </el-form-item>
      <!-- 误报优化 / 敏感文件      <!-- 误报优化 / 敏感文件：按类别复选（类别目录来自后端）；前者勾选 = 不再拦，后者勾选 = 拦。 -->
      <div v-if="has('fp_categories')" v-show="activeStep === 'scope'">
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.fpNote')" />
        <el-form-item v-for="cat in fpCategories" :key="cat.key" :label="t(`app.security.scenarios.fpCategory.${cat.key}.name`)">
          <el-checkbox v-model="draft.fp_categories[cat.key]" :value="true" :label="t(`app.security.scenarios.fpCategory.${cat.key}.desc`)" />
        </el-form-item>
      </div>
      <div v-if="has('sf_categories')" v-show="activeStep === 'scope'">
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.sfNote')" />
        <el-form-item v-for="cat in sfCategories" :key="cat.key" :label="t(`app.security.scenarios.sfCategory.${cat.key}.name`)">
          <el-checkbox v-model="draft.sf_categories[cat.key]" :value="true" :label="t(`app.security.scenarios.sfCategory.${cat.key}.desc`)" />
        </el-form-item>
      </div>
    </el-form>

    <!-- 信任地址 = 固定名单的条目编辑（裁定 2026-12-28）：内置「信任名单地址列表」强制引用、不可删除，
         用户只编辑它的条目（增删 / 导入 / 导出），不在场景里选引用名单。条目立即生效（走既有名单条目接口），
         不属于意图参数、不走「确定」。 -->
    <div v-if="has('trust_entries') || has('tp_ranges') || has('list_refs')" v-show="has('list_refs') ? threatAdvOpen : activeStep === 'scope'">
      <DialogSectionHeader :title="t(`${ownedEditorWords}.sectionTitle`)" />
      <el-table class="ds-table scenario-trust-table" :data="trustEntries" stripe :empty-text="t(`${ownedEditorWords}.empty`)">
        <el-table-column prop="value" :label="t(`${ownedEditorWords}.colAddress`)" min-width="200" />
        <el-table-column :label="t('app.security.scenarios.settings.entry.colActions')" width="80">
          <template #default="{ row }">
            <div class="row-actions">
              <el-button size="small" link type="danger" :disabled="trustSaving" @click="removeTrustEntry((row as TrustListEntry).value)">{{ t('app.security.scenarios.settings.entry.remove') }}</el-button>
            </div>
          </template>
        </el-table-column>
      </el-table>
      <div class="scenario-trust-add">
        <el-input v-model="newTrustEntry" style="width: 320px" clearable :placeholder="t(`${ownedEditorWords}.entryPh`)" :aria-label="t(`${ownedEditorWords}.entryPh`)" @keyup.enter="addTrustEntry" />
        <el-button size="small" :loading="trustSaving" :disabled="trustListId === 0" @click="addTrustEntry">{{ t('app.security.scenarios.settings.trust.add') }}</el-button>
        <el-button size="small" :loading="trustSaving" :disabled="trustListId === 0" @click="importTrustInput?.click()">{{ t('app.security.scenarios.settings.trust.import') }}</el-button>
        <input ref="importTrustInput" type="file" accept=".csv,.txt" class="scenario-trust-file" @change="onImportTrustFile" />
        <el-button size="small" :disabled="trustEntries.length === 0" @click="exportTrustEntries">{{ t('app.security.scenarios.settings.trust.export') }}</el-button>
      </div>
      <FormNote block :text="t(`${ownedEditorWords}.note`)" />
    </div>

      <!-- 受信代理模式（网段在上方的名单条目编辑器里）：严格 = 只信任受信代理传来的转发头。 -->
      <el-form-item v-if="has('tp_headers')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.tp_preset')">
        <el-select v-model="proxyPresetLabel" clearable :placeholder="t('app.security.scenarios.settings.label.tp_preset')" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.tp_preset')" @change="onProxyCdnPreset">
          <el-option v-for="preset in CDN_PRESETS" :key="preset.label" :value="preset.label" :label="preset.label" />
        </el-select>
        <FormNote hint-layout="below" :text="proxyPresetNoteText" />
      </el-form-item>
      <el-form-item v-if="has('tp_headers')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.tp_headers')">
        <el-select v-model="draft.tp_headers" multiple filterable allow-create default-first-option style="width: 100%" placeholder="X-Forwarded-For">
          <el-option v-for="h in TP_HEADER_OPTIONS" :key="h" :value="h" :label="h" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.tp_headers')" />
      </el-form-item>
      <div v-if="has('tp_strict')" v-show="activeStep === 'scope'">
        <el-form-item :label="t('app.security.scenarios.settings.label.tp_strict')">
          <el-switch v-model="draft.tp_strict" />
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.tp_strict')" />
        </el-form-item>
      </div>
      </div>
    </div>
    <div v-show="activeStep === 'scope' || visibleSteps.length <= 1">
      <PanelTlsSettings v-if="entry.key === 'adminProtect'" ref="panelTlsRef" />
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
// 场景设置弹框（DS-SN-5）：编辑在本地草稿上进行，「确定」才把该场景的参数
// 对象写回 intent.params[key]。无值字段用空值并在控件下方说明缺省语义。
import { computed, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { hasOwn } from '@/utils/hasOwn'
import { defaultPresetLabel } from '@/utils/defaultPresets'
import { builtinBlockPageLabel } from '@/utils/builtinBlockPages'
import { Setting } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import PanelTlsSettings from '@/components/security/PanelTlsSettings.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import { request } from '@/utils/api'
import { CDN_PRESETS } from '@/utils/caddyDefaults'
import type { APIResponse } from '@/types'
import { MFA_SCOPE_GROUPS } from '@/utils/mfaScopeGroups'
import {
  SCENARIO_ACTIONS,
  SCENARIO_CRAWLER_ENGINE_OPTIONS,
  SCENARIO_MODES,
  SCENARIO_STRENGTH_LEVELS,
  SCENARIO_OWNED_LIST_NAME_KEYS,
  SCENARIO_OWNED_EDITOR_WORD_PREFIX,
  scenarioThreatListCards,
  scenarioThreatDefaultRefs,
  scenarioMergeCustomListRefs,
  scenarioThreatSelectionParam,
  SCENARIO_HTTP_METHODS,
  SCENARIO_STATUS_CODE_OPTIONS,
  crawlerEngineOptionLabel,
  scenarioPageCompat,
  scenarioPageRequiredPlaceholder,
  scenarioModeLabel,
  scenarioSiteTypeOptions,
  scenarioInitialLevelParams,
  scenarioCommitLevelParams,
  scenarioNameLabel,
  scenarioWord,
  strengthLevelLabel,
} from './scenarioVocabulary.ts'
import type { ScenarioStrengthLevelItem, ScenarioScaleEffectiveItem, ScenarioScaleKeyItem, ScenarioHeadersEffectiveItem } from './scenarioVocabulary.ts'
import { AUTOBAN_DURATIONS, autobanDurationLabel } from '@/utils/autobanStatus'
import { isValidCidr } from '@/utils/ipAddress'
import { formatIpListEntryLine, parseIpListEntryLine } from '@/utils/ipListCsv'
import { computeImportOutcome, IP_LIST_IMPORT_MAX_BYTES } from '@/utils/ipListImport'
import { saveBlob } from '@/utils/download'
import { toast } from '@/utils/feedback'
import type { SecurityScenarioCatalogEntry, ScenarioThreatListOption } from '@/api/securityScenarios'

/** 拦截页目录条目（GET /security/block-pages；content 供处置动作兼容过滤）。 */
interface BlockPageOption { id: number; name: string; name_key?: string; is_default: boolean; content?: string }
/** 名单引用选项（GET /security/ip-lists 的展示面）。 */
interface TrustListOption { id: number; name: string; system?: boolean; name_key?: string }
/** 名单条目（GET /security/ip-lists/:id 的 entries）。 */
interface TrustListEntry { value: string; remark?: string }

interface ScenarioEntryDraft {
  path_prefixes: string[]
  methods: string[]
  window_sec: number
  max_requests: number
  status_codes: number[]
  action: string
}

interface ScenarioSettingsDraft {
  attack_types: string[]
  protected_extensions: string[]
  allowed_origins: string[]
  methods: string[]
  trigger_action: string
  human_verify_type: string
  entries: ScenarioEntryDraft[]
  login_paths: string[]
  status_codes: number[]
  window_sec: number
  max_requests: number
  max_active: number
  capacity: number
  regions: string[]
  geo_mode: 'deny' | 'allow'
  crawler_exempt: boolean
  crawler_engines: string[]
  exempt_paths: string[]
  block_page: number
  allowed_addresses: string[]
  // 自动封禁覆盖项：0 / 空串 = 未覆盖（跟随档位值）。
  autoban_threshold: number
  autoban_duration: string
  site_type: string
  hide_server_tokens: boolean
  fp_categories: Record<string, boolean>
  sf_categories: Record<string, boolean>
  tp_strict: boolean
  tp_headers: string[]
  mfa_write_guard: boolean
  mfa_lockout_enabled: boolean
  list_refs: number[]
  acl_mode: string
  block_response_mode: string
}

/** 条目上限（计划第 3 节：路径规则 50 条、单条前缀 1–8 个）。 */
const SCENARIO_ENTRY_LIMIT = 50
/** 单条路径前缀上限。 */
const SCENARIO_PREFIX_LIMIT = 8

const props = defineProps<{
  visible: boolean
  entry: SecurityScenarioCatalogEntry
  params: Record<string, unknown>
  /** 生效强度档 = 覆盖 ?? 全局（契约 2026-12-28）。 */
  level: string
  /** 强度档位条目（strength_levels，档位参数块数据源）。 */
  levels: ScenarioStrengthLevelItem[]
  /** 四档规模键（视图 scales[]，档位序；与 scaleEffective 一一对应）。 */
  scales: ScenarioScaleKeyItem[]
  /** 本场景生效强度档下的四档推荐值（视图 scenarios[].scale_effective；仅 CC 家族 /
   * 等待室非空）。前端只显示不重算。 */
  scaleEffective: ScenarioScaleEffectiveItem[]
  /** 生效处置模式 = 覆盖 ?? 全局（四轮裁定：模式在弹框配置）。 */
  mode: string
  /** 响应安全头推荐值（视图 scenarios[].headers_effective；仅 responseHeaders 非零值）。 */
  headersEffective: ScenarioHeadersEffectiveItem
  /** 威胁情报「引用哪些名单」选项（视图 scenarios[].threat_lists；仅 threatIntel 非空）。 */
  threatLists: ScenarioThreatListOption[]
  /** 五档各自的档位参数推荐值（视图 level_defaults_by_level[场景键]）。 */
  levelDefaults?: Record<string, Record<string, unknown>>
  /** HSTS 有效期候选（后端下发天数与秒值）。 */
  hstsOptions?: Array<{ days: number; seconds: number }>
  /** 依赖全局现状的当前参数（scenarios[].current_params）。 */
  currentParams?: Record<string, unknown>
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  save: [params: Record<string, unknown>, level: string, mode: string]
}>()

const { t, locale } = useI18n()
const mfaScopeVisible = ref(false)
const mfaScopeJoin = (arr: string[]): string => arr.join(locale.value === 'en' ? ', ' : '、')
const panelTlsRef = ref<InstanceType<typeof PanelTlsSettings> | null>(null)
const TP_HEADER_OPTIONS = ['X-Forwarded-For', 'X-Real-IP', 'CF-Connecting-IP', 'True-Client-IP', 'Ali-Real-Client-IP', 'EO-Connecting-IP', 'CloudFront-Viewer-Address']
const proxyPresetLabel = ref('')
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

const customIpLists = ref<Array<{ id: number; name: string }>>([])
const builtinThreatIds = computed(() => props.threatLists.map((item) => item.list_id))
const customListOptions = computed(() => customIpLists.value.filter((row) => !builtinThreatIds.value.includes(row.id)))
const customListSelection = computed(() => draft.list_refs.filter((id) => !builtinThreatIds.value.includes(id)))
const onCustomListChange = (next: unknown): void => {
  const arr = Array.isArray(next) ? next.filter((v): v is number => typeof v === 'number') : []
  draft.list_refs = scenarioMergeCustomListRefs(draft.list_refs, arr, builtinThreatIds.value)
}
const loadCustomIpLists = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<Array<{ id: number; name: string; system?: boolean; scenario_key?: string }>>>('/security/ip-lists', { silent: true })
    customIpLists.value = (res.data ?? []).filter((row) => !row.system && !row.scenario_key).map((row) => ({ id: row.id, name: row.name }))
  } catch {
    customIpLists.value = []
  }
}

const name = computed(() => scenarioNameLabel(props.entry.key))

const draft = reactive<ScenarioSettingsDraft>({
  attack_types: [],
  protected_extensions: [],
  allowed_origins: [],
  methods: [],
  trigger_action: 'reject',
  human_verify_type: 'slider',
  entries: [],
  login_paths: [],
  status_codes: [],
  window_sec: 0,
  max_requests: 0,
  max_active: 0,
  capacity: 0,
  regions: [],
  geo_mode: 'deny',
  crawler_exempt: false,
  crawler_engines: [],
  exempt_paths: [],
  block_page: 0,
  allowed_addresses: [],
  autoban_threshold: 0,
  autoban_duration: '',
  site_type: 'general',
  hide_server_tokens: false,
  fp_categories: {},
  sf_categories: {},
  tp_strict: false,
  tp_headers: [],
  mfa_write_guard: false,
  mfa_lockout_enabled: false,
  list_refs: [],
  acl_mode: 'deny',
  block_response_mode: 'auto',
})
const threatAdvOpen = ref(false)
const threatListCards = computed(() => scenarioThreatListCards(props.threatLists))

/** 高级折叠（CSP 向导）：默认收起；展开并改过 CSP 才在确定时写 csp 键。 */

/** 用户在本次弹框里是否改动了 CSP（进高级才算；未改不写 csp 键，由后端推荐值决定）。 */


const has = (key: string): boolean => props.entry.settings.includes(key)

// 强度档位与档位参数草稿：档位参数全部可编辑跟档；切档重置档位参数为新档推荐值、保留业务选择。
const hasLevel = computed(() => props.entry.has_strength)
const draftLevel = ref(props.level)
const draftMode = ref(props.mode)
const levelParamKeys = computed(() => props.entry.level_param_keys ?? [])
interface LevelParamsDraft {
  anomaly_threshold?: number
  cc_multiplier?: number
  login_failures?: number
  autoban_threshold?: number
  autoban_duration?: string
  hsts_enabled?: boolean
  hsts_max_age?: number
  csp_mode?: string
  x_frame_options?: string
  x_content_type_options?: string
  status_codes?: number[]
  window_sec?: number
  max_requests?: number
  [key: string]: unknown
}
const levelDraft = reactive<LevelParamsDraft>({})
const currentLevelDefaults = computed(() => props.levelDefaults?.[draftLevel.value || props.level] ?? {})
const onLevelChange = (value: string | number | boolean | undefined): void => {
  const next = String(value ?? '')
  draftLevel.value = next
  const defs = props.levelDefaults?.[next] ?? {}
  for (const k of levelParamKeys.value) levelDraft[k] = Array.isArray(defs[k]) ? [...(defs[k] as unknown[])] : defs[k]
}
const anomalyThresholdOptions = computed(() => {
  const vals = Array.from(new Set(props.levels.map((l) => l.waf_anomaly_threshold).filter((n) => typeof n === 'number' && n > 0)))
  return vals.sort((a, b) => a - b)
})
const anomalyLevelDefaultsNote = computed(() => props.levels.map((l) => `${strengthLevelLabel(l.level)} ${l.waf_anomaly_threshold}`).join(' · '))
const dataLeakLevelsText = computed(() => `${t('app.security.scenarios.settings.note.anomalyLevelDefaults', { values: anomalyLevelDefaultsNote.value })} · ${t('app.security.scenarios.settings.thresholdRangeNote')}`)

// 分步：'action' 不生成独立页签（这些键在档位页签内渲染）。
const SETTING_STEP_KEYS: Record<string, 'action' | 'scope' | 'params'> = {
  trigger_action: 'action',
  human_verify_type: 'action',
  block_page: 'action',
  autoban_threshold: 'action',
  autoban_duration: 'action',
  status_codes: 'action',
  window_sec: 'action',
  max_requests: 'action',
  protected_extensions: 'scope',
  allowed_origins: 'scope',
  methods: 'scope',
  entries: 'scope',
  login_paths: 'scope',
  exempt_paths: 'scope',
  fp_categories: 'scope',
  sf_categories: 'scope',
  tp_ranges: 'scope',
  tp_strict: 'scope',
  tp_headers: 'scope',
  mfa_write_guard: 'scope',
  mfa_lockout_enabled: 'scope',
  regions: 'scope',
  crawler_exempt: 'scope',
  trust_entries: 'scope',
  allowed_addresses: 'scope',
  max_active: 'params',
  capacity: 'params',
}
const activeStep = ref<string>('')
// 展示词表查表过 hasOwn（库键守卫）；场景没有的步骤不进页签。
const stepOf = (key: string): 'action' | 'scope' | 'params' | undefined => (hasOwn(SETTING_STEP_KEYS, key) ? SETTING_STEP_KEYS[key] : undefined)
const visibleSteps = computed(() => {
  // 第一页签只在「本场景真有档位 / 处置 / 触发动作之一」时出现；三者皆无的
  // 场景（13 个）只剩配置项页签，不再套同一个模板。
  const steps: { key: string; labelKey: string }[] = []
  if (hasLevel.value || props.entry.has_mode || props.entry.has_trigger_action) steps.push({ key: 'level', labelKey: 'app.security.scenarios.settings.step.levelAction' })
  if (props.entry.settings.some((key) => stepOf(key) === 'scope')) steps.push({ key: 'scope', labelKey: 'app.security.scenarios.settings.step.scope' })
  if (props.entry.settings.some((key) => stepOf(key) === 'params')) steps.push({ key: 'params', labelKey: 'app.security.scenarios.settings.step.params' })
  // 只有 block_page 等配置项、没有档位/处置/页签映射项的场景（如 virtualPatch）：兜底给一个内部步，避免正文全隐藏成空弹框。
  if (steps.length === 0 && props.entry.settings.length > 0 && !props.entry.settings.includes('list_refs')) steps.push({ key: 'level', labelKey: 'app.security.scenarios.settings.step.levelAction' })
  return steps
})
// 初值取第一个可见页签（只有配置项、没有档位页的场景直接进配置项页，不再停在不可见的 level）。
watch(visibleSteps, (steps) => { if (steps.length > 0 && !steps.some((s) => s.key === activeStep.value)) activeStep.value = steps[0].key }, { immediate: true })

const blockPages = ref<BlockPageOption[]>([])
const blockPagesLoadFailed = ref(false)
const blockPageLabelOf = (page: BlockPageOption): string => builtinBlockPageLabel(page, 'name', (key: string) => t(key))
const defaultBlockPageName = computed(() => {
  const def = blockPages.value.find((page) => page.is_default)
  return def ? blockPageLabelOf(def) : '—'
})

// 拦截页兼容过滤（契约 2026-12-28，与安全策略页同逻辑）：cc 按处置动作与验证方式，
// 分路径限流按条目动作并集；其它场景不过滤。已选页不再兼容时保留并显示警告，不静默重置。
/** 拦截页下拉行：全部页面保留，不兼容项禁用并标注缺的组件（不静默过滤）。 */
const blockPageRows = computed(() => {
  if (props.entry.key === 'cc') return scenarioPageCompat(blockPages.value, draft.trigger_action, draft.human_verify_type)
  if (props.entry.key === 'pathRateLimit') {
    const actions = [...new Set(draft.entries.map((entry) => entry.action))].filter((action) => action !== 'reject')
    return blockPages.value.map((page) => {
      const missing = actions.map((action) => scenarioPageRequiredPlaceholder(action, 'slider')).filter((ph) => ph !== '' && !(page.content ?? '').includes(ph))
      return { page, compatible: missing.length === 0, missing: missing[0] ?? '' }
    })
  }
  return blockPages.value.map((page) => ({ page, compatible: true, missing: '' }))
})
/** 当前已选页是否因改了处置动作而不再兼容——保留选择并标红，不静默重置。 */
const blockPageIncompatible = computed(() => has('block_page') && draft.block_page !== 0 && !blockPageRows.value.some((row) => row.page.id === draft.block_page && row.compatible))
const blockPageNoteKey = computed(() => (props.entry.key === 'cc' ? 'block_page_cc' : props.entry.key === 'pathRateLimit' ? 'block_page_path_rate' : 'block_page'))

/** 条目编辑器词条前缀：按场景取（信任地址 / 受信代理各一组；其它场景不渲染编辑器）。 */
const ownedEditorWords = computed(() => `app.security.scenarios.settings.${hasOwn(SCENARIO_OWNED_EDITOR_WORD_PREFIX, props.entry.key) ? SCENARIO_OWNED_EDITOR_WORD_PREFIX[props.entry.key] : 'trust'}`)
const importTrustInput = ref<HTMLInputElement | null>(null)
const trustListId = ref(0)
const trustEntries = ref<TrustListEntry[]>([])
const newTrustEntry = ref('')
const trustSaving = ref(false)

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

const loadTrustEntries = async (listId: number): Promise<void> => {
  const res = await request.get<APIResponse<{ entries?: TrustListEntry[] }>>(`/security/ip-lists/${listId}`, { silent: true })
  trustEntries.value = res.data?.entries ?? []
}

const loadTrustLists = async (): Promise<void> => {
  try {
    const res = await request.get<APIResponse<TrustListOption[]>>('/security/ip-lists', { silent: true })
    const nameKey = hasOwn(SCENARIO_OWNED_LIST_NAME_KEYS, props.entry.key) ? SCENARIO_OWNED_LIST_NAME_KEYS[props.entry.key] : ''
    const trust = nameKey === '' ? undefined : (res.data ?? []).find((list) => list.name_key === nameKey)
    trustListId.value = trust?.id ?? 0
    if (trustListId.value > 0) await loadTrustEntries(trustListId.value)
  } catch {
    trustListId.value = 0
  }
}

// 内置名单条目立即生效（DS-SN-18）：直接走既有名单条目接口，成功后重读条目。
const addTrustEntry = async (): Promise<void> => {
  const value = newTrustEntry.value.trim()
  if (value === '' || trustListId.value === 0 || trustSaving.value) return
  trustSaving.value = true
  try {
    await request.post(`/security/ip-lists/${trustListId.value}/ips`, { value })
    newTrustEntry.value = ''
    await loadTrustEntries(trustListId.value)
  } catch {
    // 拦截器已按服务端稳定键顶部提示
  } finally {
    trustSaving.value = false
  }
}

const removeTrustEntry = async (value: string): Promise<void> => {
  if (trustListId.value === 0 || trustSaving.value) return
  trustSaving.value = true
  try {
    await request.post(`/security/ip-lists/${trustListId.value}/remove-ip`, { value })
    await loadTrustEntries(trustListId.value)
  } catch {
    // 拦截器已按服务端稳定键顶部提示
  } finally {
    trustSaving.value = false
  }
}

// 导出：与规则集页名单导出同源（utils/ipListCsv：首列地址、BOM、CSV 转义往返一致）。
const exportTrustEntries = (): void => {
  const entries = trustEntries.value.map((e) => ({ value: (e.value ?? '').trim(), remark: (e.remark ?? '').trim() })).filter((e) => e.value !== '')
  if (entries.length === 0) {
    toast.warning(t('common.app.views.secRules.msgs.nothingToExport'))
    return
  }
  const csv = `\uFEFF${entries.map((e) => formatIpListEntryLine(e.value, e.remark)).join('\r\n')}`
  saveBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), 'trust-addresses.csv')
}

// 导入：解析与规则集页同源（utils/ipListCsv / ipListImport）；已在名单内的行跳过，
// 新条目逐条走既有追加接口（立即生效，与「添加」同路径）。
const onImportTrustFile = (event: Event): void => {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file || trustListId.value === 0 || trustSaving.value) return
  if (file.size > IP_LIST_IMPORT_MAX_BYTES) {
    toast.error(t('common.app.views.secRules.msgs.importFileTooLarge', { maxMb: Math.round(IP_LIST_IMPORT_MAX_BYTES / (1024 * 1024)) }))
    return
  }
  const reader = new FileReader()
  reader.onload = async () => {
    const text = typeof reader.result === 'string' ? reader.result : ''
    const lines = text.split(/\r?\n/).map((l, i) => ({ no: i + 1, text: l.trim() })).filter((l) => l.text !== '')
    const existing = new Set(trustEntries.value.map((e) => e.value.trim()).filter((v) => v !== ''))
    const outcome = computeImportOutcome(existing, lines, (t) => parseIpListEntryLine(t, isValidCidr))
    trustSaving.value = true
    let added = 0
    try {
      for (const entry of outcome.newEntries) {
        try {
          await request.post(`/security/ip-lists/${trustListId.value}/ips`, { value: entry.value })
          added += 1
        } catch {
          // 单条失败不中断整批；拦截器已提示
        }
      }
      await loadTrustEntries(trustListId.value)
      if (added > 0) {
        toast.success(t('app.security.scenarios.settings.trust.importDone', { count: added }))
      }
      if (outcome.invalidLines.length > 0) {
        toast.warning(t('common.app.views.secRules.msgs.importDoneWithInvalid', {
          count: added, invalid: outcome.invalidLines.length,
          lines: outcome.invalidLines.slice(0, 10).join('、') + (outcome.invalidLines.length > 10 ? t('common.app.views.secRules.msgs.etcSuffix') : ''),
        }))
      }
    } finally {
      trustSaving.value = false
    }
  }
  reader.readAsText(file)
}

const actionLabel = (action: string): string => scenarioWord(`app.security.scenarios.settings.action.${action}`, action)

const asStringList = (value: unknown): string[] =>
  Array.isArray(value) ? value.filter((item): item is string => typeof item === 'string' && item.trim() !== '').map((item) => item.trim()) : []

const asNumberList = (value: unknown): number[] =>
  Array.isArray(value)
    ? value
        .map((item) => (typeof item === 'number' ? item : Number(item)))
        .filter((item) => Number.isInteger(item) && item >= 400 && item <= 499)
    : []

/** 本场景的次数阈值是否由档位给（4xx 异常限流）：是则参数页签只剩「单项覆盖」，留空跟档。 */

/** 档位给的次数阈值（strength_levels 里当前生效档的 error_rate_count）。 */


/** 误报 / 敏感文件类别目录（后端单源）。 */
const fpCategories = computed(() => props.entry.false_positive_categories ?? [])
const sfCategories = computed(() => props.entry.sensitive_file_categories ?? [])

/** 等待室生效值（后端 scale_effective 按规模档 × 强度算；取业务型档作展示）：
 * 用户留空即跟随它，不在前端算。 */
const waitingRoomEffective = (field: 'max_active' | 'capacity'): number => {
  const business = props.scaleEffective[1]
  if (!business) return 0
  return field === 'max_active' ? business.max_active : business.queue_capacity
}

/** 目录默认参数里的数值（后端 DefaultParams 单源；缺键回落 0——后端对 0 按默认处理）。 */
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
    draft.attack_types = asStringList(params.attack_types)
    draft.protected_extensions = asStringList(params.protected_extensions)
    draft.allowed_origins = asStringList(params.allowed_origins)
    draft.methods = asStringList(params.methods)
    draft.trigger_action = typeof params.trigger_action === 'string' && params.trigger_action !== '' ? params.trigger_action : (props.entry.key === 'cc' ? 'challenge' : 'reject')
    draft.human_verify_type = params.human_verify_type === 'js' ? 'js' : 'slider'
    draftLevel.value = props.level
    draftMode.value = props.mode
    activeStep.value = visibleSteps.value[0]?.key ?? ''
    draft.entries = asEntries(params.entries)
    draft.login_paths = asStringList(params.login_paths)
    draft.status_codes = asNumberList(params.status_codes)
    draft.max_active = asNumber(params.max_active, defaultValue('max_active'))
    draft.capacity = asNumber(params.capacity, defaultValue('capacity'))
    draft.regions = asStringList(params.regions)
    draft.geo_mode = params.geo_mode === 'allow' ? 'allow' : 'deny'
    draft.crawler_exempt = params.crawler_exempt === true
    draft.crawler_engines = asStringList(params.crawler_engines)
    draft.exempt_paths = asStringList(params.exempt_paths)
    draft.block_page = typeof params.block_page === 'number' && Number.isInteger(params.block_page) && params.block_page >= 0 ? params.block_page : 0
    draft.allowed_addresses = asStringList(params.allowed_addresses)
    draft.site_type = typeof params.site_type === 'string' && params.site_type !== '' ? params.site_type : 'general'
    draft.hide_server_tokens = typeof params.hide_server_tokens === 'boolean' ? params.hide_server_tokens : cur.hide_server_tokens === true
    draft.tp_strict = typeof params.strict === 'boolean' ? params.strict : cur.strict !== false
    draft.tp_headers = Array.isArray(params.tp_headers) ? asStringList(params.tp_headers) : asStringList(cur.tp_headers)
    draft.mfa_write_guard = typeof params.mfa_write_guard === 'boolean' ? params.mfa_write_guard : cur.mfa_write_guard === true
    draft.mfa_lockout_enabled = typeof params.mfa_lockout_enabled === 'boolean' ? params.mfa_lockout_enabled : cur.mfa_lockout_enabled === true
    draft.fp_categories = {}
    const chosen = Array.isArray(params.categories) ? (params.categories as string[]) : null
    for (const cat of props.entry.false_positive_categories ?? []) {
      draft.fp_categories[cat.key] = chosen ? chosen.includes(cat.key) : cat.default
    }
    draft.list_refs = scenarioThreatDefaultRefs(props.threatLists, params.list_refs)
    draft.acl_mode = params.acl_mode === 'allow' ? 'allow' : 'deny'
    draft.block_response_mode = params.block_response_mode === 'html' || params.block_response_mode === 'json' ? params.block_response_mode : 'auto'
    threatAdvOpen.value = false
    draft.sf_categories = {}
    const sfChosen = Array.isArray(params.categories) ? (params.categories as string[]) : null
    for (const cat of props.entry.sensitive_file_categories ?? []) {
      draft.sf_categories[cat.key] = sfChosen ? sfChosen.includes(cat.key) : true
    }
    for (const k of Object.keys(levelDraft)) delete levelDraft[k]
    Object.assign(levelDraft, scenarioInitialLevelParams(levelParamKeys.value, params, currentLevelDefaults.value))
    proxyPresetLabel.value = ''
    if (props.entry.settings.includes('block_page')) void loadBlockPages()
    if (props.entry.settings.includes('trust_entries') || props.entry.settings.includes('tp_ranges') || props.entry.settings.includes('list_refs')) void loadTrustLists()
    if (props.entry.settings.includes('list_refs')) void loadCustomIpLists()
  },
  { immediate: true },
)

const addEntry = (): void => {
  draft.entries.push({ path_prefixes: [], methods: [], window_sec: 600, max_requests: 60, status_codes: [], action: 'reject' })
}

const removeEntry = (index: number): void => {
  draft.entries.splice(index, 1)
}

const sameValue = (a: unknown, b: unknown): boolean => JSON.stringify(a) === JSON.stringify(b)
const writeIfChanged = (params: Record<string, unknown>, key: string, value: unknown, initial: unknown): void => {
  if (!sameValue(value, initial)) params[key] = value
  else delete params[key]
}

const confirmSettings = async (): Promise<void> => {
  if (props.entry.key === 'adminProtect' && panelTlsRef.value) {
    const tlsOk = await panelTlsRef.value.saveIfDirty()
    if (!tlsOk) return
  }
  const params: Record<string, unknown> = { ...(props.params ?? {}) }
  const cur = props.currentParams ?? {}
  const levelKeys = levelParamKeys.value
  for (const k of levelKeys) delete params[k]
  for (const k of levelKeys) delete params[k]
  if (props.entry.key === 'responseHeaders') { delete params.hsts; delete params.csp }

  for (const key of props.entry.settings) {
    if (levelKeys.includes(key)) continue
    if (key === 'attack_types') params.attack_types = [...draft.attack_types]
    else if (key === 'protected_extensions') params.protected_extensions = draft.protected_extensions.map((item) => item.trim()).filter((item) => item !== '')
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
    else if (key === 'window_sec') { if (draft.window_sec !== defaultValue('window_sec')) params.window_sec = draft.window_sec; else delete params.window_sec }
    else if (key === 'max_requests') { if (draft.max_requests > 0) params.max_requests = draft.max_requests; else delete params.max_requests }
    else if (key === 'status_codes') params.status_codes = draft.status_codes
    else if (key === 'max_active') { if (draft.max_active > 0) params.max_active = draft.max_active; else delete params.max_active }
    else if (key === 'capacity') { if (draft.capacity > 0) params.capacity = draft.capacity; else delete params.capacity }
    else if (key === 'regions') {
      params.regions = draft.regions.map((item) => item.trim()).filter((item) => item !== '')
      params.geo_mode = draft.geo_mode
    }
    else if (key === 'block_page') params.block_page = draft.block_page
    else if (key === 'list_refs') {
      const next = scenarioThreatSelectionParam(draft.list_refs, props.threatLists)
      if (next === null) delete params.list_refs
      else params.list_refs = next
    }
    else if (key === 'acl_mode') { if (draft.acl_mode !== 'deny') params.acl_mode = draft.acl_mode; else delete params.acl_mode }
    else if (key === 'block_response_mode') { if (draft.block_response_mode !== 'auto') params.block_response_mode = draft.block_response_mode; else delete params.block_response_mode }
    else if (key === 'crawler_exempt') params.crawler_exempt = draft.crawler_exempt
    else if (key === 'crawler_engines') params.crawler_engines = [...draft.crawler_engines]
    else if (key === 'allowed_addresses') params.allowed_addresses = draft.allowed_addresses.map((item) => item.trim()).filter((item) => item !== '')
    else if (key === 'autoban_threshold') { if (draft.autoban_threshold > 0) params.autoban_threshold = draft.autoban_threshold }
    else if (key === 'autoban_duration') { if (draft.autoban_duration !== '') params.autoban_duration = draft.autoban_duration }
    else if (key === 'fp_categories') {
      const selected = fpCategories.value.filter((cat) => draft.fp_categories[cat.key]).map((cat) => cat.key)
      const isDefault = fpCategories.value.every((cat) => (draft.fp_categories[cat.key] ?? false) === cat.default)
      if (isDefault) delete params.categories
      else params.categories = selected
    }
    else if (key === 'sf_categories') {
      const selected = sfCategories.value.filter((cat) => draft.sf_categories[cat.key]).map((cat) => cat.key)
      if (selected.length === sfCategories.value.length || selected.length === 0) delete params.categories
      else params.categories = selected
    }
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
    else if (key === 'hide_server_tokens') {
      const init = cur.hide_server_tokens === true
      writeIfChanged(params, 'hide_server_tokens', draft.hide_server_tokens, init)
    }
    else if (key === 'site_type') {
      if (draft.site_type !== 'general') params.site_type = draft.site_type
      else delete params.site_type
    }
  }
  Object.assign(params, scenarioCommitLevelParams(levelKeys, levelDraft, currentLevelDefaults.value))
  emit('save', params, draftLevel.value || props.level, draftMode.value)
  emit('update:visible', false)
}
</script>

<style scoped>
/* 档位参数只读值：普通正文色，与可编辑控件的文字同基线。 */
.level-param-value {
  color: var(--text-primary);
}
.scenario-inline-link { margin-left: var(--sp-8); }
.scenario-blockpage-fail { width: 100%; }
.mfa-scope-list { display: flex; flex-direction: column; gap: var(--sp-8); margin-top: var(--sp-8); }
.scenario-ti-field-body { width: 100%; }
.scenario-ti-list-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--sp-8); width: 100%; font-size: var(--fs-body); }
.scenario-ti-item { border: 1px solid var(--el-border-color-lighter); padding: var(--sp-6) var(--sp-12); }
.scenario-ti-list-row { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--sp-8); }
.scenario-ti-list-row :deep(.el-checkbox) { flex: 1 1 auto; min-width: 0; height: auto; align-items: flex-start; }
.scenario-ti-list-row :deep(.el-checkbox__label) { white-space: normal; overflow-wrap: anywhere; line-height: 1.4; min-width: 0; }
.scenario-ti-list-count { flex-shrink: 0; white-space: nowrap; font-size: var(--fs-note); color: var(--text-secondary); }
.scenario-ti-pro-tag { flex-shrink: 0; white-space: nowrap; font-size: var(--fs-note); color: var(--text-secondary); border: 1px solid var(--el-border-color-lighter); padding: 0 var(--sp-6); }
.scenario-ti-reason { font-size: var(--fs-note); color: var(--text-secondary); margin-top: var(--sp-2); }
.scenario-ti-adv-toggle { margin: var(--sp-4) 0 var(--sp-8) 0; }
/* 爬虫引擎多选与开关同行（DS-IN 同行控件间距）。 */
.scenario-crawler-engines { width: var(--form-control-w-mid); margin-left: var(--sp-12); }
/* 内置信任名单条目编辑：表格 + 添加行（DS-SN-18）。 */
.scenario-trust-table { width: 100%; }
.scenario-trust-add { display: flex; align-items: center; gap: var(--sp-8); margin-top: var(--sp-8); }
.scenario-trust-file { display: none; }
/* 条目表行内多值标签壳：32px 行内不撑破表格行高（DS-TB-14）。 */
.scenario-entry-tags { width: 100%; }
.scenario-entry-action { width: 96px; }
.scenario-entries-table { width: 100%; }
.scenario-entries-table :deep(.el-input-number--small) { width: 96px; }
/* 分步弹框（DS-SN-5 四轮裁定 2026-12-28）：顶部页签 + 内容区，内容横向铺满。 */
.scenario-settings-tabs { margin-bottom: var(--sp-8); }
.scenario-settings-tabs :deep(.el-tabs__header) { margin-bottom: 0; }
.scenario-settings-main { min-width: 0; }
/* 档位参数只读行：走表单标签栅格（el-form-item），不设宽度上限，值紧跟标签列。 */
.scenario-settings-level-params {
  margin-bottom: var(--sp-8);
}
.scenario-settings-level-params:last-child {
  margin-bottom: 0;
}
</style>
