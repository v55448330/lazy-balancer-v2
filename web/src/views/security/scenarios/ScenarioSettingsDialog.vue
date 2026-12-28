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
      <template v-if="hasLevel && levelParamRows.length > 0">
      <DialogSectionHeader :title="t('app.security.scenarios.settings.levelParam.sectionTitle')" />
      <el-form-item v-for="row in levelParamRows" :key="row.labelKey" class="scenario-settings-level-params" :label="t(row.labelKey)">
        <span class="level-param-value">{{ row.text }}</span>
      </el-form-item>
      </template>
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
            :label="row.compatible ? row.page.name : `${row.page.name} · ${t('app.security.scenarios.settings.blockPageMissing', { widget: row.missing })}`"
            :disabled="!row.compatible"
          />
        </el-select>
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

      <el-form-item v-if="has('status_codes')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.status_codes')">
        <el-select v-model="draft.status_codes" multiple filterable allow-create default-first-option style="width: 100%">
          <el-option v-for="codeOption in SCENARIO_STATUS_CODE_OPTIONS" :key="codeOption" :value="codeOption" :label="String(codeOption)" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.status_codes')" />
      </el-form-item>

      <!-- 4xx 异常限流消费档位：窗口固定 60 秒，次数由档位给；两项改为「单项覆盖」——留空（0）= 跟档，
           填写即固定（后端 >0 才覆盖）。分路径限流无档位，仍是必填数值。 -->
      <el-form-item v-if="has('window_sec') && !followsLevel" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.label.window_sec')">
        <el-input-number v-model="draft.window_sec" :min="1" :max="86400" :value-on-clear="defaultValue('window_sec') || 1" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.window_sec')" />
      </el-form-item>

      <el-form-item v-if="has('max_requests') && !followsLevel" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.label.max_requests')">
        <el-input-number v-model="draft.max_requests" :min="1" :max="100000" :value-on-clear="defaultValue('max_requests') || 1" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.max_requests')" />
      </el-form-item>

      <el-form-item v-if="has('max_requests') && followsLevel" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.label.max_requests')">
        <el-input-number v-model="draft.max_requests" :min="0" :max="100000" :value-on-clear="0" :placeholder="String(levelMaxRequests)" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.max_requests_follow')" />
      </el-form-item>

      <el-form-item v-if="has('autoban_threshold')" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.levelParam.autobanThreshold')">
        <el-input-number v-model="draft.autoban_threshold" :min="1" :max="10000" :value-on-clear="0" :placeholder="String(levelParamRows.find((row) => row.labelKey.endsWith('.autobanThreshold'))?.text ?? '')" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.autoban_override')" />
      </el-form-item>

      <el-form-item v-if="has('autoban_duration')" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.levelParam.autobanDuration')">
        <el-select v-model="draft.autoban_duration" clearable style="width: var(--form-control-w-short)" :placeholder="levelParamRows.find((row) => row.labelKey.endsWith('.autobanDuration'))?.text ?? ''">
          <el-option v-for="d in AUTOBAN_DURATIONS" :key="d" :value="d" :label="autobanDurationLabel(d)" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.autoban_override')" />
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

      <!-- 响应安全头：站点类型决定内容安全策略模板；HSTS / CSP / 嵌入限制由「站点类型 ×
           强度档」给出推荐值（生效参数行直取后端，前端不持有映射）。不进高级、不动 CSP
           时确定不写 csp 键——推荐值由后端模板产出。 -->
      <el-form-item v-if="has('site_type')" v-show="activeStep === 'level'" :label="t('app.security.scenarios.settings.label.siteType')">
        <el-radio-group v-model="draft.site_type">
          <el-radio-button v-for="option in scenarioSiteTypeOptions" :key="option.value" :value="option.value">{{ option.label }}</el-radio-button>
        </el-radio-group>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.siteTypeNote.' + (draft.site_type || 'general'))" />
      </el-form-item>
      <el-form-item v-if="has('csp')" v-show="activeStep === 'level'" :label="t('app.security.scenarios.settings.label.hide_server_tokens')">
        <el-switch v-model="draft.hide_server_tokens" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.hide_server_tokens')" />
      </el-form-item>
      <template v-if="has('csp') && headersEffectiveRows.length > 0">
        <DialogSectionHeader :title="t('app.security.scenarios.settings.levelParam.sectionTitle')" />
        <el-form-item v-for="row in headersEffectiveRows" :key="row[0]" class="scenario-settings-level-params" :label="t(row[0])">
          <span class="level-param-value">{{ row[1] }}</span>
        </el-form-item>
      </template>
      <div v-if="has('csp')" v-show="activeStep === 'level'">
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.headersScope')" />
        <el-collapse v-model="headersAdvancedOpen" class="scenario-headers-advanced">
          <el-collapse-item :title="t('app.security.scenarios.settings.headersAdvanced')" name="advanced">
            <ResponseSecurityCSP
              :response_headers_csp_mode="draft.csp_mode"
              v-model:response_headers_csp_value="draft.csp_value"
              v-model:response_headers_csp_template="draft.csp_template"
              v-model:response_headers_csp_config="draft.csp_config"
              @update:response_headers_csp_mode="onCSPModeChange"
            />
          </el-collapse-item>
        </el-collapse>
      </div>

      <!-- 误报优化 / 敏感文件：按类别复选（类别目录来自后端）；前者勾选 = 不再拦，后者勾选 = 拦。 -->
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
      <div v-if="has('tp_strict')" v-show="activeStep === 'scope'">
        <el-form-item :label="t('app.security.scenarios.settings.label.tp_strict')">
          <el-switch v-model="draft.tp_strict" />
          <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.tp_strict')" />
        </el-form-item>
      </div>
      </div>
    </div>

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
      <el-button size="default" type="primary" @click="confirmSettings">{{ t('app.security.scenarios.common.confirm') }}</el-button>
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
import { Setting } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import ResponseSecurityCSP from '@/components/security/ResponseSecurityCSP.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import { request } from '@/utils/api'
import type { APIResponse } from '@/types'
import { buildResponseSecurityCSPValue, defaultResponseSecurityCSPConfig, serializeResponseSecurityCSPConfig, type ResponseSecurityCSPMode, type ResponseSecurityCSPTemplate } from '@/utils/responseSecurityCSP'
import {
  SCENARIO_ACTIONS,
  SCENARIO_CRAWLER_ENGINE_OPTIONS,
  SCENARIO_MODES,
  SCENARIO_STRENGTH_LEVELS,
  SCENARIO_OWNED_LIST_NAME_KEYS,
  SCENARIO_OWNED_EDITOR_WORD_PREFIX,
  scenarioThreatListCards,
  scenarioThreatDefaultRefs,
  scenarioThreatSelectionParam,
  SCENARIO_HTTP_METHODS,
  SCENARIO_STATUS_CODE_OPTIONS,
  crawlerEngineOptionLabel,
  scenarioPageCompat,
  scenarioPageRequiredPlaceholder,
  scenarioLevelParamRows,
  scenarioModeLabel,
  scenarioScaleEffectiveRows,
  scenarioSiteTypeOptions,
  scenarioHeadersEffectiveRows,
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
interface BlockPageOption { id: number; name: string; is_default: boolean; content?: string }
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
  csp_mode: ResponseSecurityCSPMode
  csp_value: string
  csp_template: ResponseSecurityCSPTemplate
  csp_config: string
  site_type: string
  hide_server_tokens: boolean
  fp_categories: Record<string, boolean>
  sf_categories: Record<string, boolean>
  tp_strict: boolean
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
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  save: [params: Record<string, unknown>, level: string, mode: string]
}>()

const { t } = useI18n()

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
  window_sec: 600,
  max_requests: 60,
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
  csp_mode: 'off',
  csp_value: '',
  csp_template: 'custom',
  csp_config: '{}',
  site_type: 'general',
  hide_server_tokens: false,
  fp_categories: {},
  sf_categories: {},
  tp_strict: false,
  list_refs: [],
  acl_mode: 'deny',
  block_response_mode: 'auto',
})
const threatAdvOpen = ref(false)
const threatListCards = computed(() => scenarioThreatListCards(props.threatLists))

/** 高级折叠（CSP 向导）：默认收起；展开并改过 CSP 才在确定时写 csp 键。 */
const headersAdvancedOpen = ref<string[]>([])
/** 用户在本次弹框里是否改动了 CSP（进高级才算；未改不写 csp 键，由后端推荐值决定）。 */
const cspTouched = ref(false)

const has = (key: string): boolean => props.entry.settings.includes(key)

// 强度档位（契约 2026-12-28）：带档位的场景在弹框顶部选档。
// 能力判定读后端目录标志（单一事实源）：模板不消费档位的场景不渲染档位选择器，
// 否则用户选了档却什么都没变。
const hasLevel = computed(() => props.entry.has_strength)
const draftLevel = ref(props.level)
// 处置模式草稿（四轮裁定）：拦截 / 仅观察；确定时随参数一起回传，页面写 mode_overrides。
const draftMode = ref(props.mode)

const onLevelChange = (value: string | number | boolean | undefined): void => {
  draftLevel.value = String(value ?? '')
}

// 档位参数块：当前生效档的只读参数行，改档即刷新。
const levelParamRows = computed(() => {
  if (!hasLevel.value) return []
  const effective = draftLevel.value || props.level
  const item = props.levels.find((entry) => entry.level === effective)
  if (!item) return []
  const rows = [...scenarioLevelParamRows(props.entry.key, item)]
  // 规模档生效参数：CC 按四档规模各显示一行推荐值。已存档 = 草稿档时值直取后端
  // scale_effective；用户正在改档时用新档倍率做显示层预览（基准 × 新倍率，与后端
  // 同一公式 ceil），保存后仍以后端产出为准。
  if (props.entry.key === 'cc' || props.entry.key === 'waitingRoom') {
    const stored = props.levels.find((entry) => entry.level === props.level)
    const preview = stored && stored.level !== item.level
      ? { cc: item.cc_multiplier / stored.cc_multiplier, wait: item.waiting_room_multiplier / stored.waiting_room_multiplier }
      : null
    for (const row of scenarioScaleEffectiveRows(props.scales, props.scaleEffective, preview, props.entry.key)) {
      rows.push({ labelKey: row.labelKey, text: row.text })
    }
  }
  return rows
})

// 分步（DS-SN-5 四轮裁定 2026-12-28）：键→步骤映射；场景没有的步骤不进页签。
// 自动封禁的两个覆盖项归「参数」页签；它们只覆盖档位值，未填则跟随档位。
const SETTING_STEP_KEYS: Record<string, 'action' | 'scope' | 'params'> = {
  trigger_action: 'action',
  human_verify_type: 'action',
  block_page: 'action',
  protected_extensions: 'scope',
  allowed_origins: 'scope',
  methods: 'scope',
  entries: 'scope',
  login_paths: 'scope',
  exempt_paths: 'scope',
  status_codes: 'scope',
  fp_categories: 'scope',
  sf_categories: 'scope',
  tp_ranges: 'scope',
  tp_strict: 'scope',
  regions: 'scope',
  crawler_exempt: 'scope',
  trust_entries: 'scope',
  allowed_addresses: 'scope',
  window_sec: 'params',
  max_requests: 'params',
  max_active: 'params',
  capacity: 'params',
  // site_type / csp 不进页签映射：响应安全头的站点类型、档位、生效参数与高级折叠
  //（CSP 向导）固定渲染在「档位与处置」页签，由 hasLevel 页签承载。
  autoban_threshold: 'params',
  autoban_duration: 'params',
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
const defaultBlockPageName = computed(() => blockPages.value.find((page) => page.is_default)?.name ?? '—')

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
  try {
    const res = await request.get<APIResponse<BlockPageOption[]>>('/security/block-pages', { silent: true })
    blockPages.value = res.data ?? []
  } catch {
    blockPages.value = []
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
const followsLevel = computed(() => props.entry.key === 'errorRateLimit')
/** 档位给的次数阈值（strength_levels 里当前生效档的 error_rate_count）。 */
const levelMaxRequests = computed(() => props.levels.find((entry) => entry.level === (draftLevel.value || props.level))?.error_rate_count ?? 0)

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
    draft.window_sec = asNumber(params.window_sec, defaultValue('window_sec'))
    draft.max_requests = asNumber(params.max_requests, followsLevel.value ? 0 : defaultValue('max_requests'))
    draft.max_active = asNumber(params.max_active, defaultValue('max_active'))
    draft.capacity = asNumber(params.capacity, defaultValue('capacity'))
    draft.regions = asStringList(params.regions)
    draft.geo_mode = params.geo_mode === 'allow' ? 'allow' : 'deny'
    draft.crawler_exempt = params.crawler_exempt === true
    draft.crawler_engines = asStringList(params.crawler_engines)
    draft.exempt_paths = asStringList(params.exempt_paths)
    draft.block_page = typeof params.block_page === 'number' && Number.isInteger(params.block_page) && params.block_page >= 0 ? params.block_page : 0
    draft.allowed_addresses = asStringList(params.allowed_addresses)
    // 自动封禁覆盖项：正数 / 非空串才算已覆盖，否则保持未覆盖。
    draft.autoban_threshold = typeof params.autoban_threshold === 'number' && Number.isInteger(params.autoban_threshold) && params.autoban_threshold > 0 ? params.autoban_threshold : 0
    draft.autoban_duration = typeof params.autoban_duration === 'string' && params.autoban_duration !== '' ? params.autoban_duration : ''
    // 弹框数据源：拦截页目录与名单目录按需加载（打开时一次，失败静默退化）。
    if (props.entry.settings.includes('block_page')) void loadBlockPages()
    if (props.entry.settings.includes('trust_entries') || props.entry.settings.includes('tp_ranges')) void loadTrustLists()
    // 响应安全头：显式 csp 参数存在时按参数显示；否则高级折叠里显示的是后端
    // 当前推荐值（与生效参数行同源），否则会出现「生效参数说仅报告、开关却是关」的矛盾。
    const csp = (params.csp ?? {}) as Record<string, unknown>
    const hasExplicitCsp = hasOwn(params, 'csp')
    const eff = props.headersEffective
    const mode = csp.mode === 'report-only' || csp.mode === 'enforce' ? csp.mode
      : !hasExplicitCsp && (eff.csp_mode === 'report-only' || eff.csp_mode === 'enforce') ? eff.csp_mode : 'off'
    const isTemplate = (value: unknown): value is ResponseSecurityCSPTemplate => value === 'custom' || value === 'general' || value === 'static' || value === 'api'
    const siteType = typeof params.site_type === 'string' && params.site_type !== '' ? params.site_type : 'general'
    const template = isTemplate(csp.template) ? csp.template
      : !hasExplicitCsp && isTemplate(eff.csp_template) && eff.csp_template !== 'custom' ? eff.csp_template : 'custom'
    // 策略串按站点类型对应的模板展开（站点类型三选一 = 三套模板，无 custom）。
    const siteTemplate: ResponseSecurityCSPTemplate = isTemplate(siteType) ? siteType : 'general'
    const config = defaultResponseSecurityCSPConfig(template === 'custom' ? siteTemplate : template)
    draft.csp_mode = mode
    draft.csp_value = typeof csp.value === 'string' && csp.value !== '' ? csp.value
      : mode !== 'off' ? buildResponseSecurityCSPValue(template === 'custom' ? siteTemplate : template, config, '') : ''
    draft.csp_template = template
    draft.csp_config = typeof csp.config === 'string' && csp.config !== '' ? csp.config : serializeResponseSecurityCSPConfig(config)
    draft.site_type = siteType
    draft.hide_server_tokens = eff.hide_server_tokens === true
    // 误报类别：缺省 = 目录默认勾选；有参数按参数。
    draft.fp_categories = {}
    const chosen = Array.isArray(params.categories) ? (params.categories as string[]) : null
    for (const cat of props.entry.false_positive_categories ?? []) {
      draft.fp_categories[cat.key] = chosen ? chosen.includes(cat.key) : cat.default
    }
    draft.tp_strict = params.strict === true
    draft.list_refs = scenarioThreatDefaultRefs(props.threatLists, params.list_refs)
    draft.acl_mode = params.acl_mode === 'allow' ? 'allow' : 'deny'
    draft.block_response_mode = params.block_response_mode === 'html' || params.block_response_mode === 'json' ? params.block_response_mode : 'auto'
    threatAdvOpen.value = false
    // 敏感文件类别：缺省全部勾选；有参数按参数。
    draft.sf_categories = {}
    const sfChosen = Array.isArray(params.categories) ? (params.categories as string[]) : null
    for (const cat of props.entry.sensitive_file_categories ?? []) {
      draft.sf_categories[cat.key] = sfChosen ? sfChosen.includes(cat.key) : true
    }
    headersAdvancedOpen.value = []
    cspTouched.value = hasExplicitCsp
  },
  // 父组件以 v-if 挂载本弹框且挂载时 visible 已为 true：没有 immediate 这个 watch 永不触发，
  // 已存配置不回填、拦截页 / 名单目录不请求，点确定会把用户配置覆盖成初值（2026-12-28 实测）。
  { immediate: true },
)

/** 响应安全头生效参数行（值直取后端 headers_effective；草稿档位 ≠ 已存档时新档由保存后
 * 的后端产出给出，行里先保持已存档的值）。 */
const headersEffectiveRows = computed(() => {
  if (props.entry.key !== 'responseHeaders') return []
  const item = props.levels.find((entry) => entry.level === (draftLevel.value || props.level))
  const stored = props.levels.find((entry) => entry.level === props.level)
  if (item && stored && item.level !== stored.level) return [] // 改档中：不显示过期值
  return scenarioHeadersEffectiveRows(props.headersEffective)
})

// CSP 从关到开时给「通用」模板作起点（与策略向导同一处理：先展开成值，用户再改）。
const onCSPModeChange = (mode: ResponseSecurityCSPMode): void => {
  cspTouched.value = true
  if (mode !== 'off' && draft.csp_value.trim() === '') {
    const config = defaultResponseSecurityCSPConfig('general')
    draft.csp_template = 'general'
    draft.csp_config = serializeResponseSecurityCSPConfig(config)
    draft.csp_value = buildResponseSecurityCSPValue('general', config, draft.csp_value)
  }
  draft.csp_mode = mode
}

const addEntry = (): void => {
  draft.entries.push({ path_prefixes: [], methods: [], window_sec: 600, max_requests: 60, status_codes: [], action: 'reject' })
}

const removeEntry = (index: number): void => {
  draft.entries.splice(index, 1)
}

const confirmSettings = (): void => {
  // 基线=该场景现有参数：不在 entry.settings 里的存量键原样透传。场景收窄了入口
  //（如信任地址不再提供「引用名单」）时，已保存的配置不能被「确定」静默清空。
  const params: Record<string, unknown> = { ...(props.params ?? {}) }
  for (const key of props.entry.settings) {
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
    else if (key === 'status_codes') params.status_codes = draft.status_codes.map((code) => Number(code)).filter((code) => Number.isInteger(code) && code >= 400 && code <= 499)
    // 数值项「回退 = 删键」：等于目录默认（或等待室按规模档算、无默认登记）时不写键，
    // 后端按默认 / 规模档处理——否则打开弹框点一次确定就落一个「自定义」，回不到标准。
    else if (key === 'window_sec') { if (draft.window_sec !== defaultValue('window_sec')) params.window_sec = draft.window_sec; else delete params.window_sec }
    else if (key === 'max_requests') {
      if (followsLevel.value) { if (draft.max_requests > 0) params.max_requests = draft.max_requests; else delete params.max_requests }
      else if (draft.max_requests !== defaultValue('max_requests')) params.max_requests = draft.max_requests
      else delete params.max_requests
    }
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
    else if (key === 'exempt_paths') params.exempt_paths = draft.exempt_paths.map((item) => item.trim()).filter((item) => item.startsWith('/'))
    else if (key === 'allowed_addresses') params.allowed_addresses = draft.allowed_addresses.map((item) => item.trim()).filter((item) => item !== '')
    // 自动封禁覆盖项：未覆盖（0 / 空串）不写键，由后端取档位值。
    else if (key === 'autoban_threshold') { if (draft.autoban_threshold > 0) params.autoban_threshold = draft.autoban_threshold }
    else if (key === 'autoban_duration') { if (draft.autoban_duration !== '') params.autoban_duration = draft.autoban_duration }
    else if (key === 'fp_categories') {
      const selected = fpCategories.value.filter((cat) => draft.fp_categories[cat.key]).map((cat) => cat.key)
      const isDefault = fpCategories.value.every((cat) => (draft.fp_categories[cat.key] ?? false) === cat.default)
      // 等于目录默认不写键（回退 = 删键）。
      if (isDefault) delete params.categories
      else params.categories = selected
    }
    else if (key === 'tp_strict') {
      if (draft.tp_strict) params.strict = true
      else delete params.strict
    }
    else if (key === 'sf_categories') {
      const selected = sfCategories.value.filter((cat) => draft.sf_categories[cat.key]).map((cat) => cat.key)
      // 全选 = 目录默认 → 删键；一类都不选等于关场景，后端会拒，这里不写空清单。
      if (selected.length === sfCategories.value.length || selected.length === 0) delete params.categories
      else params.categories = selected
    }
    else if (key === 'site_type') {
      if (draft.site_type !== 'general') params.site_type = draft.site_type
      else delete params.site_type
    }
    else if (key === 'csp') {
      // 进高级改过 CSP 才写键；否则删键（含存量 off 值——旧弹框曾无条件写入 csp，
      // 那会把后端的档位推荐值压成「不管理」），由后端「站点类型 × 档位」决定。
      if (cspTouched.value) params.csp = { mode: draft.csp_mode, template: draft.csp_template, value: draft.csp_value, config: draft.csp_config }
      else delete params.csp
      // 隐藏服务器标识（并入项）：与生效值不同才写参数（显式开 / 关），未动不写——不动全局列。
      if (draft.hide_server_tokens !== props.headersEffective.hide_server_tokens) params.hide_server_tokens = draft.hide_server_tokens
      else delete params.hide_server_tokens
    }
  }
  emit('save', params, draftLevel.value || props.level, draftMode.value)
  emit('update:visible', false)
}
</script>

<style scoped>
/* 档位参数只读值：普通正文色，与可编辑控件的文字同基线。 */
.level-param-value {
  color: var(--text-primary);
}
/* 响应安全头高级折叠（复用自动封禁高级的折叠形态）。 */
.scenario-headers-advanced :deep(.el-collapse-item__header) { font-size: var(--fs-base); font-weight: 600; }
.scenario-headers-advanced :deep(.el-collapse-item__content) { padding-bottom: var(--sp-8); }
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
