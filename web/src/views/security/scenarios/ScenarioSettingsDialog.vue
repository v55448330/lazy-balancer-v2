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

      <!-- 拦截页（契约 2026-12-28）：0 = 继承默认，说明带当前默认页名；数据来自拦截页目录，打开时加载。 -->
      <el-form-item v-if="has('block_page')" v-show="activeStep === 'level'" :label="t('app.security.scenarios.settings.label.block_page')">
        <el-select v-model="draft.block_page" style="width: var(--form-control-w-mid)" :aria-label="t('app.security.scenarios.settings.label.block_page')">
          <el-option :value="0" :label="t('app.security.scenarios.settings.inheritBlockPage')" />
          <el-option v-for="page in blockPageOptions" :key="page.id" :value="page.id" :label="page.name" />
        </el-select>
        <FormNote hint-layout="below" :text="t(`app.security.scenarios.settings.note.${blockPageNoteKey}`, { name: defaultBlockPageName })" />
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

      <el-form-item v-if="has('window_sec')" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.label.window_sec')">
        <el-input-number v-model="draft.window_sec" :min="1" :max="86400" :value-on-clear="600" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.window_sec')" />
      </el-form-item>

      <el-form-item v-if="has('max_requests')" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.label.max_requests')">
        <el-input-number v-model="draft.max_requests" :min="1" :max="100000" :value-on-clear="60" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.max_requests')" />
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
        <el-input-number v-model="draft.max_active" :min="1" :max="1000000" :value-on-clear="500" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.max_active')" />
      </el-form-item>

      <el-form-item v-if="has('capacity')" v-show="activeStep === 'params'" :label="t('app.security.scenarios.settings.label.capacity')">
        <el-input-number v-model="draft.capacity" :min="1" :max="10000000" :value-on-clear="5000" controls-position="right" style="width: var(--form-control-w-short)" />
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

      <!-- 响应安全头（DS-SN-16 修订）：三项基础头固定开启、不随档位变化（本场景无档位）；
           HSTS 不自动开启（取决于部署形态）；此处只配置 CSP。 -->
      <div v-if="has('csp')" v-show="activeStep === 'params'">
        <DialogSectionHeader :title="t('app.security.policies.responseHeaders.stepContent')" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.headersScope')" />
        <ResponseSecurityCSP
          :response_headers_csp_mode="draft.csp_mode"
          v-model:response_headers_csp_value="draft.csp_value"
          v-model:response_headers_csp_template="draft.csp_template"
          v-model:response_headers_csp_config="draft.csp_config"
          @update:response_headers_csp_mode="onCSPModeChange"
        />
      </div>
    </el-form>

    <!-- 信任地址 = 固定名单的条目编辑（裁定 2026-12-28）：内置「信任名单地址列表」强制引用、不可删除，
         用户只编辑它的条目（增删 / 导入 / 导出），不在场景里选引用名单。条目立即生效（走既有名单条目接口），
         不属于意图参数、不走「确定」。 -->
    <div v-if="has('trust_entries')" v-show="activeStep === 'scope'">
      <DialogSectionHeader :title="t('app.security.scenarios.settings.trust.sectionTitle')" />
      <el-table class="ds-table scenario-trust-table" :data="trustEntries" stripe :empty-text="t('app.security.scenarios.settings.trust.empty')">
        <el-table-column prop="value" :label="t('app.security.scenarios.settings.trust.colAddress')" min-width="200" />
        <el-table-column :label="t('app.security.scenarios.settings.entry.colActions')" width="80">
          <template #default="{ row }">
            <div class="row-actions">
              <el-button size="small" link type="danger" :disabled="trustSaving" @click="removeTrustEntry((row as TrustListEntry).value)">{{ t('app.security.scenarios.settings.entry.remove') }}</el-button>
            </div>
          </template>
        </el-table-column>
      </el-table>
      <div class="scenario-trust-add">
        <el-input v-model="newTrustEntry" style="width: 320px" clearable :placeholder="t('app.security.scenarios.settings.trust.entryPh')" :aria-label="t('app.security.scenarios.settings.trust.entryPh')" @keyup.enter="addTrustEntry" />
        <el-button size="small" :loading="trustSaving" :disabled="trustListId === 0" @click="addTrustEntry">{{ t('app.security.scenarios.settings.trust.add') }}</el-button>
        <el-button size="small" :loading="trustSaving" :disabled="trustListId === 0" @click="importTrustInput?.click()">{{ t('app.security.scenarios.settings.trust.import') }}</el-button>
        <input ref="importTrustInput" type="file" accept=".csv,.txt" class="scenario-trust-file" @change="onImportTrustFile" />
        <el-button size="small" :disabled="trustEntries.length === 0" @click="exportTrustEntries">{{ t('app.security.scenarios.settings.trust.export') }}</el-button>
      </div>
      <FormNote block :text="t('app.security.scenarios.settings.trust.note')" />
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
  SCENARIO_TRUST_LIST_NAME_KEY,
  SCENARIO_HTTP_METHODS,
  SCENARIO_STATUS_CODE_OPTIONS,
  crawlerEngineOptionLabel,
  scenarioCCPageOptions,
  scenarioLevelParamRows,
  scenarioModeLabel,
  scenarioNameLabel,
  scenarioPathRatePageOptions,
  scenarioWord,
  strengthLevelLabel,
} from './scenarioVocabulary.ts'
import type { ScenarioStrengthLevelItem } from './scenarioVocabulary.ts'
import { AUTOBAN_DURATIONS, autobanDurationLabel } from '@/utils/autobanStatus'
import { isValidCidr } from '@/utils/ipAddress'
import { formatIpListEntryLine, parseIpListEntryLine } from '@/utils/ipListCsv'
import { computeImportOutcome, IP_LIST_IMPORT_MAX_BYTES } from '@/utils/ipListImport'
import { saveBlob } from '@/utils/download'
import { toast } from '@/utils/feedback'
import type { SecurityScenarioCatalogEntry } from '@/api/securityScenarios'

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
  /** 生效处置模式 = 覆盖 ?? 全局（四轮裁定：模式在弹框配置）。 */
  mode: string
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
  max_active: 500,
  capacity: 5000,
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
})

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
  return item ? scenarioLevelParamRows(props.entry.key, item) : []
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
  regions: 'scope',
  crawler_exempt: 'scope',
  trust_entries: 'scope',
  allowed_addresses: 'scope',
  window_sec: 'params',
  max_requests: 'params',
  max_active: 'params',
  capacity: 'params',
  csp: 'params',
  autoban_threshold: 'params',
  autoban_duration: 'params',
}
const activeStep = ref('level')
// 展示词表查表过 hasOwn（库键守卫）；场景没有的步骤不进页签。
const stepOf = (key: string): 'action' | 'scope' | 'params' | undefined => (hasOwn(SETTING_STEP_KEYS, key) ? SETTING_STEP_KEYS[key] : undefined)
const visibleSteps = computed(() => {
  // 第一页签只在「本场景真有档位 / 处置 / 触发动作之一」时出现；三者皆无的
  // 场景（13 个）只剩配置项页签，不再套同一个模板。
  const steps: { key: string; labelKey: string }[] = []
  if (hasLevel.value || props.entry.has_mode || props.entry.has_trigger_action) steps.push({ key: 'level', labelKey: 'app.security.scenarios.settings.step.levelAction' })
  if (props.entry.settings.some((key) => stepOf(key) === 'scope')) steps.push({ key: 'scope', labelKey: 'app.security.scenarios.settings.step.scope' })
  if (props.entry.settings.some((key) => stepOf(key) === 'params')) steps.push({ key: 'params', labelKey: 'app.security.scenarios.settings.step.params' })
  return steps
})

const blockPages = ref<BlockPageOption[]>([])
const defaultBlockPageName = computed(() => blockPages.value.find((page) => page.is_default)?.name ?? '—')

// 拦截页兼容过滤（契约 2026-12-28，与安全策略页同逻辑）：cc 按处置动作与验证方式，
// 分路径限流按条目动作并集；其它场景不过滤。所选页不再兼容时回落「继承默认」。
const blockPageOptions = computed<BlockPageOption[]>(() => {
  if (props.entry.key === 'cc') return scenarioCCPageOptions(blockPages.value, draft.trigger_action, draft.human_verify_type)
  if (props.entry.key === 'pathRateLimit') return scenarioPathRatePageOptions(blockPages.value, draft.entries)
  return [...blockPages.value]
})
const blockPageNoteKey = computed(() => (props.entry.key === 'cc' ? 'block_page_cc' : props.entry.key === 'pathRateLimit' ? 'block_page_path_rate' : 'block_page'))
watch(blockPageOptions, (options) => {
  if (has('block_page') && draft.block_page !== 0 && !options.some((page) => page.id === draft.block_page)) {
    draft.block_page = 0
  }
})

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
    const trust = (res.data ?? []).find((list) => list.name_key === SCENARIO_TRUST_LIST_NAME_KEY)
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
    activeStep.value = visibleSteps.value[0]?.key ?? 'level'
    draft.entries = asEntries(params.entries)
    draft.login_paths = asStringList(params.login_paths)
    draft.status_codes = asNumberList(params.status_codes)
    draft.window_sec = asNumber(params.window_sec, 600)
    draft.max_requests = asNumber(params.max_requests, 60)
    draft.max_active = asNumber(params.max_active, 500)
    draft.capacity = asNumber(params.capacity, 5000)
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
    if (props.entry.settings.includes('trust_entries')) void loadTrustLists()
    const csp = (params.csp ?? {}) as Record<string, unknown>
    draft.csp_mode = csp.mode === 'report-only' || csp.mode === 'enforce' ? csp.mode : 'off'
    draft.csp_value = typeof csp.value === 'string' ? csp.value : ''
    draft.csp_template = csp.template === 'custom' || csp.template === 'general' || csp.template === 'static' || csp.template === 'api' ? csp.template : 'custom'
    draft.csp_config = typeof csp.config === 'string' ? csp.config : '{}'
  },
)

// CSP 从关到开时给「通用」模板作起点（与策略向导同一处理：先展开成值，用户再改）。
const onCSPModeChange = (mode: ResponseSecurityCSPMode): void => {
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
    else if (key === 'window_sec') params.window_sec = draft.window_sec
    else if (key === 'max_requests') params.max_requests = draft.max_requests
    else if (key === 'max_active') params.max_active = draft.max_active
    else if (key === 'capacity') params.capacity = draft.capacity
    else if (key === 'regions') {
      params.regions = draft.regions.map((item) => item.trim()).filter((item) => item !== '')
      params.geo_mode = draft.geo_mode
    }
    else if (key === 'block_page') params.block_page = draft.block_page
    else if (key === 'crawler_exempt') params.crawler_exempt = draft.crawler_exempt
    else if (key === 'crawler_engines') params.crawler_engines = [...draft.crawler_engines]
    else if (key === 'exempt_paths') params.exempt_paths = draft.exempt_paths.map((item) => item.trim()).filter((item) => item.startsWith('/'))
    else if (key === 'allowed_addresses') params.allowed_addresses = draft.allowed_addresses.map((item) => item.trim()).filter((item) => item !== '')
    // 自动封禁覆盖项：未覆盖（0 / 空串）不写键，由后端取档位值。
    else if (key === 'autoban_threshold') { if (draft.autoban_threshold > 0) params.autoban_threshold = draft.autoban_threshold }
    else if (key === 'autoban_duration') { if (draft.autoban_duration !== '') params.autoban_duration = draft.autoban_duration }
    else if (key === 'csp') {
      params.csp = { mode: draft.csp_mode, template: draft.csp_template, value: draft.csp_value, config: draft.csp_config }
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
