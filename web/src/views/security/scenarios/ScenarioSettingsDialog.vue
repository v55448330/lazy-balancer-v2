<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-settings-dialog" width="min(960px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="Setting" :title="t('app.security.scenarios.settings.dialogTitle', { name: name })" tone="primary" />
    </template>

    <!-- 分步弹框（DS-SN-5 三轮 2026-12-28「全部执行」）：左步骤导航 + 右内容；
         一个弹框仍只有一个 el-form（DS-FORM），步骤只是可见性分组；档位参数常驻左栏底部。 -->
    <div class="scenario-settings-body">
      <aside class="scenario-settings-nav" :aria-label="t('app.security.scenarios.settings.step.nav')">
        <el-button
          v-for="stepItem in visibleSteps"
          :key="stepItem.key"
          size="small"
          link
          class="scenario-settings-nav-item"
          :class="{ 'is-active': activeStep === stepItem.key }"
          @click="activeStep = stepItem.key"
        >
          {{ t(stepItem.labelKey) }}
        </el-button>
        <div v-if="hasLevel && levelParamRows.length > 0" class="scenario-settings-nav-params">
          <div class="scenario-settings-nav-params-title">{{ t('app.security.scenarios.settings.levelParam.sectionTitle') }}</div>
          <div v-for="row in levelParamRows" :key="row.labelKey" class="level-param-row">
            <span class="level-param-label">{{ t(row.labelKey) }}</span>
            <span class="level-param-value">{{ row.text }}</span>
          </div>
        </div>
      </aside>
      <div class="scenario-settings-main">
    <el-form label-position="left" label-width="auto" :disabled="proLocked">
      <FormNote hint-layout="below" v-if="proLocked" :text="t('app.security.scenarios.settings.note.proRequired')" />
      <!-- 档位步（DS-SN-4）：档位驱动模板缺省；档位取值已在左栏常驻。 -->
      <div v-show="activeStep === 'level'">
      <el-form-item v-if="hasLevel" :label="t('app.security.scenarios.settings.label.level')">
        <el-radio-group :model-value="draftLevel" @update:model-value="onLevelChange">
          <el-radio-button v-for="levelKey in SCENARIO_STRENGTH_LEVELS" :key="levelKey" :value="levelKey">{{ strengthLevelLabel(levelKey) }}</el-radio-button>
        </el-radio-group>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.level')" />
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

      <el-form-item v-if="has('trigger_action')" v-show="activeStep === 'action'" :label="t('app.security.scenarios.settings.label.trigger_action')">
        <el-select v-model="draft.trigger_action" style="width: var(--form-control-w-short)">
          <el-option v-for="action in SCENARIO_ACTIONS" :key="action" :value="action" :label="actionLabel(action)" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.trigger_action')" />
      </el-form-item>

      <!-- 人机验证方式（契约 2026-12-28）：challenge 的子参数，与安全策略页同枚举。 -->
      <el-form-item v-if="has('human_verify_type') && draft.trigger_action === 'challenge'" v-show="activeStep === 'action'" :label="t('app.security.scenarios.settings.label.human_verify_type')">
        <el-radio-group v-model="draft.human_verify_type">
          <el-radio value="slider">{{ t('app.security.policies.human.typeSlider') }}</el-radio>
          <el-radio value="js">{{ t('app.security.policies.human.typeJs') }}</el-radio>
        </el-radio-group>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.human_verify_type')" />
      </el-form-item>

      <!-- 拦截页（契约 2026-12-28）：0 = 继承默认，说明带当前默认页名；数据来自拦截页目录，打开时加载。 -->
      <el-form-item v-if="has('block_page')" v-show="activeStep === 'action'" :label="t('app.security.scenarios.settings.label.block_page')">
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

      <!-- 信任地址（DS-SN-18）：引用名单多选（过滤系统名单与内置信任名单本身）。 -->
      <el-form-item v-if="has('trust_list_refs')" v-show="activeStep === 'scope'" :label="t('app.security.scenarios.settings.label.trust_list_refs')">
        <el-select v-model="draft.trust_list_refs" multiple filterable :placeholder="t('app.security.scenarios.settings.ph.trust_list_refs')" style="width: 100%">
          <el-option v-for="list in trustRefOptions" :key="list.id" :value="list.id" :label="list.name" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.trust_list_refs')" />
      </el-form-item>
      <!-- 响应安全头（DS-SN-16 修订）：基础三项与 HSTS 随强度档位（见上方档位参数），只保留 CSP 自定义。 -->
      <div v-if="has('csp')" v-show="activeStep === 'params'">
        <DialogSectionHeader :title="t('app.security.policies.responseHeaders.stepContent')" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.headersFollowLevel')" />
        <ResponseSecurityCSP
          :response_headers_csp_mode="draft.csp_mode"
          v-model:response_headers_csp_value="draft.csp_value"
          v-model:response_headers_csp_template="draft.csp_template"
          v-model:response_headers_csp_config="draft.csp_config"
          @update:response_headers_csp_mode="onCSPModeChange"
        />
      </div>
    </el-form>

    <!-- 内置信任名单条目（DS-SN-18）：立即生效的名单编辑（走既有名单条目接口），不属于意图参数、不走「确定」。 -->
    <div v-if="has('trust_list_refs')" v-show="activeStep === 'scope'">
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
  SCENARIO_LEVEL_SCENARIOS,
  SCENARIO_STRENGTH_LEVELS,
  SCENARIO_TRUST_LIST_NAME_KEY,
  SCENARIO_HTTP_METHODS,
  SCENARIO_STATUS_CODE_OPTIONS,
  crawlerEngineOptionLabel,
  scenarioCCPageOptions,
  scenarioLevelParamRows,
  scenarioNameLabel,
  scenarioPathRatePageOptions,
  scenarioWord,
  strengthLevelLabel,
} from './scenarioVocabulary.ts'
import type { ScenarioStrengthLevelItem } from './scenarioVocabulary.ts'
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
  trust_list_refs: number[]
  allowed_addresses: string[]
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
  /** 专业版授权已激活（虚拟补丁参数未授权前禁编辑）。 */
  licensePro: boolean
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  save: [params: Record<string, unknown>, level: string]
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
  trust_list_refs: [],
  allowed_addresses: [],
  csp_mode: 'off',
  csp_value: '',
  csp_template: 'custom',
  csp_config: '{}',
})

const has = (key: string): boolean => props.entry.settings.includes(key)

// 强度档位（契约 2026-12-28）：带档位的场景在弹框顶部选档；响应安全头改档即套模板。
const hasLevel = computed(() => SCENARIO_LEVEL_SCENARIOS.includes(props.entry.key))
const draftLevel = ref(props.level)

const onLevelChange = (value: string | number | boolean | undefined): void => {
  draftLevel.value = String(value ?? '')
}

// 虚拟补丁未激活专业版授权前禁编辑（裁定 2026-12-28）。
const proLocked = computed(() => props.entry.key === 'virtualPatch' && !props.licensePro)

// 档位参数块：当前生效档的只读参数行，改档即刷新。
const levelParamRows = computed(() => {
  if (!hasLevel.value) return []
  const effective = draftLevel.value || props.level
  const item = props.levels.find((entry) => entry.level === effective)
  return item ? scenarioLevelParamRows(props.entry.key, item) : []
})

// 分步（DS-SN-5 三轮 2026-12-28「全部执行」）：键→步骤映射；场景没有的步骤不进导航。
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
  trust_list_refs: 'scope',
  allowed_addresses: 'scope',
  window_sec: 'params',
  max_requests: 'params',
  max_active: 'params',
  capacity: 'params',
  csp: 'params',
}
const activeStep = ref('level')
// 展示词表查表过 hasOwn（库键守卫）；场景没有的步骤不进导航。
const stepOf = (key: string): 'action' | 'scope' | 'params' | undefined => (hasOwn(SETTING_STEP_KEYS, key) ? SETTING_STEP_KEYS[key] : undefined)
const visibleSteps = computed(() => {
  const steps: { key: string; labelKey: string }[] = []
  if (hasLevel.value) steps.push({ key: 'level', labelKey: 'app.security.scenarios.settings.step.level' })
  if (props.entry.settings.some((key) => stepOf(key) === 'action')) steps.push({ key: 'action', labelKey: 'app.security.scenarios.settings.step.action' })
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

const trustRefOptions = ref<TrustListOption[]>([])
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
    const lists = res.data ?? []
    // 引用选项 = 非系统名单且不是内置信任名单本身（DS-SN-18）。
    trustRefOptions.value = lists.filter((list) => !list.system && list.name_key !== SCENARIO_TRUST_LIST_NAME_KEY)
    const trust = lists.find((list) => list.name_key === SCENARIO_TRUST_LIST_NAME_KEY)
    trustListId.value = trust?.id ?? 0
    if (trustListId.value > 0) await loadTrustEntries(trustListId.value)
  } catch {
    trustRefOptions.value = []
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
    draft.trust_list_refs = Array.isArray(params.trust_list_refs)
      ? params.trust_list_refs.map((item) => (typeof item === 'number' ? item : Number(item))).filter((item) => Number.isInteger(item) && item > 0)
      : []
    draft.allowed_addresses = asStringList(params.allowed_addresses)
    // 弹框数据源：拦截页目录与名单目录按需加载（打开时一次，失败静默退化）。
    if (props.entry.settings.includes('block_page')) void loadBlockPages()
    if (props.entry.settings.includes('trust_list_refs')) void loadTrustLists()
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
  const params: Record<string, unknown> = {}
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
    else if (key === 'trust_list_refs') params.trust_list_refs = [...draft.trust_list_refs]
    else if (key === 'allowed_addresses') params.allowed_addresses = draft.allowed_addresses.map((item) => item.trim()).filter((item) => item !== '')
    else if (key === 'csp') {
      params.csp = { mode: draft.csp_mode, template: draft.csp_template, value: draft.csp_value, config: draft.csp_config }
    }
  }
  emit('save', params, draftLevel.value || props.level)
  emit('update:visible', false)
}
</script>

<style scoped>
/* 档位参数只读行（DS-FM 说明位：标签左、值右，单行一项）。 */
.level-param-row {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  gap: 16px;
  padding: 2px 0;
}
.level-param-label {
  color: var(--text-muted);
}
/* 爬虫引擎多选与开关同行（DS-IN 同行控件间距）。 */
.scenario-crawler-engines { width: var(--form-control-w-mid); margin-left: var(--sp-12); }
/* 内置信任名单条目编辑：表格 + 添加行（DS-SN-18）。 */
.scenario-trust-table { width: 100%; }
.scenario-trust-add { display: flex; align-items: center; gap: var(--sp-8); margin-top: var(--sp-8); }
/* 条目表行内多值标签壳：32px 行内不撑破表格行高（DS-TB-14）。 */
.scenario-entry-tags { width: 100%; }
.scenario-entry-action { width: 96px; }
.scenario-entries-table { width: 100%; }
.scenario-entries-table :deep(.el-input-number--small) { width: 96px; }
/* 分步弹框（DS-SN-5 三轮）：左导航 148px + 右内容；窄屏导航转顶部横排。 */
.scenario-settings-body { display: flex; gap: var(--sp-16, 16px); min-height: 0; }
.scenario-settings-nav {
  width: 148px;
  flex: none;
  display: flex;
  flex-direction: column;
  gap: var(--sp-4, 4px);
  border-right: 1px solid var(--border-subtle);
  padding-right: var(--sp-8, 8px);
}
.scenario-settings-nav-item {
  width: 100%;
  justify-content: flex-start;
  margin: 0;
  padding: 6px var(--sp-8, 8px);
  font-size: var(--fs-body);
  color: var(--text-regular, var(--text-secondary));
}
.scenario-settings-nav-item:hover { background: var(--surface-hover); }
.scenario-settings-nav-item.is-active {
  background: var(--surface-note);
  color: var(--text-primary);
  font-weight: 600;
}
.scenario-settings-nav-params {
  margin-top: auto;
  border-top: 1px solid var(--border-subtle);
  padding-top: var(--sp-8, 8px);
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.scenario-settings-nav-params-title { font-size: var(--fs-note); color: var(--text-muted); }
.scenario-settings-main { flex: 1; min-width: 0; }
@media (max-width: 768px) {
  .scenario-settings-body { flex-direction: column; }
  .scenario-settings-nav {
    width: 100%;
    flex-direction: row;
    flex-wrap: wrap;
    border-right: none;
    border-bottom: 1px solid var(--border-subtle);
    padding-right: 0;
    padding-bottom: var(--sp-8, 8px);
  }
  .scenario-settings-nav-params { margin-top: 0; border-top: none; }
}
</style>
