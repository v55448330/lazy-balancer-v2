<template>
  <el-dialog :model-value="visible" class="dlg-form scenario-settings-dialog" width="min(960px, 94vw)" :close-on-click-modal="false" @update:model-value="emit('update:visible', $event)">
    <template #header>
      <DialogHeader :icon="Setting" :title="t('app.security.scenarios.settings.dialogTitle', { name: name })" tone="primary" />
    </template>

    <!-- 只按目录 settings 渲染业务参数（DS-SN-5）；强度阈值不出现在这里。
         一个弹框一个 el-form，左标签自适应（DS-FORM/DS-FM）。 -->
    <el-form label-position="left" label-width="auto">
      <!-- 攻击类型（按组选规则）已由场景规则弹框接管（DS-SN-10），这里不再重复入口。 -->

      <el-form-item v-if="has('protected_extensions')" :label="t('app.security.scenarios.settings.label.protected_extensions')">
        <el-select v-model="draft.protected_extensions" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.extensions')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.protected_extensions')" />
      </el-form-item>

      <el-form-item v-if="has('allowed_origins')" :label="t('app.security.scenarios.settings.label.allowed_origins')">
        <el-select v-model="draft.allowed_origins" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.origins')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.allowed_origins')" />
      </el-form-item>

      <el-form-item v-if="has('methods')" :label="t('app.security.scenarios.settings.label.methods')">
        <el-select v-model="draft.methods" multiple :placeholder="t('app.security.scenarios.settings.ph.methods')" style="width: 100%">
          <el-option v-for="method in SCENARIO_HTTP_METHODS" :key="method" :value="method" :label="method" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.methods')" />
      </el-form-item>

      <el-form-item v-if="has('trigger_action')" :label="t('app.security.scenarios.settings.label.trigger_action')">
        <el-select v-model="draft.trigger_action" style="width: var(--form-control-w-short)">
          <el-option v-for="action in SCENARIO_ACTIONS" :key="action" :value="action" :label="actionLabel(action)" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.trigger_action')" />
      </el-form-item>

      <!-- 条目表（DS-FM-3 内嵌表格标签顶对齐；弹性列=路径前缀，其余按内容固定宽，
           DS-TB-24/31）：行内控件 small，不改变行高（DS-TB-14）。 -->
      <el-form-item v-if="has('entries')" :label="t('app.security.scenarios.settings.label.entries')">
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
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.entries')" />
        <el-button size="small" :disabled="draft.entries.length >= SCENARIO_ENTRY_LIMIT" @click="addEntry">{{ t('app.security.scenarios.settings.entry.add') }}</el-button>
      </el-form-item>

      <el-form-item v-if="has('login_paths')" :label="t('app.security.scenarios.settings.label.login_paths')">
        <el-select v-model="draft.login_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.paths')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.login_paths')" />
      </el-form-item>

      <el-form-item v-if="has('status_codes')" :label="t('app.security.scenarios.settings.label.status_codes')">
        <el-select v-model="draft.status_codes" multiple filterable allow-create default-first-option style="width: 100%">
          <el-option v-for="codeOption in SCENARIO_STATUS_CODE_OPTIONS" :key="codeOption" :value="codeOption" :label="String(codeOption)" />
        </el-select>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.status_codes')" />
      </el-form-item>

      <el-form-item v-if="has('window_sec')" :label="t('app.security.scenarios.settings.label.window_sec')">
        <el-input-number v-model="draft.window_sec" :min="1" :max="86400" :value-on-clear="600" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.window_sec')" />
      </el-form-item>

      <el-form-item v-if="has('max_requests')" :label="t('app.security.scenarios.settings.label.max_requests')">
        <el-input-number v-model="draft.max_requests" :min="1" :max="100000" :value-on-clear="60" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.max_requests')" />
      </el-form-item>

      <el-form-item v-if="has('max_active')" :label="t('app.security.scenarios.settings.label.max_active')">
        <el-input-number v-model="draft.max_active" :min="1" :max="1000000" :value-on-clear="500" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.max_active')" />
      </el-form-item>

      <el-form-item v-if="has('capacity')" :label="t('app.security.scenarios.settings.label.capacity')">
        <el-input-number v-model="draft.capacity" :min="1" :max="10000000" :value-on-clear="5000" controls-position="right" style="width: var(--form-control-w-short)" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.capacity')" />
      </el-form-item>

      <!-- 地域模式：拦截所选（其他放行）/ 仅允许所选（其他拦截）。放在地区之前——它决定地区清单的含义。 -->
      <el-form-item v-if="has('regions')" :label="t('app.security.scenarios.settings.label.geo_mode')">
        <el-radio-group v-model="draft.geo_mode" :aria-label="t('app.security.scenarios.settings.label.geo_mode')">
          <el-radio-button value="deny">{{ t('app.security.policies.geo.modeDeny') }}</el-radio-button>
          <el-radio-button value="allow">{{ t('app.security.policies.geo.modeAllow') }}</el-radio-button>
        </el-radio-group>
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.geo_mode')" />
      </el-form-item>

      <el-form-item v-if="has('regions')" :label="t('app.security.scenarios.settings.label.regions')">
        <el-select v-model="draft.regions" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.regions')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.regions')" />
      </el-form-item>

      <el-form-item v-if="has('admin_paths')" :label="t('app.security.scenarios.settings.label.admin_paths')">
        <el-select v-model="draft.admin_paths" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.paths')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.admin_paths')" />
      </el-form-item>

      <el-form-item v-if="has('allowed_addresses')" :label="t('app.security.scenarios.settings.label.allowed_addresses')">
        <el-select v-model="draft.allowed_addresses" multiple filterable allow-create default-first-option :placeholder="t('app.security.scenarios.settings.ph.addresses')" style="width: 100%" />
        <FormNote hint-layout="below" :text="t('app.security.scenarios.settings.note.allowed_addresses')" />
      </el-form-item>
    </el-form>

    <template #footer>
      <el-button size="default" @click="emit('update:visible', false)">{{ t('app.security.scenarios.common.cancel') }}</el-button>
      <el-button size="default" type="primary" @click="confirmSettings">{{ t('app.security.scenarios.common.confirm') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 场景设置弹框（DS-SN-5）：编辑在本地草稿上进行，「确定」才把该场景的参数
// 对象写回 intent.params[key]。无值字段用空值并在控件下方说明缺省语义。
import { computed, reactive, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { Setting } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import {
  SCENARIO_ACTIONS,
  SCENARIO_HTTP_METHODS,
  SCENARIO_STATUS_CODE_OPTIONS,
  scenarioNameLabel,
  scenarioWord,
} from './scenarioVocabulary.ts'
import type { SecurityScenarioCatalogEntry } from '@/api/securityScenarios'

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
  entries: ScenarioEntryDraft[]
  login_paths: string[]
  status_codes: number[]
  window_sec: number
  max_requests: number
  max_active: number
  capacity: number
  regions: string[]
  geo_mode: 'deny' | 'allow'
  admin_paths: string[]
  allowed_addresses: string[]
}

/** 条目上限（计划第 3 节：路径规则 50 条、单条前缀 1–8 个）。 */
const SCENARIO_ENTRY_LIMIT = 50
/** 单条路径前缀上限。 */
const SCENARIO_PREFIX_LIMIT = 8

const props = defineProps<{
  visible: boolean
  entry: SecurityScenarioCatalogEntry
  params: Record<string, unknown>
}>()

const emit = defineEmits<{
  'update:visible': [value: boolean]
  save: [params: Record<string, unknown>]
}>()

const { t } = useI18n()

const name = computed(() => scenarioNameLabel(props.entry.key))

const draft = reactive<ScenarioSettingsDraft>({
  attack_types: [],
  protected_extensions: [],
  allowed_origins: [],
  methods: [],
  trigger_action: 'reject',
  entries: [],
  login_paths: [],
  status_codes: [],
  window_sec: 600,
  max_requests: 60,
  max_active: 500,
  capacity: 5000,
  regions: [],
  geo_mode: 'deny',
  admin_paths: [],
  allowed_addresses: [],
})

const has = (key: string): boolean => props.entry.settings.includes(key)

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
    draft.trigger_action = typeof params.trigger_action === 'string' && params.trigger_action !== '' ? params.trigger_action : 'reject'
    draft.entries = asEntries(params.entries)
    draft.login_paths = asStringList(params.login_paths)
    draft.status_codes = asNumberList(params.status_codes)
    draft.window_sec = asNumber(params.window_sec, 600)
    draft.max_requests = asNumber(params.max_requests, 60)
    draft.max_active = asNumber(params.max_active, 500)
    draft.capacity = asNumber(params.capacity, 5000)
    draft.regions = asStringList(params.regions)
    draft.geo_mode = params.geo_mode === 'allow' ? 'allow' : 'deny'
    draft.admin_paths = asStringList(params.admin_paths)
    draft.allowed_addresses = asStringList(params.allowed_addresses)
  },
)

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
    else if (key === 'admin_paths') params.admin_paths = draft.admin_paths.map((item) => item.trim()).filter((item) => item.startsWith('/'))
    else if (key === 'allowed_addresses') params.allowed_addresses = draft.allowed_addresses.map((item) => item.trim()).filter((item) => item !== '')
  }
  emit('save', params)
  emit('update:visible', false)
}
</script>

<style scoped>
/* 条目表行内多值标签壳：32px 行内不撑破表格行高（DS-TB-14）。 */
.scenario-entry-tags { width: 100%; }
.scenario-entry-action { width: 96px; }
.scenario-entries-table { width: 100%; }
.scenario-entries-table :deep(.el-input-number--small) { width: 96px; }
</style>
