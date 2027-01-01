<template>
  <!-- 策略测试：配置 + 结果两段（复合弹框 → 960 档） -->
  <el-dialog v-model="visible" width="min(960px, 94vw)" class="security-test-dialog dlg-form" append-to-body :close-on-click-modal="false" :close-on-press-escape="!loading" :show-close="!loading">
    <template #header>
      <DialogHeader :icon="Aim" :title="t('app.security.policies.test.title')" :subtitle="t('app.security.policies.test.subtitle')" />
    </template>

    <DialogSectionHeader :title="t('app.security.policies.test.configSection')" :description="t('app.security.policies.test.configDesc')" />
    <el-form label-position="left" label-width="auto" :model="form" :disabled="loading" @submit.prevent>
      <el-form-item :label="t('app.security.policies.test.mode')">
        <el-radio-group v-model="form.mode" @change="onModeChange">
          <el-radio value="simulate">{{ t('app.security.policies.test.modeSimulate') }}</el-radio>
          <el-tooltip :disabled="!readOnly" :content="t('app.security.policies.test.realUnavailable')" placement="top" :show-after="200">
            <el-radio value="real" :disabled="readOnly">{{ t('app.security.policies.test.modeReal') }}</el-radio>
          </el-tooltip>
        </el-radio-group>
      </el-form-item>
      <el-form-item :label="t('app.security.policies.test.rule')" required>
        <el-select v-model="form.ruleId" class="st-field-long" filterable :placeholder="t('app.security.policies.test.rulePlaceholder')" :loading="optionsLoading" @change="onRuleChange">
          <el-option v-for="r in options?.rules ?? []" :key="r.caddy_id" :value="r.caddy_id" :label="ruleLabel(r)" />
        </el-select>
      </el-form-item>
      <el-form-item :label="t('app.security.policies.test.policies')">
        <!-- 按阶段分组、组内保持执行序；选项里带摘要标签，选中后在下方按阶段列出 -->
        <el-select v-model="form.policyIds" class="st-field-full" multiple filterable collapse-tags collapse-tags-tooltip :max-collapse-tags="2" :no-data-text="t('app.security.policies.test.policiesNone')" :placeholder="t('app.security.policies.test.policiesPlaceholder')" @change="onPolicyChange">
          <el-option-group v-for="g in policyGroups" :key="g.type" :label="t(`app.security.policies.test.policyStage.${g.type}`)">
            <el-option v-for="x in g.policies" :key="x.policy.policy_id" :value="x.policy.policy_id" :label="x.policy.name">
              <span class="st-opt">{{ x.policy.name }}<StatusTag v-if="x.unbound" tone="warning">{{ t('app.security.policies.test.unbound') }}</StatusTag></span>
              <span class="st-opt-summary">{{ summaryTags(x.policy).join(' · ') }}</span>
            </el-option>
          </el-option-group>
        </el-select>
        <FormNote :text="t('app.security.policies.test.policiesNote')" />
        <div v-if="selectedGroups.length" class="st-selected">
          <div v-for="g in selectedGroups" :key="g.type" class="st-selected-group">
            <span class="st-selected-stage">{{ t(`app.security.policies.test.policyStage.${g.type}`) }}</span>
            <StatusTag v-for="x in g.policies" :key="x.policy.policy_id" tone="info">{{ [x.policy.name, ...(x.unbound ? [t('app.security.policies.test.unbound')] : []), ...summaryTags(x.policy)].join(' · ') }}</StatusTag>
          </div>
        </div>
      </el-form-item>
      <el-form-item v-if="form.mode === 'real'" :label="t('app.security.policies.test.sourceIp')" required>
        <el-input v-model="form.sourceIp" class="st-field-mid" :placeholder="t('app.security.policies.test.sourceIpPlaceholder')" />
        <FormNote :text="t('app.security.policies.test.sourceIpNote')" />
      </el-form-item>
      <el-form-item :label="t('app.security.policies.test.method')">
        <el-select v-model="form.method" class="st-field-narrow" filterable allow-create default-first-option>
          <el-option v-for="m in HTTP_METHOD_OPTIONS" :key="m" :label="m" :value="m" />
        </el-select>
      </el-form-item>
      <el-form-item :label="t('app.security.policies.test.uri')" required>
        <el-input v-model="form.uri" class="st-field-long" placeholder="/api/items?id=1" />
      </el-form-item>
      <el-form-item v-if="form.mode === 'simulate'" :label="t('app.security.policies.test.clientIp')">
        <el-input v-model="form.clientIp" class="st-field-mid" />
        <FormNote :text="t('app.security.policies.test.clientIpNote')" />
      </el-form-item>
      <el-form-item :label="t('app.security.policies.test.headers')">
        <div class="st-headers">
          <div v-for="(hd, i) in form.headers" :key="i" class="st-header-row">
            <el-select v-model="hd.name" class="st-header-name" filterable allow-create default-first-option :placeholder="t('app.security.policies.test.headerNamePlaceholder')">
              <el-option v-for="h in HTTP_HEADER_OPTIONS" :key="h" :label="h" :value="h" />
            </el-select>
            <el-input v-model="hd.value" class="st-header-value" :placeholder="t('app.security.policies.test.headerValuePlaceholder')" />
            <el-button link type="danger" size="small" :disabled="loading" @click="form.headers.splice(i, 1)">{{ t('app.security.policies.common.delete') }}</el-button>
          </div>
          <el-button link type="primary" size="small" class="st-header-add" :disabled="loading || form.headers.length >= 10" @click="form.headers.push({ name: '', value: '' })">+ {{ t('app.security.policies.test.addHeader') }}</el-button>
        </div>
      </el-form-item>
      <el-form-item :label="t('app.security.policies.test.body')">
        <CodeEditor v-model="form.body" class="st-body" language="json" height="240px" :aria-label="t('app.security.policies.test.body')" placeholder='{"key": "value"}' />
      </el-form-item>
    </el-form>

    <template v-if="result && (simResult || realResult)">
      <DialogSectionHeader class="st-result-head" :title="t('app.security.policies.test.resultSection')" />
      <div class="st-result">
        <div class="st-result-summary">
          <StatusTag :tone="securityTestOutcomeTone(displayOutcome)">{{ t(`app.security.policies.test.outcome.${displayOutcome}`) }}</StatusTag>
          <span v-if="simResult?.blocked_by" class="st-result-by">{{ t('app.security.policies.test.blockedBy', { name: simResult.blocked_by }) }}</span>
          <template v-if="realResult">
            <span class="st-result-meta">{{ t('app.security.policies.test.httpStatus') }} {{ realResult.http.status_code || '—' }} · {{ t('app.security.policies.test.duration') }} {{ realResult.http.duration_ms }} ms</span>
            <el-button link type="primary" size="small" class="st-copy" @click="copyCurl">{{ copiedCurl ? t('app.security.policies.test.curlCopied') : t('app.security.policies.test.copyCurl') }}</el-button>
          </template>
        </div>
        <FormNote v-if="simResult?.not_simulated?.length" :text="t('app.security.policies.test.notSimulated', { stages: stageList(simResult.not_simulated) })" />
        <FormNote v-if="simResult?.request_body_skipped" :text="t(`app.security.policies.test.bodySkipped.${simResult.request_body_skipped}`)" />
        <FormNote v-if="simResult?.request_body_parse_failed" :text="t('app.security.policies.test.bodyParseFailed')" />
        <FormNote v-if="realResult && realResult.source_effective !== undefined" :text="realResult.source_effective ? t('app.security.policies.test.sourceEffective', { ip: realResult.source_ip }) : t('app.security.policies.test.sourceNotEffective', { ip: realResult.source_ip })" />
        <FormNote v-if="realResult?.http.error" :text="realResult.http.error" tone="error" />

        <div v-for="p in policyRows" :key="p.policy_id" class="st-policy">
          <div class="st-policy-head">
            <span class="st-policy-name">{{ p.policy_name }}</span>
            <StatusTag :tone="securityTestStatusTone(p.status)">{{ t(`app.security.policies.test.status.${p.status}`) }}</StatusTag>
          </div>
          <div v-for="header in p.responseHeaders" :key="header.name" class="st-rule">
            <StatusTag :tone="securityTestStatusTone(header.status)">{{ t(`app.security.policies.test.status.${header.status}`) }}</StatusTag>
            <span class="st-rule-name">{{ header.name }}</span>
            <span class="st-rule-msg">{{ header.status === 'unmanaged' ? t('app.security.policies.responseHeaders.previewUnmanaged') : (header.value || '—') }}</span>
          </div>
          <div v-for="(r, i) in p.rows" :key="i" class="st-rule">
            <StatusTag tone="info">{{ t(`app.security.policies.test.stage.${r.stage}`) }}</StatusTag>
            <span class="st-rule-name">{{ r.name }}</span>
            <span class="st-rule-msg">{{ r.message }}</span>
            <StatusTag v-if="r.disruptive" tone="danger">{{ r.status ? `HTTP ${r.status}` : t('app.security.policies.test.interrupted') }}</StatusTag>
            <div v-if="r.conditions.length" class="st-conds">
              <span v-for="c in r.conditions" :key="c.index" class="st-cond">
                <StatusTag :tone="securityTestCondTone(c.hit)">{{ c.hit ? t('app.security.policies.test.condHit') : t('app.security.policies.test.condMiss') }}</StatusTag>
                <span>{{ c.target }}{{ c.negated ? t('common.app.views.secRules.ruleDialog.negateMark') : '' }}</span>
              </span>
            </div>
          </div>
          <FormNote v-if="!p.rows.length && !p.responseHeaders.length && realResult" :text="t('app.security.policies.test.noEvents')" />
        </div>
      </div>
    </template>

    <template #footer>
      <el-button size="default" :disabled="loading" @click="visible = false">{{ t('app.security.policies.test.close') }}</el-button>
      <el-button size="default" type="primary" :loading="loading" :disabled="optionsLoading" @click="run">{{ t('app.security.policies.test.run') }}</el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { crsRuleMsgDisplay } from '@/utils/crsRuleMsg'
import { eventActionFull } from '@/utils/eventAction'
import { Aim } from '@element-plus/icons-vue'
import { request } from '@/utils/api'
import { toast } from '@/utils/feedback'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import FormNote from '@/components/common/FormNote.vue'
import StatusTag from '@/components/common/StatusTag.vue'
import CodeEditor from '@/components/CodeEditor.vue'
import { HTTP_METHOD_OPTIONS } from '@/utils/customRuleSetConditions'
import { copyText } from '@/utils/copy'
import { securityTestCondTone, securityTestOutcomeTone, securityTestStatusTone } from '@/utils/statusTone'
import {
  HTTP_HEADER_OPTIONS, emptySecurityTestForm, groupPolicyOptions, groupSelectedPolicies, clampPolicyIds, validateSecurityTest, payloadFor,
  type SecurityTestOptions, type SecurityTestRuleOption, type SecurityTestForm, type SecurityTestPolicyOption,
} from '@/utils/securityTest.ts'

// 策略测试（安全策略页页头入口）：规则必选，先选请求方式再选策略——真实请求只能选该
// 规则已绑定的策略，模拟请求可以任选启用的策略。
const visible = defineModel<boolean>({ default: false })
// 只读节点不能发真实请求（后端按主节点要求拒绝）：选项禁用并说明，模拟请求不受影响。
const props = defineProps<{ readOnly?: boolean }>()
const { t } = useI18n()

interface ConditionRow { index: number; target: string; hit: boolean; negated?: boolean }
interface RuleRow { stage: string; rule_id: number; name: string; message: string; disruptive: boolean; status: number; is_custom: boolean; conditions?: ConditionRow[] }
interface ResponseHeaderResult { name: string; value?: string; status: 'will_set' | 'unmanaged' | 'observed' }
interface EventRow { policy_id: number; policy_name: string; rule_id: string; rule_name: string; rule_msg: string; action: string; event_type: string; client_ip: string }
interface SimulateResult {
  outcome: string
  blocked_by?: string
  policies: { policy_id: number; policy_name: string; status: string; rules: RuleRow[]; response_headers?: ResponseHeaderResult[] }[]
  not_simulated: string[]
  /** 请求体没有被引擎检查的原因（稳定键，词条按语言渲染）；缺省=请求体被检查 */
  request_body_skipped?: 'empty_body' | 'no_body_processor' | 'no_values'
  /** 示例请求的请求体解析失败（线上的解析失败守卫不在模拟范围）；缺省=没有解析失败 */
  request_body_parse_failed?: boolean
}
interface RealResult {
  outcome: string
  http: { status_code: number; duration_ms: number; error?: string }
  curl: string
  source_ip: string
  /** 缺省=没有产生事件，无从判断来源是否生效 */
  source_effective?: boolean
  events: EventRow[]
  policies: { policy_id: number; policy_name: string; status: string; events: EventRow[]; response_headers?: ResponseHeaderResult[] }[]
}
type TestResult = SimulateResult | RealResult

const options = ref<SecurityTestOptions | null>(null)
const optionsLoading = ref(false)
const loading = ref(false)
const result = ref<TestResult | null>(null)
const copiedCurl = ref(false)
const form = ref<SecurityTestForm>(emptySecurityTestForm())

// 两种结果分别取用：模板里不做联合类型收窄
const simResult = computed<SimulateResult | null>(() => (result.value && 'http' in result.value ? null : (result.value as SimulateResult | null)))
const realResult = computed<RealResult | null>(() => (result.value && 'http' in result.value ? (result.value as RealResult) : null))
const displayOutcome = computed(() => {
  const simulated = simResult.value
  if (simulated && simulated.policies.length > 0 && simulated.policies.every((policy) => (policy.response_headers?.length ?? 0) > 0)) {
    return simulated.policies.some((policy) => policy.status === 'will_set') ? 'will_set' : 'unmanaged'
  }
  return result.value?.outcome ?? 'not_tested'
})
const currentRule = computed<SecurityTestRuleOption | null>(() => options.value?.rules.find((r) => r.caddy_id === form.value.ruleId) ?? null)
// 候选按阶段分组（组内执行序）；拍平一份给已选摘要与切换时的剔除
const policyGroups = computed(() => groupPolicyOptions(form.value.mode, currentRule.value, options.value?.policies ?? []))
const policyOptions = computed(() => policyGroups.value.flatMap((g) => g.policies.map((x) => x.policy)))
// 模拟请求下未绑定到本规则的已选策略在摘要里标「未绑定」
const selectedGroups = computed(() => {
  const bound = new Set((currentRule.value?.policies ?? []).map((p) => p.policy_id))
  const unbound = new Set(policyOptions.value.filter((p) => !bound.has(p.policy_id)).map((p) => p.policy_id))
  return groupSelectedPolicies(form.value.policyIds, policyOptions.value, unbound)
})

const POLICY_MODES = ['blocking', 'detection', 'custom_only', 'off'] as const

// 策略摘要标签：模式 + 包含的防护（WAF / IP 访问控制 / 地域 / CC 防护 / 自定义规则条数）
const summaryTags = (p: SecurityTestPolicyOption): string[] => {
  if (p.type === 'response_headers') return [t('app.security.policies.test.policySummary.responseHeaders')]
  const mode = POLICY_MODES.includes(p.mode as (typeof POLICY_MODES)[number]) ? p.mode : 'off'
  const tags = [t(`app.security.policies.test.policySummary.${mode}`)]
  if (p.waf) tags.push(t('app.security.policies.test.policySummary.waf'))
  if (p.ip_control) tags.push(t('app.security.policies.test.policySummary.ipControl'))
  if (p.geoip) tags.push(t('app.security.policies.test.policySummary.geoIP'))
  if (p.cc) tags.push(t('app.security.policies.test.policySummary.cc'))
  if (p.custom_rules > 0) tags.push(t('app.security.policies.test.policySummary.customRules', { n: p.custom_rules }))
  return tags
}

const ruleLabel = (r: SecurityTestRuleOption): string => `${r.name}（${r.enable_tls ? 'https' : 'http'}://${r.domain || '—'}:${r.listen_port}）`

const loadOptions = async () => {
  optionsLoading.value = true
  try {
    const res = await request.get<APIResponseLike<SecurityTestOptions>>('/security/test/options')
    options.value = res.data
  } catch (error: unknown) {
    // 全局拦截器已按稳定键提示；这里只记录避免未处理的拒绝。
    console.error('Failed to load security test options:', error)
  } finally { optionsLoading.value = false }
}

interface APIResponseLike<T> { code: number; data: T }

// 每次打开都重新取数：规则绑定与策略启停可能已变化，旧选项会让真实请求选到未绑定策略。
watch(visible, (open) => {
  if (!open) return
  result.value = null
  copiedCurl.value = false
  form.value = emptySecurityTestForm()
  void loadOptions()
})

const onModeChange = () => {
  form.value.policyIds = clampPolicyIds(form.value.policyIds, policyOptions.value)
  // 换了请求方式，上一次的结果不再对应，清掉
  result.value = null
}
const onRuleChange = () => {
  // 换规则后不保留策略选择：回到「不选=该规则绑定的全部策略」
  form.value.policyIds = []
  result.value = null
}
const onPolicyChange = () => { result.value = null }

// 内置判定项的名称是后端给的稳定键，界面按语言出文案；没有对应词条时原样显示
const hitLabel = (key: string): string => {
  const label = t(`app.security.policies.test.hit.${key}`)
  return label.includes('test.hit.') ? key : label
}

// 两种结果统一成「策略 → 行」渲染：模拟的行=命中规则，真实的行=安全事件。
const policyRows = computed(() => {
  const r = result.value
  if (!r) return []
  return r.policies.map((p) => ({
    policy_id: p.policy_id,
    policy_name: p.policy_name,
    status: p.status,
    responseHeaders: p.response_headers ?? [],
    rows: 'rules' in p
      ? p.rules.map((x) => ({ stage: x.stage, name: x.is_custom ? t('app.security.policies.test.customRule', { name: x.name }) : hitLabel(x.name), message: '', disruptive: x.disruptive, status: x.status, conditions: x.conditions ?? [] }))
      : p.events.map((e) => ({ stage: stageOfEvent(e), name: (e.rule_msg ? crsRuleMsgDisplay(e.rule_msg) : '') || e.rule_name || e.rule_id, message: eventActionFull(e.action), disruptive: false, status: 0, conditions: [] as ConditionRow[] })),
  }))
})

// 阶段归到前端已有的事件类型口径：人机事件=CC 防护，其余=WAF 规则
const stageOfEvent = (e: EventRow): string => (e.event_type === 'human' ? 'cc_human' : 'waf')

const stageList = (stages: string[]): string => stages.map((s) => t(`app.security.policies.test.stage.${s}`)).join(' / ')

const copyCurl = async () => {
  const real = realResult.value
  if (!real) return
  if (await copyText(real.curl)) copiedCurl.value = true
}

const run = async () => {
  if (loading.value || optionsLoading.value) return
  const error = validateSecurityTest(form.value)
  if (error) { toast.warning(t(`app.security.policies.test.msg.${error}`)); return }
  loading.value = true
  result.value = null
  copiedCurl.value = false
  try {
    const path = form.value.mode === 'real' ? '/security/test/real' : '/security/test/simulate'
    const res = await request.post<APIResponseLike<TestResult>>(path, payloadFor(form.value))
    result.value = res.data
  } catch (error: unknown) {
    // 全局拦截器已按稳定键提示；这里只记录避免未处理的拒绝。
    console.error('Failed to run security test:', error)
  } finally { loading.value = false }
}
</script>

<style scoped>
/* 字段宽度按内容四档（§27.35 令牌）：规则 / 路径=长，请求 IP=中，请求方法=短，策略多选=满列 */
.st-field-long { width: var(--form-control-w-long); max-width: 100%; }
.st-field-mid { width: var(--form-control-w-mid); max-width: 100%; }
.st-field-narrow { width: var(--form-control-w-short); max-width: 100%; }
.st-field-full { width: 100%; }
.st-body { width: 100%; }
.st-headers { display: flex; flex-direction: column; align-items: flex-start; gap: 6px; width: 100%; }
.st-header-row { display: flex; gap: 8px; align-items: center; width: 100%; }
.st-header-name { width: var(--form-control-w-mid); flex: none; }
.st-header-value { flex: 1; min-width: 0; }
.st-header-add { align-self: flex-start; }
.st-selected { display: flex; flex-direction: column; gap: 6px; width: 100%; }
.st-selected-group { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.st-selected-stage { font-size: var(--fs-note); color: var(--text-secondary); flex: none; }
.st-opt { display: inline-flex; align-items: center; gap: 6px; }
.st-opt-summary { margin-left: 8px; font-size: var(--fs-note); color: var(--text-secondary); }
.st-result-head { margin-top: 8px; }
.st-result { border: 1px solid var(--border); background: var(--surface-head); padding: 12px 16px; display: flex; flex-direction: column; gap: 12px; }
.st-result-summary { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.st-result-by { font-size: var(--fs-body); color: var(--text-primary); }
.st-result-meta { font-size: var(--fs-note); color: var(--text-secondary); }
.st-copy { margin-left: auto; }
.st-policy { border-top: 1px solid var(--border); padding-top: 12px; display: flex; flex-direction: column; gap: 6px; }
.st-policy:first-of-type { border-top: 0; padding-top: 0; }
.st-policy-head { display: flex; align-items: center; gap: 8px; }
.st-policy-name { font-size: var(--fs-body); font-weight: 600; color: var(--text-primary); }
.st-rule { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; font-size: var(--fs-note); }
.st-rule-name { color: var(--text-primary); }
.st-rule-msg { color: var(--text-secondary); }
.st-conds { display: flex; gap: 12px; flex-wrap: wrap; width: 100%; padding-left: 8px; }
.st-cond { display: inline-flex; align-items: center; gap: 6px; }
</style>
