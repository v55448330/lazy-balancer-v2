<template>
  <div class="path-rules-editor">
    <div class="editor-section-header">
      <DialogSectionHeader :title="t('common.app.rules.common.customRoutes')" :description="t('common.app.rules.paths.orderHint')" />
      <el-button type="primary" size="small" :icon="Plus" @click="addRule">{{ t('common.app.rules.paths.addRule') }}</el-button>
    </div>

    <div class="path-rules-list">
      <el-card
        v-for="(rule, index) in pathRules"
        :key="rule.id"
        shadow="never"
        class="path-rule-card dialog-panel dialog-panel--flush"
      >
        <!-- 组内层次(约定重构):徽标+操作行 → 匹配行 → 自定义上游开关行 → 缩进上游表格 -->
        <div class="path-rule-head">
          <span class="path-rule-order">{{ t('common.app.rules.paths.ruleN', { n: index + 1 }) }}</span>
          <div class="path-rule-actions">
            <el-tooltip :show-after="200" :content="t('common.app.rules.paths.moveUp')" placement="top">
              <el-button :icon="ArrowUp" size="small" plain :disabled="index === 0" :aria-label="t('common.app.rules.paths.moveUpTitle')" @click="moveRule(index, -1)" />
            </el-tooltip>
            <el-tooltip :show-after="200" :content="t('common.app.rules.paths.moveDown')" placement="top">
              <el-button :icon="ArrowDown" size="small" plain :disabled="index === pathRules.length - 1" :aria-label="t('common.app.rules.paths.moveDownTitle')" @click="moveRule(index, 1)" />
            </el-tooltip>
            <el-tooltip :show-after="200" :content="t('common.app.rules.common.delete')" placement="top">
              <el-button :icon="Delete" size="small" type="danger" plain :aria-label="t('common.app.rules.paths.deletePathRule')" @click="removeRule(index)" />
            </el-tooltip>
          </div>
        </div>

        <!-- 匹配行:三字段同一基线;行内标签与向导 el-form-item label 同源样式 -->
        <div class="path-rule-match-row">
          <label class="rule-field match-type-field">
            <span class="rule-field-label">{{ t('common.app.rules.paths.matchType') }}</span>
            <el-select v-model="rule.match_type" class="match-type-select" size="small" :aria-label="t('common.app.rules.paths.matchType')">
              <el-option :label="t('common.app.rules.paths.prefixMatch')" value="prefix" />
              <el-option :label="t('common.app.rules.paths.exactMatch')" value="exact" />
            </el-select>
          </label>

          <label class="rule-field path-field">
            <span class="rule-field-label">{{ t('common.app.rules.paths.pathLabel') }}</span>
            <div class="rule-field-control">
              <el-input
                v-model="rule.path"
                size="small"
                :aria-label="t('common.app.rules.paths.rulePath', { ruleIndex: index + 1 })"
                :placeholder="t('common.app.rules.paths.pathExample')"
                :class="{ 'is-error': rowDiagnostics[index]?.pathError }"
              />
              <span v-if="rowDiagnostics[index]?.pathError" class="path-field-error">{{ rowDiagnostics[index]?.pathError }}</span>
              <span v-else-if="rowDiagnostics[index]?.shadow" class="path-field-warning">{{ rowDiagnostics[index]?.shadow }}</span>
            </div>
          </label>

          <label v-if="isForwardResponseMode(rule)" class="rule-field upstream-path-field">
            <span class="rule-field-label">
              {{ t('common.app.rules.paths.upPathLabel') }}
              <!-- 语义说明合并为单一 tooltip:留空语义 + 前缀/精确改写示例 -->
              <FieldHelpIcon :content="t('common.app.rules.paths.upstreamPathHint')" />
            </span>
            <div class="rule-field-control">
              <el-input
                v-model="rule.upstream_path"
                size="small"
                :aria-label="t('common.app.rules.paths.ruleUpstreamPath', { ruleIndex: index + 1 })"
                :placeholder="t('common.app.rules.paths.upstreamPathLeaveEmpty')"
                :class="{ 'is-error': rowDiagnostics[index]?.upstreamError }"
              />
              <span v-if="rowDiagnostics[index]?.upstreamError" class="path-field-error">{{ rowDiagnostics[index]?.upstreamError }}</span>
            </div>
          </label>
        </div>

        <!-- 响应方式行（2026-10-10 约定）：转发上游（默认）/直接返回/301 跳转 -->
        <div class="rule-field path-rule-mode-row">
          <span class="rule-field-label">{{ t('common.app.rules.paths.responseMode') }}</span>
          <el-select v-model="rule.response_mode" size="small" style="width: 160px;" :aria-label="t('common.app.rules.paths.responseMode')" @change="applyResponseMode(rule)">
            <!-- forward 为 UI 哨兵（el-select 空串选项不显示标签）——提交归一 '' -->
            <el-option :label="t('common.app.rules.wizard.forwardUpstreamDefault')" value="forward" />
            <el-option :label="t('common.app.rules.paths.staticReturn')" value="static" />
            <el-option :label="t('common.app.rules.paths.redirect301')" value="redirect" />
          </el-select>
          <!-- 三种响应形态说明均超 §26-5 同行阈值（en 158/168）→ 统一块级说明 -->
          <FormNote v-if="isForwardResponseMode(rule)" :text="t('common.app.rules.paths.forwardHint')" />
          <FormNote v-else-if="rule.response_mode === 'static'" :text="t('common.app.rules.paths.staticReturnHint')" />
          <FormNote v-else :text="t('common.app.rules.paths.redirect301Hint')" />
        </div>

        <!-- 直接返回字段行 -->
        <div v-if="rule.response_mode === 'static'" class="path-rule-response-row">
          <label class="rule-field">
            <span class="rule-field-label">{{ t('common.app.rules.paths.statusCode') }}</span>
            <!-- 标准全称显示（2026-10-10 约定）：值仍为数字状态码 -->
            <el-select v-model="rule.response_status" size="small" style="width: 320px;" :aria-label="t('common.app.rules.paths.statusCode')">
              <el-option v-for="code in STATIC_RESPONSE_STATUSES" :key="code" :label="`${code} ${STATIC_RESPONSE_STATUS_REASONS[code]}`" :value="code" />
            </el-select>
          </label>
          <label class="rule-field">
            <span class="rule-field-label">{{ t('common.app.rules.paths.formatLabel') }}</span>
            <el-select v-model="rule.response_content_type" size="small" style="width: 160px;" :aria-label="t('common.app.rules.paths.responseFormat')">
              <el-option :label="t('common.app.rules.paths.plainText')" value="text/plain" />
              <el-option label="JSON" value="application/json" />
              <el-option label="HTML" value="text/html" />
            </el-select>
          </label>
          <label class="rule-field" style="flex: 1;">
            <span class="rule-field-label">{{ t('common.app.rules.paths.contentLabel') }}</span>
            <div class="rule-field-control">
              <el-input v-model="rule.response_body" size="small" maxlength="64" show-word-limit :placeholder="t('common.app.rules.paths.bodyMaxHint')" :aria-label="t('common.app.rules.paths.ruleResponseContent', { ruleIndex: index + 1 })" />
            </div>
          </label>
        </div>

        <!-- 301 跳转字段行 -->
        <div v-if="rule.response_mode === 'redirect'" class="path-rule-response-row">
          <label class="rule-field" style="flex: 1;">
            <span class="rule-field-label">{{ t('common.app.rules.paths.redirectTargetLabel') }}</span>
            <div class="rule-field-control">
              <el-input v-model="rule.redirect_to" size="small" :placeholder="t('common.app.rules.paths.redirectPlaceholder')" :aria-label="t('common.app.rules.paths.ruleRedirectUrl', { ruleIndex: index + 1 })" :class="{ 'is-error': rowDiagnostics[index]?.responseError }" />
              <span v-if="rowDiagnostics[index]?.responseError" class="path-field-error">{{ rowDiagnostics[index]?.responseError }}</span>
            </div>
          </label>
        </div>

        <div v-if="isForwardResponseMode(rule)" class="custom-upstream-toggle">
          <span class="custom-upstream-title">{{ t('common.app.rules.paths.useCustomUpstream') }}</span>
          <el-switch :model-value="rule.upstreams !== null" @change="toggleCustomUpstreams(rule, $event)" />
          <!-- 关闭态说明 en 55 字符，超 §26-5 同行阈值 → 块级 -->
          <FormNote :text="t('common.app.rules.paths.customUpstreamOffHint')" />
        </div>

        <div v-if="rule.upstreams !== null" class="custom-upstream-editor dialog-panel">
          <div class="upstream-grid upstream-grid-header" aria-hidden="true">
            <span>{{ t('common.app.rules.common.protocol') }}</span>
            <span>{{ t('common.app.rules.paths.address') }}</span>
            <span>{{ t('common.app.rules.common.port') }}</span>
            <span>{{ t('common.app.rules.paths.weightPercent') }}</span>
            <span>{{ t('common.app.rules.common.actions') }}</span>
          </div>
          <div v-for="(upstream, upstreamIndex) in rule.upstreams" :key="upstreamIndex" class="upstream-grid upstream-row">
            <label class="upstream-field">
              <span class="mobile-field-label">{{ t('common.app.rules.common.protocol') }}</span>
              <el-select v-model="upstream.protocol" size="small" :aria-label="t('common.app.rules.common.protocol')">
                <el-option value="http" label="HTTP" />
                <el-option value="https" label="HTTPS" />
              </el-select>
            </label>
            <label class="upstream-field">
              <span class="mobile-field-label">{{ t('common.app.rules.paths.address') }}</span>
              <el-input v-model="upstream.address" size="small" :aria-label="t('common.app.rules.paths.ruleUpstreamAddr', { ruleIndex: index + 1, upstreamIndex: upstreamIndex + 1 })" :placeholder="t('common.app.rules.common.ipOrDomain')" />
            </label>
            <label class="upstream-field">
              <span class="mobile-field-label">{{ t('common.app.rules.common.port') }}</span>
              <el-input-number v-model="upstream.port" size="small" :min="1" :max="65535" :aria-label="t('common.app.rules.common.port')" controls-position="right" />
            </label>
            <label class="upstream-field">
              <span class="mobile-field-label">{{ t('common.app.rules.common.weight') }}</span>
              <el-input v-model.number="upstream.weight" size="small" type="number" :min="1" :max="100" :aria-label="t('common.app.rules.paths.weightPercentage')" @change="onWeightChange(rule, upstreamIndex)">
                <template #suffix>%</template>
              </el-input>
            </label>
            <el-button size="default" :icon="Delete" type="danger" link :aria-label="t('common.app.rules.paths.deleteCustomUpstream')" @click="removeUpstream(rule, upstreamIndex)" />
          </div>
          <div class="add-upstream-actions">
            <el-button class="add-upstream-button" size="small" plain :icon="Plus" :disabled="rule.upstreams.length >= MAX_UPSTREAM_ROWS" @click="addUpstream(rule)">{{ t('common.app.rules.paths.addUpstream') }}</el-button>
            <el-text v-if="rule.upstreams.length > MAX_UPSTREAM_ROWS" type="warning" size="small">{{ t('common.app.rules.paths.overUpstreamLimit', { n: rule.upstreams.length, max: MAX_UPSTREAM_ROWS }) }}</el-text>
            <el-text v-else-if="rule.upstreams.length >= MAX_UPSTREAM_ROWS" type="info" size="small">{{ t('common.app.rules.paths.maxUpstreamsNote', { n: MAX_UPSTREAM_ROWS }) }}</el-text>
          </div>
          <FormNote v-if="dynamicDns && customUpstreamStaticNote" :text="customUpstreamStaticNote" />
        </div>
      </el-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted } from 'vue'
import { ArrowDown, ArrowUp, Delete, Plus } from '@element-plus/icons-vue'
import FieldHelpIcon from '@/components/common/FieldHelpIcon.vue'
import FormNote from '@/components/common/FormNote.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import type { PathRule, PathRuleUpstream } from '@/types'
import { MAX_UPSTREAM_ROWS, normalizeWeights, redistributeWeight } from '@/utils/upstreamWeights'
import { STATIC_RESPONSE_STATUSES, STATIC_RESPONSE_STATUS_REASONS, upstreamPathRuleError } from '@/utils/ruleValidation'
import {
  applyResponseMode,
  isForwardResponseMode,
  pathRuleResponseError,
  pathRuleRowError,
  pathRuleShadowWarning,
} from '@/utils/pathRulesEditor'
import { useI18n } from 'vue-i18n'

const { t, te } = useI18n()

withDefaults(defineProps<{ dynamicDns?: boolean }>(), { dynamicDns: false })

const pathRules = defineModel<PathRule[]>({ required: true })

// 规则级动态上游开启时，自定义路径上游仍按静态地址转发（后端渲染同口径）。
const customUpstreamStaticNote = computed(() => {
  const key = 'common.app.rules.paths.customUpstreamStaticPoolHint'
  return te(key) ? t(key) : ''
})

const normalizeOrder = (): void => {
  pathRules.value.forEach((rule, index) => { rule.sort_order = index })
}

// 上游路径改写：与后端 validateRuleFeatures 同口径——非空须以 / 开头且
// 不含空格 ? #（query/fragment 不允许）；空串=原样转发。判据单源在
// utils/ruleValidation.upstreamPathRuleError。返回空串即无错误。
const upstreamError = (index: number): string => {
  const rule = pathRules.value[index]
  if (!rule) return ''
  return upstreamPathRuleError(rule.upstream_path ?? '') ?? ''
}

// 每轮响应式求值只为每行计算一次诊断；模板多属性读取共享结果，
// 不再为同一行重复执行全表重复/遮蔽扫描。
const rowDiagnostics = computed(() => pathRules.value.map((_, index) => ({
  pathError: pathRuleRowError(pathRules.value, index),
  shadow: pathRuleShadowWarning(pathRules.value, index),
  upstreamError: upstreamError(index),
  responseError: pathRuleResponseError(pathRules.value[index]),
})))

// 负数临时 id 单源（本编辑器独占生成——Rules.vue 不再持有平行计数器，杜绝两份
// 都从 -1 起 mint 出重复 :key）：:key 原按索引回退，moveRule/removeRule 后 key 随
// 索引重排，焦点/输入法组合态可能落到另一行；负 id 与后端正数 id 空间不相交，
// 提交前由保存链剔除。计数器跳过已存在的负 id（复制向导带入的源规则负 id），
// 保证同一清单内 key 恒唯一。
let nextTemporaryPathRuleId = -1
const mintTemporaryPathRuleId = (): number => {
  const used = new Set(pathRules.value.map((rule) => rule.id))
  while (used.has(nextTemporaryPathRuleId)) nextTemporaryPathRuleId -= 1
  const id = nextTemporaryPathRuleId
  nextTemporaryPathRuleId -= 1
  return id
}
// 缺 id 的行补临时 id（复制/水合可能带入无 id 行）；已有 id（含源规则负 id）不动。
const ensureTemporaryIds = (): void => {
  for (const rule of pathRules.value) {
    if (rule.id === undefined) rule.id = mintTemporaryPathRuleId()
  }
}
// 挂载即为缺 id 行补 id；开关开启时清单为空则播种一条默认前缀规则（保持
// 「开启自定义路由即有一条可编辑规则」的既有交互，生成单源仍在本编辑器）。
onMounted(() => {
  ensureTemporaryIds()
  if (pathRules.value.length === 0) addRule()
})
const addRule = (): void => {
  pathRules.value.push({ id: mintTemporaryPathRuleId(), match_type: 'prefix', path: '/', upstream_path: '', sort_order: pathRules.value.length, upstreams: null, response_mode: 'forward', response_status: 200, response_body: '', response_content_type: '', redirect_to: '' })
}

const removeRule = (index: number): void => {
  pathRules.value.splice(index, 1)
  normalizeOrder()
}

const moveRule = (index: number, direction: -1 | 1): void => {
  const targetIndex = index + direction
  if (targetIndex < 0 || targetIndex >= pathRules.value.length) return
  const current = pathRules.value[index]
  const target = pathRules.value[targetIndex]
  if (!current || !target) return
  pathRules.value.splice(index, 1, target)
  pathRules.value.splice(targetIndex, 1, current)
  normalizeOrder()
}

const defaultUpstream = (): PathRuleUpstream => ({ protocol: 'http', address: '', port: 80, weight: 100 })

const toggleCustomUpstreams = (rule: PathRule, enabled: string | number | boolean): void => {
  rule.upstreams = Boolean(enabled) ? [defaultUpstream()] : null
}

const addUpstream = (rule: PathRule): void => {
  const upstreams = rule.upstreams
  if (!upstreams || upstreams.length >= MAX_UPSTREAM_ROWS) return
  const upstream = defaultUpstream()
  upstream.weight = 1
  upstreams.push(upstream)
  redistributeWeight(upstreams, upstreams.length - 1)
}

const removeUpstream = (rule: PathRule, index: number): void => {
  const upstreams = rule.upstreams
  if (!upstreams) return
  upstreams.splice(index, 1)
  normalizeWeights(upstreams)
}

const onWeightChange = (rule: PathRule, index: number): void => {
  if (rule.upstreams) redistributeWeight(rule.upstreams, index)
}
</script>

<style scoped>
.path-rules-editor { display: flex; flex-direction: column; gap: 6px; padding: 0 20px; }
.editor-section-header { display: flex; align-items: center; justify-content: space-between; gap: 16px; }
.path-rules-list { display: flex; flex-direction: column; }
.path-rule-card :deep(.el-card__body) { padding: 12px; }
/* 层次一：徽标 + 行内操作，动作列固定右上不随字段挤压 */
.path-rule-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 12px; }
.path-rule-order { padding: 4px 8px; border: 1px solid var(--border); background: var(--bg-secondary); color: var(--text-secondary); font-size: var(--fs-note); font-weight: 600; white-space: nowrap; }
/* 匹配行：三字段同一基线，start 对齐——校验文案只在字段下方出现，不再推移输入框 */
.path-rule-match-row { display: grid; grid-template-columns: auto minmax(0, 1fr) minmax(0, 1fr); align-items: start; gap: 12px; }
/* flex-start：control 含 18px 预留带高于 input，center 会让标签相对输入行上浮；
   顶对齐后 24px 标签与首行 24px 输入框（size=small，2026-09-25 约定紧凑化）中线恒对齐 */
.rule-field { display: flex; min-width: 0; align-items: flex-start; gap: 8px; }
.rule-field-label { display: inline-flex; align-items: center; flex-shrink: 0; gap: 4px; height: 24px; color: var(--el-text-color-regular); font-size: var(--fs-body); }
.match-type-select { width: 128px; }
/* 报错间距恒定预留（2026-09-21 约定）：错误/提示文案绝对定位于字段下方预留带内,
   出现与否不改变任何兄弟区块位置,三字段基线对齐恒定 */
.rule-field-control { position: relative; display: flex; min-width: 0; flex: 1; flex-direction: column; margin-bottom: 16px; }
.path-rule-actions { display: flex; align-items: center; gap: 4px; }
.path-rule-actions :deep(.el-button + .el-button) { margin-left: 0; }
/* 响应方式行 + 直接返回/301 跳转字段行（2026-10-10） */
.path-rule-mode-row { display: flex; align-items: center; gap: 8px; margin-bottom: 12px; }
.path-rule-response-row { display: flex; align-items: flex-start; gap: 12px; margin-bottom: 12px; }
/* 层次二/三：开关行单句说明 + 满宽次级卡片（左右贴齐外层卡片内容缘，双侧同 padding），行距统一 12px */
.custom-upstream-toggle { display: flex; align-items: center; gap: 8px; min-height: 24px; }
.custom-upstream-title { color: var(--el-text-color-regular); font-size: var(--fs-body); }
.custom-upstream-editor { display: flex; flex-direction: column; gap: 8px; margin-top: 12px; }
.upstream-grid { display: grid; grid-template-columns: minmax(0, 0.45fr) minmax(0, 1fr) minmax(0, 0.4fr) minmax(0, 0.4fr) 48px; align-items: center; gap: 8px; }
.upstream-grid-header { color: var(--text-secondary); font-size: var(--fs-note); font-weight: 500; }
.upstream-field { display: flex; min-width: 0; flex-direction: column; gap: 4px; }
.upstream-field :deep(.el-input-number) { width: 100%; }
.upstream-field :deep(.el-select) { width: 100%; }
.mobile-field-label { display: none; color: var(--text-regular); font-size: var(--fs-body); font-weight: 500; }
.add-upstream-button { align-self: flex-start; }
.add-upstream-actions { display: flex; align-items: center; gap: 8px; }

@media (max-width: 767px) {
  .path-rules-editor { padding: 0; }
  .editor-section-header { align-items: flex-start; flex-direction: column; }
  .path-rule-match-row { grid-template-columns: 1fr; }
  .match-type-select { width: 100%; }
  .upstream-grid-header { display: none; }
  .upstream-row { grid-template-columns: minmax(0, 0.8fr) minmax(0, 1.2fr); align-items: end; padding-top: 8px; border-top: 1px solid var(--border); }
  .upstream-row:first-of-type { padding-top: 0; border-top: 0; }
  .mobile-field-label { display: inline; }
  .upstream-row > .el-button { justify-self: end; }
}
/* 校验提示：绝对定位于字段下方预留带（18px），不挤推兄弟区块（对齐 EP 表单错误态度量 12px/行高 1） */
.path-field-error {
  position: absolute;
  top: calc(100% + 2px);
  left: 0;
  white-space: nowrap;
  font-size: var(--fs-note);
  line-height: 1;
  color: var(--el-color-danger);
}
.path-field-warning {
  position: absolute;
  top: calc(100% + 2px);
  left: 0;
  white-space: nowrap;
  font-size: var(--fs-note);
  line-height: 1;
  color: var(--el-color-warning);
}
</style>
