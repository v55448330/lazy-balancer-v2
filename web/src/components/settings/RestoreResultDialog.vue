<template>
  <el-dialog
    :model-value="visible"
    width="min(640px, 94vw)"
    class="restore-result-dialog"
    :close-on-click-modal="false"
    :show-close="false"
    align-center
    @update:model-value="() => emit('close')"
  >
    <template #header>
      <DialogHeader
        :icon="hasIssues ? WarningFilled : CircleCheckFilled"
        :title="title"
        :subtitle="hasIssues ? t('app.settings.basic.restoreResult.doneWithIssues') : t('app.settings.basic.restoreResult.doneClean')"
      />
    </template>

    <div class="restore-result">
      <!-- 恢复统计:后端给「名词键 + 计数」，标签按界面语言取词条 -->
      <section v-if="stats.length > 0" class="rr-section">
        <DialogSectionHeader :title="t('app.settings.basic.restoreResult.statsTitle')" tone="success" />
        <div class="rr-stats-grid">
          <div v-for="(s, i) in stats" :key="i" class="rr-stat-chip">
            <span class="rr-stat-num">{{ s.count }}</span>
            <span class="rr-stat-label">{{ s.label }}</span>
          </div>
        </div>
      </section>

      <!-- 重要提示:全局性变更(封禁/CRS 树/会话吊销/冲突计数) -->
      <section v-if="noticeLines.length > 0" class="rr-section">
        <DialogSectionHeader :title="t('app.settings.basic.restoreResult.noticesTitle')" tone="warning" />
        <div class="rr-notices">
          <div v-for="(n, i) in noticeLines" :key="i" class="rr-notice">
            <el-icon class="rr-notice-icon"><InfoFilled /></el-icon>
            <span>{{ n }}</span>
          </div>
        </div>
      </section>

      <!-- 规则级警告:逐条可滚动 -->
      <section v-if="warningLines.length > 0" class="rr-section">
        <DialogSectionHeader
          :title="t('app.settings.basic.restoreResult.ruleWarningsTitle', { count: warningLines.length })"
          tone="danger"
        />
        <div class="rr-warnings">
          <div v-for="(w, i) in warningLines" :key="i" class="rr-warning">
            <el-icon class="rr-warning-icon"><WarningFilled /></el-icon>
            <span class="rr-warning-text">{{ w }}</span>
          </div>
        </div>
      </section>
    </div>

    <template #footer>
      <el-button type="primary" size="large" class="rr-footer-btn" @click="emit('close')">
        {{ buttonText }}
      </el-button>
    </template>
  </el-dialog>
</template>

<script setup lang="ts">
// 还原/导入完成的结果弹框。
//
// 界面数据全部是结构化字段：restored（统计徽章）、notices（重要提示）、
// rule_warnings（规则级警告）、reauth（会话已吊销→按钮改为重新登录）。文案由
// 前端按界面语言逐层渲染（utils/apiMessage 的 renderMessageNode）——不再解析
// 后端中文正文，也不再用文案前缀/子串判断分类与按钮（2026-11-25 裁定：
// 后端只下发稳定键与结构化参数，文案只归前端）。
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { CircleCheckFilled, InfoFilled, WarningFilled } from '@element-plus/icons-vue'
import DialogHeader from '@/components/DialogHeader.vue'
import DialogSectionHeader from '@/components/DialogSectionHeader.vue'
import { renderMessageNode, type ApiMessageLocale, type MessageNode } from '@/utils/apiMessage'

const props = withDefaults(defineProps<{
  kind?: 'restore' | 'import'
  visible: boolean
  /** 统计徽章：后端 data.restored（界面名词条键 + 计数） */
  restored: { key: string; count: number }[]
  /** 重要提示：后端 data.notices（结构化文案节点） */
  notices: MessageNode[]
  /** 规则级警告：后端 data.rule_warnings（结构化文案节点） */
  ruleWarnings: MessageNode[]
  /** 冲突自动禁用计数行(前端已渲染) */
  conflictsSummary?: string
  /** 冲突禁用明细(前端已渲染,规则级) */
  conflicts?: string[]
  /** 会话已吊销(后端 data.reauth_required)：按钮=重新登录并刷新 */
  reauth?: boolean
}>(), { kind: 'restore', reauth: false })

const emit = defineEmits<{ (e: 'close'): void }>()

const { t, locale } = useI18n()

const title = computed(() =>
  props.kind === 'import' ? t('app.settings.basic.restoreResult.importTitle') : t('app.settings.basic.restoreResult.title'))
const hasIssues = computed(() => props.notices.length > 0 || props.ruleWarnings.length > 0 || (props.conflictsSummary ?? '') !== '')
const buttonText = computed(() =>
  props.reauth ? t('app.settings.basic.restoreResult.reloginBtn') : t('app.settings.basic.actions.reloadPage'))

const apiLocale = (): ApiMessageLocale => (locale.value === 'en' ? 'en' : 'zh-CN')

// 渲染一个节点或键：渲染不出时显性暴露（显示键本身 + console.warn），不回落
// 中文母本——静默回落正是英文界面夹中文的来源。
const renderVisible = (node: MessageNode): string => {
  const text = renderMessageNode(node, apiLocale())
  if (text !== null) return text
  const key = typeof node === 'string' ? node : (node as { key?: string }).key ?? ''
  console.warn('[restore-result] 词条渲染失败，已显示键原文（请检查前端英文词条/槽位）', node)
  return key
}

const stats = computed(() => props.restored.map((item) => ({
  count: item.count,
  label: renderVisible({ key: item.key }),
})))

const noticeLines = computed(() => {
  const lines = props.notices.map(renderVisible)
  if (props.conflictsSummary) lines.push(props.conflictsSummary)
  return lines
})

const warningLines = computed(() => [...props.ruleWarnings.map(renderVisible), ...(props.conflicts ?? [])])
</script>

<style scoped>
.restore-result { display: flex; flex-direction: column; gap: 16px; }

/* 统计徽章/提示条/警告条一律直角（DESIGN_SPEC §26-10：徽章、提示条 0 圆角）。 */
.rr-stats-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; }
.rr-stat-chip {
  display: flex; flex-direction: column; align-items: center; gap: 2px;
  background: var(--el-fill-color-light); padding: 12px 4px 8px;
}
.rr-stat-num { font-size: var(--fs-stat); font-weight: 700; color: var(--el-color-primary); line-height: 1.1; font-variant-numeric: tabular-nums; }
.rr-stat-label { font-size: var(--fs-note); color: var(--text-regular); }

.rr-notices { display: flex; flex-direction: column; gap: 8px; }
.rr-notice {
  display: flex; align-items: flex-start; gap: 8px; font-size: var(--fs-body); line-height: 1.55;
  color: var(--text-regular); background: var(--el-color-info-light-9);
  border-left: 3px solid var(--el-color-info-light-5); padding: 8px 12px;
}
.rr-notice-icon { flex: none; margin-top: 4px; color: var(--el-color-info); font-size: var(--icon-xs); }

.rr-warnings {
  display: flex; flex-direction: column; gap: 6px;
  max-height: 220px; overflow-y: auto; padding-right: 4px;
}
.rr-warning {
  display: flex; align-items: flex-start; gap: 8px; font-size: var(--fs-body); line-height: 1.5;
  color: var(--text-regular); background: var(--el-color-warning-light-9);
  border-left: 3px solid var(--el-color-warning-light-5); padding: 8px 12px;
}
.rr-warning-icon { flex: none; margin-top: 2px; color: var(--el-color-warning); font-size: var(--icon-xs); }
.rr-warning-text { word-break: break-word; }

.rr-footer-btn { width: 100%; }
</style>
