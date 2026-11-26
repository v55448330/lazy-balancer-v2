<template>
  <div v-if="block" class="form-note-block" :class="[scopeClass, { 'is-wide': wide }]">
    <p v-if="text" class="form-note-text">{{ text }}</p>
    <slot />
  </div>
  <span
    v-else
    ref="noteEl"
    :class="[below ? 'form-hint-below' : 'form-hint-inline', toneClass]"
    :title="text"
  >{{ text }}</span>
</template>

<script setup lang="ts">
// 说明文字单源（DESIGN_SPEC §26-5 / §27.29.8，2026-11-26 用户裁定）。
// 行内优先：默认与控件同行右侧；只有 (a) 控件满宽 或 (b) 行内剩余空间不足
// （整条被挤到下一行 / 折行 >2 行）才下置。判定用实际测量（rect + 行高），
// 不用固定阈值猜列宽。block 形态保持两档作用域（section / field）。
import { computed, nextTick, onBeforeUnmount, onMounted, onUpdated, ref } from 'vue'

const props = withDefaults(
  defineProps<{
    text?: string
    tone?: 'warning' | 'error'
    block?: boolean
    scope?: 'section' | 'field'
    /** auto=测量决定；inline/below=调用方强制（FormRow 满宽档显式 below）。 */
    hintLayout?: 'auto' | 'inline' | 'below'
    /** 说明块用满剩余宽（取消 70ch 可读行宽上限；多句长口径按容器自然折行）。 */
    wide?: boolean
  }>(),
  { text: '', tone: undefined, block: false, scope: 'section', hintLayout: 'auto', wide: false },
)

const scopeClass = computed(() => `is-${props.scope}`)
const toneClass = computed(() => (props.tone ? `is-${props.tone}` : undefined))
const noteEl = ref<HTMLElement | null>(null)
const below = ref(false)
let scheduled = false

const measure = (): void => {
  if (props.block) return
  if (props.hintLayout === 'inline') { below.value = false; return }
  if (props.hintLayout === 'below') { below.value = true; return }
  const el = noteEl.value
  const content = el?.parentElement
  if (!el || !content) return
  const contentRect = content.getBoundingClientRect()
  // 控件 = 说明之前最近的可见非说明兄弟。
  let control: HTMLElement | null = el.previousElementSibling as HTMLElement | null
  // 跳过说明兄弟与「接管」注释（TakeoverBadge 是控件右侧注释，不是控件本体）。
  while (control && /form-hint|form-note|takeover-badge/.test(control.className?.toString() || '')) {
    control = control.previousElementSibling as HTMLElement | null
  }
  const controlRect = control?.getBoundingClientRect()
  const fullWidth = !!controlRect && controlRect.width >= contentRect.width * 0.97
  const lineHeight = Number.parseFloat(getComputedStyle(el).lineHeight) || 16
  // 用克隆按「行内可用宽度」量折行数：直接量当前元素会被已下置的整宽状态污染，
  // 造成 once-below-always-below 的翻转回滞。
  const available = controlRect ? contentRect.right - controlRect.right - 8 : contentRect.width
  let lines = 1
  if (controlRect && available > 0) {
    const probe = el.cloneNode(true) as HTMLElement
    probe.classList.remove('form-hint-below')
    probe.classList.add('form-hint-inline')
    probe.style.cssText = `position:absolute;visibility:hidden;pointer-events:none;width:${available}px;max-width:none;flex:none;margin:0;min-width:0`
    content.appendChild(probe)
    lines = Math.max(1, Math.round(probe.getBoundingClientRect().height / lineHeight))
    probe.remove()
  }
  below.value = fullWidth || available < 24 || lines > 2
}

const schedule = (): void => {
  if (scheduled) return
  scheduled = true
  void nextTick(() => {
    scheduled = false
    requestAnimationFrame(measure)
  })
}

let ro: ResizeObserver | null = null
onMounted(() => {
  schedule()
  if (typeof ResizeObserver !== 'undefined' && noteEl.value?.parentElement) {
    ro = new ResizeObserver(schedule)
    ro.observe(noteEl.value.parentElement)
  }
})
onUpdated(schedule)
onBeforeUnmount(() => { ro?.disconnect(); ro = null })
</script>
