<template>
  <div v-if="block" class="form-note-block" :class="[scopeClass, toneClass]">
    <p v-if="text" class="form-note-text">{{ text }}</p>
    <slot />
  </div>
  <span
    v-else
    ref="noteEl"
    :class="[below ? 'form-hint-below' : 'form-hint-inline', toneClass]"
  >{{ text }}</span>
</template>

<script setup lang="ts">
// 说明文字单源（DESIGN_SPEC §27.32，2026-11-26 用户裁定）。
// 位置口径（唯一判据，实测）：**行内只允许单行**——放得下（不折行、不截断）就与控件同行
// 右置；放不下就整条下置为整宽块（控件下方 4px、12/1.35），不做行内折行、不做省略号截断。
// 旧「行内优先、可折 2 行」口径已废止（用户实测：多行行内说明挤在控件右侧既难读又被
// 误认为截断）。判定用真实测量（rect + 克隆探针量折行数），不写死列宽阈值。
// block 形态保持两档作用域（section / field），是「多句/整段」说明块的唯一写法。
import { computed, nextTick, onBeforeUnmount, onMounted, onUpdated, ref } from 'vue'

const props = withDefaults(
  defineProps<{
    text?: string
    tone?: 'warning' | 'error'
    block?: boolean
    scope?: 'section' | 'field'
    /** auto=测量决定；inline/below=调用方强制（仅在语义上确定单行/必须下置时使用）。 */
    hintLayout?: 'auto' | 'inline' | 'below'
  }>(),
  { text: '', tone: undefined, block: false, scope: 'section', hintLayout: 'auto' },
)

const scopeClass = computed(() => `is-${props.scope}`)
const toneClass = computed(() => (props.tone ? `is-${props.tone}` : undefined))
const noteEl = ref<HTMLElement | null>(null)
const below = ref(false)
let scheduled = false
let settleTimer: ReturnType<typeof setTimeout> | null = null
// 下置时的可用宽度：只有容器明显变宽（+8px）才重新评估「能否回到行内」。
// 否则 below → 探针可单行 → inline → 实际又折 2 行 → below 会形成递归更新风暴。
// 待显示重测：隐藏容器内挂载的说明（向导非当前步骤等 display:none 子树），在容器显示后
// 需要一个触发点——ResizeObserver 对「display:none → 显示」不触发（实测），350ms 复查与
// fonts.ready 也都在仍隐藏时跑完，于是 0×0 首测的结论（必判下置）永久保留。向导步骤切换
// 会派发合成 resize（Rules.vue / SecurityPolicies.vue 的 currentStep watch，既有约定）；
// 在 resize 之后的 nextTick（DOM 已切换显示）拿到非零尺寸即清滞回重测（允许 below→inline），
// 仍隐藏则继续等下一次 resize。
let pendingShow = false
const onPendingShowResize = (): void => {
  void nextTick(() => {
    const el = noteEl.value
    const box = el?.parentElement
    if (!el || !box || (box.getBoundingClientRect().width === 0 && box.getBoundingClientRect().height === 0)) return
    pendingShow = false
    window.removeEventListener('resize', onPendingShowResize)
    belowAtWidth = 0
    schedule()
  })
}
let belowAtWidth = 0

const measure = (): void => {
  if (props.block) return
  if (props.hintLayout === 'inline') { below.value = false; return }
  if (props.hintLayout === 'below') { below.value = true; return }
  const el = noteEl.value
  const content = el?.parentElement
  if (!el || !content) return
  const contentRect = content.getBoundingClientRect()
  // 隐藏容器内挂载：首测在 0×0 下进行，fullWidth 必判真、available 为负——结论不作数，
  // 只保持下置并登记「待显示重测」。
  if (contentRect.width === 0 && contentRect.height === 0) {
    below.value = true
    if (!pendingShow) {
      pendingShow = true
      window.addEventListener('resize', onPendingShowResize)
    }
    return
  }
  if (pendingShow) {
    // 已在可见状态下重测（RO 等路径先到）：撤销待显示重测。
    pendingShow = false
    window.removeEventListener('resize', onPendingShowResize)
  }
  // 已在行内且实际折行时，下面用探针判定；已在行下且宽度未变则保持（防抖动）。
  // 块级容器（非 flex）：行内形态没有「控件右侧剩余宽度」可言，直接下置整宽。
  const contentDisplay = getComputedStyle(content).display
  if (contentDisplay !== 'flex' && contentDisplay !== 'inline-flex') { below.value = true; return }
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
  // 行内可用宽度还要扣掉说明之后的兄弟（如「范围说明」el-link）：它们与说明同排，
  // 只按控件右缘算会把整句宽度估大，导致「行内本会折行却判成单行」。
  let trailing = 0
  for (let sib = el.nextElementSibling; sib; sib = sib.nextElementSibling) {
    const sr = sib.getBoundingClientRect()
    // 只扣「同一行」的兄弟：块级说明/下置说明会独占行，不占行内宽度。
    const ss = getComputedStyle(sib)
    const ownLine = /form-note-block|form-hint-below/.test(String(sib.className)) || ss.flexBasis === '100%' || ss.display === 'block'
    if (sr.width > 0 && !ownLine) trailing += sr.width + 8
  }
  const available = controlRect ? contentRect.right - controlRect.right - 8 - trailing : contentRect.width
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
  if (below.value && available <= belowAtWidth + 8) return
  // §27.32：行内只允许单行；满宽控件、剩余宽度不足、或会折到第 2 行 → 下置整宽块。
  let next = fullWidth || available < 24 || lines > 1
  // 兜底校验：探针宽度与实际可用宽度可能有 1-2px 竞态（滚动条/字体加载/边框），
  // 已经渲染成行内但实际折了 2 行时直接改为下置——「行内多行」是硬违例（D-1/NOTE）。
  if (!next && el.classList.contains('form-hint-inline')) {
    const rendered = el.getBoundingClientRect().height
    if (rendered > lineHeight * 1.4) next = true
  }
  if (next && !below.value) belowAtWidth = available
  below.value = next
}

const schedule = (): void => {
  if (scheduled) return
  scheduled = true
  void nextTick(() => {
    scheduled = false
    // 直接在 nextTick 里量（不 defer 到 rAF）：后台标签页/无头驱动的 rAF 会被节流或
    // 不触发，说明会停留在首帧的临时宽度判定上（实测：设置页行内说明折 2 行不下置）。
    measure()
  })
}

let ro: ResizeObserver | null = null
onMounted(() => {
  schedule()
  if (typeof ResizeObserver !== 'undefined' && noteEl.value?.parentElement) {
    ro = new ResizeObserver(schedule)
    ro.observe(noteEl.value.parentElement)
    // 说明自身的宽度变化也要复查：控件/栅格在异步数据到达后变宽，父盒尺寸可能没变，
    // 只观察父盒会漏掉「先单行后折两行」的布局（设置页 2 行行内说明的成因）。
    if (noteEl.value) ro.observe(noteEl.value)
  }
  // 字体/栅格在首帧之后才稳定：延迟一次复查，避免首帧按临时宽度判定为「行内单行」。
  settleTimer = setTimeout(schedule, 350)
  document.fonts?.ready.then(() => schedule()).catch(() => {})
})
onUpdated(schedule)
onBeforeUnmount(() => {
  if (pendingShow) window.removeEventListener('resize', onPendingShowResize)
  ro?.disconnect()
  ro = null
  if (settleTimer) clearTimeout(settleTimer)
})
</script>
