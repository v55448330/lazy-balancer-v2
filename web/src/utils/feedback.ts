// 顶部消息提示（ElMessage）唯一入口（DESIGN_SPEC §27 DS-WD-7）。
//
// 单源三类参数：offset 20（页面顶部 20）、duration 3000（唯一的普通时长；
// duration:0 只用于必须持续可见的阻塞式警告，经 toast.block）、grouping:true
// （同屏同类合并）。全仓禁止再 import ElMessage——守卫 tests/dsWidgets.spec.ts 拦。
//
// 语义四型沿用 EP：success / warning / error / info（与 StatusTag 的 tone 不同域）。
import { ElMessage } from 'element-plus'

type ToastKind = 'success' | 'warning' | 'error' | 'info'

interface ToastOptions {
  message: string
  type?: ToastKind
  duration?: number
  showClose?: boolean
  dangerouslyUseHTMLString?: boolean
}

const BASE = { duration: 3000, offset: 20, grouping: true } as const

const emit = (type: ToastKind, params: string | ToastOptions) => {
  const p: ToastOptions = typeof params === 'string' ? { message: params } : params
  const options = {
    duration: p.duration ?? BASE.duration,
    offset: BASE.offset,
    grouping: BASE.grouping,
    ...(p.showClose ? { showClose: true } : {}),
    ...(p.dangerouslyUseHTMLString ? { dangerouslyUseHTMLString: true } : {}),
  }
  // 用 EP 的类型化方法（而非选项式调用）：调用形态与既有的 ElMessage.<kind> 契约一致，
  // 便于测试桩按方法名捕获；三类默认参数仍只在本模块决定。
  const payload = { message: p.message, ...options }
  if (type === 'success') return ElMessage.success(payload)
  if (type === 'error') return ElMessage.error(payload)
  if (type === 'warning') return ElMessage.warning(payload)
  return ElMessage.info(payload)
}

export const toast = {
  success: (params: string | ToastOptions) => emit('success', params),
  error: (params: string | ToastOptions) => emit('error', params),
  warning: (params: string | ToastOptions) => emit('warning', params),
  info: (params: string | ToastOptions) => emit('info', params),
  show: (params: ToastOptions) => emit(params.type ?? 'info', params),
  /** 阻塞式警告：保存已落库但 Caddy 应用失败等退化，必须持续可见直到用户关闭。 */
  block: (message: string): void => {
    ElMessage.warning({ message, duration: 0, showClose: true, offset: BASE.offset })
  },
}
