import type { Tone } from '@/utils/statusTone'

/** 规则库更新弹框来源表的一行（各库把自己的来源状态归一成这一形状后交给共享弹框）。 */
export interface RuleLibSourceRow {
  key: string
  name: string
  /** 名称下方的次行：更新地址或一句说明。 */
  sub?: string
  /** 数量或大小（已格式化）；空串显示 —。 */
  count?: string
  countTitle?: string
  /** 空 = 尚未更新（显示「未更新」）。 */
  version?: string
  versionTitle?: string
  /** 库状态键（libraryStatusLabel / libraryTone 的输入）；空串不显示标签。 */
  status?: string
  statusLabel?: string
  statusTone?: Tone
  statusTitle?: string
  autoUpdate?: boolean
  /** false = 库状态未知，开关位显示 —（不得把保存的偏好冒充成开）。 */
  autoUpdateKnown?: boolean
  autoUpdateDisabled?: boolean
  autoUpdateLoading?: boolean
  autoUpdateAria?: string
  /** 归一前的原始行：消费方在 toggle-auto-update 里取回自己的来源对象。 */
  source?: unknown
}
