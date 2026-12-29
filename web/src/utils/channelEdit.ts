// 通道编辑 PUT 体单源：target 是否提交由「脱敏态 + 是否输入新目标」决定。
//
// 管理员可见非属主通道的元数据，但后端对非属主 target 脱敏
// （ListNotificationChannels → maskChannelTarget）。脱敏串已不是合法 target
// JSON，编辑弹框必须置空目标输入框；用户不重新输入时 PUT 体**不得**带 target —
// 否则脱敏串会被当成新目标回写，真实接收者被覆盖且不可恢复。
// 输入了新目标则按通道类型的 target JSON 键正常提交（与新建同口径）。

interface ChannelEditDraft {
  name: string
  targetValue: string
  type: string
  /** 通道行 DTO 的 target_masked（后端标记：target 已脱敏）。 */
  targetMasked: boolean
  /** 未脱敏通道的原始 target JSON：保留 appid/secret/token 等非接收者凭据。 */
  originalTarget?: string
}

interface ChannelEditPayload {
  name: string
  target?: string
}

// 通道类型 → target JSON 键（后端 validateChannelTarget / 投递消费同口径）。
// feishu 的接收者键=receive_id（app_id/app_secret/receive_id_type 由编辑表单
// 结构化提交，见 ChannelCards feishuTargetPayload）。
export const channelTargetKey = (typ: string): string => {
  switch (typ) {
    case 'webhook': return 'url'
    case 'email': return 'email'
    case 'qq': return 'openid'
    case 'feishu': return 'receive_id'
    case 'cloud': return 'scope'
    default: return 'target'
  }
}

// 编辑保存体：脱敏态且未输入新目标 → 省略 target 键（保留服务端原值）；
// 其余形态（含未脱敏态的空目标）保持原行为提交 target。
export const channelEditPayload = (draft: ChannelEditDraft): ChannelEditPayload => {
  const payload: ChannelEditPayload = { name: draft.name.trim() }
  if (draft.type === 'cloud') {
    payload.target = JSON.stringify({ scope: 'tenant' })
    return payload
  }
  const target = draft.targetValue.trim()
  if (!(draft.targetMasked && target === '')) {
    let merged: Record<string, unknown> = {}
    if (draft.originalTarget) {
      try {
        const parsed = JSON.parse(draft.originalTarget) as unknown
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          merged = { ...(parsed as Record<string, unknown>) }
        }
      } catch {
        // 非法原始 target 只提交接收者键，由后端校验兜底。
      }
    }
    merged[channelTargetKey(draft.type)] = target
    payload.target = JSON.stringify(merged)
  }
  return payload
}
