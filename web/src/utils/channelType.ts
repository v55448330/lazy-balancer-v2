// 通知通道类型显示文案单源（投递记录展开行、通道卡、规则发送至共源）。
// 显式按类型分派，绝不以 default 兜底到 QQ——历史投递表保留了已下线通道
// （如 wx_clawbot）与潜在未知类型快照，缺省归到 QQ 会造成历史记录错标。

type TranslateFn = (key: string) => string

export const channelTypeLabel = (t: TranslateFn, typ: string | undefined | null): string => {
  const raw = (typ ?? '').trim()
  switch (raw) {
    case 'webhook':
      return t('app.notification.channels.typeWebhook')
    case 'email':
      return t('app.notification.channels.typeEmail')
    case 'feishu':
      return t('app.notification.channels.typeFeishu')
    case 'qq':
      return t('app.notification.channels.typeQQ')
    case 'cloud':
      return t('app.notification.channels.typeCloud')
    case 'wx_clawbot':
      return t('app.notification.channels.typeWxRetired')
    case '':
      return t('app.notification.channels.typeUnknown')
    default:
      return raw
  }
}
