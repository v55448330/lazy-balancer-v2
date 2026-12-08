// 邮件 / HTML 预览调色板（通知模板预置的 email 版式、iframe srcdoc 预览共用）。
//
// 为什么不是 CSS 变量：email 客户端不解析 var()，预览走 iframe srcdoc（独立文档，
// 拿不到主文档的 :root 令牌）——这两处必须具体色值。色值仍单源：这里只从
// designTokens 取值并给语义名，不新增颜色（守卫 dsColor.spec.ts 白名单理由）。
import { tokens } from '../designTokens.ts'

export const mailTheme = {
  // 信函版式（2026-12-08）：浅灰画布 + 白卡 + 品牌色横线
  canvas: tokens.surfaceHover,
  card: tokens.surfaceCard,
  line: tokens.borderStrong,
  accent: tokens.primary,
  border: tokens.border,
  divider: tokens.borderSubtle,
  title: tokens.textPrimary,
  body: tokens.textRegular,
  muted: tokens.textSecondary,
  footnote: tokens.textMuted,
} as const
