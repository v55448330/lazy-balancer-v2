// 设计令牌的 JS 侧单源（图表 / Canvas / ECharts option 只能用 JS 值，读不到 CSS 变量）。
//
// 与 src/styles/main.css 的 `/* ds-tokens:begin … end */` 区**逐键对表**：
// tests/dsTokens.spec.ts 解析两侧，键集必须完全相同、值必须逐字相等
// （CSS 侧比 TS 少一个键 = 缺失；多一个 = 多余；值不同 = 漂移，全部红）。
// 因此新增/改值只能同时改两处，且 CSS 在令牌区内、TS 用同名驼峰键。
//
// 用途边界：只有**图表/Canvas 等拿不到 CSS 变量的运行期**从这里取值；
// 组件样式一律用 var(--token)，不得 import 本文件拼样式字符串。

/** 颜色 / 面 / 线令牌（驼峰键 ↔ CSS 的 --kebab-case 同名令牌）。 */
export const tokens = {
  primary: '#3b82f6',
  success: '#10b981',
  warning: '#f59e0b',
  danger: '#ef4444',
  info: '#6b7280',
  accent: '#8b5cf6',

  primaryBg: '#eff6ff',
  successBg: '#ecfdf5',
  warningBg: '#fff7ed',
  dangerBg: '#fef2f2',
  infoBg: '#f3f4f6',
  accentBg: '#f5f3ff',

  textPrimary: '#111827',
  textRegular: '#374151',
  textSecondary: '#6b7280',
  textMuted: '#9ca3af',

  bgPrimary: '#ffffff',
  bgSecondary: '#f9fafb',
  surfaceCard: '#ffffff',
  surfaceHead: '#f9fafb',
  surfaceNote: '#f8fafc',
  surfaceStripe: '#fafafa',
  surfaceHover: '#f3f4f6',

  border: '#ebeef5',
  borderStrong: '#d1d5db',
  borderSubtle: '#f3f4f6',

  // B4 扩展语义（与 main.css 令牌区逐键对表）
  cyan: '#06b6d4',
  cyanBg: '#ecfeff',
  cyanBorder: '#a5f3fc',
  accentSoft: '#ddd6fe',
  accentStrong: '#6d28d9',
  textOnAccent: '#ffffff',
  surfaceCode: '#0f172a',
  surfaceCodeSoft: '#1e293b',
  textCode: '#e2e8f0',
  surfaceCardFade: 'rgba(255, 255, 255, 0.95)',
  maskBg: 'rgb(255 255 255 / 85%)',
  backdropBg: 'rgb(17 24 39 / 32%)',
} as const

/** 语义色便捷视图（图表序列按语义取名，不按色相取名）。 */
export const color = {
  primary: tokens.primary,
  success: tokens.success,
  warning: tokens.warning,
  danger: tokens.danger,
  info: tokens.info,
  accent: tokens.accent,
  textPrimary: tokens.textPrimary,
  textRegular: tokens.textRegular,
  textSecondary: tokens.textSecondary,
  textMuted: tokens.textMuted,
  border: tokens.border,
  surfaceHead: tokens.surfaceHead,
  surfaceStripe: tokens.surfaceStripe,
  cyan: tokens.cyan,
  surfaceCode: tokens.surfaceCode,
  surfaceCodeSoft: tokens.surfaceCodeSoft,
  textCode: tokens.textCode,
} as const

/** 图表序列色序（主/成功/强调/警示/危险/青；青色只用于第 6 序列）。 */
export const chart = [
  tokens.primary,
  tokens.success,
  tokens.accent,
  tokens.warning,
  tokens.danger,
  tokens.cyan,
] as const
