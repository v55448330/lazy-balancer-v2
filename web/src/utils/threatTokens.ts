// 威胁大屏暗色域的 JS 侧镜像（Canvas / Three.js 取不到 CSS 变量）。
//
// 与 src/styles/threat-screen-tokens.css 的 --ts-* **逐键同值**：tests/dsColor.spec.ts
// 解析两侧对表（缺键/多键/值不同均红）。改色只改这两处，组件内禁再写色值。
export const threatTokens = {
  bg: '#020713',
  bgDeep: '#030a1c',
  ink: '#03101f',
  hudBg: 'rgba(10, 25, 47, 0.72)',
  panelA: 'rgba(10, 30, 70, 0.8)',
  panelB: 'rgba(5, 16, 40, 0.82)',
  rowA: 'rgba(20, 44, 92, 0.75)',
  rowB: 'rgba(10, 26, 60, 0.55)',
  overlay: 'rgba(4, 12, 32, 0.92)',
  toastBase: 'rgba(10, 20, 48, 0.9)',
  vignette: 'rgba(1, 4, 12, 0.85)',
  glowBlue: 'rgba(30, 90, 200, 0.28)',
  glowBlueDim: 'rgba(30, 90, 200, 0.22)',
  edge: '#50aaff',
  scan: '#78beff',
  glow: '#2a7bff',

  text: '#e2ecff',
  textStrong: '#ffffff',
  textDim: '#8ea7d6',
  textMute: '#56709f',
  textFaint: '#7d93b8',
  textSlate: '#6b7fa8',
  line: '#e2e8f0',

  accent: '#3ad1ff',
  accentSoft: '#9fdcff',
  accentBright: '#e0f7ff',
  accentMid: '#8fe6ff',
  // 大屏地球引擎悬停点高亮（旧为 THREE.Color(0.56, 0.9, 1) 浮点三元组裸值，
  // 与 accentMid 同值不同源——换肤不跟随；DS-TS-2 令牌化收敛）
  hoverDot: '#8fe6ff',
  sky: '#7dd3fc',
  blue: '#38bdf8',
  cyan: '#5fe1ff',

  gold: '#ffd166',
  goldSoft: '#fff3c4',
  orange: '#ff9f1c',
  orangeHot: '#ff7a2f',
  red: '#ff4d5e',
  redAlt: '#ff4d4d',
  redWarm: '#e25454',
  redHot: '#ff3b6b',
  rose: '#ff8f9a',
  roseLight: '#ff7a7a',
  amber: '#ffb020',
  green: '#3ddc84',
  // 展示字号七档（与 threat-screen-tokens.css 的 --ts-fs-* 逐键同值；大屏是独立的展示尺度，不并入面板字号档位）。
  fsCaption: '11px',
  fsNote: '12px',
  fsBody: '13px',
  fsHeading: '16px',
  fsStat: '20px',
  fsDisplay: '24px',
  fsKpi: '32px',
} as const

/** 透明度派生：Canvas 侧没有 color-mix，统一在这里换算（唯一实现）。 */
export const threatAlpha = (hex: string, alpha: number): string => {
  const h = hex.replace('#', '')
  const full = h.length === 3 ? h.split('').map((c) => c + c).join('') : h
  const r = parseInt(full.slice(0, 2), 16)
  const g = parseInt(full.slice(2, 4), 16)
  const b = parseInt(full.slice(4, 6), 16)
  return `rgba(${r}, ${g}, ${b}, ${alpha})`
}

// globe.gl 经 polished 解析背景色；CSS 关键字 transparent 在该解析器中非法。
// 透明色从既有背景令牌派生，保持视觉不变，也避免引擎色值与 CSS 各自维护。
export const threatGlobeBackground = threatAlpha(threatTokens.bg, 0)
