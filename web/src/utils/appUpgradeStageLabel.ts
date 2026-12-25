// 升级域稳定键（阶段、检查项、失败原因）的界面文案：按 appUpgrade.stages.<键> 取词条，
// 没有词条时原样显示键。卡片与弹框共用，不各写一份。
//
// 纯函数：翻译器由调用方传入（组件传自己的 useI18n 实例）。工具层不依赖 i18n 单例，
// 规格在 Node 里可以直接加载并覆盖全部分支。

type Translate = (key: string) => string
type HasTranslation = (key: string) => boolean

export function appUpgradeStageLabel(value: string, t: Translate, te: HasTranslation): string {
  const normalized = value || 'idle'
  const key = `app.settings.appUpgrade.stages.${normalized}`
  return te(key) ? t(key) : normalized
}

// 升级完成后的稳态判据（DS-UP-1，2026-12-26 用户裁定）：运行版本与目标版本相同，或版本号前三段
// 严格更新，才算「已是最新版本」。不借用 compareVersion：它把预发布段按字典序比较，会把同号的
// 正式版判成高于测试版。
export function reachedUpgradeTarget(current: string, target: string): boolean {
  if (!current || !target) return false
  if (current.trim() === target.trim()) return true
  const currentTriple = /^v?(\d+)\.(\d+)\.(\d+)/i.exec(current)
  const targetTriple = /^v?(\d+)\.(\d+)\.(\d+)/i.exec(target)
  if (!currentTriple || !targetTriple) return false
  for (let i = 1; i <= 3; i++) {
    const delta = Number(currentTriple[i]) - Number(targetTriple[i])
    if (delta !== 0) return delta > 0
  }
  return false
}
