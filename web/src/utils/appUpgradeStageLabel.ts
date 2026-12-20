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
