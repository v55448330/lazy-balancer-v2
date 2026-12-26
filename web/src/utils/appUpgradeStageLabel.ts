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

// 升级完成后的稳态判据（DS-UP-1，2026-12-26 约定）：运行版本与目标版本相同，或版本号前三段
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

// 升级状态行时间限定语的词条后缀（app.settings.appUpgrade.stateTime.<后缀>）：完成 /
// 失败 / 回滚各自点名结局，其余（在途、取消等）一律「更新于」。
export function upgradeStateTimeKey(state: string): string {
  if (state === 'completed' || state === 'failed' || state === 'rolled_back') return state
  return 'updated'
}

// 记录的版本是否「高于当前运行版本」，与后端目录筛选同一套语义（internal/services/appupgrade
// 的 parseVersion/IsNewerVersion 镜像）：三段数字 + 预发布段（点分标识符，数字段按数值且低于
// 字母段，段数少者低；同号正式版高于预发布——beta 节点转正后，同号正式版仍是新版本）。
// 不借用 utils/securityStages 的 compareVersion：它把预发布段按字典序兜底，会把同号的
// 正式版与测试版比反。任一侧认不出 → 否（保守不算新版本）。
const parseReleaseVersion = (raw: string): { parts: [number, number, number]; pre: string } | null => {
  const text = raw.trim().toLowerCase().replace(/^v/, '')
  const dash = text.indexOf('-')
  const body = dash < 0 ? text : text.slice(0, dash)
  const pre = dash < 0 ? '' : text.slice(dash + 1)
  if (dash >= 0 && pre === '') return null
  const segments = body.split('.')
  if (segments.length !== 3) return null
  const parts: [number, number, number] = [0, 0, 0]
  for (let index = 0; index < 3; index++) {
    const segment = segments[index]
    if (!/^\d+$/.test(segment) || (segment.length > 1 && segment[0] === '0')) return null
    parts[index] = Number(segment)
  }
  return { parts, pre }
}

const comparePrerelease = (candidate: string, current: string): number => {
  const candidateParts = candidate.split('.')
  const currentParts = current.split('.')
  for (let index = 0; index < Math.min(candidateParts.length, currentParts.length); index++) {
    const candidateNumber = /^\d+$/.test(candidateParts[index]) ? Number(candidateParts[index]) : null
    const currentNumber = /^\d+$/.test(currentParts[index]) ? Number(currentParts[index]) : null
    if (candidateNumber !== null && currentNumber !== null) {
      if (candidateNumber !== currentNumber) return candidateNumber - currentNumber
    } else if (candidateNumber !== null) return -1
    else if (currentNumber !== null) return 1
    else if (candidateParts[index] !== currentParts[index]) return candidateParts[index] < currentParts[index] ? -1 : 1
  }
  return candidateParts.length - currentParts.length
}

function isNewerReleaseVersion(current: string, recorded: string): boolean {
  const base = parseReleaseVersion(current)
  const candidate = parseReleaseVersion(recorded)
  if (!base || !candidate) return false
  for (let index = 0; index < 3; index++) {
    if (candidate.parts[index] !== base.parts[index]) return candidate.parts[index] > base.parts[index]
  }
  if (candidate.pre === base.pre) return false
  if (candidate.pre === '') return true
  if (base.pre === '') return false
  return comparePrerelease(candidate.pre, base.pre) > 0
}

// 版本检查记录里仍高于当前运行版本的版本列表：正式版在前、去重；判据是上面的
// isNewerReleaseVersion（后端 IsNewerVersion 同语义）——检查之后已经升级追平的版本
// 不再算「发现新版本」。
export function lastCheckNewerVersions(current: string, stable: string, beta: string): string[] {
  const seen = new Set<string>()
  const newer: string[] = []
  for (const version of [stable, beta]) {
    const trimmed = (version || '').trim()
    if (!trimmed || seen.has(trimmed) || !isNewerReleaseVersion(current, trimmed)) continue
    seen.add(trimmed)
    newer.push(trimmed)
  }
  return newer
}
