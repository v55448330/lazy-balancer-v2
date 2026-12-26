// 场景防护页未保存守卫单例（DS-SN-3）：形态照搬设置域的
// useSettingsLeaveGuard——页面组件登记脏态与「放弃并重读」回调，侧栏切页
// （AppLayout.goPage）与浏览器刷新/关闭（页面内 beforeunload）共用同一脏判据。
// 全站非路由驱动，离开页面的入口必须经过这里的确认；「放弃并离开」触发页面
// 登记的回填（丢弃本地意图并重新读取，不发任何写请求）。

import { ref } from 'vue'
import { ElMessageBox } from 'element-plus'
import type { PageId } from '@/utils/pageIds'
import { tSafe as t } from '../i18n/tSafe.ts'

const dirty = ref(false)
let discardRevert: (() => void) | null = null

export const isScenarioDirty = (): boolean => dirty.value

/** 页面在意图与基线不一致时置位（scenarioChangeCount > 0）；应用/放弃/重读后清零。 */
export const setScenarioDirty = (value: boolean): void => {
  dirty.value = value
}

/** 页面挂载时登记「放弃并离开」的回填动作；卸载时传 null 注销。 */
export const registerScenarioDiscard = (revert: (() => void) | null): void => {
  discardRevert = revert
}

/** 侧栏切页守卫：当前页不弹；无未保存改动直接放行。 */
export const confirmLeavingScenarioPage = async (page: PageId, currentPage: PageId): Promise<boolean> => {
  if (page === currentPage || !dirty.value) return true
  try {
    await ElMessageBox.confirm(
      t('app.security.scenarios.leave.message'),
      t('app.security.scenarios.leave.title'),
      {
        type: 'warning',
        confirmButtonText: t('app.security.scenarios.leave.discard'),
        cancelButtonText: t('app.security.scenarios.leave.stay'),
      },
    )
  } catch {
    return false
  }
  discardRevert?.()
  return true
}
