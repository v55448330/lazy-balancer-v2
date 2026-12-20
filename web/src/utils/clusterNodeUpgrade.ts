// 从节点随上报带回的应用升级状态（health.app_upgrade）在节点列表里的呈现口径（DS-UP-4）。
//
// 纯函数：只按后端的语言无关标识（state / stage / error_key）归类，不读文案、不依赖 Vue
// 或 i18n 单例，规格在 Node 里可以直接加载并覆盖全部分支；文字与色调由组件按归类结果取
// 词条 / statusTone。

import type { ClusterNodeAppUpgrade } from '../types/index.ts'

/** 值得在节点列表说一句的四种形态：在途，以及三种未成功的终态。 */
export type ClusterNodeUpgradeActivityKind = 'active' | 'failed' | 'rolledBack' | 'canceled'

export interface ClusterNodeUpgradeActivity {
  readonly kind: ClusterNodeUpgradeActivityKind
  readonly stage: string
  readonly targetVersion: string
  readonly updatedAt: string
  readonly errorKey: string
}

function activityKindOf(state: string | undefined): ClusterNodeUpgradeActivityKind | null {
  switch (state) {
    case 'queued':
    case 'running':
      return 'active'
    case 'failed':
      return 'failed'
    case 'rolled_back':
      return 'rolledBack'
    case 'canceled':
      return 'canceled'
    default:
      return null
  }
}

/**
 * 从节点上报的升级状态里值得说一句的形态；空闲与已完成返回 null——版本号本身已说明结果。
 * 从未上报过升级状态的节点（旧版从节点）同样返回 null，不占标签。
 */
export function clusterNodeUpgradeActivity(upgrade: ClusterNodeAppUpgrade | null | undefined): ClusterNodeUpgradeActivity | null {
  const kind = activityKindOf(upgrade?.state)
  if (!kind || !upgrade) return null
  return {
    kind,
    stage: upgrade.stage ?? '',
    targetVersion: upgrade.target_version ?? '',
    updatedAt: upgrade.updated_at ?? '',
    errorKey: upgrade.error_key ?? '',
  }
}
