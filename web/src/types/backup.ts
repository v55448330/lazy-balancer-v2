/** 备份计划：本地自动备份与云备份同一组字段（「备份与还原」两个页签共用一份表单）。 */
export interface BackupPlan {
  enabled: boolean
  /** daily / weekly / monthly */
  frequency: string
  /** HH:MM */
  time: string
  /** 每周 1–7（周一 = 1）/ 每月 1–28 */
  day: number
  keep: number
}

/** 备份历史表的一行：本地备份与云端备份映射到同一形态，表格共用。 */
export interface BackupHistoryRow {
  id: number | string
  createdAt: string
  appVersion?: string
  /** success / failed；云端只保留上传成功的备份，恒为 success */
  status: string
  /** 备份范围的分类键 */
  sections: string[]
  /** 行内范围存储值损坏（只有本地历史会出现）：显示「范围未知」而不是「范围为空」 */
  sectionsError?: boolean
  sizeBytes: number
  /** 内容列的悬停明细（各表行数与触发方式；云端备份没有） */
  detailTip?: string
  /** 上传这份备份的节点（只有云端历史有） */
  nodeName?: string
}
