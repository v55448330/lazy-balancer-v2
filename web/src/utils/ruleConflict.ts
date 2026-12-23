/**
 * 规则提交的唯一业务 409：版本前置条件冲突——他人已提交该规则，本表单是
 * 陈旧快照。同一路径的其它 409 与非 409 响应不按版本冲突处理。
 */
// i18n:判定首选 message_key(rule.versionConflict,钉测见 tests/ruleConflict.spec.ts),
// 字面量仅作无键旧响应兜底。
export const RULE_VERSION_CONFLICT_MESSAGE_KEY = 'rule.versionConflict'

export const isRuleVersionConflict = (
  status: number | undefined,
  messageKey: string | undefined,
  message: string,
): boolean => status === 409
  && (messageKey !== undefined ? messageKey === RULE_VERSION_CONFLICT_MESSAGE_KEY : message === '规则已被他人修改，请刷新后重试')

/**
 * 提交后并发冲突（主动放锁窗口内被他人删除 / 并发修改）：服务端事实已变——规则
 * 已被删除，或他人的修改已落库——而规则列表没有周期回读，必须与版本冲突同一侧
 * 收口回读，否则已删除 / 已过期的行持续驻留。与 internal/handlers/rules.go 的
 * 三个稳定键逐字对表（钉测见 tests/ruleConflict.spec.ts）；这三类响应恒带
 * message_key，无旧响应兜底。
 */
export const RULE_POST_COMMIT_CONFLICT_MESSAGE_KEYS: readonly string[] = [
  'rule.deletedUpdateAborted',
  'rule.deletedOrConcurrentlyModified',
  'rule.savedButConcurrentlyModified',
]

export const isRulePostCommitConflict = (status: number | undefined, messageKey: string | undefined): boolean =>
  status === 409 && messageKey !== undefined && RULE_POST_COMMIT_CONFLICT_MESSAGE_KEYS.includes(messageKey)
