import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { scenarioCommitLevelParams } from '../src/views/security/scenarios/scenarioVocabulary.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const code = (p: string): string => readFileSync(join(root, p), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1')

test('信息防泄漏隐藏标识开关归档位参数驱动（levelDraft + level_param_keys），纳入稳定标签宽集合', () => {
  const dlg = code('src/views/security/scenarios/ScenarioSettingsDialog.vue')
  assert.ok(!dlg.includes('v-model="draft.hide_server_tokens"'), '不得再绑定非档位 draft.hide_server_tokens')
  assert.ok(dlg.includes('v-model="levelDraft.hide_server_tokens"'), '隐藏标识开关须绑定 levelDraft.hide_server_tokens')
  assert.ok(dlg.includes("levelParamKeys.includes('hide_server_tokens')"), '隐藏标识表单项显隐由 level_param_keys 驱动')

  const setStart = dlg.indexOf('const LEVEL_PARAM_LABEL_KEYS = new Set([')
  const setEnd = dlg.indexOf('])', setStart)
  assert.ok(setStart > 0 && setEnd > setStart, 'LEVEL_PARAM_LABEL_KEYS 定义存在')
  assert.ok(dlg.slice(setStart, setEnd).includes("'hide_server_tokens'"), 'LEVEL_PARAM_LABEL_KEYS 含 hide_server_tokens（切隐藏开关标签宽度不跳动）')

  const ifaceStart = dlg.indexOf('interface LevelParamsDraft {')
  const ifaceEnd = dlg.indexOf('}', ifaceStart)
  assert.ok(dlg.slice(ifaceStart, ifaceEnd).includes('hide_server_tokens?: boolean'), 'LevelParamsDraft 类型声明 hide_server_tokens')

  // 真实提交契约：布尔覆盖偏离档位推荐时写入 params，等于档位推荐时不写覆盖键（自动跟档）
  const keys = ['anomaly_threshold', 'hide_server_tokens']
  const committed = scenarioCommitLevelParams(keys, { anomaly_threshold: 5, hide_server_tokens: true }, { anomaly_threshold: 5, hide_server_tokens: false })
  assert.deepEqual(committed, { hide_server_tokens: true })
  const unchanged = scenarioCommitLevelParams(keys, { anomaly_threshold: 5, hide_server_tokens: false }, { anomaly_threshold: 5, hide_server_tokens: false })
  assert.deepEqual(unchanged, {})

  const cat = readFileSync(join(root, '..', 'internal/services/security_scenarios_catalog.go'), 'utf8')
  const dlLine = cat.split('\n').find((l) => l.includes('models.SecurityScenarioDataLeak:') && l.includes('anomaly_threshold'))
  assert.ok(dlLine && dlLine.includes('"hide_server_tokens"'), '后端 catalog dataLeak level_param_keys 含 hide_server_tokens')
})
