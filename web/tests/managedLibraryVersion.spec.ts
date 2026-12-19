// Lazy 威胁库版本取两类内容日期的最大值（与威胁情报库「取各源最新版本」同口径）。
// 运行：cd web && npm test

import test from 'node:test'
import assert from 'node:assert/strict'

import { managedLibraryContentDate } from '../src/utils/managedLibraryVersion.ts'

type Overview = Parameters<typeof managedLibraryContentDate>[0]

const overview = (rulePackVersions: string[], rulesVersion: string, ipVersion: string): Overview => ({
  rule_packs: rulePackVersions.map((version) => ({ pack_id: version.split('@')[0] ?? 'pack', version })),
  managed_defense: {
    policy_version: 'mds-0123456789abcdef',
    rule_packs: { version: rulesVersion, last_known_good_version: '', auto_update: false, auto_update_known: false },
    ip_feed: { version: ipVersion, last_known_good_version: '', auto_update: false, auto_update_known: false },
  },
}) as Overview

test('版本取规则库与地址库内容日期的最大值，日期从两种版本形态里提取', () => {
  assert.equal(managedLibraryContentDate(overview(['cve@2026.12.14', 'api-shield@2026.11.20'], 'api-shield@2026.11.20,cve@2026.12.14', '2026.12.15.0900')), '2026.12.15')
  assert.equal(managedLibraryContentDate(overview(['cve@2026.12.14'], '', '2026.12.01.0900')), '2026.12.14', '规则库更新时日期晚于地址库')
})

test('没有可识别日期时返回空串，不拿内容指纹冒充版本', () => {
  assert.equal(managedLibraryContentDate(null), '')
  assert.equal(managedLibraryContentDate(undefined), '')
  assert.equal(managedLibraryContentDate(overview([], '', '')), '')
  assert.equal(managedLibraryContentDate(overview(['canary'], 'next', 'mds-abcdef')), '')
})
