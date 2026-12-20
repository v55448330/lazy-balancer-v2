import { test } from 'node:test'
import assert from 'node:assert/strict'

import { code, section } from './_helpers.ts'
import zhDefense from '../src/locales/zh/defense.ts'
import enDefense from '../src/locales/en/defense.ts'
import zhPrivacy from '../src/locales/zh/privacy.ts'
import enPrivacy from '../src/locales/en/privacy.ts'
import zhSettings from '../src/locales/zh/settings.ts'
import enSettings from '../src/locales/en/settings.ts'

const leafKeys = (value: unknown, prefix = ''): string[] => {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return [prefix]
  return Object.entries(value).flatMap(([key, child]) => leafKeys(child, prefix ? `${prefix}.${key}` : key))
}

test('DS-C-9 卡头动作统一 8px 间距并取消 Element 相邻按钮外边距', () => {
  const src = code('src/components/common/SectionCard.vue')
  const actions = section(src, '.ds-card-actions {', '}')
  assert.match(actions, /gap:\s*var\(--sp-8\)/)
  assert.match(src, /\.ds-card-actions :deep\(\.el-button \+ \.el-button\)\s*\{[^}]*margin-left:\s*0/s)
  // 动作区换到卡头第二行时仍靠右（space-between 对独占一行的操作区会把它顶到左缘）；
  // 窄屏卡头纵向排列时回到左对齐。
  const wrapsRight = /margin-left:\s*auto/
  assert.equal(wrapsRight.test('.ds-card-actions {\n  display: flex;\n  justify-content: space-between;\n}'), false)
  assert.equal(wrapsRight.test(actions), true)
  assert.match(src, /@media[^{]*\{[\s\S]*?\.ds-card-actions\s*\{[^}]*margin-left:\s*0/)
})

test('DS-DG-16 授权弹框状态、激活、能力三区完整，两个能力子组共用标题组件', () => {
  const src = code('src/components/settings/LicenseCard.vue')
  const dialog = section(src, 'v-model="licenseDialogVisible"', '<el-dialog')
  // 左栏是一个标准表单（DS-LIC-5）：授权状态、激活两段共用一列标签，段间是分隔线。
  const form = section(dialog, '<el-form label-position="left" label-width="auto" class="license-controls"', '</el-form>')
  assert.match(form, /<DialogSectionHeader :title="t\('app\.settings\.license\.statusTitle'\)" \/>/)
  assert.match(form, /<div class="dlg-region-divider license-section-divider" role="separator" \/>\s*<DialogSectionHeader :title="t\('app\.settings\.license\.activationTitle'\)" \/>/)
  assert.equal((dialog.match(/<el-form\s/g) ?? []).length, 1, '授权弹框只有一个 el-form')
  assert.doesNotMatch(src, /FormRow/, '不再用固定标签列宽的自绘行')
  assert.match(dialog, /<section class="license-catalog">/)

  const node = section(dialog, '<section v-if="nodeFeatures.length" class="license-feature-group">', '</section>')
  const cloud = section(dialog, '<section v-if="cloudFeatures.length" class="license-feature-group">', '</section>')
  assert.match(node, /^<section v-if="nodeFeatures.length" class="license-feature-group">\s*<DialogSectionHeader/s)
  assert.match(cloud, /^<section v-if="cloudFeatures.length" class="license-feature-group">\s*<DialogSectionHeader/s)
  assert.doesNotMatch(dialog, /license-feature-group-title/)
  assert.doesNotMatch(dialog, /catalog.*(?:collapse|expand)|(?:collapse|expand).*catalog/i)
  // 能力目录本身不再有总标题（2026-12-19 用户裁定：弹框右侧的「当前专业版权益」不需要），
  // 右栏直接由两个能力子组开始；子组间距由统一的组规则给出，不得只写在相邻兄弟
  // 选择器上——否则首个子组会紧贴上方内容。
  const catalog = section(dialog, '<section class="license-catalog">', '\n      </div>\n\n      <template #footer>')
  const uniformGroupSpacing = /^\.license-feature-group\s*\{[^}]*margin-top:\s*20px/m
  const catalogStartsWithoutTopHeader = /^<section class="license-catalog">\s*<section v-if="nodeFeatures\.length" class="license-feature-group">/
  // 判别自检：旧形态（相邻兄弟选择器、目录顶部挂总标题或说明块）必须被同一组断言判红。
  assert.doesNotMatch('.license-feature-group + .license-feature-group { margin-top: 20px; }', uniformGroupSpacing)
  assert.equal(catalogStartsWithoutTopHeader.test('<section class="license-catalog">\n  <DialogSectionHeader :title="x" />\n  <FormNote block><p>y</p></FormNote>\n  <section v-if="nodeFeatures.length" class="license-feature-group">'), false)
  assert.match('.license-feature-group { margin-top: 20px; }', uniformGroupSpacing)
  assert.equal(catalogStartsWithoutTopHeader.test(catalog), true, '右栏不得再有目录总标题或说明块')
  assert.match(src, uniformGroupSpacing)
  assert.doesNotMatch(src, /\.license-feature-group \+ \.license-feature-group/)

  const footer = section(dialog, '<div class="license-dialog-footer">', '</div>')
  const dangerAt = footer.indexOf("license.deactivateBtn")
  const closeAt = footer.indexOf('license-dialog-close')
  assert.ok(dangerAt >= 0 && closeAt > dangerAt, '危险操作在左、关闭在右')
  assert.match(src, /\.license-dialog-footer \.el-button\.license-dialog-close\s*\{\s*margin-left:\s*auto/)
})

test('DS-FR-2 威胁共享说明是字段内下方整宽说明块，不与开关行重叠', () => {
  const src = code('src/components/settings/LicenseCard.vue')
  const item = section(src, `<el-form-item :label="t('app.settings.license.crowdDataLabel')">`, '</el-form-item>')
  const noteAt = item.indexOf('<FormNote block scope="field">')
  assert.ok(noteAt > item.indexOf('</div>'), '说明块在开关 / 查看授权所在首行之后')
  const control = section(item, '<div class="license-inline">', '</div>')
  assert.doesNotMatch(control, /FormNote/)
  // 判别自检：把说明塞回首行必须判红。
  assert.match('<div class="license-inline"><FormNote block scope="field">', /FormNote/)
})

test('DS-NT-13 云备份读取失败后转圈停止，且不把未知结果说成「尚未执行」', () => {
  const src = code('src/components/settings/CloudBackupPanel.vue')
  // 旧写法 v-loading="!loaded || listLoading"：失败后 loaded 恒为 false，转圈压在「读取失败」空态文字上常转。
  assert.doesNotMatch(src, /v-loading="!loaded \|\| listLoading"/)
  // 转圈态经共用历史表的 loading 下发（历史表与本地页签同一份）。
  assert.match(src.slice(0, src.indexOf('<script')), /<BackupHistoryTable[\s\S]*?:loading="historyLoading"/)
  assert.match(code('src/components/settings/BackupHistoryTable.vue'), /<el-table class="ds-table" v-loading="loading"/)
  const loading = section(src, 'const historyLoading = computed', '\n)')
  assert.match(loading, /listLoading\.value \|\| \(!loaded\.value && !loadFailed\.value && !cloudUnavailable\.value\)/)
  // 无状态数据（读取失败）= 未知，显示「—」；只有拿到状态且没有执行时间才是「尚未执行」。
  const label = section(src, 'const lastRunText = computed', 'const nextRunLabel')
  const unknownAt = label.indexOf("if (!status.value) return '—'")
  assert.ok(unknownAt >= 0, '无状态数据时必须显示「—」')
  assert.ok(unknownAt < label.indexOf('lastNever'), '未知分支必须先于「尚未执行」分支')
})

test('DS-NT-13 云备份读取失败使用紧凑行内原因与重试，不再渲染大块告警', () => {
  const src = code('src/components/settings/CloudBackupPanel.vue')
  const management = src.slice(0, src.indexOf('<script'))
  assert.match(management, /<InlineErrorState\s+v-if="loadFailed"[\s\S]*?:reason="loadErrorReason"[\s\S]*?@retry="fetchStatus"/)
  assert.doesNotMatch(management, /<el-alert v-if="loadFailed"/)
  assert.match(src, /const loadErrorReason = ref\(''\)/)
  const fetch = section(src, 'const fetchStatus = async', 'onMounted(')
  assert.match(fetch, /catch \(error\)/)
  assert.match(fetch, /loadErrorReason\.value =/)
  assert.match(fetch, /loadFailed\.value = false/)
})

test('DS-NT-13 licensed:false 是云能力不可用说明而非错误，畸形响应才显示重试', () => {
  const src = code('src/components/settings/CloudBackupPanel.vue')
  const management = src.slice(0, src.indexOf('<script'))
  const unavailable = section(management, '<FormNote v-if="cloudUnavailable"', '</FormNote>')
  assert.match(unavailable, /cloudBackup\.cloudUnavailable/)
  assert.doesNotMatch(unavailable, /InlineErrorState|retry|fetchStatus/)
  // 云能力不可用时不渲染表单（template v-else），页脚动作因读不到可用状态（blocked）而禁用。
  assert.match(management, /<FormNote v-if="cloudUnavailable" block>[\s\S]*?<\/FormNote>\s*<template v-else>/)
  assert.match(code('src/views/settings/BasicSettings.vue'), /<template v-else>\s*<div class="auto-backup-footer__secondary">[\s\S]*?:disabled="cloudBackupPanel\?\.blocked"/)
  assert.match(src, /const cloudUnavailable = ref\(false\)/)

  const fetch = section(src, 'const fetchStatus = async', 'onMounted(')
  assert.match(fetch, /res\.data\?\.licensed === false/)
  const unavailableBranch = section(fetch, 'if (res.data?.licensed === false) {', 'else if')
  assert.match(unavailableBranch, /cloudUnavailable\.value = true/)
  assert.doesNotMatch(unavailableBranch, /loadFailed\.value = true|loadErrorReason\.value =/)
  assert.match(fetch, /isCloudBackupSettingsResponse\(res\.data\)/)
  const validator = section(src, 'const isCloudBackupSettingsResponse =', 'const fetchStatus =')
  assert.match(validator, /typeof data\.enabled === 'boolean'/)
  assert.match(validator, /typeof data\.frequency === 'string'/)
  assert.match(validator, /typeof data\.day === 'number'/)
  assert.match(validator, /typeof data\.keep === 'number'/)
})

test('DS-NT-13 云端同步失败走顶部动态提示框，云管理区不留行内错误块', () => {
  // 2026-12-19 用户裁定：「立即同步」是用户主动触发的操作，失败提示用顶部的动态提示框。
  // 请求不再静默——全局拦截器按服务端返回的「云端同步失败：原因」在顶部提示；逐类内容
  // 状态仍由同步后的快照刷新如实呈现。
  const basic = code('src/views/settings/BasicSettings.vue')
  const sync = section(basic, 'const sync = async', 'const deactivate = async')
  assert.match(sync, /request\.post\('\/license\/sync'\)/)
  assert.match(sync, /finally \{[\s\S]*await loadLicenseSnapshot\(\)/)
  assert.doesNotMatch(basic, /syncError/, '不得再保留行内同步错误状态')
  assert.doesNotMatch(sync, /silent: true/)

  const card = code('src/components/settings/LicenseCard.vue')
  const managed = section(card, '<div class="license-section-head">', '<DialogSectionHeader :title="t(\'app.settings.license.privacyTitle\')" />')
  assert.doesNotMatch(managed, /InlineErrorState/, '云管理区不得为同步失败渲染行内错误块')
  // 判别自检：旧的行内写法必须被同一断言判红。
  const legacy = '<InlineErrorState\n      v-if="syncError"\n      :message="t(\'app.settings.license.managedDefense.syncFailed\')"'
  assert.match(legacy, /InlineErrorState/)
})

test('DS-NT-13 检查升级以官网版本目录为准，预检/启动失败走顶部提示，后台状态轮询保持安静', () => {
  const src = code('src/components/settings/AppUpgradePanel.vue')
  // 首次读取失败保留卡内紧凑错误态（这是「读不到当前状态」，不是操作失败）。
  assert.match(src, /<InlineErrorState\s+v-if="loadFailed"[\s\S]*?@retry="load\(\)"/)
  // 2026-12-19 用户裁定：检查升级失败不在页面卡片中报错，用顶部动态提示框。
  // 预检（有更新时才调用）与启动失败都改走 toast；卡片不再为它们渲染 InlineErrorState。
  assert.doesNotMatch(src, /<InlineErrorState\s+v-if="preflightErrorKey"/)
  assert.doesNotMatch(src, /<InlineErrorState\s+v-if="startErrorKey"/)
  assert.doesNotMatch(src, /actionErrorKey/)
  assert.doesNotMatch(src, /<el-alert v-if="(?:loadFailed|preflightErrorKey|startErrorKey)"/)
  const preflight = section(src, 'const runPreflight = async', 'const start = async')
  assert.match(preflight, /toast\.error\([\s\S]*?appUpgrade\.preflightFailed/)
  const startBody = section(src, 'const start = async', 'const cancelPreflight')
  assert.match(startBody, /toast\.error\([\s\S]*?appUpgrade\.startFailed/)
  // 判别自检：旧的卡内 InlineErrorState 写法必须被同一断言判红。
  const legacy = `<InlineErrorState\n      v-if="preflightErrorKey"\n      :message="t('app.settings.appUpgrade.preflightFailed')"`
  assert.match(legacy, /<InlineErrorState\s+v-if="preflightErrorKey"/)

  // 2026-12-19 用户裁定：检查升级和以前一样先读官网静态站的 versions.json。
  // 官网目录没有镜像 digest 也不签名，只用于「有没有新版本」的判断；确有更新时才
  // 调云端预检取签名镜像（在线升级必须验签，不能信官网目录）。
  assert.match(preflight, /fetchRemoteVersions\(\)/)
  assert.match(preflight, /pickLatestChannel\(/)
  assert.match(preflight, /isNewer\(/)
  // 目录取到且最新条目不比当前新 → 提示「已是最新」并直接返回，不调云端。
  // 目录取不到（fetch 失败 → null）不得谎报「已是最新」：回退云端签名预检（原行为）。
  assert.match(preflight, /const latest = versions \? pickLatestChannel\(versions, resolvedChannel\.value\) : null/)
  assert.doesNotMatch(preflight, /if \(!latest/, '「目录取不到」不等于「已是最新」')
  assert.match(preflight, /preflightAppUpgrade\(\)/, '有更新或目录不可达时须经云端签名预检')
  // 当前版本号解析不了（开发构建 / 版本位注入失败 / 未知版本）时同样不得下「已是最新」
  // 的结论：isNewer 对不可解析的当前版本恒返回 false，若不区分就会把任何远端版本都
  // 当成「不比当前新」。实测：APP_VERSION=verify-wip、目录最新 v9.9.9 → 误报已最新。
  // 「已是最新」的判定条件里必须同时包含：目录取到、当前版本可解析、目录里没有比当前新的版本
  // （2026-12-19 用户裁定：该渠道在目录里暂无条目也算——没有更新的 beta 可升就是已最新；实测于
  // v2.5.0-beta 节点：目录无 beta 条目、云端也无签名清单，此前被报成「升级服务暂不可用」）。
  assert.match(preflight, /const currentParsed = parseVersion\(resolvedCurrentVersion\.value\) !== null/)
  assert.match(preflight, /const catalogHasNewer = Boolean\(versions && latest && currentParsed && isNewer\(latest\.version, resolvedCurrentVersion\.value\)\)/)
  assert.match(preflight, /if \(versions && currentParsed && !catalogHasNewer\) \{[\s\S]*?appUpgrade\.upToDate/)
  assert.match(src, /import \{[^}]*parseVersion[^}]*\} from '@\/utils\/versionCheck'/)
  const start = section(src, 'const start = async', 'const polling =')
  assert.match(start, /startErrorKey\.value = appUpgradeErrorKey\(error\)/)
  assert.doesNotMatch(start, /preflightErrorKey\.value = appUpgradeErrorKey/)
  assert.match(src, /@click="cancelPreflight"/)
  const cancel = section(src, 'const cancelPreflight =', 'const polling =')
  assert.match(cancel, /preflight\.value = null/)
  assert.match(cancel, /startErrorKey\.value = ''/)

  const load = section(src, 'const load = async', 'const runPreflight =')
  assert.match(load, /catch \{\s*if \(!background\) loadFailed\.value = true\s*\}/)
})

test('隐私确认与后续引导只由 privacy 词条模块供稿，中英叶键完全对等', () => {
  assert.deepEqual(leafKeys(enPrivacy), leafKeys(zhPrivacy))
  for (const locale of [zhSettings, enSettings] as const) {
    assert.equal(Object.hasOwn(locale.app.settings, 'crowdConsent'), false)
    assert.equal(Object.hasOwn(locale.app.settings, 'proOnboarding'), false)
  }
  for (const locale of [zhDefense, enDefense] as const) {
    assert.equal(Object.hasOwn(locale.app.settings, 'crowdConsent'), false)
    assert.equal(Object.hasOwn(locale.app.settings, 'proOnboarding'), false)
    for (const key of ['privacyTitle', 'privacyHint', 'crowdDataLabel', 'crowdDataHint', 'viewConsent']) {
      assert.equal(Object.hasOwn(locale.app.settings.license, key), false, `defense 残留冲突 privacy 词条 ${key}`)
    }
  }
  assert.ok(Object.hasOwn(zhPrivacy.app.settings, 'crowdConsent'))
  assert.ok(Object.hasOwn(enPrivacy.app.settings, 'cloudConsent'))
})
