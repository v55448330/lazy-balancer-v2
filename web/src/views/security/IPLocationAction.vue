<template>
  <el-popover
    v-if="canManage"
    :width="452"
    trigger="click"
    popper-class="ip-quick-popper"
    :popper-options="popperViewportSafe"
    @before-enter="onPopoverShow"
>
    <template #reference>
      <span
        class="ip-cell ip-clickable"
        role="button"
        tabindex="0"
        :aria-label="t('app.security.ipLocation.cell.ariaLabel', { ip })"
        :title="location ? `${ip} · ${location}` : ip"
        @keydown.enter.prevent="activateOnce($event, () => openFromKeyboard($event))"
        @keydown.space.prevent="activateOnce($event, () => openFromKeyboard($event))"
>
        <span class="ip-text">{{ ip }}</span>
        <span v-if="location" class="ip-loc" :title="location">{{ compactLocation }}</span>
      </span>
    </template>

    <div class="ipm-shell">
      <header class="ipm-header">
        <div>
          <div class="ipm-kicker">{{ t('app.security.ipLocation.header.kicker') }}</div>
          <div class="ipm-ip">{{ trimmedIp }}</div>
          <div v-if="location" class="ipm-location">{{ location }}</div>
        </div>
        <el-tooltip :show-after="200" v-if="eventCount !== null" :content="t('app.security.ipLocation.header.eventCountTip')" placement="top">
          <span class="ipm-event-count"><strong>{{ eventCount }}</strong> {{ t('app.security.ipLocation.header.eventCountUnit') }}</span>
        </el-tooltip>
      </header>

      <div v-if="loadError" class="ipm-error" role="alert">
        <span>{{ t('app.security.ipLocation.loadError.incomplete') }}</span>
        <el-button link size="small" @click="retryAll">{{ t('app.security.ipLocation.loadError.reload') }}</el-button>
      </div>

      <main class="ipm-body">
        <section v-for="section in sections" :key="section.side" class="ipm-section" :class="`is-${section.side}`">
          <div class="ipm-section-head">
            <span class="ipm-section-mark" aria-hidden="true"></span>
            <div class="ipm-section-title">
              <h3>{{ section.title }}</h3>
              <p>{{ section.description }}</p>
            </div>
            <el-button
              size="small"
              class="ipm-add"
              :disabled="writeUnavailable"
              @click="openAdd(section.side)"
>
              <el-icon><Plus /></el-icon>
              {{ t('app.security.ipLocation.sections.add') }}
            </el-button>
          </div>

          <div v-if="activeAddSide === section.side" class="ipm-target-panel">
            <template v-if="model[section.side].targets.length > 0">
              <div class="ipm-target-title">{{ t('app.security.ipLocation.sections.chooseTarget') }}</div>
              <label
                v-for="target in model[section.side].targets"
                :key="target.key"
                class="ipm-target"
                :class="{ 'is-selected': selectedTargetKey === target.key }"
>
                <input v-model="selectedTargetKey" type="radio" :value="target.key" />
                <span class="ipm-target-copy">
                  <span class="ipm-name-row">
                    <strong :title="target.name">{{ target.name }}</strong>
                    <span v-if="target.scenarioKey || target.category" class="ipm-tags">
                      <StatusTag v-if="target.scenarioKey" tone="primary">{{ t('common.app.views.secRules.ipTab.scenarioTag') }}</StatusTag>
                      <StatusTag v-if="target.category" tone="info">{{ ipListCategoryLabel(target.category) }}</StatusTag>
                    </span>
                  </span>
                  <small>{{ t('app.security.ipLocation.sections.targetMeta', { count: target.entryCount, refs: target.policies.length }) }}</small>
                </span>
              </label>
              <div class="ipm-target-actions">
                <el-button size="small" class="ipm-button is-quiet" @click="activeAddSide = null">{{ t('app.security.ipLocation.sections.cancel') }}</el-button>
                <el-button
                  size="small"
                  type="primary"
                  class="ipm-button is-primary"
                  :disabled="!selectedTargetKey || actionBusy"
                  @click="executeAdd"
>
                  {{ actionBusy ? t('app.security.ipLocation.sections.writing') : t('app.security.ipLocation.sections.confirmAdd') }}
                </el-button>
              </div>
            </template>
            <div v-else class="ipm-no-target">
              <span>{{ t('app.security.ipLocation.sections.noTarget', { title: section.title }) }}</span>
              <a href="#/security-policies" @click.prevent="goSecurityPolicies">{{ t('app.security.ipLocation.sections.goPolicies') }}</a>
            </div>
          </div>

          <div v-if="model[section.side].sources.length === 0" class="ipm-empty">
            {{ loading ? t('app.security.ipLocation.sections.readingLists') : t('app.security.ipLocation.sections.notJoined', { title: section.title }) }}
          </div>
          <div v-else class="ipm-source-list">
            <article
              v-for="source in model[section.side].sources"
              :key="source.key"
              class="ipm-source"
              :class="{ 'is-clickable': source.policies.length > 0 }"
              :role="source.policies.length > 0 ? 'button' : undefined"
              :tabindex="source.policies.length > 0 ? 0 : undefined"
              :aria-expanded="source.policies.length > 0 ? expandedRefs.has(source.key) : undefined"
              @click="source.policies.length > 0 && toggleRefs(source.key)"
              @keydown.enter.prevent="source.policies.length > 0 && activateOnce($event, () => toggleRefs(source.key))"
              @keydown.space.prevent="source.policies.length > 0 && activateOnce($event, () => toggleRefs(source.key))"
>
              <div class="ipm-source-main">
                <div class="ipm-name-row">
                  <div class="ipm-source-name" :title="source.name">{{ source.name }}</div>
                  <span v-if="source.kind === 'list' && (source.scenarioKey || source.category)" class="ipm-tags">
                    <StatusTag v-if="source.scenarioKey" tone="primary">{{ t('common.app.views.secRules.ipTab.scenarioTag') }}</StatusTag>
                    <StatusTag v-if="source.category" tone="info">{{ ipListCategoryLabel(source.category) }}</StatusTag>
                  </span>
                </div>
                <div class="ipm-source-meta">
                  <span v-if="source.kind === 'inline'">{{ t('app.security.ipLocation.sections.sourceInline', { count: source.entryCount }) }}</span>
                  <span v-else>{{ t('app.security.ipLocation.sections.targetMeta', { count: source.entryCount, refs: source.policies.length }) }}</span>
                  <span v-if="!source.exact" class="ipm-cidr">{{ t('app.security.ipLocation.sections.matchedCidr', { entry: source.matchedEntry }) }}</span>
                </div>
                <div v-if="expandedRefs.has(source.key)" class="ipm-ref-list">
                  <div class="ipm-ref-title">{{ t('app.security.ipLocation.sections.refsTitle') }}</div>
                  <span v-for="policy in source.policies" :key="policy.id">{{ policy.name }}</span>
                </div>
              </div>
              <div class="ipm-source-actions">
                <a v-if="!source.exact" class="ipm-text-button" href="#/security-rules" @click.stop.prevent="goEditSource(source)">{{ t('app.security.ipLocation.sections.edit') }}</a>
                <el-button
                  v-else
                  size="small"
                  type="danger"
                  plain
                  class="ipm-remove"
                  @click.stop="removeSource(section.side, source)"
                  :disabled="writeUnavailable || actionBusy"
>
                  {{ t('app.security.ipLocation.sections.remove') }}
                </el-button>
              </div>
            </article>
          </div>
        </section>

        <section class="ipm-section is-autoban">
          <div class="ipm-section-head">
            <span class="ipm-section-mark" aria-hidden="true"></span>
            <div class="ipm-section-title">
              <h3>{{ t('app.security.ipLocation.autoban.title') }}</h3>
              <p>{{ t('app.security.ipLocation.autoban.desc') }}</p>
            </div>
          </div>
          <div v-if="autobanLoading" class="ipm-empty">{{ t('app.security.ipLocation.autoban.loadingStatus') }}</div>
          <div v-else-if="autobanError" class="ipm-autoban-error">
            {{ t('app.security.ipLocation.autoban.loadFailed') }}
            <el-button link size="small" class="ipm-text-button" @click="retryAutoban">{{ t('app.security.ipLocation.autoban.retry') }}</el-button>
          </div>
          <div v-else-if="!autobanHit" class="ipm-empty">{{ t('app.security.ipLocation.autoban.none') }}</div>
          <article v-else class="ipm-source ipm-autoban-hit">
            <div class="ipm-source-main">
              <div class="ipm-source-name">
                {{ autoban?.listName || t('app.security.ipLocation.autoban.listName') }}
                <span class="ipm-ban-state">{{ autobanExpired ? t('app.security.ipLocation.autoban.stateExpired') : t('app.security.ipLocation.autoban.stateActive') }}</span>
              </div>
              <div class="ipm-source-meta">{{ t('app.security.ipLocation.autoban.matchedEntry', { value: autobanHit.value }) }}</div>
              <div class="ipm-source-meta">
                <template v-if="!autobanHit.expires_at">{{ t('app.security.ipLocation.autoban.permanent') }}</template>
                <template v-else>{{ formatDate(autobanHit.expires_at) }} · {{ autobanExpired ? t('app.security.ipLocation.autoban.clearable') : t('app.security.ipLocation.autoban.remaining', { time: autobanRemaining }) }}</template>
              </div>
            </div>
            <div class="ipm-source-actions">
              <a v-if="autobanHitIsCidr" class="ipm-text-button" href="#/security-rules" @click.prevent="goSecurityRulesIpLists">{{ t('app.security.ipLocation.sections.edit') }}</a>
              <el-button size="small" type="danger" plain class="ipm-remove" :disabled="autobanUnbanning" @click="unbanAutoban">
                {{ autobanExpired ? t('app.security.ipLocation.autoban.clear') : t('app.security.ipLocation.autoban.removeBan') }}
              </el-button>
            </div>
          </article>
        </section>
      </main>

      <footer class="ipm-footer">{{ t('app.security.ipLocation.footer.syncNote') }}</footer>
    </div>
  </el-popover>

  <span v-else class="ip-cell" :title="location ? `${ip} · ${location}` : ip">
    <span class="ip-text">{{ ip }}</span>
    <span v-if="location" class="ip-loc" :title="location">{{ compactLocation }}</span>
  </span>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { ElMessageBox } from 'element-plus'
import { Plus } from '@element-plus/icons-vue'
import { request } from '@/utils/api'
import { showSaveResult } from '@/utils/saveResult'
import { useAuthStore } from '@/stores/auth'
import { useTrustAssociation } from '@/composables/useTrustAssociation'
import type { IpListOption } from '@/composables/useIpListAdd'
import { entryMatchesIp, invalidateSharedEntriesCache, ensureSharedEntriesMissing, sharedEntriesCache, subscribeSharedEntriesCache, parseIPList, parseRefIds } from '@/utils/securityStages'
import { buildIpQuickModel, isIpQuickWritableList, planInlineIpRemoval, type IpQuickPolicy, type IpQuickList, type IpQuickSide, type IpQuickSource } from '@/utils/ipQuickLists'
import { popperViewportSafe } from '@/utils/popper'
import { activateOnce } from '@/utils/keyboardActivate'
import { formatDate } from '@/utils/date'
import { DEEP_LINK_PARAMS, pageUrl } from '@/utils/deepLink'
import { autobanEntryExpired, autobanEntryRemaining } from '@/utils/autobanEntry'
import { compactIpLocation } from '@/utils/ipLocationParts'
import { ipListCategoryLabel } from '@/utils/ipListCategoryLabel'
import StatusTag from '@/components/common/StatusTag.vue'
import type { APIResponse } from '@/types'

const { t } = useI18n()

const props = defineProps<{ ip: string; location: string }>()
// 写动作完成后对宿主的刷新通知（累犯弹框据此重取列表并联动状态卡）；
// 事件页/总览等既有消费方不监听，行为不变。
const emit = defineEmits<{ changed: [] }>()
const trimmedIp = computed(() => props.ip.trim())
const compactLocation = computed(() => compactIpLocation(props.location, {
  reserved: t('app.security.ipLocation.geo.reserved'),
  china: t('app.security.ipLocation.geo.china'),
}))

const authStore = useAuthStore()
const canManage = computed(() => authStore.readOnlyReason === null)
const openFromKeyboard = (event: KeyboardEvent): void => (event.currentTarget as HTMLElement).click()

const sections = computed<Array<{ side: IpQuickSide; title: string; description: string }>>(() => [
  { side: 'deny', title: t('app.security.ipLocation.sideDefs.deny'), description: t('app.security.ipLocation.sideDefs.denyDesc') },
  { side: 'trust', title: t('app.security.ipLocation.sideDefs.trust'), description: t('app.security.ipLocation.sideDefs.trustDesc') },
])

interface IpListSummary extends IpListOption, IpQuickList {
  preset_autoban?: boolean
  ref_policies?: Array<{ id: number; name: string }>
}
interface IpListEntryPayload {
  value: string
  remark?: string
  expires_at?: string
}
interface IpListDetailPayload {
  id: number
  name?: string
  entries?: IpListEntryPayload[]
}
interface AutobanState {
  listId: number
  listName: string
  entries: IpListEntryPayload[]
}

const policies = ref<IpQuickPolicy[]>([])
const ipLists = ref<IpListSummary[]>([])
const ipListEntries = ref<Record<number, string[]>>({ ...sharedEntriesCache })
const loading = ref(false)
const loadError = ref(false)
const actionBusy = ref(false)
let loadSeq = 0
let unregisterEntriesCache: (() => void) | null = null

onMounted(() => {
  unregisterEntriesCache = subscribeSharedEntriesCache(() => {
    ipListEntries.value = { ...sharedEntriesCache }
  })
})
onUnmounted(() => unregisterEntriesCache?.())

const model = computed(() => buildIpQuickModel(trimmedIp.value, policies.value, ipLists.value, ipListEntries.value))
const writeUnavailable = computed(() => loading.value || loadError.value || actionBusy.value)

const loadListDetail = async (id: number): Promise<IpListDetailPayload> => {
  const res = await request.get<APIResponse<IpListDetailPayload>>(`/security/ip-lists/${id}`)
  return res.data ?? { id, entries: [] }
}
const loadListEntries = async (id: number): Promise<string[]> => {
  const detail = await loadListDetail(id)
  return (detail.entries || []).map((entry) => entry.value.trim()).filter(Boolean)
}

const loadAll = async (): Promise<void> => {
  const seq = ++loadSeq
  loading.value = true
  loadError.value = false
  try {
    const [policyRes, listRes] = await Promise.all([
      request.get<APIResponse<IpQuickPolicy[]>>('/security/policies'),
      request.get<APIResponse<IpListSummary[]>>('/security/ip-lists'),
    ])
    if (seq !== loadSeq) return
    policies.value = (policyRes.data || []).map((policy) => ({
      ...policy,
      ip_acl_mode: policy.ip_acl_mode || '',
      ip_acl_list: policy.ip_acl_list || '[]',
      ip_whitelist: policy.ip_whitelist || '[]',
    }))
    ipLists.value = listRes.data || []
    const refIds = new Set<number>()
    for (const policy of policies.value) {
      for (const id of parseRefIds(policy.ip_acl_list_refs)) refIds.add(id)
      for (const id of parseRefIds(policy.ip_whitelist_refs)) refIds.add(id)
    }
    // 候选含未被策略引用的既有名单（如未关联的手动黑名单/信任名单）：同样预取条目，
    // 否则已含该 IP 的名单会因 entries 缺失被误判为未命中而重复放进待添加目标。
    for (const list of ipLists.value) if (isIpQuickWritableList(list)) refIds.add(list.id)
    const missing = await ensureSharedEntriesMissing(refIds, loadListEntries)
    if (seq !== loadSeq) return
    ipListEntries.value = { ...sharedEntriesCache }
    loadError.value = missing.length > 0
  } catch {
    if (seq === loadSeq) loadError.value = true
  } finally {
    if (seq === loadSeq) loading.value = false
  }
}

const refreshAfterWrite = async (): Promise<void> => {
  invalidateSharedEntriesCache()
  await loadAll()
  emit('changed')
}
const trustApi = useTrustAssociation({ getList: () => ipLists.value, onChanged: refreshAfterWrite })
const { joinSpecificList, removeFromSideRef } = trustApi

const activeAddSide = ref<IpQuickSide | null>(null)
const selectedTargetKey = ref('')
const openAdd = (side: IpQuickSide): void => {
  activeAddSide.value = activeAddSide.value === side ? null : side
  const targets = model.value[side].targets
  selectedTargetKey.value = targets.length === 1 ? targets[0].key : ''
}
const goSecurityPolicies = (): void => {
  activeAddSide.value = null
  authStore.setCurrentPage('security-policies')
}
// 编辑入口导航：视图切换走 authStore.setCurrentPage（全站无 hash 路由，原生
// href="#/..." 只改 URL 不切视图——死链）。带 tab 的深链用 pageUrl 单源构造
// /?page=...&tab=... 形态，replaceState 写入查询串后切页；SecurityRules 挂载时
// 从 location.search 消费 tab（与 goToCustomRulesPage 的 pageUrl 深链同口径）。
const goSecurityRulesIpLists = (): void => {
  activeAddSide.value = null
  const url = new URL(pageUrl('security-rules', { [DEEP_LINK_PARAMS.securityRulesTab]: 'ip-lists' }), window.location.origin)
  window.history.replaceState(null, '', url.pathname + url.search)
  authStore.setCurrentPage('security-rules')
}
const goEditSource = (source: IpQuickSource): void => {
  if (source.kind === 'list') goSecurityRulesIpLists()
  else goSecurityPolicies()
}
const executeAdd = async (): Promise<void> => {
  const side = activeAddSide.value
  if (!side || actionBusy.value) return
  const target = model.value[side].targets.find((item) => item.key === selectedTargetKey.value)
  if (!target) return
  const verb = side === 'deny' ? t('app.security.ipLocation.verbs.block') : t('app.security.ipLocation.verbs.trust')
  actionBusy.value = true
  let done = false
  try {
    done = await joinSpecificList({ id: target.listId, name: target.name, entry_count: target.entryCount }, trimmedIp.value, verb, side)
    // 取消、写入失败及关联半态都保留目标面板，便于用户修正或重试。
    if (done) {
      activeAddSide.value = null
      selectedTargetKey.value = ''
    }
  } catch {
    // 共享写入链已处理取消与全局错误提示；非预期异常同样不得逃逸事件处理器。
  } finally {
    actionBusy.value = false
  }
}

const removeSource = async (side: IpQuickSide, source: IpQuickSource): Promise<void> => {
  if (actionBusy.value) return
  if (source.kind === 'list' && source.listId) {
    actionBusy.value = true
    try {
      await removeFromSideRef({ id: source.listId, name: source.name }, trimmedIp.value)
    } finally {
      actionBusy.value = false
    }
    return
  }
  if (!source.policyId) return
  actionBusy.value = true
  try {
    await ElMessageBox.confirm(t('app.security.ipLocation.inlineRemove.confirmText', { name: source.name, ip: trimmedIp.value }), t('app.security.ipLocation.inlineRemove.confirmTitle'), {
      confirmButtonText: t('app.security.ipLocation.inlineRemove.confirm'), cancelButtonText: t('app.security.ipLocation.sections.cancel'), type: 'warning',
    })
    const detail = await request.get<APIResponse<{ policy: IpQuickPolicy }>>(`/security/policies/${source.policyId}`)
    const latest = detail.data?.policy
    if (!latest) throw new Error(t('app.security.ipLocation.inlineRemove.policyLoadFailed'))
    const field = side === 'trust' ? 'ip_whitelist' : 'ip_acl_list'
    const plan = planInlineIpRemoval(parseIPList(latest[field]), trimmedIp.value)
    if (plan.found) {
      const res = await request.put(`/security/policies/${source.policyId}`, { [field]: JSON.stringify(plan.remaining) })
      showSaveResult(res as unknown as { message?: string }, t('app.security.ipLocation.inlineRemove.removedToast', { name: source.name, ip: trimmedIp.value }))
    } else {
      // 重读后目标已不在列表（并发移除）：幂等成功并刷新视图，不发空 PUT
      showSaveResult(undefined, t('app.security.ipLocation.inlineRemove.removedToast', { name: source.name, ip: trimmedIp.value }))
    }
    await refreshAfterWrite()
  } catch {
    // 取消或失败由既有确认框/全局请求拦截器处理。
  } finally {
    actionBusy.value = false
  }
}

const expandedRefs = ref<Set<string>>(new Set())
const toggleRefs = (key: string): void => {
  const next = new Set(expandedRefs.value)
  if (next.has(key)) next.delete(key)
  else next.add(key)
  expandedRefs.value = next
}

const autoban = ref<AutobanState | null>(null)
const autobanLoading = ref(false)
const autobanError = ref(false)
const autobanUnbanning = ref(false)
let autobanSeq = 0
const loadAutoban = async (): Promise<void> => {
  const seq = ++autobanSeq
  autobanLoading.value = true
  autobanError.value = false
  try {
    let list = ipLists.value.find((item) => item.preset_autoban === true)
    if (!list) {
      const res = await request.get<APIResponse<IpListSummary[]>>('/security/ip-lists', { silent: true })
      if (seq !== autobanSeq) return
      list = (res.data || []).find((item) => item.preset_autoban === true)
    }
    if (!list) {
      autoban.value = null
      return
    }
    const detail = await loadListDetail(list.id)
    if (seq !== autobanSeq) return
    autoban.value = {
      listId: list.id,
      listName: detail.name || list.name,
      entries: (detail.entries || []).map((entry) => ({ ...entry, value: entry.value.trim() })),
    }
  } catch {
    if (seq === autobanSeq) {
      autoban.value = null
      autobanError.value = true
    }
  } finally {
    if (seq === autobanSeq) autobanLoading.value = false
  }
}
const autobanHit = computed(() => autoban.value?.entries.find((entry) => entryMatchesIp(entry.value, trimmedIp.value)) ?? null)
const autobanExpired = computed(() => Boolean(autobanHit.value?.expires_at && autobanEntryExpired(autobanHit.value.expires_at)))
const autobanRemaining = computed(() => autobanHit.value?.expires_at ? autobanEntryRemaining(autobanHit.value.expires_at) : '')
const autobanHitIsCidr = computed(() => autobanHit.value?.value.includes('/') ?? false)
const retryAutoban = (): void => { void loadAutoban() }
const unbanAutoban = async (): Promise<void> => {
  const hit = autobanHit.value
  const listId = autoban.value?.listId
  // CIDR 条目（IPv6 /64 整段）同样可取消封禁——remove-ip 按条目值精确
  // 删除，与裸地址同路径；累犯弹框「封禁中禁用移除」的指引对 v6 也成立。
  if (!hit || !listId || autobanUnbanning.value) return
  autobanUnbanning.value = true
  try {
    await ElMessageBox.confirm(
      t(hit.value.includes('/') ? 'app.security.ipLocation.autobanRemove.confirmTextCidr' : 'app.security.ipLocation.autobanRemove.confirmText', { ip: hit.value }),
      autobanExpired.value ? t('app.security.ipLocation.autobanRemove.clearTitle') : t('app.security.ipLocation.autobanRemove.removeTitle'),
      { confirmButtonText: t('app.security.ipLocation.inlineRemove.confirm'), cancelButtonText: t('app.security.ipLocation.sections.cancel'), type: 'warning' },
    )
    const res = await request.post(`/security/ip-lists/${listId}/remove-ip`, { value: hit.value })
    showSaveResult(res as unknown as { message?: string }, t('app.security.ipLocation.autobanRemove.removedToast', { ip: hit.value }))
    invalidateSharedEntriesCache()
    await Promise.all([loadAll(), loadAutoban()])
    // 取消封禁与加名单同族写动作：通知宿主刷新（累犯弹框 ban_status/
    // 移除禁用态即时更新，不滞留旧封禁态）。
    emit('changed')
  } catch {
    // 取消或失败由既有确认框/全局请求拦截器处理。
  } finally {
    autobanUnbanning.value = false
  }
}

const eventCount = ref<number | null>(null)
let eventCountSeq = 0
const loadEventCount = async (): Promise<void> => {
  const seq = ++eventCountSeq
  try {
    const res = await request.get<APIResponse<{ count: number }>>('/security/events/count', { params: { ip: trimmedIp.value, days: 30 }, silent: true })
    if (seq === eventCountSeq) eventCount.value = res.data?.count ?? 0
  } catch {
    if (seq === eventCountSeq) eventCount.value = null
  }
}
const onPopoverShow = (): void => {
  eventCount.value = null
  activeAddSide.value = null
  selectedTargetKey.value = ''
  void (async () => {
    // 自动封禁定位复用本次名单快照；并发首开会因快照尚空再发一次相同 GET。
    await loadAll()
    await Promise.all([loadAutoban(), loadEventCount()])
  })()
}
const retryAll = (): void => { void loadAll() }
</script>

<style scoped>
.ip-cell { display: inline-flex; align-items: center; gap: 4px; max-width: 100%; min-width: 0; vertical-align: middle; }
.ip-clickable { cursor: pointer; padding: 1px 4px; margin: -1px -3px; transition: background 0.15s, color 0.15s; }
.ip-clickable:hover { background: var(--el-color-primary-light-9, var(--primary-bg)); }
.ip-clickable:hover .ip-text { color: var(--el-color-primary, var(--primary)); }
.ip-clickable:active { background: var(--el-color-primary-light-8); }
.ip-text { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 0 1 auto; }
.ip-loc { font-size: var(--fs-caption); color: var(--text-secondary); white-space: nowrap; max-width: 72px; overflow: hidden; text-overflow: ellipsis; flex: none; }
</style>

<style>
.ip-quick-popper.el-popover {
  padding: 0 !important;
  overflow: hidden;
  border: 1px solid var(--el-border-color-lighter, var(--border));
  border-radius: 0;
  box-shadow: var(--shadow-dialog);
}
.ip-quick-popper .ipm-shell {
  color: var(--el-text-color-primary, var(--text-primary));
  background: var(--el-bg-color, var(--surface-card));
  font-size: var(--fs-note);
}
.ip-quick-popper .ipm-header {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 16px;
  padding: 20px 20px 16px;
  background: linear-gradient(135deg, color-mix(in srgb, var(--primary) 7%, transparent), color-mix(in srgb, var(--cyan) 2%, transparent));
  border-bottom: 1px solid var(--el-border-color-lighter, var(--border));
}
.ip-quick-popper .ipm-kicker {
  margin-bottom: 4px;
  color: var(--el-text-color-secondary, var(--text-secondary));
  font-size: var(--fs-caption);
  font-weight: 600;
  letter-spacing: 1px;
}
.ip-quick-popper .ipm-ip {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: var(--fs-stat);
  font-weight: 700;
  letter-spacing: -.4px;
  line-height: 1.25;
  overflow-wrap: anywhere;
}
.ip-quick-popper .ipm-location { margin-top: 4px; color: var(--el-text-color-secondary, var(--text-secondary)); }
.ip-quick-popper .ipm-event-count {
  flex: none;
  padding: 6px 8px;
  color: var(--el-text-color-secondary, var(--text-secondary));
  background: color-mix(in srgb, var(--surface-card) 70%, transparent);
  border: 1px solid color-mix(in srgb, var(--text-muted) 22%, transparent);
  border-radius: 0;
  white-space: nowrap;
}
.ip-quick-popper .ipm-event-count strong { margin-right: 2px; color: var(--el-color-primary, var(--primary)); font-size: var(--fs-base); }
.ip-quick-popper .ipm-body { max-height: min(620px, 66vh); padding: 8px 16px; overflow-y: auto; }
.ip-quick-popper .ipm-section { padding: 12px 6px 12px; border-bottom: 1px solid var(--el-border-color-lighter, var(--border)); }
.ip-quick-popper .ipm-section:last-child { border-bottom: 0; }
.ip-quick-popper .ipm-section-head { display: flex; align-items: center; gap: 8px; }
.ip-quick-popper .ipm-section-mark { width: 7px; height: 24px; flex: none; border-radius: 0; background: var(--text-muted); }
.ip-quick-popper .is-deny .ipm-section-mark { background: var(--danger); }
.ip-quick-popper .is-trust .ipm-section-mark { background: var(--el-color-success-dark-2); }
.ip-quick-popper .is-autoban .ipm-section-mark { background: var(--warning); }
.ip-quick-popper .ipm-section-title { min-width: 0; flex: 1; }
.ip-quick-popper .ipm-section-title h3 { margin: 0; font-size: var(--fs-body); font-weight: 650; line-height: 1.35; }
.ip-quick-popper .ipm-section-title p { margin: 2px 0 0; color: var(--el-text-color-secondary, var(--text-secondary)); font-size: var(--fs-caption); }
.ip-quick-popper button { font: inherit; }
.ip-quick-popper .ipm-add {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 4px 8px;
  color: var(--el-color-primary, var(--primary));
  background: transparent;
  border: 1px solid color-mix(in srgb, var(--primary) 22%, transparent);
  border-radius: 0;
  cursor: pointer;
  transition: background .15s, border-color .15s;
}
.ip-quick-popper .ipm-add:hover:not(:disabled) { background: color-mix(in srgb, var(--primary) 7%, transparent); border-color: color-mix(in srgb, var(--primary) 40%, transparent); }
.ip-quick-popper .ipm-add:disabled, .ip-quick-popper .ipm-remove:disabled, .ip-quick-popper .ipm-button:disabled { opacity: .45; cursor: not-allowed; }
.ip-quick-popper .ipm-empty { padding: 12px 0 2px 16px; color: var(--el-text-color-secondary, var(--text-secondary)); }
.ip-quick-popper .ipm-source-list { display: grid; gap: 8px; padding-top: 12px; }
.ip-quick-popper .ipm-source {
  display: flex;
  align-items: flex-start;
  gap: 12px;
  padding: 12px 12px;
  background: var(--el-fill-color-lighter, var(--surface-note));
  border: 1px solid var(--el-border-color-lighter, var(--border));
  border-radius: 0;
  transition: border-color .15s, background .15s;
}
.ip-quick-popper .ipm-source:hover { background: var(--el-bg-color, var(--surface-card)); border-color: var(--el-border-color, var(--border)); }
.ip-quick-popper .ipm-source.is-clickable { cursor: pointer; }
.ip-quick-popper .ipm-source-main { min-width: 0; flex: 1; }
.ip-quick-popper .ipm-name-row { display: flex; align-items: center; gap: 6px; min-width: 0; }
.ip-quick-popper .ipm-tags { display: inline-flex; flex: none; align-items: center; gap: 4px; }
.ip-quick-popper .ipm-source-name { min-width: 0; flex: 0 1 auto; overflow: hidden; font-size: var(--fs-note); font-weight: 600; text-overflow: ellipsis; white-space: nowrap; }
.ip-quick-popper .ipm-source-meta { display: flex; flex-wrap: wrap; gap: 4px 8px; margin-top: 4px; color: var(--el-text-color-secondary, var(--text-secondary)); font-size: var(--fs-caption); }
.ip-quick-popper .ipm-cidr { color: var(--warning); }
.ip-quick-popper .ipm-source-actions { display: flex; flex: none; align-self: flex-start; align-items: center; gap: 4px; }
.ip-quick-popper .ipm-remove, .ip-quick-popper .ipm-text-button {
  padding: 4px 4px;
  color: var(--el-text-color-secondary, var(--text-secondary));
  background: transparent;
  border: 0;
  border-radius: 0;
  text-decoration: none;
  cursor: pointer;
}
.ip-quick-popper .ipm-remove { padding: 4px 8px; color: var(--el-color-danger-dark-2); background: var(--el-color-danger-light-9, var(--danger-bg)); border: 1px solid var(--el-color-danger-light-7, var(--el-color-danger-light-5)); font-weight: 500; }
.ip-quick-popper .ipm-remove:hover:not(:disabled), .ip-quick-popper .ipm-text-button:hover { background: var(--surface-hover); color: var(--el-text-color-primary, var(--text-regular)); }
.ip-quick-popper .ipm-ref-list { display: flex; flex-wrap: wrap; gap: 4px; margin-top: 8px; }
.ip-quick-popper .ipm-ref-title { flex-basis: 100%; color: var(--el-text-color-secondary, var(--text-secondary)); font-size: var(--fs-micro); }
.ip-quick-popper .ipm-ref-list span { padding: 2px 6px; background: var(--el-bg-color, var(--surface-card)); border: 1px solid var(--el-border-color-lighter, var(--border)); border-radius: 0; color: var(--el-text-color-secondary, var(--text-secondary)); font-size: var(--fs-micro); }
.ip-quick-popper .ipm-target-panel { margin: 12px 0 4px; padding: 12px; background: color-mix(in srgb, var(--primary) 4%, transparent); border: 1px solid color-mix(in srgb, var(--primary) 14%, transparent); border-radius: 0; }
.ip-quick-popper .ipm-target-title { margin-bottom: 8px; color: var(--el-text-color-secondary, var(--text-secondary)); font-size: var(--fs-caption); }
.ip-quick-popper .ipm-target { display: flex; align-items: center; gap: 8px; padding: 8px; border: 1px solid transparent; border-radius: 0; cursor: pointer; }
.ip-quick-popper .ipm-target.is-selected { background: var(--el-bg-color, var(--surface-card)); border-color: color-mix(in srgb, var(--primary) 24%, transparent); }
.ip-quick-popper .ipm-target input { accent-color: var(--el-color-primary, var(--primary)); }
.ip-quick-popper .ipm-target-copy { display: grid; min-width: 0; gap: 2px; }
.ip-quick-popper .ipm-target-copy strong { min-width: 0; flex: 0 1 auto; overflow: hidden; font-weight: 600; text-overflow: ellipsis; white-space: nowrap; }
.ip-quick-popper .ipm-target-copy small { color: var(--el-text-color-secondary, var(--text-secondary)); }
.ip-quick-popper .ipm-target-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 8px; }
.ip-quick-popper .ipm-button { padding: 4px 12px; border: 1px solid var(--el-border-color, var(--border)); border-radius: 0; cursor: pointer; }
.ip-quick-popper .ipm-button.is-quiet { color: var(--el-text-color-secondary, var(--text-secondary)); background: var(--el-bg-color, var(--surface-card)); }
.ip-quick-popper .ipm-button.is-primary { color: var(--surface-card); background: var(--el-color-primary, var(--primary)); border-color: var(--el-color-primary, var(--primary)); }
.ip-quick-popper .ipm-no-target { display: grid; gap: 4px; color: var(--el-text-color-secondary, var(--text-secondary)); line-height: 1.6; }
.ip-quick-popper .ipm-no-target a { display: inline-block; margin-left: 0; color: var(--el-color-primary, var(--primary)); }
.ip-quick-popper .ipm-ban-state { margin-left: 6px; padding: 2px 4px; color: var(--el-color-warning-dark-2); background: color-mix(in srgb, var(--warning) 10%, transparent); border-radius: 0; font-size: var(--fs-micro); font-weight: 500; }
.ip-quick-popper .ipm-autoban-hit { background: color-mix(in srgb, var(--warning) 5%, transparent); border-color: color-mix(in srgb, var(--warning) 18%, transparent); }
.ip-quick-popper .ipm-autoban-error { display: flex; justify-content: space-between; padding: 12px 0 0 16px; color: var(--warning); }
.ip-quick-popper .ipm-error { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 8px 20px; color: var(--warning); background: color-mix(in srgb, var(--warning) 8%, transparent); }
.ip-quick-popper .ipm-error button { padding: 0; color: inherit; background: none; border: 0; text-decoration: underline; cursor: pointer; }
.ip-quick-popper .ipm-footer { padding: 12px 20px; color: var(--el-text-color-secondary, var(--text-secondary)); background: var(--el-fill-color-lighter, var(--surface-head)); border-top: 1px solid var(--el-border-color-lighter, var(--border)); font-size: var(--fs-caption); text-align: center; }
</style>
