import { computed, ref } from 'vue'
import type { ComputedRef, Ref } from 'vue'
import { autobanMissingPolicyId, isAutobanBoundWithoutTraffic, isAutobanIneffective } from '@/utils/autobanStatus'
import type { APIResponse } from '@/types'

/** 自动封禁状态卡建议行（/status suggestions）。confirmed/suspicion 为事件页
 * 消费的可选计数键；ip_location 为 handlers 富化字段，缺省空缺。 */
export interface AutobanSuggestion {
  ip: string
  count: number
  ip_location?: string
  window_start?: string
  last_seen?: string
  confirmed_count?: number
  suspicion_count?: number
}

/** GET /security/autoban/status 契约（总览/事件页状态卡单源）。
 * 可选键为旧后端防御式缺省面：ban_missing/policy_id 缺省或 null → 不给
 * 「前往绑定规则」入口；escalation 缺省 → 档位按 off、升级数按 0；
 * counting_mode/suspicion_multiplier/confirm_floor_ratio 缺省 → classic/4/0.4；
 * list_id 缺省 → 事件页不渲染当前封禁列表。后端 list_referenced 为热路径
 * 资格门的四面引用集（含白名单/受信代理/CRS 排除），不能区分「引用」与
 * 「拦截生效」——纯后端内部字段，本面不声明不消费（黄条判据只用 ban_effective）。 */
export interface AutobanStatus {
  enabled: boolean
  dry_run: boolean
  threshold: number
  window_minutes: number
  duration: string
  scope: string
  banned_today: number
  list_entries: number
  /** 黄条判据 = 封禁是否真正生效（IP 名单通道：名单非空且被启用中的 deny
   * 策略引用）。 */
  ban_effective: boolean
  /** 缺失环节细分：policy=无 deny 策略引用名单（引导创建）；binding=策略就绪
   * 但未关联规则（引导关联规则——不得引导去创建策略）。旧后端缺省 → 走 policy 文案。 */
  ban_missing?: string
  /** binding 环节的定位目标（就绪未绑定的那条 deny 策略 id）；其余环节与旧后端
   * 缺省为 null——不给「前往绑定规则」入口。 */
  policy_id?: number | null
  escalation?: string
  escalated_count?: number
  counting_mode?: string
  suspicion_multiplier?: number
  confirm_floor_ratio?: string
  /** 自动封禁预置名单 id（事件页卡片当前封禁列表数据源；总览卡零消费）。 */
  list_id?: number
  /** 喂入源（安全事件补采/日志轮转）健康：补采停摆或写侧持续失败时计数可能
   * 偏少，状态卡据此就近提示降级原因并说明实时 IPC 入库仍在运行（不自动
   * 拉起用户显式停止的采集任务）。 */
  feed_degraded: boolean
  feed_degraded_reason: string
  /** 监控身份总数（总览卡统计位；事件页卡零消费）。 */
  tracked_ips: number
  is_master: boolean
  suggestions: AutobanSuggestion[]
}

/** 取数注入面：生产传 utils/api 的 request（响应拦截器已把 AxiosResponse
 * 解包为 data 契约）；测试注入记录/可控替身。 */
export interface AutobanStatusApi {
  get<T = APIResponse<unknown>>(url: string, config?: { silent?: boolean }): Promise<T>
}

/** 注入的文案函数（vue-i18n 的 t；测试注入假 t 断言键与参数）。 */
export type AutobanTranslate = (key: string, params?: Record<string, unknown>) => string

/** 黄条文案词条键面：两页词条域不同（事件页 events.* / 总览 overview.autoban.*），
 * 「已关联但不转发」两页共用 events.ineffectiveBoundNotice。键由消费页注入，
 * composable 只负责分流判据与参数，不新增/不移动任何词条。 */
export interface AutobanIneffectiveKeys {
  ineffective: string
  ineffectiveBinding: string
  ineffectiveBound: string
  /** 缺 IP 信誉/安全库文件（ban_missing='libs'）专用词条；旧调用方未注入时回落 ineffective。 */
  ineffectiveLibs?: string
}

interface UseAutobanStatusDeps<D extends AutobanStatus | null> {
  api: AutobanStatusApi
  t: AutobanTranslate
  keys: AutobanIneffectiveKeys
  /** 状态初值：事件页以「有值对象」起步（模板直读 autobanStatus.enabled）；
   * 总览页以 null 起步（模板到处 `?.` 且以「累犯升级」下钻入口判空——首个
   * 成功响应前不得把默认值当真实状态）。 */
  initialStatus: D
}

interface UseAutobanStatusReturn<D extends AutobanStatus | null> {
  status: Ref<D>
  bindingCount: Ref<number | null>
  loading: Ref<boolean>
  error: Ref<boolean>
  ineffective: ComputedRef<boolean>
  bindingPolicyId: ComputedRef<number | null>
  ineffectiveText: ComputedRef<string>
  fetchAutobanStatus: () => Promise<void>
  invalidate: () => void
}

/**
 * 自动封禁状态单源（总览/事件页状态卡共用）：状态、绑定数、未生效黄条判据与
 * 文案、 「前往绑定规则」定位、读取失败错误位与 loading、取数会话序守卫。
 *
 * 会话序守卫（基准实现=事件页 autobanStatusSeq，2026-10-25；总览页曾是无守卫
 * 副本——错误横幅「立即重试」与累犯「重置」并发时，先发出的旧响应后到会覆盖
 * 新状态且不自愈）：仅最新一次可写状态/错误位。连点刷新时旧响应不得覆盖新状态
 * （否则配置弹框按旧值回填、保存写回旧配置），迟到的瞬时失败也不得把已成功的
 * 最新状态锁成错误态；绑定数补读期间被更新的请求超越时，旧绑定数同样不得写回。
 */
export function useAutobanStatus<D extends AutobanStatus | null>(
  deps: UseAutobanStatusDeps<D>,
): UseAutobanStatusReturn<D> {
  const { api, t, keys } = deps
  const status = ref(deps.initialStatus) as Ref<D>
  const bindingCount = ref<number | null>(null)
  const loading = ref(true)
  // 状态读取失败：错误态不得按「确定状态」展示——写入口一律禁用
  const error = ref(false)

  // 状态读取会话序号：仅最新一次可写状态/错误位（语义见函数头注）。
  let autobanStatusSeq = 0

  // binding 环节黄条的说法按就绪策略的实际绑定数区分（判据单源
  // isAutobanBoundWithoutTraffic）：后端 binding 同时覆盖「零绑定」与「只绑到
  // TLS 类 / 已禁用 / 无启用上游的规则」，后者不是「尚未关联」。绑定数取
  // GET /security/policies/:id 的 bindings（null=读取失败，按原文案）。
  const loadBindingCount = async (current: AutobanStatus): Promise<number | null> => {
    const policyId = autobanMissingPolicyId(current)
    if (policyId === null) return null
    try {
      const res = await api.get<APIResponse<{ bindings?: string[] }>>(`/security/policies/${policyId}`, { silent: true })
      return res.data?.bindings?.length ?? 0
    } catch {
      return null
    }
  }

  const fetchAutobanStatus = async (): Promise<void> => {
    const requestSeq = ++autobanStatusSeq
    loading.value = true
    try {
      const res = await api.get<APIResponse<AutobanStatus>>('/security/autoban/status', { silent: true })
      if (requestSeq !== autobanStatusSeq) return
      if (res.data) {
        // 先取到绑定数再落状态：文案与状态同时就位，不先闪「尚未关联」再换成另一种说法
        const current = res.data
        const latestCount = await loadBindingCount(current)
        if (requestSeq !== autobanStatusSeq) return
        bindingCount.value = latestCount
        // 响应为完整契约形态；D ∈ {AutobanStatus, AutobanStatus | null} 均可承载
        // （D 的约束即本契约），Ref 的不变性在唯一写入点做一次显式桥接。
        status.value = current as D
      }
      error.value = false
    } catch {
      // 显性错误态：不再退化为「未启用」默认值并放行写按钮
      if (requestSeq !== autobanStatusSeq) return
      error.value = true
    }
    finally { if (requestSeq === autobanStatusSeq) loading.value = false }
  }

  // 作废在途响应（关闭/重置场景）：seq 自增后旧响应的守卫全部失配，迟到的
  // 状态/失败都不再写入；loading 就地落位——被作废请求的 finally 不再复位，
  // 留着会卡死遮罩（useRecidivismList.invalidate 同法）。
  const invalidate = (): void => {
    autobanStatusSeq += 1
    loading.value = false
  }

  // 黄条判据单源（utils/autobanStatus，行为钉测）：仅 enabled ∧ ban_effective===false。
  const ineffective = computed(() => status.value !== null && isAutobanIneffective(status.value))
  // 「前往绑定规则」入口的定位目标（判据单源 autobanMissingPolicyId）：仅 binding
  // 环节且后端给出可定位的策略 id 时非空。
  const bindingPolicyId = computed(() => status.value === null ? null : autobanMissingPolicyId(status.value))
  const ineffectiveText = computed(() => {
    const s = status.value
    const count = bindingCount.value
    if (s !== null && isAutobanBoundWithoutTraffic(s, count)) return t(keys.ineffectiveBound, { n: count })
    if (s?.ban_missing === 'libs' && keys.ineffectiveLibs) return t(keys.ineffectiveLibs)
    return t(s?.ban_missing === 'binding' ? keys.ineffectiveBinding : keys.ineffective)
  })

  return { status, bindingCount, loading, error, ineffective, bindingPolicyId, ineffectiveText, fetchAutobanStatus, invalidate }
}
