package notify

// 投递行原因的键化形态（多语言标准第 0 节方案 C：后端存「键 + 参数」，中文
// 母本作兼容与兜底）。发送前终止原因是一组封闭集合，逐个登记为稳定键，落
// notification_deliveries 的 error / error_key / error_params 三列：前端有键就按界面
// 语言用自己的词条渲染，无键（发送器产出的错误原文、键化前的历史行）回落母本。

import (
	"encoding/json"

	"lazy-balancer-v2/internal/i18n"
)

// 发送前终止原因的稳定键（键描述是哪条原因、不含措辞；母本在 internal/i18n 目录）。
const (
	// ReasonKeyAccountDisabled 导出给规则「测试」回执：停用账号的回执与投递行落库
	// 用同一条词条。
	ReasonKeyAccountDisabled            = "notify.deliveryAccountDisabled"
	reasonKeySubscriptionDisabled       = "notify.deliverySubscriptionDisabled"
	reasonKeyRuleNoChannels             = "notify.deliveryRuleNoChannels"
	reasonKeyRetryChannelsUnavailable   = "notify.deliveryRetryChannelsUnavailable"
	reasonKeyNoEnabledChannels          = "notify.deliveryNoEnabledChannels"
	reasonKeyExpired                    = "notify.deliveryExpired"
	reasonKeyRetryFilterLookupFailed    = "notify.deliveryRetryFilterLookupFailed"
	reasonKeyRetryFilterLookupExhausted = "notify.deliveryRetryFilterLookupExhausted"
	reasonKeyChannelLookupFailed        = "notify.deliveryChannelLookupFailed"
	reasonKeyChannelLookupExhausted     = "notify.deliveryChannelLookupExhausted"
	reasonKeySubscriptionLookupFailed   = "notify.deliverySubscriptionLookupFailed"
	// 读失败达上限（转 dead）的原因模板：槽位 1=底层错误，槽位 2=连续失败次数。
	reasonKeySubscriptionLookupExhausted = "notify.deliverySubscriptionLookupExhausted"
)

// deliveryLookupFailure 读失败三处（重发过滤 / 通道 / 订阅查询）的原因键对：未达上限
// 与达上限（转 dead、标注连续失败次数）各一条模板。
type deliveryLookupFailure struct {
	pendingKey   string
	exhaustedKey string
}

var (
	lookupFailureRetryFilter  = deliveryLookupFailure{reasonKeyRetryFilterLookupFailed, reasonKeyRetryFilterLookupExhausted}
	lookupFailureChannels     = deliveryLookupFailure{reasonKeyChannelLookupFailed, reasonKeyChannelLookupExhausted}
	lookupFailureSubscription = deliveryLookupFailure{reasonKeySubscriptionLookupFailed, reasonKeySubscriptionLookupExhausted}
)

// deliveryReason 投递行原因：母本落 error，键与槽位参数落 error_key / error_params。
// key 为空=无键原文（发送器错误原文），此时键与参数显式落 NULL。
type deliveryReason struct {
	key    string
	params []string
	text   string
}

// keyedDeliveryReason 以词条键 + 槽位参数构造原因：母本取 i18n 目录（键未登记时
// fail-visible 地原样返回键名），参数逐个格式化为字符串。
func keyedDeliveryReason(key string, args ...any) deliveryReason {
	text, params := i18n.Text(key, args...)
	return deliveryReason{key: key, params: params, text: text}
}

// rawDeliveryReason 只有原文、没有稳定键的原因（发送器错误原文）。
func rawDeliveryReason(text string) deliveryReason {
	return deliveryReason{text: text}
}

// sqlKey 落库的 error_key：空键必须是 SQL NULL（与 cert_jobs 的 message_key 同口径），
// 不留空串与 NULL 两种空形态。
func (r deliveryReason) sqlKey() any {
	if r.key == "" {
		return nil
	}
	return r.key
}

// sqlParams 落库的 error_params（JSON 字符串数组）：无键或无参数落 NULL。
func (r deliveryReason) sqlParams() any {
	if r.key == "" || len(r.params) == 0 {
		return nil
	}
	encoded, err := json.Marshal(r.params) // []string 的编码不会失败；失败按无参数落 NULL
	if err != nil {
		return nil
	}
	return string(encoded)
}
