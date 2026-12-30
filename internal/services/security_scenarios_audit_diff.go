package services

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"lazy-balancer-v2/internal/models"
)

// buildScenarioApplyAuditDetail 生成场景应用的字段级审计明细：
// 以嵌套 AuditPart 段键 + 槽位参数落库，前端 auditDetailText 按当前语言递归渲染。
func buildScenarioApplyAuditDetail(before, after models.SecurityScenarioIntent, result *SecurityScenarioApplyResult) AuditDetail {
	beforeEnabled := scenarioEnabledWithDefaults(before.Enabled)
	afterEnabled := scenarioEnabledWithDefaults(after.Enabled)
	parts := make([]AuditPart, 0, len(securityScenarioCatalog))
	truncated := 0
	for _, entry := range securityScenarioCatalog {
		if !entry.HasCard {
			continue
		}
		key := entry.Key
		fields := make([]AuditPart, 0, 6)
		if beforeEnabled[key] != afterEnabled[key] {
			fields = append(fields, scenarioAuditFieldDelta(AuditTextPart("audit.scFieldEnabled"), scenarioAuditBoolPart(beforeEnabled[key]), scenarioAuditBoolPart(afterEnabled[key])))
		}
		if entry.HasStrength {
			bs := scenarioStrengthLevelLabelKey(before, key)
			as := scenarioStrengthLevelLabelKey(after, key)
			if bs != as {
				fields = append(fields, scenarioAuditFieldDelta(AuditTextPart("audit.scFieldLevel"), AuditTextPart(bs), AuditTextPart(as)))
			}
		}
		if entry.HasMode {
			bm := scenarioEffectiveModeFor(before, key)
			am := scenarioEffectiveModeFor(after, key)
			if bm != am {
				fields = append(fields, scenarioAuditFieldDelta(AuditTextPart("audit.scFieldMode"), scenarioAuditModePart(bm), scenarioAuditModePart(am)))
			}
		}
		fields = append(fields, scenarioAuditParamDeltas(before.Params[key], after.Params[key])...)
		if len(fields) == 0 {
			continue
		}
		if len(parts) >= 8 {
			truncated++
			continue
		}
		parts = append(parts, AuditTextPart("audit.scenarioDiffItem", scenarioAuditNamePart(key), fields))
	}

	// 站点级手动规模覆盖变化（intent.Sites 的 scale 字段）同样属于真实配置变更，必须逐站留痕。
	siteKeys := map[string]bool{}
	for k := range before.Sites {
		siteKeys[k] = true
	}
	for k := range after.Sites {
		siteKeys[k] = true
	}
	orderedSites := make([]string, 0, len(siteKeys))
	for k := range siteKeys {
		orderedSites = append(orderedSites, k)
	}
	sort.Strings(orderedSites)
	for _, cid := range orderedSites {
		bs := scenarioSiteManualScaleOf(before.Sites, cid)
		as := scenarioSiteManualScaleOf(after.Sites, cid)
		if bs == as {
			continue
		}
		if len(parts) >= 8 {
			truncated++
			continue
		}
		parts = append(parts, AuditTextPart("audit.siteScaleDelta", AuditRawPart(cid), scenarioScaleAuditLabelPart(bs), scenarioScaleAuditLabelPart(as)))
	}

	detailParts := make([]AuditPart, 0, 4)
	if len(parts) > 0 {
		if truncated > 0 {
			parts = append(parts, AuditRawPart(fmt.Sprintf("+%d", truncated)))
		}
		detailParts = append(detailParts, AuditTextPart("audit.scenarioDiffWrap", parts))
	} else {
		detailParts = append(detailParts, AuditTextPart("audit.scenarioNoFieldDiff"))
	}

	nBind, nUnbind := 0, 0
	for _, a := range result.Actions {
		if a.Op == ScenarioActionBind {
			nBind++
		} else if a.Op == ScenarioActionUnbind {
			nUnbind++
		}
	}
	if nBind > 0 || nUnbind > 0 {
		detailParts = append(detailParts, AuditTextPart("audit.scenarioBindDelta", nBind, nUnbind))
	}
	bindNames := make([]string, 0, 4)
	seenBind := map[string]bool{}
	for _, a := range result.Actions {
		if a.Op == ScenarioActionBind && a.Name != "" && !seenBind[a.Name] {
			seenBind[a.Name] = true
			bindNames = append(bindNames, a.Name)
		}
	}
	if len(bindNames) > 0 {
		sort.Strings(bindNames)
		detailParts = append(detailParts, AuditTextPart("audit.scenarioRebindTargets", strings.Join(bindNames, "、")))
	}
	return FormatAuditDetail(detailParts...)
}

func scenarioSiteManualScaleOf(m map[string]json.RawMessage, cid string) string {
	raw, ok := m[cid]
	if !ok || len(raw) == 0 {
		return ""
	}
	var p struct {
		Scale string `json:"scale"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return ""
	}
	return p.Scale
}

func scenarioScaleAuditLabelPart(scale string) AuditPart {
	switch scale {
	case "":
		return AuditTextPart("audit.scaleAutoFollow")
	case "personal":
		return AuditTextPart("audit.scaleTierPersonal")
	case "business":
		return AuditTextPart("audit.scaleTierBusiness")
	case "heavy":
		return AuditTextPart("audit.scaleTierHeavy")
	case "api":
		return AuditTextPart("audit.scaleTierAPI")
	default:
		return AuditRawPart(scale)
	}
}

func scenarioAuditFieldDelta(label AuditPart, oldV, newV AuditPart) AuditPart {
	return AuditTextPart("audit.scenarioFieldDelta", label, oldV, newV)
}

func scenarioAuditBoolPart(v bool) AuditPart {
	if v {
		return AuditTextPart("audit.scValOn")
	}
	return AuditTextPart("audit.scValOff")
}

func scenarioAuditModePart(mode string) AuditPart {
	if mode == "detection" {
		return AuditTextPart("audit.scModeDetection")
	}
	return AuditTextPart("audit.scModeBlocking")
}

func scenarioStrengthLevelLabelKey(intent models.SecurityScenarioIntent, key string) string {
	st, err := SecurityScenarioStrengthFor(intent, key)
	if err != nil {
		return "audit.scLevelStandard"
	}
	switch st.Level {
	case models.SecurityScenarioStrengthRelaxed:
		return "audit.scLevelRelaxed"
	case models.SecurityScenarioStrengthLenient:
		return "audit.scLevelLenient"
	case models.SecurityScenarioStrengthStrict:
		return "audit.scLevelStrict"
	case models.SecurityScenarioStrengthTightest:
		return "audit.scLevelTightest"
	default:
		return "audit.scLevelStandard"
	}
}

func scenarioAuditNamePart(key string) AuditPart {
	switch key {
	case models.SecurityScenarioWebAttack:
		return AuditTextPart("audit.scNameWebAttack")
	case models.SecurityScenarioDataLeak:
		return AuditTextPart("audit.scNameDataLeak")
	case models.SecurityScenarioResponseHeaders:
		return AuditTextPart("audit.scNameResponseHeaders")
	case models.SecurityScenarioSensitiveFiles:
		return AuditTextPart("audit.scNameSensitiveFiles")
	case models.SecurityScenarioHotlink:
		return AuditTextPart("audit.scNameHotlink")
	case models.SecurityScenarioCSRF:
		return AuditTextPart("audit.scNameCSRF")
	case models.SecurityScenarioFalsePositive:
		return AuditTextPart("audit.scNameFalsePositive")
	case models.SecurityScenarioCC:
		return AuditTextPart("audit.scNameCC")
	case models.SecurityScenarioPathRateLimit:
		return AuditTextPart("audit.scNamePathRateLimit")
	case models.SecurityScenarioLoginProtect:
		return AuditTextPart("audit.scNameLoginProtect")
	case models.SecurityScenarioErrorRateLimit:
		return AuditTextPart("audit.scNameErrorRateLimit")
	case models.SecurityScenarioWaitingRoom:
		return AuditTextPart("audit.scNameWaitingRoom")
	case models.SecurityScenarioAutoban:
		return AuditTextPart("audit.scNameAutoban")
	case models.SecurityScenarioThreatIntel:
		return AuditTextPart("audit.scNameThreatIntel")
	case models.SecurityScenarioGeo:
		return AuditTextPart("audit.scNameGeo")
	case models.SecurityScenarioAdminProtect:
		return AuditTextPart("audit.scNameAdminProtect")
	case models.SecurityScenarioTrustSources:
		return AuditTextPart("audit.scNameTrustSources")
	case models.SecurityScenarioTrustedProxy:
		return AuditTextPart("audit.scNameTrustedProxy")
	case models.SecurityScenarioVirtualPatch:
		return AuditTextPart("audit.scNameVirtualPatch")
	default:
		return AuditRawPart(key)
	}
}

func scenarioAuditParamLabelPart(paramKey string) AuditPart {
	switch paramKey {
	case "block_page":
		return AuditTextPart("audit.scParamBlockPage")
	case "block_status_code":
		return AuditTextPart("audit.scParamBlockStatusCode")
	case "block_response_mode":
		return AuditTextPart("audit.scParamBlockResponseMode")
	case "anomaly_threshold":
		return AuditTextPart("audit.scParamAnomalyThreshold")
	case "waf_check_response":
		return AuditTextPart("audit.scParamWafCheckResponse")
	case "trust_detection":
		return AuditTextPart("audit.scParamTrustDetection")
	case "detection_only":
		return AuditTextPart("audit.scParamDetectionOnly")
	case "trigger_action":
		return AuditTextPart("audit.scParamTriggerAction")
	case "human_verify_type":
		return AuditTextPart("audit.scParamHumanVerifyType")
	case "hsts_enabled":
		return AuditTextPart("audit.scParamHstsEnabled")
	case "hsts_max_age":
		return AuditTextPart("audit.scParamHstsMaxAge")
	case "hsts_include_subdomains":
		return AuditTextPart("audit.scParamHstsSubdomains")
	case "csp_mode":
		return AuditTextPart("audit.scParamCspMode")
	case "referrer_policy":
		return AuditTextPart("audit.scParamReferrerPolicy")
	case "cc_multiplier":
		return AuditTextPart("audit.scParamCcMultiplier")
	case "cc_window_sec":
		return AuditTextPart("audit.scParamCcWindowSec")
	case "cc_4xx_ratio":
		return AuditTextPart("audit.scParamCc4xxRatio")
	case "cc_ua_threshold":
		return AuditTextPart("audit.scParamCcUaThreshold")
	case "cc_min_requests":
		return AuditTextPart("audit.scParamCcMinRequests")
	case "cc_4xx_count":
		return AuditTextPart("audit.scParamCc4xxCount")
	case "cc_queue_wait_sec":
		return AuditTextPart("audit.scParamCcQueueWaitSec")
	default:
		return AuditTextPart("audit.scParamGeneric", paramKey)
	}
}

func scenarioAuditParamDeltas(bRaw, aRaw json.RawMessage) []AuditPart {
	decode := func(raw json.RawMessage) map[string]any {
		out := map[string]any{}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &out)
		}
		return out
	}
	bm, am := decode(bRaw), decode(aRaw)
	keySet := map[string]bool{}
	for k := range bm {
		keySet[k] = true
	}
	for k := range am {
		keySet[k] = true
	}
	keys := make([]string, 0, len(keySet))
	for k := range keySet {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]AuditPart, 0, len(keys))
	for _, pk := range keys {
		bv, bHas := bm[pk]
		av, aHas := am[pk]
		if bHas == aHas && scenarioAuditJSONEqual(bv, av) {
			continue
		}
		// 未显式给覆盖键与显式给出默认值的语义差异：仅展示真实 JSON 值差异（null 显示为缺省符号）
		out = append(out, scenarioAuditFieldDelta(scenarioAuditParamLabelPart(pk), scenarioAuditAnyValuePart(bv, bHas), scenarioAuditAnyValuePart(av, aHas)))
	}
	return out
}

func scenarioAuditJSONEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	ab, _ := json.Marshal(a)
	bb, _ := json.Marshal(b)
	return string(ab) == string(bb)
}

func scenarioAuditAnyValuePart(v any, present bool) AuditPart {
	if !present || v == nil {
		return AuditRawPart("-")
	}
	switch t := v.(type) {
	case bool:
		return scenarioAuditBoolPart(t)
	case string:
		switch t {
		case "relaxed":
			return AuditTextPart("audit.scLevelRelaxed")
		case "lenient":
			return AuditTextPart("audit.scLevelLenient")
		case "standard":
			return AuditTextPart("audit.scLevelStandard")
		case "strict":
			return AuditTextPart("audit.scLevelStrict")
		case "tightest":
			return AuditTextPart("audit.scLevelTightest")
		case "blocking":
			return AuditTextPart("audit.scModeBlocking")
		case "detection":
			return AuditTextPart("audit.scModeDetection")
		}
		s := t
		if len(s) > 48 {
			s = s[:48] + "..."
		}
		return AuditRawPart(s)
	default:
		b, _ := json.Marshal(t)
		s := string(b)
		if len(s) > 60 {
			s = s[:60] + "..."
		}
		return AuditRawPart(strings.TrimSpace(s))
	}
}
