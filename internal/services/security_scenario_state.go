package services

// 场景防护意图读写（计划第 2 节）：security_scenario_state 单行表的唯一读写
// 口。零值语义在此收敛（读出补默认），调用方拿到即完整意图。

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
)

type scenarioIntentQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// LoadSecurityScenarioIntent 读取场景防护用户意图：无行（行被清空/未播种）
// 返回默认意图；JSON 损坏记 WARN 并回落默认意图（不得 panic——意图损坏只应
// 表现为「回到标准档」，不能抬走安全页）；库级错误原样上抛。
func LoadSecurityScenarioIntent() (models.SecurityScenarioIntent, error) {
	intent, _, err := loadSecurityScenarioIntent()
	return intent, err
}

// loadSecurityScenarioIntent 读出意图，并告知它是否**从未写过**：建表播种的
// 空行 updated_at 为空，应用写回意图时总会带上时间戳。场景页据此区分「存量
// 部署从未用过场景页」（开关按现状初始化）与「全新实例」（推荐组合）。
func loadSecurityScenarioIntent() (models.SecurityScenarioIntent, bool, error) {
	return loadSecurityScenarioIntentFrom(context.Background(), db.DB)
}

// loadSecurityScenarioIntentFrom 从指定查询器（库句柄或事务）读取场景意图，
// 供事务内联动写入读取同事务视图，避免读写跨连接快照分叉。
func loadSecurityScenarioIntentFrom(ctx context.Context, q scenarioIntentQuerier) (models.SecurityScenarioIntent, bool, error) {
	var raw, updatedAt string
	err := q.QueryRowContext(ctx, `SELECT state, COALESCE(updated_at,'') FROM security_scenario_state WHERE id=1`).Scan(&raw, &updatedAt)
	switch {
	case err == sql.ErrNoRows:
		return models.DefaultSecurityScenarioIntent(), true, nil
	case err != nil:
		return models.SecurityScenarioIntent{}, false, fmt.Errorf("读取场景防护意图: %w", err)
	}
	var intent models.SecurityScenarioIntent
	if jsonErr := json.Unmarshal([]byte(raw), &intent); jsonErr != nil {
		log.Printf("WARN: 场景防护意图 JSON 损坏，回落默认意图: %v", jsonErr)
		return models.DefaultSecurityScenarioIntent(), true, nil
	}
	// 仅对用户真实保存过的旧版 JSON（updated_at 非空且无 intent_version 键）做读时内存迁移；
	// 读路径绝不写库（不改 updated_at/neverWritten 语义）；写路径 Save 落库时统一写入 intent_version。
	if updatedAt != "" {
		var rawFields map[string]json.RawMessage
		hasVer := false
		if json.Unmarshal([]byte(raw), &rawFields) == nil {
			_, hasVer = rawFields["intent_version"]
		}
		if !hasVer {
			intent = migrateScenarioIntentSplitCards(intent)
		}
		// CSRF 旧默认 {GET,HEAD} 迁移只在存量旧版 JSON（无 intent_version 或版本号低于当前）读入时
		// 做一次内存迁移；已带当前版本戳的存储意图与用户运行时提交均不改写。
		if !hasVer || intent.IntentVersion < securityScenarioIntentVersionCurrent {
			normalizeLegacyCSRFMethods(&intent)
		}
		intent = mergeCCAndErrorRateLimitIntent(intent)
	}
	return intent.Normalized(), updatedAt == "", nil
}

const securityScenarioIntentVersionCurrent = 3

func stampScenarioIntentVersionCurrent(intent *models.SecurityScenarioIntent) {
	intent.IntentVersion = securityScenarioIntentVersionCurrent
}

// ValidateImportedSecurityScenarioState 校验备份 security_scenario_state.state 的
// JSON 对象形态与意图取值（与保存侧同源 normalizeScenarioIntent，并补全各集合场景键
// 白名单与 adminProtect 允许地址参数门）。返回规范化意图供导入合并本地面板守卫。
func ValidateImportedSecurityScenarioState(raw string) (models.SecurityScenarioIntent, error) {
	trimmed := strings.TrimSpace(raw)
	var intent models.SecurityScenarioIntent
	if !strings.HasPrefix(trimmed, "{") || json.Unmarshal([]byte(trimmed), &intent) != nil {
		return models.SecurityScenarioIntent{}, &ValidationError{Key: "security.scenarioParamInvalid", Args: []any{"security_scenario_state"}}
	}
	catalogKeys := map[string]bool{}
	for _, key := range SecurityScenarioCatalogKeys() {
		catalogKeys[key] = true
	}
	var keys []string
	for k := range intent.Enabled {
		keys = append(keys, k)
	}
	for k := range intent.CustomizeAllowed {
		keys = append(keys, k)
	}
	for k := range intent.Params {
		keys = append(keys, k)
	}
	for k := range intent.ModeOverrides {
		keys = append(keys, k)
	}
	for k := range intent.LevelOverrides {
		keys = append(keys, k)
	}
	for _, key := range keys {
		if !catalogKeys[key] {
			return models.SecurityScenarioIntent{}, &ValidationError{Key: "security.scenarioKeyUnknown", Args: []any{key}}
		}
	}
	normalized, err := normalizeScenarioIntent(intent)
	if err != nil {
		return models.SecurityScenarioIntent{}, err
	}
	if rawParams, ok := normalized.Params[models.SecurityScenarioAdminProtect]; ok && len(rawParams) > 0 {
		if _, err := scenarioAdminProtectTemplates(normalized); err != nil {
			return models.SecurityScenarioIntent{}, err
		}
	}
	return normalized, nil
}

// mergeCCAndErrorRateLimitIntent 把旧版 CC 卡与异常行为限制卡（errorRateLimit）的意图归并为单张
// CC 防护卡（intent_version=3）：开关取并集但尊重 cc 显式关闭，参数优先保留 cc 已设置值、异常卡
// 显式值补缺并清除全部 errorRateLimit 残留键（Enabled/Params/Levels/Sites），保证旧草稿写回不会报未知键。
func mergeCCAndErrorRateLimitIntent(intent models.SecurityScenarioIntent) models.SecurityScenarioIntent {
	_, hasErrParam := intent.Params[models.SecurityScenarioErrorRateLimit]
	_, hasErrEnabled := intent.Enabled[models.SecurityScenarioErrorRateLimit]
	_, hasErrLevel := intent.LevelOverrides[models.SecurityScenarioErrorRateLimit]
	_, hasErrMode := intent.ModeOverrides[models.SecurityScenarioErrorRateLimit]
	_, hasErrCustom := intent.CustomizeAllowed[models.SecurityScenarioErrorRateLimit]
	if intent.IntentVersion >= securityScenarioIntentVersionCurrent && !hasErrParam && !hasErrEnabled && !hasErrLevel && !hasErrMode && !hasErrCustom && intent.IntentVersion > 0 {
		return intent
	}

	ccOn, hasCC := intent.Enabled[models.SecurityScenarioCC]
	errOn, hasErr := intent.Enabled[models.SecurityScenarioErrorRateLimit]
	mergedOn := true
	switch {
	case hasCC && hasErr:
		mergedOn = ccOn || errOn
	case hasCC:
		mergedOn = ccOn
	case hasErr:
		mergedOn = errOn
	}

	oldCC := map[string]json.RawMessage{}
	if raw := intent.Params[models.SecurityScenarioCC]; len(raw) > 0 {
		_ = json.Unmarshal(raw, &oldCC)
	}
	oldErr := map[string]json.RawMessage{}
	if raw := intent.Params[models.SecurityScenarioErrorRateLimit]; len(raw) > 0 {
		if err := json.Unmarshal(raw, &oldErr); err != nil {
			// 非法 JSON 绝不静默丢弃：原样放入 cc 参数交写侧参数校验报错。
			if intent.Params == nil {
				intent.Params = map[string]json.RawMessage{}
			}
			intent.Params[models.SecurityScenarioCC] = append(json.RawMessage(nil), raw...)
			delete(intent.Params, models.SecurityScenarioErrorRateLimit)
			stampScenarioIntentVersionCurrent(&intent)
			return intent
		}
	}
	newCC := make(map[string]json.RawMessage, len(oldCC)+len(oldErr))
	for k, v := range oldCC {
		newCC[k] = v
	}
	for _, k := range []string{
		"cc_4xx_ratio", "cc_4xx_count", "cc_min_requests", "cc_ua_threshold", "cc_session_anomaly",
		"status_rate_limit_enabled", "status_codes", "max_requests", "window_sec",
	} {
		v, ok := oldErr[k]
		if !ok || len(v) == 0 || string(v) == "null" {
			continue
		}
		if cur, hasCur := newCC[k]; !hasCur || len(cur) == 0 || string(cur) == "null" {
			newCC[k] = v
		}
	}
	if hasCC && hasErr && ccOn && !errOn {
		if _, exists := oldErr["cc_4xx_ratio"]; !exists {
			newCC["cc_4xx_ratio"] = json.RawMessage("0")
			newCC["cc_4xx_count"] = json.RawMessage("0")
			newCC["cc_session_anomaly"] = json.RawMessage("false")
		}
		if _, hasStatusSw := oldErr["status_rate_limit_enabled"]; !hasStatusSw {
			newCC["status_rate_limit_enabled"] = json.RawMessage("false")
		}
	}
	// 4xx 功能合并去重：旧状态码限次开关统一折叠进唯一的 4xx 绝对次数，不再保留第二套开关语义。
	if rawSw, hasSw := newCC["status_rate_limit_enabled"]; hasSw {
		var swOn bool
		// 仅合法布尔参与折叠归 false；非法类型原样保留给统一参数校验报 scenarioParamInvalid，不静默吞错。
		if errUn := json.Unmarshal(rawSw, &swOn); errUn == nil {
			if swOn {
				var curCnt float64
				hasPosCnt := false
				if rawC, okC := newCC["cc_4xx_count"]; okC && len(rawC) > 0 {
					if errC := json.Unmarshal(rawC, &curCnt); errC == nil && curCnt > 0 {
						hasPosCnt = true
					}
				}
				if !hasPosCnt {
					var maxR float64
					if rawM, okM := newCC["max_requests"]; okM && len(rawM) > 0 && json.Unmarshal(rawM, &maxR) == nil && maxR >= 5 && maxR <= 500 {
						if bC, errB := json.Marshal(int(maxR)); errB == nil {
							newCC["cc_4xx_count"] = bC
						}
					}
				}
			}
			newCC["status_rate_limit_enabled"] = json.RawMessage("false")
		}
	}
	if intent.Params == nil {
		intent.Params = map[string]json.RawMessage{}
	}
	if len(newCC) > 0 {
		if b, err := json.Marshal(newCC); err == nil {
			intent.Params[models.SecurityScenarioCC] = b
		}
	}
	if intent.Enabled == nil {
		intent.Enabled = map[string]bool{}
	}
	if hasCC || hasErr || intent.IntentVersion >= 2 {
		intent.Enabled[models.SecurityScenarioCC] = mergedOn
	}

	if intent.LevelOverrides != nil {
		if intent.LevelOverrides[models.SecurityScenarioCC] == "" && intent.LevelOverrides[models.SecurityScenarioErrorRateLimit] != "" {
			intent.LevelOverrides[models.SecurityScenarioCC] = intent.LevelOverrides[models.SecurityScenarioErrorRateLimit]
		}
	}
	if intent.ModeOverrides != nil {
		if intent.ModeOverrides[models.SecurityScenarioCC] == "" && intent.ModeOverrides[models.SecurityScenarioErrorRateLimit] != "" {
			intent.ModeOverrides[models.SecurityScenarioCC] = intent.ModeOverrides[models.SecurityScenarioErrorRateLimit]
		}
	}
	for _, mp := range []map[string]bool{intent.Enabled, intent.CustomizeAllowed} {
		if mp != nil {
			delete(mp, models.SecurityScenarioErrorRateLimit)
		}
	}
	for _, mp := range []map[string]string{intent.LevelOverrides, intent.ModeOverrides} {
		if mp != nil {
			delete(mp, models.SecurityScenarioErrorRateLimit)
		}
	}
	delete(intent.Params, models.SecurityScenarioErrorRateLimit)

	if len(intent.Sites) > 0 {
		for siteID, rawSite := range intent.Sites {
			var sm struct {
				Scale   string          `json:"scale,omitempty"`
				Enabled map[string]bool `json:"enabled,omitempty"`
			}
			if err := json.Unmarshal(rawSite, &sm); err != nil || sm.Enabled == nil {
				continue
			}
			if _, ok := sm.Enabled[models.SecurityScenarioErrorRateLimit]; !ok {
				continue
			}
			if _, hasSiteCC := sm.Enabled[models.SecurityScenarioCC]; !hasSiteCC {
				sm.Enabled[models.SecurityScenarioCC] = sm.Enabled[models.SecurityScenarioErrorRateLimit]
			}
			delete(sm.Enabled, models.SecurityScenarioErrorRateLimit)
			if b, err := json.Marshal(sm); err == nil {
				intent.Sites[siteID] = b
			}
		}
	}
	stampScenarioIntentVersionCurrent(&intent)
	return intent
}

// migrateScenarioIntentSplitCards 把 v1 场景意图一次性升级为双卡拆分格式（幂等）：
//   - 旧 CC 已开：自动开启异常行为限制卡并带入原 4xx/样本/多 UA 显式覆盖（防护不缩水），
//     原「指定状态码限次」只有旧卡已开时才开启其子开关（不新增限次拦截）；
//   - 旧 CC 未开但旧状态码卡已开：保留原状态码限次行为，显式写 4xx 比例=0、次数=0、多 UA=false，
//     不新增拦截判据；两者都关则显式关闭异常卡。
func migrateScenarioIntentSplitCards(intent models.SecurityScenarioIntent) models.SecurityScenarioIntent {
	if intent.IntentVersion >= 2 {
		return intent
	}
	if intent.Enabled == nil {
		intent.Enabled = map[string]bool{}
	}
	ccOn := true // 旧版 cc DefaultOn=true
	if v, ok := intent.Enabled[models.SecurityScenarioCC]; ok {
		ccOn = v
	}
	errOn := false // 旧版 errorRateLimit DefaultOn=false
	if v, ok := intent.Enabled[models.SecurityScenarioErrorRateLimit]; ok {
		errOn = v
	}
	if intent.Params == nil {
		intent.Params = map[string]json.RawMessage{}
	}
	oldCC := map[string]json.RawMessage{}
	if raw, ok := intent.Params[models.SecurityScenarioCC]; ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &oldCC)
	}
	oldAnom := map[string]json.RawMessage{}
	if raw, ok := intent.Params[models.SecurityScenarioErrorRateLimit]; ok && len(raw) > 0 {
		_ = json.Unmarshal(raw, &oldAnom)
	}
	newCC := map[string]json.RawMessage{}
	for k, v := range oldCC {
		newCC[k] = v
	}
	newAnom := map[string]json.RawMessage{}
	for k, v := range oldAnom {
		newAnom[k] = v
	}
	anomalyKeys := []string{"cc_4xx_ratio", "cc_4xx_count", "cc_min_requests", "cc_session_anomaly", "cc_ua_threshold"}
	for _, k := range anomalyKeys {
		delete(newCC, k)
	}
	if ccOn {
		intent.Enabled[models.SecurityScenarioCC] = true
		intent.Enabled[models.SecurityScenarioErrorRateLimit] = true
		for _, k := range anomalyKeys {
			if v, ok := oldCC[k]; ok && len(v) > 0 && string(v) != "null" {
				newAnom[k] = v
			}
		}
	} else {
		intent.Enabled[models.SecurityScenarioCC] = false
		intent.Enabled[models.SecurityScenarioErrorRateLimit] = errOn
		if errOn {
			newAnom["cc_4xx_ratio"] = json.RawMessage("0")
			newAnom["cc_4xx_count"] = json.RawMessage("0")
			newAnom["cc_session_anomaly"] = json.RawMessage("false")
		}
	}
	statusOn := errOn
	if b, ok := oldAnom["status_rate_limit_enabled"]; ok {
		if string(b) == "true" {
			statusOn = true
		} else if string(b) == "false" {
			statusOn = false
		}
	}
	if sb, err := json.Marshal(statusOn); err == nil {
		newAnom["status_rate_limit_enabled"] = sb
	}
	if ccB, err := json.Marshal(newCC); err == nil {
		intent.Params[models.SecurityScenarioCC] = ccB
	}
	if anB, err := json.Marshal(newAnom); err == nil {
		intent.Params[models.SecurityScenarioErrorRateLimit] = anB
	}
	intent.IntentVersion = 2
	return intent
}

// SaveSecurityScenarioIntent 单行 upsert（事务内）：id=1 恒单行。写入侧不做
// 业务语义校验（强度/模式取值门归场景应用层），本层只负责原子落库与审计列
// （updated_by/updated_at 同语句重写，单行表写即 bump 集群版本）。
func SaveSecurityScenarioIntent(intent models.SecurityScenarioIntent, updatedBy int64) error {
	tx, err := db.DB.Begin()
	if err != nil {
		return fmt.Errorf("开启场景防护意图事务: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := saveSecurityScenarioIntentTx(tx, intent, updatedBy); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交场景防护意图事务: %w", err)
	}
	committed = true
	return nil
}

// saveSecurityScenarioIntentTx 在调用方事务内写入意图，供自动封禁启停等跨表
// 原子写入复用；不自行 Begin/Commit。
func saveSecurityScenarioIntentTx(tx *sql.Tx, intent models.SecurityScenarioIntent, updatedBy int64) error {
	intent = mergeCCAndErrorRateLimitIntent(intent.Normalized())
	if intent.IntentVersion < 3 {
		intent.IntentVersion = 3
	}
	payload, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("序列化场景防护意图: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO security_scenario_state (id,state,updated_by,updated_at) VALUES (1,?,?,datetime('now'))
		ON CONFLICT(id) DO UPDATE SET state=excluded.state, updated_by=excluded.updated_by, updated_at=excluded.updated_at`,
		string(payload), updatedBy); err != nil {
		return fmt.Errorf("写入场景防护意图: %w", err)
	}
	return nil
}
