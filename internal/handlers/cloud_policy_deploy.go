package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

var (
	cloudDeployPolicyTypes = map[string]bool{
		"stage0": true, "stage1": true, "stage2": true, "stage3": true, "response_headers": true,
	}
	cloudDeployPolicyModes = map[string]bool{
		"off": true, "detection": true, "blocking": true, "custom_only": true,
	}
	cloudDeployBlockCodes = map[int]bool{0: true, 400: true, 401: true, 403: true, 404: true, 503: true}
)

type cloudPolicyDeployRequest struct {
	PolicyKey      string         `json:"policy_key"`
	Name           string         `json:"name"`
	Description    string         `json:"description"`
	PolicyType     string         `json:"policy_type"`
	Mode           string         `json:"mode"`
	Enabled        *bool          `json:"enabled"`
	Settings       map[string]any `json:"settings"`
	BindMode       string         `json:"bind_mode"`
	SiteCaddyIDs   []string       `json:"site_caddy_ids"`
	BindAllHTTP    bool           `json:"bind_all_http"`
	ConfirmReplace bool           `json:"confirm_replace"`
}

type precheckBoundPolicy struct {
	ID          int
	Name        string
	PolicyType  string
	Mode        string
	ScenarioKey string
}

type precheckSiteInfo struct {
	CaddyID   string
	Domain    string
	Enabled   bool
	Bound     []precheckBoundPolicy
	SameNames []string
}

type policyPrecheckOutcome struct {
	OK             bool
	Result         map[string]any
	Sites          []precheckSiteInfo
	TargetCaddyIDs []string
	BlockKeys      []string
	checks         []any
}

func parseCloudPolicyDeployRequest(payload json.RawMessage) (cloudPolicyDeployRequest, error) {
	var req cloudPolicyDeployRequest
	if err := json.Unmarshal(payload, &req); err != nil {
		return req, fmt.Errorf("common.malformedRequest: %w", err)
	}
	req.Name = strings.TrimSpace(req.Name)
	req.PolicyType = strings.TrimSpace(req.PolicyType)
	req.Mode = strings.TrimSpace(req.Mode)
	if req.BindMode == "" {
		req.BindMode = "none"
	}
	if req.Settings == nil {
		req.Settings = map[string]any{}
	}
	return req, nil
}

func precheckCheck(key, status, messageKey string, params map[string]any) map[string]any {
	if params == nil {
		params = map[string]any{}
	}
	return map[string]any{"key": key, "status": status, "message_key": messageKey, "params": params}
}

func (out *policyPrecheckOutcome) addCheck(c map[string]any) {
	out.checks = append(out.checks, c)
	if c["status"] == "block" {
		out.BlockKeys = append(out.BlockKeys, fmt.Sprint(c["message_key"]))
	}
}

// buildPolicyPrecheck 只读预检：不执行任何写库操作。
func buildPolicyPrecheck(req cloudPolicyDeployRequest) (*policyPrecheckOutcome, error) {
	out := &policyPrecheckOutcome{OK: true, checks: []any{}}
	addCheck := out.addCheck

	if req.Name == "" {
		addCheck(precheckCheck("policy_name", "block", "precheck.nameRequired", nil))
	} else {
		addCheck(precheckCheck("policy_name", "pass", "precheck.ok", nil))
	}

	isMaster := false
	if db.DB != nil {
		if ok, err := services.RoleOf(context.Background(), db.DB); err == nil {
			isMaster = ok
		}
	}
	if isMaster {
		addCheck(precheckCheck("role_master", "pass", "precheck.roleMasterOk", nil))
	} else {
		addCheck(precheckCheck("role_master", "block", "precheck.roleMasterOnly", nil))
	}

	if !cloudDeployPolicyTypes[req.PolicyType] {
		addCheck(precheckCheck("policy_mode_valid", "block", "precheck.invalidPolicyType", map[string]any{"policy_type": req.PolicyType}))
	} else if !cloudDeployPolicyModes[req.Mode] {
		addCheck(precheckCheck("policy_mode_valid", "block", "precheck.invalidMode", map[string]any{"mode": req.Mode}))
	} else {
		addCheck(precheckCheck("policy_mode_valid", "pass", "precheck.ok", nil))
	}

	blockCode := 0
	if raw, ok := req.Settings["block_status_code"]; ok && raw != nil {
		blockCode = settingInt(raw)
	}
	if !cloudDeployBlockCodes[blockCode] {
		addCheck(precheckCheck("block_code_valid", "block", "precheck.invalidBlockCode", map[string]any{"code": blockCode}))
	} else {
		addCheck(precheckCheck("block_code_valid", "pass", "precheck.ok", nil))
	}

	geoMode := settingString(req.Settings["geoip_mode"])
	if geoMode == "" {
		geoMode = "off"
	}
	if geoMode != "off" {
		countriesJSON := settingJSONText(req.Settings["geoip_countries"])
		if err := services.ValidateGeoIPCountries(countriesJSON, geoMode); err != nil {
			key := "precheck.geoipMissing"
			if len(services.GetIP2RegionProvinces()) > 1 {
				key = "precheck.geoipInvalid"
			}
			addCheck(precheckCheck("geoip_db_ready", "block", key, map[string]any{"mode": geoMode}))
		} else {
			addCheck(precheckCheck("geoip_db_ready", "pass", "precheck.geoipReady", nil))
		}
	} else {
		addCheck(precheckCheck("geoip_db_ready", "pass", "precheck.geoipOff", nil))
	}

	if req.PolicyType == "stage3" {
		packs := extractRulePackSelections(req.Settings)
		if len(packs) > 0 {
			if !services.RulePackFeatureEnabled() {
				addCheck(precheckCheck("rule_packs", "warn", "precheck.rulePackFeatureOff", map[string]any{"count": len(packs)}))
			} else {
				addCheck(precheckCheck("rule_packs", "pass", "precheck.ok", nil))
			}
		}
	}

	// 同名策略冲突检查（场景锁定或跨阶段）：Apply 也会独立复核并拒绝。
	var existingPolicyID int64
	if db.DB == nil {
		return nil, errors.New("common.serverInternalError")
	}
	if req.Name != "" {
		var stType, stScenario string
		err := db.DB.QueryRow(`SELECT id, COALESCE(policy_type,''), COALESCE(scenario_key,'') FROM security_policies WHERE name=? ORDER BY id LIMIT 1`, req.Name).Scan(&existingPolicyID, &stType, &stScenario)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			if stScenario != "" {
				addCheck(precheckCheck("name_conflict", "block", "precheck.policyScenarioLocked", map[string]any{"name": req.Name}))
			} else if norm := models.NormalizePolicyType(stType); norm != "" && norm != req.PolicyType {
				addCheck(precheckCheck("name_conflict", "block", "precheck.policyTypeConflict", map[string]any{"name": req.Name, "policy_type": norm}))
			}
		}
	}

	// 目标站点解析：bind_all_http 优先展开为全部启用的 HTTP 站点。
	targetIDs := []string{}
	if req.BindMode != "none" {
		if req.BindAllHTTP {
			rows, err := db.DB.Query(`SELECT caddy_id FROM lb_rules WHERE enabled=1 AND protocol='http' ORDER BY caddy_id`)
			if err != nil {
				return nil, err
			}
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					targetIDs = append(targetIDs, id)
				}
			}
			_ = rows.Close()
		} else {
			seen := map[string]bool{}
			for _, id := range req.SiteCaddyIDs {
				id = strings.TrimSpace(id)
				if id != "" && !seen[id] {
					seen[id] = true
					targetIDs = append(targetIDs, id)
				}
			}
		}
	}
	out.TargetCaddyIDs = targetIDs

	// 一次读全部规则元数据与全部绑定关系（避免 N+1）。
	type ruleMeta struct {
		domain  string
		enabled bool
	}
	ruleMap := map[string]ruleMeta{}
	if rrows, err := db.DB.Query(`SELECT caddy_id, COALESCE(domain,''), COALESCE(enabled,0) FROM lb_rules`); err == nil {
		for rrows.Next() {
			var id string
			var rm ruleMeta
			var en int
			if rrows.Scan(&id, &rm.domain, &en) == nil {
				rm.enabled = en != 0
				ruleMap[id] = rm
			}
		}
		_ = rrows.Close()
	}
	boundByRule := map[string][]precheckBoundPolicy{}
	if brows, err := db.DB.Query(`SELECT b.rule_caddy_id, p.id, COALESCE(p.name,''), COALESCE(p.policy_type,''), COALESCE(p.mode,''), COALESCE(p.scenario_key,'')
		FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id ORDER BY b.rank, p.id`); err == nil {
		for brows.Next() {
			var rid string
			var bp precheckBoundPolicy
			if brows.Scan(&rid, &bp.ID, &bp.Name, &bp.PolicyType, &bp.Mode, &bp.ScenarioKey) == nil {
				boundByRule[rid] = append(boundByRule[rid], bp)
			}
		}
		_ = brows.Close()
	}

	var missing []string
	for _, id := range targetIDs {
		if _, ok := ruleMap[id]; !ok {
			missing = append(missing, id)
		}
	}
	if len(missing) > 0 {
		addCheck(precheckCheck("sites_exist", "block", "precheck.sitesMissing", map[string]any{"count": len(missing), "sites": strings.Join(missing, ",")}))
	} else {
		addCheck(precheckCheck("sites_exist", "pass", "precheck.sitesOk", map[string]any{"count": len(targetIDs)}))
	}

	sitesOut := make([]any, 0, len(targetIDs))
	var lockedSites int
	var sameStageTotal int
	var sameStageDomains []string
	var replaceNames []string
	for _, id := range targetIDs {
		rm, ok := ruleMap[id]
		if !ok {
			continue
		}
		bound := boundByRule[id]
		info := precheckSiteInfo{CaddyID: id, Domain: rm.domain, Enabled: rm.enabled, Bound: bound}
		boundOut := make([]any, 0, len(bound))
		lockedHere := false
		for _, bp := range bound {
			if bp.ScenarioKey != "" {
				lockedHere = true
			}
			if bp.ID == int(existingPolicyID) && existingPolicyID != 0 {
				continue
			}
			boundOut = append(boundOut, map[string]any{
				"id": bp.ID, "name": bp.Name, "policy_type": bp.PolicyType, "mode": bp.Mode, "scenario_key": bp.ScenarioKey,
			})
		}
		// 若站点已绑定本策略（幂等重发），仍把它的详情放进 bound_policies 供前端查看——上面过滤只针对同名排除。
		if len(boundOut) == 0 && len(bound) > 0 {
			boundOut = make([]any, 0, len(bound))
			for _, bp := range bound {
				boundOut = append(boundOut, map[string]any{
					"id": bp.ID, "name": bp.Name, "policy_type": bp.PolicyType, "mode": bp.Mode, "scenario_key": bp.ScenarioKey,
				})
			}
		}
		for _, bp := range bound {
			if bp.ID == int(existingPolicyID) && existingPolicyID != 0 {
				continue
			}
			if models.NormalizePolicyType(bp.PolicyType) != req.PolicyType {
				continue
			}
			if req.BindMode == "replace_stage" && bp.ScenarioKey != "" {
				// 场景锁定策略不会被解绑，不算入“将被解绑的同阶段策略”。
				continue
			}
			info.SameNames = append(info.SameNames, bp.Name)
		}
		sameStageTotal += len(info.SameNames)
		if len(info.SameNames) > 0 {
			sameStageDomains = append(sameStageDomains, nonEmptyDomain(rm.domain, id))
			replaceNames = append(replaceNames, info.SameNames...)
		}
		if lockedHere {
			lockedSites++
		}
		sameNames := info.SameNames
		if sameNames == nil {
			sameNames = []string{}
		}
		info.SameNames = sameNames
		out.Sites = append(out.Sites, info)
		sitesOut = append(sitesOut, map[string]any{
			"caddy_id":                id,
			"domain":                  rm.domain,
			"enabled":                 rm.enabled,
			"bound_policies":          boundOut,
			"scenario_locked":         lockedHere,
			"same_stage_policy_names": sameNames,
		})
	}

	if req.BindMode != "none" && req.BindMode != "replace_stage" && req.BindMode != "append" {
		addCheck(precheckCheck("sites_exist", "block", "precheck.invalidBindMode", map[string]any{"bind_mode": req.BindMode}))
	}
	if req.BindMode != "none" && lockedSites > 0 {
		addCheck(precheckCheck("scenario_lock", "warn", "precheck.scenarioLockWarn", map[string]any{"count": lockedSites}))
	} else {
		addCheck(precheckCheck("scenario_lock", "pass", "precheck.scenarioLockOk", nil))
	}
	if sameStageTotal > 0 && req.BindMode == "append" {
		addCheck(precheckCheck("same_stage_existing", "warn", "precheck.sameStageExisting", map[string]any{
			"count": sameStageTotal, "sites": strings.Join(sameStageDomains, ","),
		}))
	} else if sameStageTotal > 0 && req.BindMode == "replace_stage" {
		addCheck(precheckCheck("same_stage_existing", "warn", "precheck.sameStageReplace", map[string]any{
			"count": sameStageTotal, "sites": strings.Join(sameStageDomains, ","), "names": strings.Join(replaceNames, ","),
		}))
	} else {
		addCheck(precheckCheck("same_stage_existing", "pass", "precheck.ok", nil))
	}

	out.Result = map[string]any{
		"ok":          len(out.BlockKeys) == 0,
		"policy_type": req.PolicyType,
		"checks":      out.checks,
		"sites":       sitesOut,
	}
	out.OK = len(out.BlockKeys) == 0
	return out, nil
}

func nonEmptyDomain(domain, fallback string) string {
	if strings.TrimSpace(domain) != "" {
		return domain
	}
	return fallback
}

// PrecheckSecurityPolicy 云控只读预检（绝不写任何表）。
func (host cloudCommandHost) PrecheckSecurityPolicy(payload json.RawMessage) (any, error) {
	req, err := parseCloudPolicyDeployRequest(payload)
	if err != nil {
		return nil, err
	}
	out, err := buildPolicyPrecheck(req)
	if err != nil {
		return nil, err
	}
	return out.Result, nil
}

// cloudPolicyBatchCtxKey 标记云控安全策略批量下发上下文：子步骤 finishTxApply 据此
// 只落本步 DB 事务而推迟 Caddy 下发到整批成功之后。
type cloudPolicyBatchCtxKey struct{}

// cloudPolicyBatchMu 串行云控策略批量下发，保证快照回滚不与另一批次交错。
var cloudPolicyBatchMu sync.Mutex

func isCloudPolicyBatchDeferredApply(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(cloudPolicyBatchCtxKey{}).(bool)
	return v
}

type cloudPolicyTableSnapshot struct {
	columns []string
	rows    [][]any
}

func captureCloudPolicyTableSnapshot(table string) (*cloudPolicyTableSnapshot, error) {
	rows, err := db.DB.Query(`SELECT * FROM ` + table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	snap := &cloudPolicyTableSnapshot{columns: cols}
	for rows.Next() {
		vals := make([]any, len(cols))
		dest := make([]any, len(cols))
		for i := range vals {
			dest[i] = &vals[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		snap.rows = append(snap.rows, vals)
	}
	return snap, rows.Err()
}

func insertCloudPolicySnapshotRowsTx(tx *sql.Tx, table string, cols []string, rows [][]any) error {
	if len(rows) == 0 {
		return nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(cols)), ",")
	q := `INSERT INTO ` + table + ` (` + strings.Join(cols, ",") + `) VALUES (` + placeholders + `)`
	for _, row := range rows {
		if _, err := tx.Exec(q, row...); err != nil {
			return err
		}
	}
	return nil
}

func restoreCloudPolicyPolicyRowsTx(tx *sql.Tx, snap *cloudPolicyTableSnapshot) error {
	idIdx := -1
	for i, c := range snap.columns {
		if c == "id" {
			idIdx = i
			break
		}
	}
	if idIdx < 0 {
		return errors.New("security_policies snapshot missing id column")
	}
	existing := map[string]bool{}
	rows, err := tx.Query(`SELECT id FROM security_policies`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		existing[strconv.FormatInt(id, 10)] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	setCols := make([]string, 0, len(snap.columns)-1)
	for _, c := range snap.columns {
		if c != "id" {
			setCols = append(setCols, c+"=?")
		}
	}
	updateQ := `UPDATE security_policies SET ` + strings.Join(setCols, ",") + ` WHERE id=?`
	for _, row := range snap.rows {
		key := fmt.Sprint(row[idIdx])
		if existing[key] {
			args := make([]any, 0, len(snap.columns))
			for i, v := range row {
				if i != idIdx {
					args = append(args, v)
				}
			}
			args = append(args, row[idIdx])
			if _, err := tx.Exec(updateQ, args...); err != nil {
				return err
			}
			delete(existing, key)
		} else {
			ph := strings.TrimSuffix(strings.Repeat("?,", len(snap.columns)), ",")
			if _, err := tx.Exec(`INSERT INTO security_policies (`+strings.Join(snap.columns, ",")+`) VALUES (`+ph+`)`, row...); err != nil {
				return err
			}
		}
	}
	for id := range existing {
		if _, err := tx.Exec(`DELETE FROM security_policies WHERE id=?`, id); err != nil {
			return err
		}
	}
	return nil
}

func restoreCloudPolicyTableSnapshots(polSnap, bindSnap *cloudPolicyTableSnapshot) error {
	tx, err := db.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// 先清绑定再回写/清理策略行，避免外键约束阻挡批次新建策略删除。
	if _, err := tx.Exec(`DELETE FROM security_policy_bindings`); err != nil {
		return err
	}
	if err := restoreCloudPolicyPolicyRowsTx(tx, polSnap); err != nil {
		return err
	}
	if err := insertCloudPolicySnapshotRowsTx(tx, "security_policy_bindings", bindSnap.columns, bindSnap.rows); err != nil {
		return err
	}
	return tx.Commit()
}

// ApplySecurityPolicy 云控原子下发防护策略：先全量预检（有 block 一行 DB 都不写），再经本地 handler
// 落策略/规则包/绑定。子步骤只提交 DB 不触发 Caddy /load；全部步骤成功后统一渲染下发一次；任一步
// 失败则整体回滚策略与绑定快照并保持 Caddy 零下发。
func (host cloudCommandHost) ApplySecurityPolicy(payload json.RawMessage) (any, error) {
	if err := cloudOpsWriteAllowed(); err != nil {
		return nil, err
	}
	req, err := parseCloudPolicyDeployRequest(payload)
	if err != nil {
		return nil, err
	}
	out, err := buildPolicyPrecheck(req)
	if err != nil {
		return nil, err
	}
	if !out.OK {
		for _, k := range out.BlockKeys {
			switch k {
			case "precheck.policyScenarioLocked":
				return nil, errors.New("policy_scenario_locked")
			case "precheck.policyTypeConflict":
				return nil, errors.New("policy_type_conflict")
			}
		}
		return nil, errors.New("precheck_blocked: " + strings.Join(out.BlockKeys, ","))
	}

	body, err := policyBodyFromSettings(req)
	if err != nil {
		return nil, err
	}

	cloudPolicyBatchMu.Lock()
	defer cloudPolicyBatchMu.Unlock()
	polSnap, err := captureCloudPolicyTableSnapshot("security_policies")
	if err != nil {
		return nil, err
	}
	bindSnap, err := captureCloudPolicyTableSnapshot("security_policy_bindings")
	if err != nil {
		return nil, err
	}
	rollbackBatch := func(cause error) (any, error) {
		host.h.caddyOpMu.Lock()
		rerr := restoreCloudPolicyTableSnapshots(polSnap, bindSnap)
		host.h.caddyOpMu.Unlock()
		if rerr != nil {
			return nil, errors.Join(cause, fmt.Errorf("回滚云控策略批量下发失败: %w", rerr))
		}
		return nil, cause
	}

	ctx := context.WithValue(context.Background(), cloudPolicyBatchCtxKey{}, true)
	var policyID int64
	err = db.DB.QueryRow(`SELECT id FROM security_policies WHERE name=? ORDER BY id LIMIT 1`, req.Name).Scan(&policyID)
	if errors.Is(err, sql.ErrNoRows) {
		status, env := host.h.cloudCall(ctx, http.MethodPost, "/api/v1/security/policies", nil, body, host.h.CreateSecurityPolicy)
		if status >= http.StatusBadRequest {
			return rollbackBatch(cloudOpsEnvelopeError(env, "common.serverInternalError"))
		}
		policyID = envelopeID(env.Data)
		if policyID == 0 {
			return rollbackBatch(errors.New("policy_create_no_id"))
		}
	} else if err != nil {
		return nil, err
	} else {
		idValue := strconv.FormatInt(policyID, 10)
		status, env := host.h.cloudCall(ctx, http.MethodPut, "/api/v1/security/policies/"+idValue,
			gin.Params{{Key: "id", Value: idValue}}, body, host.h.UpdateSecurityPolicy)
		if status >= http.StatusBadRequest {
			return rollbackBatch(cloudOpsEnvelopeError(env, "common.serverInternalError"))
		}
	}

	// 规则包选择：非 nil 即提交（空数组 [] 用于清空选择）。
	if req.PolicyType == "stage3" {
		if _, hasPacks := req.Settings["rule_packs"]; hasPacks || req.Settings["rule_pack_refs"] != nil {
			packs := extractRulePackSelections(req.Settings)
			idValue := strconv.FormatInt(policyID, 10)
			status, env := host.h.cloudCall(ctx, http.MethodPut, "/api/v1/security/policies/"+idValue+"/rule-packs",
				gin.Params{{Key: "id", Value: idValue}}, map[string]any{"rule_pack_refs": packs}, host.h.UpdateSecurityPolicyRulePacks)
			if status >= http.StatusBadRequest {
				return rollbackBatch(cloudOpsEnvelopeError(env, "security.rulePackRefsInvalid"))
			}
		}
	}

	boundSites := 0
	unboundPrevious := 0
	if req.BindMode != "none" {
		for _, caddyID := range out.TargetCaddyIDs {
			nextIDs, removed := reconcileSitePolicyIDs(caddyID, policyID, req.PolicyType, req.BindMode)
			unboundPrevious += removed
			cid := caddyID
			status, env := host.h.cloudCall(ctx, http.MethodPut, "/api/v1/security/rules/"+cid+"/policies",
				gin.Params{{Key: "caddy_id", Value: cid}}, map[string]any{"policy_ids": nextIDs}, host.h.SetRuleSecurityPolicies)
			if status >= http.StatusBadRequest {
				return rollbackBatch(cloudOpsEnvelopeError(env, "security.policyBindingsReadWriteFailed"))
			}
			boundSites++
		}
	}

	host.h.caddyOpMu.Lock()
	applyErr := host.h.caddyService.GenerateAndApplyConfig()
	host.h.caddyOpMu.Unlock()
	if applyErr != nil {
		res, rerr := rollbackBatch(applyErr)
		host.h.caddyOpMu.Lock()
		_ = host.h.caddyService.GenerateAndApplyConfigForceInLock()
		host.h.caddyOpMu.Unlock()
		return res, rerr
	}

	warnings := []string{}
	for _, s := range out.Sites {
		for _, bp := range s.Bound {
			if bp.ScenarioKey != "" {
				warnings = append(warnings, "precheck.scenarioLockPreserved")
				break
			}
		}
	}
	return map[string]any{
		"policy_id":        policyID,
		"policy_type":      req.PolicyType,
		"mode":             req.Mode,
		"bound_sites":      boundSites,
		"unbound_previous": unboundPrevious,
		"caddy_applied":    true,
		"message_key":      "cloudPolicy.applied",
		"warnings":         warnings,
	}, nil
}

// reconcileSitePolicyIDs 计算单站点 SetRuleSecurityPolicies 的目标 policy_ids：
// replace_stage 只替换同阶段非场景锁定策略（保留其它阶段与全部场景锁定绑定）；append 保留全部并追加末尾。
func reconcileSitePolicyIDs(caddyID string, policyID int64, policyType, bindMode string) ([]int, int) {
	rows, err := db.DB.Query(`SELECT p.id, COALESCE(p.policy_type,''), COALESCE(p.scenario_key,'')
		FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id WHERE b.rule_caddy_id=? ORDER BY b.rank, p.id`, caddyID)
	if err != nil {
		return []int{int(policyID)}, 0
	}
	defer rows.Close()
	next := []int{}
	seen := map[int]bool{}
	removed := 0
	hasTarget := false
	for rows.Next() {
		var id int
		var pt, sk string
		if rows.Scan(&id, &pt, &sk) != nil {
			continue
		}
		if id == int(policyID) {
			hasTarget = true
		}
		if bindMode == "replace_stage" && sk == "" && models.NormalizePolicyType(pt) == policyType {
			if id != int(policyID) {
				removed++
			}
			continue
		}
		if !seen[id] {
			seen[id] = true
			next = append(next, id)
		}
	}
	if bindMode == "replace_stage" || !hasTarget {
		if !seen[int(policyID)] {
			next = append(next, int(policyID))
		}
	}
	return next, removed
}

// ---- settings -> 本地策略请求字段映射（全部键名均已对照 models.SecurityPolicy / Create·UpdateSecurityPolicyRequest JSON tag 核实） ----

func policyBodyFromSettings(req cloudPolicyDeployRequest) (map[string]any, error) {
	body := map[string]any{
		"name":        req.Name,
		"policy_type": req.PolicyType,
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	body["enabled"] = enabled
	desc := strings.TrimSpace(req.Description)
	if pk := strings.TrimSpace(req.PolicyKey); pk != "" {
		prefix := "[cloud:" + pk + "] "
		if strings.HasPrefix(desc, prefix) {
			desc = desc[len(prefix):]
		}
		desc = prefix + desc
	}
	if utf8.RuneCountInString(desc) > securityDescriptionMaxRunes {
		runes := []rune(desc)
		desc = string(runes[:securityDescriptionMaxRunes])
	}
	body["description"] = desc
	if req.PolicyType == "stage3" {
		body["mode"] = req.Mode
	}
	s := req.Settings
	switch req.PolicyType {
	case "stage0":
		if v, ok := s["trust_detection"]; ok {
			body["trust_detection"] = settingBool(v)
		}
		if v, ok := s["ip_whitelist"]; ok {
			body["ip_whitelist"] = settingJSONText(v)
		}
		if v, ok := s["ip_whitelist_refs"]; ok {
			body["ip_whitelist_refs"] = settingIntRefsText(v)
		}
		if v, ok := s["ip_whitelist_enabled"]; ok {
			body["ip_whitelist_enabled"] = settingBool(v)
		}
	case "stage1":
		if v, ok := s["ip_acl_mode"]; ok {
			body["ip_acl_mode"] = settingString(v)
		}
		aclMode := settingString(body["ip_acl_mode"])
		inlineVal, hasInline := s["ip_acl_list"]
		if !hasInline {
			if aclMode == "allow" {
				inlineVal, hasInline = firstNonNil(s["ip_whitelist"], s["ip_blacklist"])
			} else {
				inlineVal, hasInline = firstNonNil(s["ip_blacklist"], s["ip_whitelist"])
			}
		}
		if hasInline && inlineVal != nil {
			body["ip_acl_list"] = settingJSONText(inlineVal)
		}
		refsText := ""
		if v, ok := s["ip_acl_list_refs"]; ok {
			refsText = settingIntRefsText(v)
			body["ip_acl_list_refs"] = refsText
		}
		if v, ok := s["ip_acl_enabled"]; ok {
			body["ip_acl_enabled"] = settingBool(v)
		} else if (hasInline && inlineVal != nil && settingJSONText(inlineVal) != "[]") || (refsText != "" && refsText != "[]") {
			body["ip_acl_enabled"] = true
		}
		if v, ok := s["geoip_mode"]; ok {
			body["geoip_mode"] = settingString(v)
		}
		if v, ok := s["geoip_countries"]; ok {
			body["geoip_countries"] = settingJSONText(v)
		}
		if v, ok := s["geoip_crawler_exempt"]; ok {
			body["geoip_crawler_exempt"] = settingBool(v)
		}
		copyIntSetting(s, body, "block_page_id")
		copyIntSetting(s, body, "block_status_code")
	case "stage2":
		if v, ok := s["human_verify_mode"]; ok {
			body["human_verify_mode"] = settingString(v)
		} else if settingBool(s["cc_detect_enabled"]) {
			// 本地写侧会把 human_verify_mode=off 的 cc_detect_enabled 归零：未指定时补 auto 保持语义。
			body["human_verify_mode"] = "auto"
		}
		copyStrSetting(s, body, "human_verify_type", "human_verify_type")
		copyIntSetting(s, body, "human_verify_ttl")
		copyBoolSetting(s, body, "cc_detect_enabled")
		if v, ok := firstNonNilKey(s, "cc_rps_limit", "cc_rps_threshold"); ok {
			body["cc_rps_limit"] = settingInt(v)
		}
		copyIntSetting(s, body, "cc_rps_window")
		copyIntSetting(s, body, "cc_min_requests")
		copyIntSetting(s, body, "cc_4xx_ratio")
		copyIntSetting(s, body, "cc_4xx_count")
		copyIntSetting(s, body, "cc_session_ua_threshold")
		copyBoolSetting(s, body, "cc_session_anomaly")
		copyStrSetting(s, body, "cc_trigger_action", "cc_trigger_action")
		copyIntSetting(s, body, "cc_queue_wait_sec")
		copyIntSetting(s, body, "block_page_id")
		copyIntSetting(s, body, "block_status_code")
	case "stage3":
		if v, ok := s["crs_rule_groups"]; ok {
			body["crs_rule_groups"] = settingJSONText(v)
		}
		if v, ok := s["crs_excluded_rules"]; ok {
			body["crs_excluded_rules"] = settingJSONText(v)
		}
		if v, ok := s["custom_rules"]; ok {
			body["custom_rules"] = settingJSONText(v)
		}
		copyStrSetting(s, body, "crs_direction", "crs_direction")
		copyStrSetting(s, body, "block_response_mode", "block_response_mode")
		copyIntSetting(s, body, "anomaly_threshold")
		copyIntSetting(s, body, "block_page_id")
		copyIntSetting(s, body, "block_status_code")
		copyBoolSetting(s, body, "waf_check_response")
		copyBoolSetting(s, body, "log_request_body")
	case "response_headers":
		hmap := map[string]any{}
		for k, v := range s {
			hmap[k] = v
		}
		if sub, ok := s["headers"].(map[string]any); ok {
			for k, v := range sub {
				hmap[k] = v
			}
		}
		if v, ok := headerEnumValue(hmap, "nosniff", "response_headers_x_content_type_options", "x_content_type_options"); ok {
			body["response_headers_x_content_type_options"] = v
		}
		if v, ok := headerEnumValue(hmap, "SAMEORIGIN", "response_headers_x_frame_options", "x_frame_options", "frame_options"); ok {
			body["response_headers_x_frame_options"] = strings.ToUpper(v)
		}
		if v, ok := headerEnumValue(hmap, "strict-origin-when-cross-origin", "response_headers_referrer_policy", "referrer_policy"); ok {
			body["response_headers_referrer_policy"] = v
		}
		if v, ok := firstNonNilKey(hmap, "response_headers_hsts_enabled", "hsts_enabled", "hsts"); ok {
			body["response_headers_hsts_enabled"] = settingBool(v)
		}
		copyIntSetting(hmap, body, "response_headers_hsts_max_age")
		if hmap["response_headers_hsts_max_age"] == nil {
			copyIntSettingAs(hmap, body, "hsts_max_age", "response_headers_hsts_max_age")
		}
		if v, ok := firstNonNilKey(hmap, "response_headers_hsts_include_subdomains", "hsts_include_subdomains"); ok {
			body["response_headers_hsts_include_subdomains"] = settingBool(v)
		}
		for _, pair := range [][2]string{
			{"response_headers_csp_mode", "csp_mode"},
			{"response_headers_csp_value", "csp_value"},
			{"response_headers_csp_template", "csp_template"},
		} {
			if v, ok := firstNonNilKey(hmap, pair[0], pair[1]); ok {
				body[pair[0]] = settingString(v)
			}
		}
		if v, ok := firstNonNilKey(hmap, "response_headers_csp_config", "csp_config"); ok {
			body["response_headers_csp_config"] = settingJSONText(v)
		}
	}
	return body, nil
}

func headerEnumValue(m map[string]any, boolTrue string, keys ...string) (string, bool) {
	v, ok := firstNonNilKey(m, keys...)
	if !ok || v == nil {
		return "", false
	}
	switch val := v.(type) {
	case bool:
		if val {
			return boolTrue, true
		}
		return "off", true
	case string:
		switch strings.ToLower(strings.TrimSpace(val)) {
		case "true":
			return boolTrue, true
		case "false", "", "off":
			return "off", true
		default:
			return strings.TrimSpace(val), true
		}
	default:
		if settingBool(v) {
			return boolTrue, true
		}
		return "off", true
	}
}

func extractRulePackSelections(s map[string]any) []any {
	raw, ok := firstNonNilKey(s, "rule_packs", "rule_pack_refs")
	if !ok || raw == nil {
		return []any{}
	}
	var list []any
	switch v := raw.(type) {
	case []any:
		list = v
	case []string:
		for _, item := range v {
			list = append(list, item)
		}
	case string:
		if json.Unmarshal([]byte(v), &list) != nil {
			return []any{}
		}
	}
	out := make([]any, 0, len(list))
	for _, item := range list {
		switch val := item.(type) {
		case string:
			id := strings.TrimSpace(val)
			if id != "" {
				out = append(out, map[string]any{"pack_id": id})
			}
		case map[string]any:
			out = append(out, val)
		}
	}
	return out
}

func firstNonNil(vals ...any) (any, bool) {
	for _, v := range vals {
		if v != nil {
			return v, true
		}
	}
	return nil, false
}

func firstNonNilKey(m map[string]any, keys ...string) (any, bool) {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v, true
		}
	}
	return nil, false
}

func settingString(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	if v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func settingBool(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case float64:
		return b != 0
	case int:
		return b != 0
	case string:
		s := strings.TrimSpace(strings.ToLower(b))
		return s == "true" || s == "1" || s == "on"
	}
	return false
}

func settingInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(n))
		return i
	}
	return 0
}

func settingJSONText(v any) string {
	switch val := v.(type) {
	case nil:
		return "[]"
	case string:
		t := strings.TrimSpace(val)
		if t == "" {
			return "[]"
		}
		return t
	default:
		b, err := json.Marshal(val)
		if err != nil {
			return "[]"
		}
		return string(b)
	}
}

func settingIntRefsText(v any) string {
	if s, ok := v.(string); ok {
		var arr []int64
		if json.Unmarshal([]byte(s), &arr) == nil {
			b, _ := json.Marshal(nonNilInt64s(arr))
			return string(b)
		}
		return "[]"
	}
	if arr, ok := v.([]any); ok {
		ids := make([]int64, 0, len(arr))
		for _, item := range arr {
			id := int64(settingInt(item))
			if id > 0 {
				ids = append(ids, id)
			}
		}
		b, _ := json.Marshal(ids)
		return string(b)
	}
	if arr, ok := v.([]int64); ok {
		b, _ := json.Marshal(nonNilInt64s(arr))
		return string(b)
	}
	return "[]"
}

func nonNilInt64s(in []int64) []int64 {
	out := make([]int64, 0, len(in))
	for _, id := range in {
		if id > 0 {
			out = append(out, id)
		}
	}
	return out
}

func copyStrSetting(src, dst map[string]any, srcKey, dstKey string) {
	if v, ok := src[srcKey]; ok {
		dst[dstKey] = settingString(v)
	}
}

func copyIntSetting(src, dst map[string]any, key string) {
	copyIntSettingAs(src, dst, key, key)
}

func copyIntSettingAs(src, dst map[string]any, srcKey, dstKey string) {
	if v, ok := src[srcKey]; ok {
		dst[dstKey] = settingInt(v)
	}
}

func copyBoolSetting(src, dst map[string]any, key string) {
	if v, ok := src[key]; ok {
		dst[key] = settingBool(v)
	}
}
