package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// cloudOpsWriteAllowed 配置写指令只允许主节点执行；错误以稳定 key 返回供云控回执识别。
func cloudOpsWriteAllowed() error {
	if err := cloudWriteAllowed(); err != nil {
		return errors.New("config_write_master_only")
	}
	return nil
}

type cloudPolicyListFlags struct {
	whitelistEnabled bool
	aclEnabled       bool
	aclMode          string
}

type cloudIPListRefContext struct {
	policies       map[int64][]ipListRefPolicy
	ruleRefs       map[int64][]ipListRefCustomRule
	trustedProxies map[int64]bool
	flags          map[int]cloudPolicyListFlags
	crawlers       map[string]bool
}

func loadCloudIPListRefContext() (*cloudIPListRefContext, error) {
	refs, err := loadIPListRefPolicies()
	if err != nil {
		return nil, err
	}
	ruleRefs, err := loadIPListRefCustomRules()
	if err != nil {
		return nil, err
	}
	tpRefs, err := loadTrustedProxyRefIDs()
	if err != nil {
		return nil, err
	}
	flags := map[int]cloudPolicyListFlags{}
	rows, err := db.DB.Query(`SELECT id, COALESCE(ip_whitelist_enabled,0), COALESCE(ip_acl_enabled,0), COALESCE(ip_acl_mode,'') FROM security_policies`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, wl, acl int
		var mode string
		if err := rows.Scan(&id, &wl, &acl, &mode); err != nil {
			return nil, err
		}
		flags[id] = cloudPolicyListFlags{whitelistEnabled: wl != 0, aclEnabled: acl != 0, aclMode: mode}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	crawlers := map[string]bool{}
	for _, name := range services.CrawlerSystemListNames() {
		crawlers[name] = true
	}
	return &cloudIPListRefContext{policies: refs, ruleRefs: ruleRefs, trustedProxies: tpRefs, flags: flags, crawlers: crawlers}, nil
}

type cloudIPListRowLite struct {
	ID          int64
	Name        string
	Description string
	Category    string
	Entries     string
	System      bool
	ScenarioKey string
}

func (rc *cloudIPListRefContext) summaryOf(row cloudIPListRowLite) (services.CloudIPListSummary, []models.IPListEntry) {
	var rawEntries []models.IPListEntry
	_ = json.Unmarshal([]byte(normalizeIPListEntriesJSON(row.Entries)), &rawEntries)
	active := services.AutobanActiveEntries(rawEntries)
	s := services.CloudIPListSummary{
		ID:                 row.ID,
		Name:               row.Name,
		Category:           row.Category,
		ScenarioKey:        row.ScenarioKey,
		System:             row.System,
		EntryCount:         len(active),
		AutobanPreset:      row.System && row.Name == services.AutobanPresetListName,
		CloudManaged:       row.System && services.IsCloudManagedListName(row.Name),
		Crawler:            rc.crawlers[row.Name],
		IsTrustedProxyName: row.Name == db.DefaultTrustedProxyListSeedName,
		TrustedProxyRef:    rc.trustedProxies[row.ID],
		CustomRuleRefCount: len(rc.ruleRefs[row.ID]),
	}
	for _, ref := range rc.policies[row.ID] {
		s.RefPolicyCount++
		if ref.Enabled {
			s.RefEnabledPolicyCount++
		}
		f, ok := rc.flags[ref.ID]
		if !ok {
			continue
		}
		if f.whitelistEnabled || f.aclMode == "allow" {
			s.HasWhitelistRef = true
		}
		if f.aclEnabled && f.aclMode == "deny" {
			s.HasDenyPolicyRef = true
		}
	}
	s.TargetClass, s.RiskKind, s.ReasonKey = services.ClassifyCloudIPListTarget(s)
	return s, active
}

// collectCloudIPListSummaries 汇总本机地址列表摘要（system=0 优先，最多 100 条）。
func collectCloudIPListSummaries() []services.CloudIPListSummary {
	out := []services.CloudIPListSummary{}
	if db.DB == nil {
		return out
	}
	rc, err := loadCloudIPListRefContext()
	if err != nil {
		services.Logf("warn", "云控地址列表引用面读取失败: %v", err)
		return out
	}
	rows, err := db.DB.Query(`SELECT id, name, COALESCE(description,''), COALESCE(category,''), COALESCE(entries,''), COALESCE(system,0), COALESCE(scenario_key,'') FROM security_ip_lists ORDER BY COALESCE(system,0) ASC, updated_at DESC, id ASC`)
	if err != nil {
		return out
	}
	defer rows.Close()
	var all []services.CloudIPListSummary
	for rows.Next() {
		var r cloudIPListRowLite
		var sys int
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.Category, &r.Entries, &sys, &r.ScenarioKey); err != nil {
			return out
		}
		r.System = sys != 0
		s, _ := rc.summaryOf(r)
		all = append(all, s)
	}
	// system=0 优先截断到 100 条（SQL 已按 system ASC, updated_at DESC 排好，保留前 100）。
	if len(all) > 100 {
		all = all[:100]
	}
	for i := range all {
		all[i].ListKind = services.ResolveIPListKind(all[i])
	}
	return append(out, all...)
}

// loadCloudIPListRowByID / ByName 定位目标地址列表行。
func loadCloudIPListRow(where string, arg any) (cloudIPListRowLite, bool, error) {
	var r cloudIPListRowLite
	var sys int
	err := db.DB.QueryRow(`SELECT id, name, COALESCE(description,''), COALESCE(category,''), COALESCE(entries,''), COALESCE(system,0), COALESCE(scenario_key,'') FROM security_ip_lists WHERE `+where+` ORDER BY id ASC LIMIT 1`, arg).
		Scan(&r.ID, &r.Name, &r.Description, &r.Category, &r.Entries, &sys, &r.ScenarioKey)
	if errors.Is(err, sql.ErrNoRows) {
		return cloudIPListRowLite{}, false, nil
	}
	if err != nil {
		return cloudIPListRowLite{}, false, err
	}
	r.System = sys != 0
	return r, true, nil
}

const (
	cloudCreatedListDescription = "云端下发的地址列表"
	cloudCreatedListCategory    = "自定义"
)

type syncIPListTargetRequest struct {
	Entries                []string `json:"entries"`
	TargetListID           int64    `json:"target_list_id"`
	TargetListName         string   `json:"target_list_name"`
	WriteMode              string   `json:"write_mode"`
	ConfirmScenarioReplace bool     `json:"confirm_scenario_replace"`
}

// SyncIPListTarget 执行 sync_ip_list 指令：把地址列表下发到指定列表（append/replace）。
func (host cloudCommandHost) SyncIPListTarget(payload json.RawMessage) (any, error) {
	if err := cloudOpsWriteAllowed(); err != nil {
		return nil, err
	}
	var req syncIPListTargetRequest
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return nil, fmt.Errorf("invalid_ip_list_payload: %w", err)
	}
	if req.WriteMode != "append" && req.WriteMode != "replace" {
		return nil, errors.New("invalid_ip_list_write_mode")
	}
	req.TargetListName = strings.TrimSpace(req.TargetListName)
	if req.TargetListID <= 0 && req.TargetListName == "" {
		return nil, errors.New("invalid_ip_list_target")
	}
	if req.Entries == nil {
		return nil, errors.New("ip_list_entries_invalid")
	}
	// 条目规范化：trim、去空、合法性校验、按值去重保序。
	cleaned := make([]string, 0, len(req.Entries))
	seenNew := make(map[string]bool, len(req.Entries))
	for _, raw := range req.Entries {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if !validIPOrCIDR(v) {
			return nil, errors.New("ip_list_entries_invalid")
		}
		if !seenNew[v] {
			seenNew[v] = true
			cleaned = append(cleaned, v)
		}
	}

	row, found, err := loadCloudIPListRow("id=?", req.TargetListID)
	if err != nil {
		return nil, err
	}
	// 显式给出正数 target_list_id 时只按 ID 定位，禁止回退按名称覆盖另一同名列表。
	if !found && req.TargetListID <= 0 && req.TargetListName != "" {
		row, found, err = loadCloudIPListRow("name=?", req.TargetListName)
		if err != nil {
			return nil, err
		}
	}
	if !found && req.TargetListID > 0 {
		// 兼容契约 target_list_not_found 与任务 ip_list_target_not_found 两种识别。
		return nil, errors.New("target_list_not_found: ip_list_target_not_found")
	}

	var previousValues []string
	var previousEntries []models.IPListEntry
	if found {
		rc, rcErr := loadCloudIPListRefContext()
		if rcErr != nil {
			return nil, rcErr
		}
		summary, active := rc.summaryOf(row)
		for _, e := range active {
			if e.Value != "" {
				previousValues = append(previousValues, e.Value)
				previousEntries = append(previousEntries, e)
			}
		}
		switch {
		case summary.TargetClass == services.IPListTargetForbidden:
			return nil, errors.New("ip_list_target_forbidden")
		case summary.TargetClass == services.IPListTargetAppendOnly && req.WriteMode == "replace":
			return nil, errors.New("ip_list_rule_ref_replace_forbidden")
		case summary.TargetClass == services.IPListTargetScenarioWarn && req.WriteMode == "replace" && !req.ConfirmScenarioReplace:
			return nil, errors.New("ip_list_scenario_replace_unconfirmed")
		}
	}

	// append 保留旧条目完整结构体（Remark / CreatedAt / ExpiresAt 原样不动），
	// 只有本次新增的地址构造新 IPListEntry；计数口径与原先一致。
	entryObjs := make([]models.IPListEntry, 0, len(previousEntries)+len(cleaned))
	seenMerged := make(map[string]bool, len(previousEntries)+len(cleaned))
	if req.WriteMode == "append" {
		for _, e := range previousEntries {
			if !seenMerged[e.Value] {
				seenMerged[e.Value] = true
				entryObjs = append(entryObjs, e)
			}
		}
	}
	for _, v := range cleaned {
		if !seenMerged[v] {
			seenMerged[v] = true
			entryObjs = append(entryObjs, models.IPListEntry{Value: v})
		}
	}
	if len(entryObjs) > ipListMaxEntries {
		return nil, errors.New("ip_list_entries_too_many")
	}
	previousSet := make(map[string]bool, len(previousValues))
	for _, v := range previousValues {
		previousSet[v] = true
	}
	added := 0
	for _, e := range entryObjs {
		if !previousSet[e.Value] {
			added++
		}
	}
	entriesJSON, err := json.Marshal(entryObjs)
	if err != nil {
		return nil, err
	}
	entriesStr := string(entriesJSON)
	ctx := context.Background()
	targetClass := services.IPListTargetNormal
	scenarioKey := ""

	if found {
		idValue := strconv.FormatInt(row.ID, 10)
		// 只提交 entries，绝不携带 name/category/description，避免触发锁定名单的元数据锁。
		status, envelope := host.h.cloudCall(ctx, http.MethodPut, "/api/v1/security/ip-lists/"+idValue,
			gin.Params{{Key: "id", Value: idValue}}, map[string]any{"entries": entriesStr}, host.h.UpdateIPList)
		if status >= http.StatusBadRequest {
			return nil, cloudIPListWriteError(envelope)
		}
		rc, rcErr := loadCloudIPListRefContext()
		if rcErr == nil {
			if fresh, okFresh, errFresh := loadCloudIPListRow("id=?", row.ID); errFresh == nil && okFresh {
				s, _ := rc.summaryOf(fresh)
				if s.TargetClass != "" {
					targetClass = s.TargetClass
				}
			}
		}
		scenarioKey = row.ScenarioKey
	} else {
		status, envelope := host.h.cloudCall(ctx, http.MethodPost, "/api/v1/security/ip-lists", nil,
			map[string]any{
				"name":        req.TargetListName,
				"description": cloudCreatedListDescription,
				"category":    cloudCreatedListCategory,
				"entries":     entriesStr,
			}, host.h.CreateIPList)
		if status >= http.StatusBadRequest {
			return nil, cloudIPListWriteError(envelope)
		}
		row.ID = envelopeID(envelope.Data)
		if row.ID == 0 {
			return nil, errors.New("ip_list_create_failed")
		}
		row.Name = req.TargetListName
	}

	return map[string]any{
		"list_id":        row.ID,
		"list_name":      row.Name,
		"write_mode":     req.WriteMode,
		"previous_count": len(previousValues),
		"current_count":  len(entryObjs),
		"added":          added,
		"updated":        true,
		"target_class":   targetClass,
		"scenario_key":   scenarioKey,
	}, nil
}

func cloudIPListWriteError(envelope cloudEnvelope) error {
	if envelope.MessageKey == "security.ipListClearWouldEmptyWhitelist" {
		return errors.New("ip_list_allow_empty_blocked: security.ipListClearWouldEmptyWhitelist")
	}
	if envelope.MessageKey != "" {
		return errors.New(envelope.MessageKey)
	}
	if strings.Contains(envelope.Message, "ipListClearWouldEmptyWhitelist") {
		return errors.New("ip_list_allow_empty_blocked: security.ipListClearWouldEmptyWhitelist")
	}
	return cloudFailure(envelope, errors.New("ip_list_update_failed"))
}
