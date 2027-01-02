package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/services"
)

// 云端集中纳管下发物的落地面。黑白名单与策略模板都走面板同一个 handler：构造一个面板
// 内部请求上下文直接调用，校验、事务、配置下发、通知与审计因此与面板操作完全一致，审计
// 里的操作人是云端。不另写一条落库路径——两条路径必然分叉。

// cloudOperatorName 云端下发在审计与通知里的操作人。
const cloudOperatorName = "LazySoft Cloud"

// cloudListCategory 云端下发名单在面板里的分类（描述取 services 的库存母本）。
const cloudListCategory = "云端下发"

// capturedResponse 面板 handler 的应答落点：状态码 + 正文。
type capturedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newCapturedResponse() *capturedResponse            { return &capturedResponse{header: http.Header{}} }
func (r *capturedResponse) Header() http.Header         { return r.header }
func (r *capturedResponse) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *capturedResponse) WriteHeader(code int)        { r.status = code }

// cloudEnvelope 面板统一应答形态里同步用得到的字段。
type cloudEnvelope struct {
	Code       int             `json:"code"`
	Message    string          `json:"message"`
	MessageKey string          `json:"message_key"`
	Data       json.RawMessage `json:"data"`
}

// cloudCall 以面板内部身份调用一个 handler，返回状态码与应答。请求体为 nil 表示没有
// 请求体。
func (h *Handlers) cloudCall(ctx context.Context, method, path string, params gin.Params, body any, handler gin.HandlerFunc) (int, cloudEnvelope) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return http.StatusInternalServerError, cloudEnvelope{Code: 500, Message: err.Error()}
		}
		reader = bytes.NewReader(raw)
	}
	request := &http.Request{
		Method: method,
		URL:    &url.URL{Path: path},
		Header: http.Header{"Content-Type": []string{"application/json"}},
		Body:   io.NopCloser(reader),
	}
	request = request.WithContext(ctx)
	response := newCapturedResponse()
	c, _ := gin.CreateTestContext(response)
	c.Request = request
	c.Params = params
	c.Set("username", cloudOperatorName)
	c.Set("role", "admin")
	handler(c)
	var envelope cloudEnvelope
	_ = json.Unmarshal(response.body.Bytes(), &envelope)
	if response.status == 0 {
		response.status = http.StatusOK
	}
	return response.status, envelope
}

// cloudWriteAllowed 名单与策略只在主节点写入（从节点经集群同步获得）。面板上这道门在
// HTTP 中间件的只读守卫里，内部重入不经过中间件，所以在落地面显式再查一次。
func cloudWriteAllowed() error {
	if db.DB == nil {
		return errors.New("数据库未初始化")
	}
	isMaster, err := services.RoleOf(context.Background(), db.DB)
	if err != nil {
		return fmt.Errorf("读取节点角色: %w", err)
	}
	if !isMaster {
		return errors.New("本节点不是主节点：名单与策略由主节点写入后经集群同步下发")
	}
	return nil
}

// cloudFailure 把一次被面板拒绝的调用转成带回执的错误：原因优先用面板给的原话，
// 面板没给时用调用点自带的错误。
func cloudFailure(envelope cloudEnvelope, fallback error) error {
	if message := strings.TrimSpace(envelope.Message); message != "" {
		return errors.New(message)
	}
	return fallback
}

// ensureCloudManagedList 确保一行云端下发的内置名单存在（system=1），返回其 ID。首次
// 同步时才创建：社区版构建里不会出现空的云端名单。
func ensureCloudManagedList(name string) (int64, error) {
	if db.DB == nil {
		return 0, errors.New("数据库未初始化")
	}
	if _, err := db.EnsureSystemIPList(db.DB, name, services.CloudManagedListDescription(name), cloudListCategory); err != nil {
		return 0, err
	}
	var id int64
	if err := db.DB.QueryRow(`SELECT id FROM security_ip_lists WHERE name=? AND system=1`, name).Scan(&id); err != nil {
		return 0, fmt.Errorf("读取云端下发名单 %s: %w", name, err)
	}
	return id, nil
}

// cloudIPListSync sync_ip_lists 的载荷：blacklist / whitelist 各是一个 CIDR 数组。
// 省略的名单保持不变；空数组清空。
type cloudIPListSync struct {
	Blacklist *[]string `json:"blacklist"`
	Whitelist *[]string `json:"whitelist"`
}

// SyncIPLists 把云端下发的黑白名单落到本节点的内置名单：两份名单先全部校验，任何一份
// 不合法都整体拒绝；随后经面板的名单写入口落库（主节点限定、配置下发、审计都在其中）。
func (host cloudCommandHost) SyncIPLists(payload json.RawMessage) (any, error) {
	var req cloudIPListSync
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return nil, fmt.Errorf("名单载荷不是合法的 JSON 对象: %w", err)
	}
	if err := cloudWriteAllowed(); err != nil {
		return nil, err
	}
	if req.Blacklist == nil && req.Whitelist == nil {
		return nil, errors.New("名单载荷必须包含 blacklist 或 whitelist")
	}
	type pending struct {
		key, name   string
		entriesJSON string
		count       int
	}
	var work []pending
	for _, list := range []struct {
		key, name string
		cidrs     *[]string
	}{{"blacklist", services.CloudBlacklistListName, req.Blacklist}, {"whitelist", services.CloudWhitelistListName, req.Whitelist}} {
		if list.cidrs == nil {
			continue
		}
		entries := make([]models.IPListEntry, 0, len(*list.cidrs))
		for _, cidr := range *list.cidrs {
			entries = append(entries, models.IPListEntry{Value: strings.TrimSpace(cidr)})
		}
		raw, err := json.Marshal(entries)
		if err != nil {
			return nil, err
		}
		if _, _, err := validateIPListShape(list.name, services.CloudManagedListDescription(list.name), cloudListCategory, string(raw)); err != nil {
			return nil, fmt.Errorf("%s: %w", list.name, err)
		}
		work = append(work, pending{key: list.key, name: list.name, entriesJSON: string(raw), count: len(entries)})
	}

	// 两份名单在同一个 SQL 事务内更新并全程持 caddyOpMu（与面板名单写互斥）：
	// 先确保系统名单行存在（BEGIN 前用 db.DB 写，避免与外层未提交事务抢锁），
	// 再在单事务内复用面板的校验与 allow 清空守卫，最后统一渲染下发一次并提交。
	// 任意一份名单被拒（含白名单 409 守卫）都回滚整笔事务，黑名单不会半提交，Caddy 零下发。
	host.h.caddyOpMu.Lock()
	defer host.h.caddyOpMu.Unlock()
	ids := make([]int64, len(work))
	for i, item := range work {
		id, err := ensureCloudManagedList(item.name)
		if err != nil {
			return nil, err
		}
		ids[i] = id
	}

	ctx := context.Background()
	c, resp := newCloudBatchGinContext(ctx, nil)
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	result := map[string]any{}
	for i, item := range work {
		id := ids[i]
		entriesJSON := item.entriesJSON
		_, ok := updateIPListTx(c, tx, id, strconv.FormatInt(id, 10), models.UpdateIPListRequest{Entries: &entriesJSON})
		if !ok {
			return nil, fmt.Errorf("%s: %w", item.name, cloudStepError(resp))
		}
		result[item.key+"_id"] = id
		result[item.key+"_count"] = item.count
	}

	resp.body.Reset()
	resp.status = 0
	host.h.finishTxApply(c, tx, txApplyFinish{
		Resource:    "IP 地址列表",
		AuditAction: "更新",
		AuditDetail: "云端同步黑白名单",
		SuccessMsg:  apimsg.T("security.ipListUpdated"),
		MessageKey:  "security.ipListUpdated",
	})
	if resp.status >= http.StatusBadRequest {
		var envelope cloudEnvelope
		_ = json.Unmarshal(resp.body.Bytes(), &envelope)
		return nil, cloudFailure(envelope, errors.New("名单写入失败"))
	}
	return result, nil
}

// cloudPolicyTemplate sync_policy 的载荷：一条策略模板，字段按节点的策略阶段划分——
// 阶段 0（信任名单）可引用云端下发白名单；阶段 1（IP 访问控制）可引用云端下发黑名单与
// 地域控制；阶段 3（WAF）有 mode、拦截状态码与商业规则包。按名称新增或更新。
type cloudPolicyTemplate struct {
	Name           string   `json:"name"`
	Description    string   `json:"description"`
	PolicyType     string   `json:"policy_type"`
	Mode           string   `json:"mode"`
	Enabled        *bool    `json:"enabled"`
	TrustDetection *bool    `json:"trust_detection"`
	BlockStatus    *int     `json:"block_status_code"`
	CloudBlacklist *bool    `json:"cloud_blacklist"`
	CloudWhitelist *bool    `json:"cloud_whitelist"`
	GeoIPMode      *string  `json:"geoip_mode"`
	GeoIPCountries []string `json:"geoip_countries"`
	RulePacks      []string `json:"rule_packs"`
	BindAllSites   bool     `json:"bind_all_sites"`
}

var (
	cloudPolicyTypes   = map[string]bool{"stage0": true, "stage1": true, "stage3": true}
	cloudPolicyModes   = map[string]bool{"blocking": true, "detection": true, "off": true}
	cloudPolicyGeoMode = map[string]bool{"off": true, "deny": true, "allow": true}
)

// validate 检查模板的字段是否属于它声明的阶段：不属于该阶段的字段原样拒绝，不静默丢弃。
func (req *cloudPolicyTemplate) validate() error {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		return errors.New("策略模板缺少 name")
	}
	if req.PolicyType == "" {
		req.PolicyType = "stage1"
	}
	if !cloudPolicyTypes[req.PolicyType] {
		return fmt.Errorf("policy_type 只能是 stage0、stage1 或 stage3，实际 %q", req.PolicyType)
	}
	if req.Mode != "" && req.PolicyType != "stage3" {
		return errors.New("mode 只属于阶段 3（WAF）模板：阶段 0/1 的名单命中即生效，没有检测模式")
	}
	if req.PolicyType == "stage3" && req.Mode == "" {
		req.Mode = "blocking"
	}
	// 云控表单监控模式 monitoring 归一为节点标准 detection，与策略写入口同一口径。
	if req.Mode == "monitoring" {
		req.Mode = "detection"
	}
	if req.Mode != "" && !cloudPolicyModes[req.Mode] {
		return fmt.Errorf("mode 只能是 blocking、detection 或 off（兼容 monitoring），实际 %q", req.Mode)
	}
	if req.GeoIPMode != nil && !cloudPolicyGeoMode[*req.GeoIPMode] {
		return fmt.Errorf("geoip_mode 只能是 off、deny 或 allow，实际 %q", *req.GeoIPMode)
	}
	stageOnly := func(field string, present bool) error {
		if present {
			return fmt.Errorf("%s 不属于阶段 %s 模板", field, req.PolicyType)
		}
		return nil
	}
	switch req.PolicyType {
	case "stage0":
		return errors.Join(
			stageOnly("cloud_blacklist", req.CloudBlacklist != nil),
			stageOnly("geoip_mode", req.GeoIPMode != nil),
			stageOnly("block_status_code", req.BlockStatus != nil),
			stageOnly("rule_packs", req.RulePacks != nil),
		)
	case "stage1":
		return errors.Join(
			stageOnly("cloud_whitelist", req.CloudWhitelist != nil),
			stageOnly("trust_detection", req.TrustDetection != nil),
			stageOnly("block_status_code", req.BlockStatus != nil),
			stageOnly("rule_packs", req.RulePacks != nil),
		)
	default:
		return errors.Join(
			stageOnly("cloud_blacklist", req.CloudBlacklist != nil),
			stageOnly("cloud_whitelist", req.CloudWhitelist != nil),
			stageOnly("trust_detection", req.TrustDetection != nil),
			stageOnly("geoip_mode", req.GeoIPMode != nil),
		)
	}
}

// referencedLists 模板引用的云端名单及其在阶段里的开关。
func (req *cloudPolicyTemplate) referencedLists() []struct {
	want *bool
	name string
} {
	switch req.PolicyType {
	case "stage0":
		return []struct {
			want *bool
			name string
		}{{req.CloudWhitelist, services.CloudWhitelistListName}}
	case "stage1":
		return []struct {
			want *bool
			name string
		}{{req.CloudBlacklist, services.CloudBlacklistListName}}
	}
	return nil
}

// SyncPolicy 按名称新增或更新一条策略模板，经面板的策略写入口落库（与面板同一套校验：
// 面板拒绝的值原样带回执）。bind_all_sites 把策略绑到全部启用的 HTTP 站点。
func (host cloudCommandHost) SyncPolicy(payload json.RawMessage) (any, error) {
	var req cloudPolicyTemplate
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return nil, fmt.Errorf("策略模板不是合法的 JSON 对象: %w", err)
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	if err := cloudWriteAllowed(); err != nil {
		return nil, err
	}

	// 先把引用的云端名单解析成本地 ID：名单不存在就先建出来，模板才引用得上。
	refs := map[string]int64{}
	for _, ref := range req.referencedLists() {
		if ref.want == nil || !*ref.want {
			continue
		}
		id, err := ensureCloudManagedList(ref.name)
		if err != nil {
			return nil, err
		}
		refs[ref.name] = id
	}

	body := map[string]any{}
	if req.Enabled != nil {
		body["enabled"] = *req.Enabled
	}
	switch req.PolicyType {
	case "stage0":
		if req.CloudWhitelist != nil {
			body["ip_whitelist_enabled"] = *req.CloudWhitelist
			if *req.CloudWhitelist {
				body["ip_whitelist_refs"] = refsJSON(refs[services.CloudWhitelistListName])
			}
		}
		if req.TrustDetection != nil {
			body["trust_detection"] = *req.TrustDetection
		}
	case "stage1":
		if req.CloudBlacklist != nil {
			body["ip_acl_enabled"] = *req.CloudBlacklist
			if *req.CloudBlacklist {
				body["ip_acl_mode"] = "deny"
				body["ip_acl_list_refs"] = refsJSON(refs[services.CloudBlacklistListName])
			}
		}
		if req.GeoIPMode != nil {
			body["geoip_mode"] = *req.GeoIPMode
			if len(req.GeoIPCountries) > 0 {
				body["geoip_countries"] = stringsJSON(req.GeoIPCountries)
			}
		}
	case "stage3":
		body["mode"] = req.Mode
		if req.BlockStatus != nil {
			body["block_status_code"] = *req.BlockStatus
		}
	}
	if req.Description != "" {
		body["description"] = req.Description
	}

	var policyID int64
	created := false
	if err := db.DB.QueryRow(`SELECT id FROM security_policies WHERE name=? ORDER BY id LIMIT 1`, req.Name).Scan(&policyID); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("查找策略 %s: %w", req.Name, err)
		}
		create := map[string]any{"name": req.Name, "policy_type": req.PolicyType}
		for key, value := range body {
			create[key] = value
		}
		status, envelope := host.h.cloudCall(context.Background(), http.MethodPost, "/api/v1/security/policies", nil, create, host.h.CreateSecurityPolicy)
		if status >= http.StatusBadRequest {
			return nil, cloudFailure(envelope, errors.New("策略创建失败"))
		}
		policyID = envelopeID(envelope.Data)
		if policyID == 0 {
			return nil, errors.New("策略已创建但未返回 ID")
		}
		created = true
	} else {
		status, envelope := host.h.cloudCall(context.Background(), http.MethodPut, "/api/v1/security/policies/"+strconv.FormatInt(policyID, 10),
			gin.Params{{Key: "id", Value: strconv.FormatInt(policyID, 10)}}, body, host.h.UpdateSecurityPolicy)
		if status >= http.StatusBadRequest {
			return nil, cloudFailure(envelope, errors.New("策略更新失败"))
		}
	}
	result := map[string]any{"policy_id": policyID, "created": created}

	// nil（省略或 null）保留原规则包；非 nil 空切片（显式 []）整体清空规则包。
	if req.RulePacks != nil {
		selections := make([]map[string]any, 0, len(req.RulePacks))
		for _, packID := range req.RulePacks {
			selections = append(selections, map[string]any{"pack_id": strings.TrimSpace(packID)})
		}
		idValue := strconv.FormatInt(policyID, 10)
		status, envelope := host.h.cloudCall(context.Background(), http.MethodPut, "/api/v1/security/policies/"+idValue+"/rule-packs",
			gin.Params{{Key: "id", Value: idValue}}, map[string]any{"rule_pack_refs": selections}, host.h.UpdateSecurityPolicyRulePacks)
		if status >= http.StatusBadRequest {
			return nil, cloudFailure(envelope, errors.New("策略的规则包选择失败"))
		}
		result["rule_packs"] = len(selections)
	}

	if req.BindAllSites {
		var ruleIDs []string
		rows, err := db.DB.Query(`SELECT caddy_id FROM lb_rules WHERE enabled=1 AND protocol='http' ORDER BY caddy_id`)
		if err != nil {
			return nil, fmt.Errorf("读取启用的站点: %w", err)
		}
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil {
				ruleIDs = append(ruleIDs, id)
			}
		}
		_ = rows.Close()
		// 面板批量绑定端点单次最多 maxBulkBindings 条；bind 语义是增量绑定，
		// 分批调用即可覆盖全部站点。
		// 不分批会让 bind_all_sites 在超过上限的节点上必败——策略此刻已创建/更新，
		// 云端收到失败回执而本地留下未绑定的部分生效状态。
		if len(ruleIDs) > 0 {
			idValue := strconv.FormatInt(policyID, 10)
			for start := 0; start < len(ruleIDs); start += maxBulkBindings {
				end := min(start+maxBulkBindings, len(ruleIDs))
				status, envelope := host.h.cloudCall(context.Background(), http.MethodPost, "/api/v1/security/policies/"+idValue+"/bindings/bulk",
					gin.Params{{Key: "id", Value: idValue}}, map[string]any{"bind": ruleIDs[start:end]}, host.h.BulkUpdatePolicyBindings)
				if status >= http.StatusBadRequest {
					return nil, cloudFailure(envelope, errors.New("绑定站点失败"))
				}
			}
		}
		result["bound_rules"] = len(ruleIDs)
	}
	return result, nil
}

// refsJSON 把名单 ID 列表编码成策略列要求的 JSON 文本。
func refsJSON(ids ...int64) string {
	raw, _ := json.Marshal(ids)
	return string(raw)
}

func stringsJSON(values []string) string {
	raw, _ := json.Marshal(values)
	return string(raw)
}

func envelopeID(data json.RawMessage) int64 {
	var payload struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(data, &payload)
	return payload.ID
}
