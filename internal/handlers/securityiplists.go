package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"lazy-balancer-v2/internal/services"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"

	"github.com/gin-gonic/gin"
)

const (
	ipListMaxNameLength        = 50
	ipListMaxDescriptionLength = 200
	ipListMaxCategoryLength    = 32
	ipListMaxRemarkLength      = 100
	ipListMaxEntries           = 2000
	ipListMaxGlobalCount       = 200
)

// loadSystemListIDs 一次读取全部 system=1 内置名单的 name→id 映射（威胁库与
// 爬虫库列表共用）。缺行不制造默认值：调用方取 map 未命中得到 0（DTO 保留
// list_id=0）；查询/扫描/迭代故障显式返回 error，由端点 500（残缺列表不得
// 以 200 返回）。
func loadSystemListIDs() (map[string]int, error) {
	rows, err := db.DB.Query(`SELECT name, id FROM security_ip_lists WHERE system=1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := map[string]int{}
	for rows.Next() {
		var name string
		var id int
		if err := rows.Scan(&name, &id); err != nil {
			return nil, err
		}
		ids[name] = id
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return ids, nil
}

// findDuplicateIPListName 在写事务内按 Unicode simple case folding 查重。
// SQLite LOWER 只折叠 ASCII，应用层 EqualFold 才能兑现名称忽略大小写唯一的契约。
func findDuplicateIPListName(ctx context.Context, tx *sql.Tx, candidate string, excludeID int64) (name string, system, found bool, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT name, COALESCE(system,0) FROM security_ip_lists WHERE id<>?`, excludeID)
	if err != nil {
		return "", false, false, err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(&name, &system); err != nil {
			return "", false, false, err
		}
		if strings.EqualFold(name, candidate) {
			return name, system, true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", false, false, err
	}
	return "", false, false, nil
}

// parseIPListRefsIDs 宽松解析 refs JSON 为 id 列表：畸形/空 → nil（重启用悬空
// 引用门读取存量值用；存量列恒为写入侧校验过的合法形态，畸形仅见于带外改库）。
// 与 services.parseIPListRefs 为镜像实现（去重语义有意分叉，见 services 侧
// 投影路径）：本侧保原始序列，services 侧去重保序，勿单方面合并。
func parseIPListRefsIDs(raw string) []int64 {
	var ids []int64
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil
	}
	return ids
}

// ipListQueryer 是 allow 生效集合校验的查询面（*sql.DB 与 *sql.Tx 共用）。
type ipListQueryer interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// loadIPListEntriesForAllow 读取引用名单的实际条目（allow 生效集合判定单源）。
func loadIPListEntriesForAllow(q ipListQueryer, ids []int64) (map[int64][]string, error) {
	out := make(map[int64][]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	// 去重（同一名单重复引用不放大绑定变量）+ 分块，避免超过 SQLite 变量上限。
	unique := make([]int64, 0, len(ids))
	seen := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	for _, ch := range chunkIDs(unique, 500) {
		rows, err := q.Query("SELECT id, COALESCE(entries,'[]') FROM security_ip_lists WHERE id IN ("+ch.placeholders+")", ch.args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id int64
			var raw string
			if err := rows.Scan(&id, &raw); err != nil {
				rows.Close()
				return nil, err
			}
			raw = normalizeIPListEntriesJSON(raw)
			var entries []models.IPListEntry
			if err := json.Unmarshal([]byte(raw), &entries); err != nil {
				rows.Close()
				return nil, fmt.Errorf("IP 列表 #%d 条目损坏: %w", id, err)
			}
			// 与渲染投影层共用同一条目到期判据：仅已到期条目的名单不得被当非空。
			entries = services.AutobanActiveEntries(entries)
			values := make([]string, 0, len(entries))
			for _, e := range entries {
				if e.Value != "" {
					values = append(values, e.Value)
				}
			}
			out[id] = values
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

// allowEmptyingBlockedByPolicies 判定「把 listID 清空为 replacement」是否会让
// 任一 allow 策略的生效集合变为空。偏严语义：检查全部 ip_acl 已启用的
// allow 策略（含策略本身被禁用的行——与 Create/Update 对禁用策略同样设门的
// 口径一致）。查询失败返回错误（调用方 500，fail-closed）。
func allowEmptyingBlockedByPolicies(q ipListQueryer, listID int64, replacement []string) (bool, error) {
	rows, err := q.Query(`SELECT COALESCE(ip_acl_list,'[]'), COALESCE(ip_acl_list_refs,'[]') FROM security_policies WHERE COALESCE(ip_acl_enabled,0)=1 AND COALESCE(ip_acl_mode,'')='allow'`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	type policyAllowShape struct {
		inline string
		refs   []int64
	}
	var shapes []policyAllowShape
	needIDs := make(map[int64]bool)
	for rows.Next() {
		var inline, refsRaw string
		if err := rows.Scan(&inline, &refsRaw); err != nil {
			return false, err
		}
		refs := parseIPListRefsIDs(refsRaw)
		references := false
		for _, r := range refs {
			if r == listID {
				references = true
			} else {
				needIDs[r] = true
			}
		}
		if references {
			shapes = append(shapes, policyAllowShape{inline: inline, refs: refs})
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if len(shapes) == 0 {
		return false, nil
	}
	ids := make([]int64, 0, len(needIDs))
	for id := range needIDs {
		ids = append(ids, id)
	}
	entries, err := loadIPListEntriesForAllow(q, ids)
	if err != nil {
		return false, err
	}
	for _, shape := range shapes {
		var inline []string
		if strings.TrimSpace(shape.inline) != "" {
			if err := json.Unmarshal([]byte(shape.inline), &inline); err != nil {
				return false, fmt.Errorf("策略内联 IP 列表解析失败: %w", err)
			}
		}
		nonEmpty := false
		for _, v := range inline {
			if strings.TrimSpace(v) != "" {
				nonEmpty = true
				break
			}
		}
		if nonEmpty {
			continue
		}
		for _, ref := range shape.refs {
			values := replacement
			if ref != listID {
				values = entries[ref]
			}
			if len(values) > 0 {
				nonEmpty = true
				break
			}
		}
		if !nonEmpty {
			return true, nil
		}
	}
	return false, nil
}

// parseIPListRefsPayload 校验并归一 refs 载荷：空白归一为 "[]"；非空必须是
// 整数数组 JSON（字符串/对象条目拒绝），同时把归一结果写回 *val，返回去重 id。
func parseIPListRefsPayload(field string, val *string) ([]int64, error) {
	if val == nil {
		return nil, nil
	}
	if strings.TrimSpace(*val) == "" {
		*val = "[]"
		return nil, nil
	}
	var ids []int64
	if err := json.Unmarshal([]byte(*val), &ids); err != nil {
		return nil, fmt.Errorf("%s 必须是 IP 列表 id 的整数数组 JSON", field)
	}
	seen := make(map[int64]struct{}, len(ids))
	unique := make([]int64, 0, len(ids))
	for _, id := range ids {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	if len(unique) > 64 {
		// refs 无上限会让渲染端逐条展开 ACL 条目,单策略即可
		// 撑爆配置体积——封顶 64(去重后计数)。
		return nil, fmt.Errorf("%s 引用的 IP 列表数量不能超过 64", field)
	}
	normalized, err := json.Marshal(unique)
	if err != nil {
		return nil, fmt.Errorf("%s 归一化失败: %w", field, err)
	}
	*val = string(normalized)
	return unique, nil
}

// validateIPListRefsExistence 批量校验引用的 IP 列表存在性：两组 id 合并去重后
// 一次 IN 查询判定，缺失的 id → 「引用了不存在的 IP 列表 #N」（acl 组优先报告）。
// 查询在调用方提供的事务/连接上执行（与写入同事务，同 validateSecurityPolicyReferences）。
func validateIPListRefsExistence(q policyQueryRower, aclIDs, wlIDs []int64) (string, error) {
	ordered := append(append([]int64{}, aclIDs...), wlIDs...)
	if len(ordered) == 0 {
		return "", nil
	}
	seen := make(map[int64]struct{}, len(ordered))
	unique := make([]int64, 0, len(ordered))
	for _, id := range ordered {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	// 32766 绑定变量上限分块(fail-closed,整体 500)——分片构造走 chunkIDs 单源。
	found := make(map[int64]struct{}, len(unique))
	for _, ch := range chunkIDs(unique, 500) {
		rows, err := q.Query("SELECT id FROM security_ip_lists WHERE id IN ("+ch.placeholders+")", ch.args...)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return "", err
			}
			found[id] = struct{}{}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return "", err
		}
	}
	for _, id := range aclIDs {
		if _, ok := found[id]; !ok {
			return fmt.Sprintf("引用了不存在的 IP 列表 #%d", id), nil
		}
	}
	for _, id := range wlIDs {
		if _, ok := found[id]; !ok {
			return fmt.Sprintf("引用了不存在的 IP 列表 #%d", id), nil
		}
	}
	return "", nil
}

// builtinIPListLabel 内置名单的用户可读类别（按名单名分流——自动封禁预置
// 名单与内置爬虫名单都不是威胁情报名单，提示语不得误称）。爬虫名单名由
// services 爬虫源注册表单源（CrawlerSystemListNames 与播种/导入白名单同源），
// 其余 system=1 名单按威胁情报口径。
func builtinIPListLabel(name string) string {
	if name == services.AutobanPresetListName {
		return "内置自动封禁名单"
	}
	if slices.Contains(services.CrawlerSystemListNames(), name) {
		return "内置爬虫名单"
	}
	return "内置威胁情报名单"
}

func validateBuiltinIPListRefs(builtin map[int64]string, aclIDs, wlIDs, excludedIDs []int64, aclMode string) string {
	if len(builtin) == 0 {
		return ""
	}
	// 云端下发名单不是威胁情报源：它由运营方经云端指令下发，黑/白名单语义由下发的内容
	// 决定，所以不套用威胁名单的「仅限黑名单模式」门禁——它们可以像用户名单一样被引用，
	// 只是在面板里只读。威胁情报、自动封禁、爬虫名单的规则不变。
	filtered := make(map[int64]string, len(builtin))
	cloudManaged := false
	for id, name := range builtin {
		if services.IsCloudManagedListName(name) {
			cloudManaged = true
			continue
		}
		filtered[id] = name
	}
	if cloudManaged {
		if len(filtered) == 0 {
			return ""
		}
		builtin = filtered
	}
	in := func(ids []int64) (int64, bool) {
		for _, id := range ids {
			if _, ok := builtin[id]; ok {
				return id, true
			}
		}
		return 0, false
	}
	if id, hit := in(wlIDs); hit {
		return fmt.Sprintf("“%s”是%s，仅允许用于 IP 访问控制的黑名单模式，不能用于信任名单", builtin[id], builtinIPListLabel(builtin[id]))
	}
	if aclMode != "deny" {
		if id, hit := in(aclIDs); hit {
			return fmt.Sprintf("“%s”是%s，仅允许用于 IP 访问控制的黑名单模式", builtin[id], builtinIPListLabel(builtin[id]))
		}
	}
	if id, hit := in(excludedIDs); hit {
		return fmt.Sprintf("“%s”是%s，仅允许用于 IP 访问控制的黑名单模式，不能用于 CRS 排除", builtin[id], builtinIPListLabel(builtin[id]))
	}
	return ""
}

// validateBuiltinThreatListRefs 内置威胁名单引用门禁（2026-09-24 约定）：
// system=1 名单仅允许 IP ACL 黑名单（deny）引用；信任名单 / ACL 白名单
// （allow、绕过）/ CRS 排除作用域一律拒绝。大 ID 集按 500 分块，避免 SQLite
// 变量上限；判定逻辑与备份导入共用 validateBuiltinIPListRefs。
func validateBuiltinThreatListRefs(q policyQueryRower, aclIDs, wlIDs, excludedIDs []int64, aclMode string) (string, error) {
	all := append(append(append([]int64{}, aclIDs...), wlIDs...), excludedIDs...)
	if len(all) == 0 {
		return "", nil
	}
	seen := make(map[int64]struct{}, len(all))
	unique := make([]int64, 0, len(all))
	for _, id := range all {
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	builtin := make(map[int64]string)
	for _, chunk := range chunkIDs(unique, 500) {
		rows, err := q.Query("SELECT id, name FROM security_ip_lists WHERE system=1 AND id IN ("+chunk.placeholders+")", chunk.args...)
		if err != nil {
			return "", err
		}
		for rows.Next() {
			var id int64
			var name string
			if err := rows.Scan(&id, &name); err != nil {
				rows.Close()
				return "", err
			}
			builtin[id] = name
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return "", err
		}
	}
	return validateBuiltinIPListRefs(builtin, aclIDs, wlIDs, excludedIDs, aclMode), nil
}

func validateIPListMetadataShape(name, description, category string) error {
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("名称不能为空")
	}
	if len([]rune(name)) > ipListMaxNameLength {
		return fmt.Errorf("名称长度不能超过 %d 个字符", ipListMaxNameLength)
	}
	if len([]rune(description)) > ipListMaxDescriptionLength {
		return fmt.Errorf("描述长度不能超过 %d 个字符", ipListMaxDescriptionLength)
	}
	if len([]rune(category)) > ipListMaxCategoryLength {
		return fmt.Errorf("分类长度不能超过 %d 个字符", ipListMaxCategoryLength)
	}
	return nil
}

func normalizeIPListEntriesJSON(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return "[]"
	}
	return raw
}

// ipListEntriesChanged 判定条目是否**实际变化**（渲染生效集同口径）。
// 原始 JSON 字节等值会把前端序列化差异（键序/空白/数组重排）判为变化，
// 触发一次无收益的投影原子重写与审计噪音；解析失败（带外脏行）时退回
// 字节比较——宁可多判一次变化，也不得漏判真实变化。
func ipListEntriesChanged(oldJSON, newJSON string) bool {
	if oldJSON == newJSON {
		return false
	}
	var oldEntries, newEntries []models.IPListEntry
	if err := json.Unmarshal([]byte(oldJSON), &oldEntries); err != nil {
		return true
	}
	if err := json.Unmarshal([]byte(newJSON), &newEntries); err != nil {
		return true
	}
	if len(oldEntries) != len(newEntries) {
		return true
	}
	// 条目顺序不参与渲染（生效集/投影均按集合消费），故按排序后的四元组
	// 逐项比较：value/remark/created_at/expires_at 任一不同即为真实变化。
	key := func(e models.IPListEntry) string {
		return e.Value + "\x00" + e.Remark + "\x00" + e.CreatedAt + "\x00" + e.ExpiresAt
	}
	oldKeys := make([]string, len(oldEntries))
	for i, entry := range oldEntries {
		oldKeys[i] = key(entry)
	}
	newKeys := make([]string, len(newEntries))
	for i, entry := range newEntries {
		newKeys[i] = key(entry)
	}
	sort.Strings(oldKeys)
	sort.Strings(newKeys)
	for i := range oldKeys {
		if oldKeys[i] != newKeys[i] {
			return true
		}
	}
	return false
}

// validateIPListShape 校验列表载荷并返回**生效**条目：名称非空 ≤50、描述 ≤200、
// 分类 ≤32、生效条目数 ≤2000（修正：2026-10-14 约定上限已 500→2000）、
// value 过 validIPOrCIDR、remark ≤100。
//
// 到期条目在保存时剔除（到期即解封，与渲染生效集/追加上限同判据
// services.AutobanActiveEntries）：自动封禁关闭后到期条目不再被任务清理，
// 旧实现按原始长度计上限，让「生效 2000 + 到期残留 N」的整表保存被 400 挡下
// ——用户只能逐行删除到期行才能保存。剔除后返回的条目即落库形态，原始条数
// 与生效条数不再有两个口径；被剔除的条数由 prunedExpired 返回供响应披露。
func validateIPListShape(name, description, category, entriesJSON string) ([]models.IPListEntry, int, error) {
	if err := validateIPListMetadataShape(name, description, category); err != nil {
		return nil, 0, err
	}
	var raw []models.IPListEntry
	if err := json.Unmarshal([]byte(entriesJSON), &raw); err != nil {
		return nil, 0, fmt.Errorf("entries 必须是 {value, remark} 对象的 JSON 数组")
	}
	entries := services.AutobanActiveEntries(raw)
	prunedExpired := len(raw) - len(entries)
	if len(entries) > ipListMaxEntries {
		return nil, 0, fmt.Errorf("生效条目数量不能超过 %d 条（已到期条目不计入）", ipListMaxEntries)
	}
	for i, entry := range entries {
		if !validIPOrCIDR(entry.Value) {
			return nil, 0, fmt.Errorf("条目 %d 包含无效的 IP/CIDR：%s", i+1, entry.Value)
		}
		if len([]rune(entry.Remark)) > ipListMaxRemarkLength {
			return nil, 0, fmt.Errorf("条目 %d 的备注长度不能超过 %d 个字符", i+1, ipListMaxRemarkLength)
		}
		// 备注控制字符门：导出件以「值 空格 备注」逐行组文本，备注里的换行
		// 会造出多一行伪条目（导出再被当名单导入即误加 IP），制表/回车同样
		// 破坏行结构；前端展示也会断行。此处是备注写入的唯一收口（新建/整表
		// 保存共用），故按单源拒绝。
		if hasIPListRemarkControlChar(entry.Remark) {
			return nil, 0, fmt.Errorf("条目 %d 的备注不能包含换行、制表符或其他控制字符", i+1)
		}
	}
	return entries, prunedExpired, nil
}

// stampNewIPListEntryTimes 给缺加入时间的条目盖章（UTC 墙钟，与自动封禁
// merge 写侧同布局）。「加入时间」列与 autoban 挤出排序消费 created_at——
// 写侧新增条目（种子/整表保存新值）必须落时间戳；已有/客户端回传的时间戳
// 原样保留（重新盖章会让挤出顺序与加入时间展示漂移）。
func stampNewIPListEntryTimes(entries []models.IPListEntry) {
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	for i := range entries {
		if entries[i].CreatedAt == "" {
			entries[i].CreatedAt = now
		}
	}
}

// hasIPListRemarkControlChar 报告备注是否含 C0/C1 控制字符或 DEL
// （含 \n \r \t）。备注是单行展示/导出的文本字段，控制字符无正常用途。
func hasIPListRemarkControlChar(remark string) bool {
	for _, r := range remark {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

type ipListRefCustomRule struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// customRuleIDsReferencingIPListTx 在事务内找出引用该名单的启用中自定义规则 id。
func customRuleIDsReferencingIPListTx(tx *sql.Tx, listID int64) ([]int64, error) {
	rows, err := tx.Query(`SELECT id, COALESCE(conditions,'[]') FROM security_custom_rules WHERE COALESCE(enabled,0)=1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		var conds string
		if err := rows.Scan(&id, &conds); err != nil {
			return nil, err
		}
		for _, refID := range customRuleConditionIPListRefs(conds) {
			if refID == listID {
				ids = append(ids, id)
				break
			}
		}
	}
	return ids, rows.Err()
}

// customRuleConditionIPListRefs 解析规则 conditions JSON，收集来源 IP 条件引用的名单 id。
// 坏 JSON 按「无引用」处理（保存侧已保证结构合法，带外直写不虚构引用关系）。
func customRuleConditionIPListRefs(condsJSON string) []int64 {
	var conds []models.CustomRuleCondition
	if err := json.Unmarshal([]byte(condsJSON), &conds); err != nil {
		return nil
	}
	var ids []int64
	for _, cond := range conds {
		ids = append(ids, cond.IPListIDs...)
	}
	return ids
}

// loadIPListRefCustomRules 一次读出全部启用态规则并解析其来源 IP 条件的名单引用。
func loadIPListRefCustomRules() (map[int64][]ipListRefCustomRule, error) {
	rows, err := db.DB.Query(`SELECT id, COALESCE(name,''), COALESCE(enabled,0), COALESCE(conditions,'[]') FROM security_custom_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := map[int64][]ipListRefCustomRule{}
	for rows.Next() {
		var id int64
		var enabled int
		var name, conds string
		if err := rows.Scan(&id, &name, &enabled, &conds); err != nil {
			return nil, err
		}
		ref := ipListRefCustomRule{ID: int(id), Name: name, Enabled: enabled != 0}
		seen := map[int64]bool{}
		for _, listID := range customRuleConditionIPListRefs(conds) {
			if seen[listID] {
				continue
			}
			seen[listID] = true
			refs[listID] = append(refs[listID], ref)
		}
	}
	return refs, rows.Err()
}

type ipListRefPolicy struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	// NameKey 预置策略显示名稳定码（is_default_policy=1 才有；用户自建策略为空）。
	NameKey string `json:"name_key"`
	// Enabled 引用策略的启用态：引用计数同时覆盖禁用策略（展示面），
	// 但只有启用的引用会阻止删除（DeleteIPList 409 门只计 enabled=1）——
	// 前端据此给禁用引用加「已禁用」标注，消除「显示有引用却能删」的落差。
	Enabled bool `json:"enabled"`
}

type ipListRow struct {
	ID   int    `json:"id"`
	Name string `json:"name"`
	// NameKey 预置名单显示名稳定码（威胁情报库/自动封禁名单/默认地址列表才有；
	// 用户自建名单为空串，界面按原文渲染）。
	NameKey     string `json:"name_key"`
	Description string `json:"description"`
	Category    string `json:"category"`
	// ScenarioKey 场景归属（场景拥有的名单非空）：前端显示「场景」标签并按类型筛选；
	// 删除接口据此拒删。普通自建名单为空串。
	ScenarioKey string          `json:"scenario_key"`
	Entries     json.RawMessage `json:"entries,omitempty"`
	EntryCount  int             `json:"entry_count"`
	RefCount    int             `json:"ref_count"`
	// RefCountEnabled 启用策略引用数（与 DeleteIPList 的 409 门同口径，
	// 含受信代理引用）——ref_count 含禁用策略的展示面引用，页面对
	// 「显示有引用但能删」的解释由本字段与 ref_policies[].enabled 承担。
	RefCountEnabled int               `json:"ref_count_enabled"`
	RefPolicies     []ipListRefPolicy `json:"ref_policies"`
	CreatedBy       int               `json:"created_by"`
	CreatedAt       string            `json:"created_at"`
	UpdatedBy       int               `json:"updated_by"`
	UpdatedAt       string            `json:"updated_at"`
	// System=内置只读名单（威胁情报库三源，v2.3.2 名单化）——前端据此只读化。
	System bool `json:"system"`
	// PresetAutoban=预置「自动封禁名单」：system=1 但条目可改/禁删
	// ——前端据此渲染编辑形态与到期列（与威胁名单只读形态区分）。
	PresetAutoban bool `json:"preset_autoban"`
	// TrustedProxyReferenced 名单被 Caddy 全局「受信代理网段」引用
	// 引用视图纳入受信代理面——旧实现展示 0 引用但删除 409。不伪造 policy id。
	// RefCustomRules 通过「来源 IP」条件引用该名单的自定义规则（展示面；启用态决定
	// 是否阻止删除，与策略引用同口径）。
	RefCustomRules         []ipListRefCustomRule `json:"ref_custom_rules"`
	TrustedProxyReferenced bool                  `json:"trusted_proxy_referenced"`
	// TrustedProxyScope 受信代理引用范围的可读说明（空=未引用）。
	TrustedProxyScope string `json:"trusted_proxy_scope,omitempty"`
}

// loadIPListRefPolicies 一次查询全部策略的名单引用列并在 Go 侧解析引用关系。
// 刻意不用 SQL LIKE（"5" 会命中 "[15]"、"[51]"——15 误报对 5 的假阳性），
// JSON 解析是唯一精确口径。
func loadIPListRefPolicies() (map[int64][]ipListRefPolicy, error) {
	rows, err := db.DB.Query("SELECT id, COALESCE(name,''), COALESCE(enabled,0), COALESCE(ip_acl_list_refs,'[]'), COALESCE(ip_whitelist_refs,'[]'), COALESCE(crs_excluded_rules,'[]'), COALESCE(rule_pack_refs,'[]'), COALESCE(is_default_policy,0) FROM security_policies")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	refs := make(map[int64][]ipListRefPolicy)
	for rows.Next() {
		var policyID, enabled, isDefault int
		var policyName, aclRefs, wlRefs, crsExcluded, rulePackRefs string
		if err := rows.Scan(&policyID, &policyName, &enabled, &aclRefs, &wlRefs, &crsExcluded, &rulePackRefs, &isDefault); err != nil {
			return nil, err
		}
		ref := ipListRefPolicy{ID: policyID, Name: policyName, NameKey: defaultPresetPolicyKey(isDefault != 0, policyName), Enabled: enabled != 0}
		seenList := make(map[int64]struct{})
		// 引用计数补排除条目 listRefs 面（409 守卫已覆盖此面，仅补展示口径，
		// 消除「显示 0 引用可删、点删得 409」的观测缺口）。
		for _, raw := range []string{aclRefs, wlRefs} {
			for _, listID := range parseIPListRefsIDs(raw) {
				if _, dup := seenList[listID]; dup {
					continue
				}
				seenList[listID] = struct{}{}
				refs[listID] = append(refs[listID], ref)
			}
		}
		// 补排除条目 listRefs 面（409 守卫已覆盖，仅补展示口径）。
		for _, listID := range crsExcludedListRefs(crsExcluded) {
			if _, dup := seenList[listID]; dup {
				continue
			}
			seenList[listID] = struct{}{}
			refs[listID] = append(refs[listID], ref)
		}
		selections, err := services.ParseRulePackSelections(rulePackRefsOrDefault(rulePackRefs))
		if err != nil {
			return nil, err
		}
		for _, listID := range services.RulePackIPListRefs(selections) {
			if _, dup := seenList[listID]; dup {
				continue
			}
			seenList[listID] = struct{}{}
			refs[listID] = append(refs[listID], ref)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return refs, nil
}

// loadTrustedProxyRefIDs 读取受信代理网段所引用的 IP 名单 id 集合
// （global_config.trusted_proxy_range_refs）——删除守卫与展示面同源。
func loadTrustedProxyRefIDs() (map[int64]bool, error) {
	var raw string
	if err := db.DB.QueryRow(`SELECT COALESCE(trusted_proxy_range_refs,'[]') FROM global_config WHERE id=1`).Scan(&raw); err != nil {
		return nil, err
	}
	ids := make(map[int64]bool)
	for _, id := range parseIPListRefsIDs(raw) {
		ids[id] = true
	}
	return ids, nil
}

// applyIPListRefView 把引用面（策略引用 + 自定义规则引用 + 受信代理引用）写入单行
// DTO——列表与详情共用，消除「同一资源两个读端点字段语义分叉」：详情此前恒零值
// （ref_count=0 / ref_policies=null / trusted_proxy_* 零），消费详情的调用方
// 会把被引用的名单看成 0 引用，且前端契约声明 ref_policies 为非可选数组。
// ref_count / ref_count_enabled 是三类引用的合计（前者含禁用引用，后者只数会阻止
// 删除的引用）——同一行的计数与 ref_policies / ref_custom_rules / 受信代理标记必须对得上。
func applyIPListRefView(row *ipListRow, refs map[int64][]ipListRefPolicy, trustedProxyRefs map[int64]bool, ruleRefs map[int64][]ipListRefCustomRule) {
	row.RefCustomRules = ruleRefs[int64(row.ID)]
	if row.RefCustomRules == nil {
		row.RefCustomRules = []ipListRefCustomRule{}
	}
	for _, ref := range row.RefCustomRules {
		row.RefCount++
		if ref.Enabled {
			row.RefCountEnabled++
		}
	}
	row.RefPolicies = refs[int64(row.ID)]
	if row.RefPolicies == nil {
		row.RefPolicies = []ipListRefPolicy{}
	}
	row.RefCount += len(row.RefPolicies)
	for _, ref := range row.RefPolicies {
		if ref.Enabled {
			row.RefCountEnabled++
		}
	}
	if trustedProxyRefs[int64(row.ID)] {
		row.TrustedProxyReferenced = true
		row.TrustedProxyScope = "受信代理网段"
		row.RefCount++ // 展示计数合并（ref_policies 不伪造策略项）
		// 受信代理引用同属删除门（409），计入阻止删除的引用数。
		row.RefCountEnabled++
	}
}

func (h *Handlers) ListIPLists(c *gin.Context) {
	// entry_count 走 SQL 侧 json_array_length——不再全量
	// 读+逐行解析 entries 仅为计数（万条名单 ≈460KB/行 的 CPU/内存开销归零）；
	// 畸形 JSON 同样报错 500（json_array_length 解析失败→rows.Err），口径不变。
	// RDB 文件化：system=1 行 entries=''（空串非 NULL，COALESCE 不替换），
	// json_array_length('') 会抛 malformed JSON → 500。空串归 0；威胁库真实
	// 条数在下方由 security_threat_sources.entry_count 覆写。
	// 系统名单置顶（2026-10-14 约定）：内置威胁名单×3+自动封禁名单恒排
	// 在用户自建列表之前；系统组内按更新时间序（威胁库更新任务/封禁写入会
	// 刷新 updated_at），用户组随后；id 兜底保证确定性全序。
	rows, err := db.DB.Query("SELECT id, name, COALESCE(description,''), COALESCE(category,''), CASE WHEN COALESCE(entries,'')='' THEN 0 ELSE json_array_length(COALESCE(entries,'[]')) END, COALESCE(created_by,0), COALESCE(created_at,''), COALESCE(updated_by,0), COALESCE(updated_at,''), COALESCE(system,0), COALESCE(scenario_key,'') FROM security_ip_lists ORDER BY COALESCE(system,0) DESC, updated_at DESC, id ASC")
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	defer rows.Close()
	lists := []ipListRow{}
	for rows.Next() {
		var row ipListRow
		if err := rows.Scan(&row.ID, &row.Name, &row.Description, &row.Category, &row.EntryCount, &row.CreatedBy, &row.CreatedAt, &row.UpdatedBy, &row.UpdatedAt, &row.System, &row.ScenarioKey); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		lists = append(lists, row)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	refs, err := loadIPListRefPolicies()
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// 自定义规则引用面（来源 IP 条件）——与 DeleteIPList 的 409 守卫同源。
	ruleRefs, ruleRefErr := loadIPListRefCustomRules()
	if ruleRefErr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", ruleRefErr))
		return
	}
	// 受信代理引用面（global_config.trusted_proxy_range_refs）——与
	// DeleteIPList 的 409 守卫同源，消除「展示 0 引用却删不掉」的观测缺口。
	trustedProxyRefs, tpErr := loadTrustedProxyRefIDs()
	if tpErr != nil {
		// 与删除守卫同口径 fail-closed——查询失败时不得把引用面
		// 展示为空（页面「无引用可删」与删除 409/500 自相矛盾）；显式
		// 500 让运维区分「真无引用」与「观测失败」。
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.trustedProxyRefsLoadFailed"))
		return
	}
	// Lazy 地址名单（商业 IP 情报库分级）同为文件化系统名单：DB entries 恒空，
	// 真实条数取最近一次成功同步的状态（未同步过时为 0）。
	commercialCounts := services.CommercialTierEntryCounts()
	// RDB 文件化：威胁库条数以 threat_sources 为准（DB entries 恒空）
	threatCounts := map[string]int{}
	trows, terr := db.DB.Query(`SELECT name, COALESCE(entry_count,0) FROM security_threat_sources`)
	if terr != nil {
		// 辅助查询失败记日志（曾静默条数 0——与同域「失败不假绿」纪律冲突）
		services.Logf("warn", "威胁库条数查询失败（系统名单条数将显示为 0）: %v", terr)
	}
	if terr == nil {
		for trows.Next() {
			var src string
			var cnt int
			if err := trows.Scan(&src, &cnt); err != nil {
				services.Logf("warn", "威胁库条数扫描失败（系统名单条数可能不完整）: %v", err)
				continue
			}
			if listName := db.ThreatListNameBySource(src); listName != "" {
				threatCounts[listName] = cnt
			}
		}
		// 迭代失败与查询失败同待遇（降级语义——
		// 记 warn，已收行数保留，系统名单条数可能少计/显示 0）。
		if err := trows.Err(); err != nil {
			services.Logf("warn", "威胁库条数查询迭代失败（系统名单条数可能不完整）: %v", err)
		}
		trows.Close()
	}
	for i := range lists {
		row := &lists[i]
		// v2.3.2 弹框性能重构：列表载荷不再内联 entries（大名单 1.4 万条
		// 会背 ~460KB/行）；弹框经 GET /security/ip-lists/:id 按需拉取。
		// 自动封禁预置名单（system=1 但条目在 DB）不适用威胁库条数
		// 覆写——threatCounts 无该名会得到 0 假空；条数取 json_array_length 真值。
		if row.System && row.Name != services.AutobanPresetListName {
			// 仅威胁库条数由 threat_sources 覆写；其他系统名单（爬虫地址库/
			// 后续新族）保留 DB entries 的真实计数，不得被缺省 0 假空。
			if count, ok := threatCounts[row.Name]; ok {
				row.EntryCount = count
			}
			if count, ok := commercialCounts[row.Name]; ok {
				row.EntryCount = count
			}
		}
		row.PresetAutoban = row.System && row.Name == services.AutobanPresetListName
		row.NameKey = defaultPresetIPListKey(row.Name)
		// 引用面装载与详情同源（applyIPListRefView）。
		applyIPListRefView(row, refs, trustedProxyRefs, ruleRefs)
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: lists})
}

// ipListDetailEntry 名单详情读面的条目形态：存储条目四字段之外附带派生
// 来源位 automatic——按自动封禁判据单源（services.AutobanEntryIsAutomatic）
// 逐条派生，封禁控制台「来源」列据此渲染，不再拿备注字面量去猜（自动条目
// 的备注早已升级为具体触发原因）。来源位只读：不进 models.IPListEntry，
// 写路径解析存储形态时对载荷携带的 automatic 一律忽略、不回写 entries。
type ipListDetailEntry struct {
	models.IPListEntry
	Automatic bool `json:"automatic"`
	// 归属地：仅 with_location=1 时逐条富化下发（封禁控制台「当前封禁」列表与 IP
	// 快捷弹框显示归属地，2026-12-04 用户需求）；默认零值不下发。只读展示位：
	// 写路径解析存储形态时对载荷携带的 ip_location 一律忽略、不回写 entries。
	IPLocation string `json:"ip_location,omitempty"`
}

// GetIPList 单条详情（含 entries）——弹框按需拉取（v2.3.2 弹框性能重构：
// 列表接口不再内联 entries，大名单查看/编辑不再背全表载荷）。entries[]
// 形态见 ipListDetailEntry（每条带 automatic 来源位）。
// with_location=1：逐条富化 ip_location，与累犯表/事件日志同源（enrichIPLocation
// 单源；CIDR 条目取掩码前的地址查）。默认不富化——其他名单页载荷与开销不变。
func (h *Handlers) GetIPList(c *gin.Context) {
	id := c.Param("id")
	// 非规范数字 ID 门（与全部写路径/策略详情同口径）：SQLite 数值亲和
	// 会让 "5.0" 命中 id=5，必须 400。例外：导出端点（ExportIPList）保留
	// 容忍形态——文本附件下载无歧义面，且文件名已回库内行 ID。
	if _, ok := parsePositiveNumericID(id); !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpListId"))
		return
	}
	var row ipListRow
	var entriesJSON string
	if err := db.DB.QueryRow("SELECT id, name, COALESCE(description,''), COALESCE(category,''), COALESCE(entries,'[]'), COALESCE(created_by,0), COALESCE(created_at,''), COALESCE(updated_by,0), COALESCE(updated_at,''), COALESCE(system,0), COALESCE(scenario_key,'') FROM security_ip_lists WHERE id=?", id).
		Scan(&row.ID, &row.Name, &row.Description, &row.Category, &entriesJSON, &row.CreatedBy, &row.CreatedAt, &row.UpdatedBy, &row.UpdatedAt, &row.System, &row.ScenarioKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.ipListNotFound"))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	entriesJSON = normalizeIPListEntriesJSON(entriesJSON)
	// 预置自动封禁名单（system=1 但条目在 DB）走自定义分支——威胁文件
	// 读取对该名恒失败（未映射威胁源）会让弹框 500。
	row.PresetAutoban = row.System && row.Name == services.AutobanPresetListName
	row.NameKey = defaultPresetIPListKey(row.Name)
	var entries []ipListDetailEntry
	if row.System && !row.PresetAutoban && services.IsThreatSystemListName(row.Name) {
		// RDB 文件化: 威胁名单条目从 .iplist 文件读取；爬虫地址库仍由
		// DB entries 提供（不得误走威胁文件路径返回空集）。
		vals, ferr := services.ReadThreatIplistForUI(row.Name)
		if ferr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", ferr))
			return
		}
		// 文件条目无备注，来源位恒 false（零值）。
		entries = make([]ipListDetailEntry, len(vals))
		for i, v := range vals {
			entries[i] = ipListDetailEntry{IPListEntry: models.IPListEntry{Value: v}}
		}
	} else {
		if err := json.Unmarshal([]byte(entriesJSON), &entries); err != nil {
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.ipListEntriesParseFailed", id, err))
			return
		}
		for i := range entries {
			entries[i].Automatic = services.AutobanEntryIsAutomatic(entries[i].IPListEntry)
		}
	}
	switch strings.TrimSpace(c.Query("with_location")) {
	case "1", "true":
		for i := range entries {
			entries[i].IPLocation = enrichIPLocationOfEntry(entries[i].Value)
		}
	}
	encoded, err := json.Marshal(entries)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	row.Entries = json.RawMessage(encoded)
	row.EntryCount = len(entries)
	// 引用面与列表同源装载（ref_count/ref_count_enabled/ref_policies/
	// trusted_proxy_*）——详情此前恒零值且 ref_policies 为 null，与前端契约
	// （非可选数组）及列表端点分叉。失败 fail-closed（同列表：不得把引用面
	// 展示为空，否则「无引用可删」与删除 409 自相矛盾）。
	refs, refErr := loadIPListRefPolicies()
	if refErr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.ipListReferencesLoadFailed", refErr))
		return
	}
	trustedProxyRefs, tpErr := loadTrustedProxyRefIDs()
	if tpErr != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.trustedProxyRefsLoadFailed"))
		return
	}
	ruleRefs, ruleRefErr := loadIPListRefCustomRules()
	if ruleRefErr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", ruleRefErr))
		return
	}
	applyIPListRefView(&row, refs, trustedProxyRefs, ruleRefs)
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: row})
}

func (h *Handlers) CreateIPList(c *gin.Context) {
	// 导入窗口 fast-fail：security_ip_lists 在导入全量替换清单内，排队到导入
	// 提交后再写会改写刚恢复的名单（放行/拦截集合被静默改回）。
	if rejectWriteDuringImport(c, "backup.importInProgressIpListWrite") {
		return
	}
	var req models.CreateIPListRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	if strings.TrimSpace(req.Entries) == "" {
		req.Entries = "[]"
	}
	entries, prunedExpired, err := validateIPListShape(req.Name, req.Description, req.Category, req.Entries)
	if err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	stampNewIPListEntryTimes(entries)
	// 落库形态=校验返回的生效条目（到期条目已剔除，见 validateIPListShape）。
	entriesJSON, err := json.Marshal(entries)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	dupName, sysDup, dup, err := findDuplicateIPListName(caddyWriteCtx(c), tx, req.Name, 0)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if dup {
		// 与内置威胁名单重名给出专属提示（2026-09-24 约定：用户名单
		// 不允许与内置名单重名——选择器分组依赖名字区分归属）
		if sysDup {
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListNameReserved", builtinIPListLabel(dupName)))
			return
		}
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListNameAlreadyExists"))
		return
	}
	// 额度只计**用户创建**的名单：系统内置名单（威胁情报库/爬虫地址库/自动
	// 封禁预置）在提交后由 SeedSystemIPLists 自动补齐，不应占用用户额度。
	// 与备份导入的 validateBackupIPListQuota 同口径（userCount ≤ 200），
	// 否则系统名单行会挤掉用户可建空间（导入 197 条用户名单后新建被误挡）。
	var total int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COUNT(*) FROM security_ip_lists WHERE COALESCE(system,0)=0").Scan(&total); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if total >= ipListMaxGlobalCount {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ipListLimitReached", ipListMaxGlobalCount))
		return
	}
	result, err := tx.ExecContext(caddyWriteCtx(c), `INSERT INTO security_ip_lists (name, description, category, entries, created_by, created_at, updated_by, updated_at) VALUES (?,?,?,?,?,datetime('now'),?,datetime('now'))`,
		req.Name, req.Description, req.Category, string(entriesJSON), int(contextUserID(c)), int(contextUserID(c)))
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	id, _ := result.LastInsertId()
	// 「创建并加入」与 AddIPToList 同语义（约定：手动加入任何名单=
	// 主动处置）：种子条目逐 IP 中断累犯——快捷弹框对无同侧名单的策略默认
	// 走本路径，漏清会让加黑主入口之一绕过处置。累犯行删除与名单创建同事务
	// （DeleteAutobanRecidivismFrom 单源，identity 经 AutobanEntryIdentity 归一）；
	// 清桶/建议剔除经 AutobanForgetIPs 单一入口（纯内存，先于提交无回滚副作用）。
	if len(entries) > 0 {
		values := make([]string, len(entries))
		for i, e := range entries {
			values[i] = e.Value
			if err := services.DeleteAutobanRecidivismFrom(caddyWriteCtx(c), tx, services.AutobanEntryIdentity(e.Value)); err != nil {
				c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
				return
			}
		}
		services.AutobanForgetIPs(values)
	}
	createData := gin.H{"id": id, "entry_count": len(entries)}
	if prunedExpired > 0 {
		createData["pruned_expired"] = prunedExpired
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "IP 地址列表", AuditAction: "创建",
		Notify:      &notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "创建了", "3": req.Name}},
		AuditDetail: fmt.Sprintf("名称：%s（#%d，%d 条）", req.Name, id, len(entries)),
		SuccessMsg:  apimsg.T("security.ipListCreated"), MessageKey: "security.ipListCreated",
		Data: createData,
	})
}

func (h *Handlers) UpdateIPList(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressIpListWrite") {
		return
	}
	id := c.Param("id")
	listID, idOK := parsePositiveNumericID(id)
	if !idOK {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpListId"))
		return
	}
	var req models.UpdateIPListRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	out, ok := updateIPListTx(c, tx, listID, id, req)
	if !ok {
		return
	}
	applyData := gin.H(nil)
	if req.Entries != nil {
		applyData = gin.H{"entry_count": out.entryCount}
		if out.prunedExpired > 0 {
			applyData["pruned_expired"] = out.prunedExpired
		}
	}
	finish := txApplyFinish{
		Resource: "IP 地址列表", AuditAction: "更新",
		Notify:      &notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "更新了", "3": out.name}},
		AuditDetail: fmt.Sprintf("名称：%s（#%s，%d 条）", out.name, id, out.entryCount),
		SuccessMsg:  apimsg.T("security.ipListUpdated"), MessageKey: "security.ipListUpdated",
		Data: applyData,
	}
	if h.tryIPListHotPathApply(c, tx, listID, out.entriesChanged, finish) {
		return
	}
	h.finishTxApply(c, tx, finish)
}

type ipListUpdateOutcome struct {
	name           string
	entryCount     int
	prunedExpired  int
	entriesChanged bool
}

// updateIPListTx 在调用方事务内执行名单行更新与业务守卫（含 allow 清空守卫），
// 不自行提交也不下发 Caddy；供面板单名单入口与云控 sync_ip_lists 单事务批次复用。
func updateIPListTx(c *gin.Context, tx *sql.Tx, listID int64, id string, req models.UpdateIPListRequest) (out ipListUpdateOutcome, ok bool) {
	var err error
	var name, description, category, entriesJSON string
	var system int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT name, COALESCE(description,''), COALESCE(category,''), COALESCE(entries,'[]'), COALESCE(system,0) FROM security_ip_lists WHERE id=?", id).Scan(&name, &description, &category, &entriesJSON, &system); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.ipListNotFound"))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// 条目变化判定基准=归一后快照：存量 entries='' 行归一为 '[]' 后纯元数据
	// 更新（改描述/分类）不得被误判为条目变化而触发热路径重渲染（与
	// TestUpdateIPList_metadataOnlySkipsHotPath 的「元数据-only 零发射面」契约一致）。
	oldEntriesJSON := normalizeIPListEntriesJSON(entriesJSON)
	// 内置只读名单（威胁情报库，system=1）：内容只读，由更新任务独占维护。
	// 例外：自动封禁预置名单条目可改（手动追加/删除条目经弹框），但名称/
	// 分类/描述三字段锁定（2026-10-14 约定）——自动封禁任务按名单名定位
	// 预置行，改名即失联；分类/描述是预置行身份的一部分，同样禁改。
	autobanPreset := system != 0 && name == services.AutobanPresetListName
	// 云端下发名单同理：内容由云端指令 sync_ip_lists 维护（经本入口落库），名称/
	// 分类/描述锁定——策略按名单 ID 引用，改名或改分类会让它脱离「云端下发」身份。
	cloudManaged := system != 0 && services.IsCloudManagedListName(name)
	if system != 0 && !autobanPreset && !cloudManaged {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.builtinIpListReadOnly"))
		return
	}
	locked := autobanPreset || cloudManaged
	if locked && req.Name != nil && *req.Name != name {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.autoBanListNameCannotBeChanged"))
		return
	}
	if locked && req.Category != nil && *req.Category != category {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.autoBanListCategoryCannotBeChanged"))
		return
	}
	if locked && req.Description != nil && *req.Description != description {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.autoBanListDescriptionCannotBeChanged"))
		return
	}
	if req.Name != nil {
		name = *req.Name
	}
	if req.Description != nil {
		description = *req.Description
	}
	if req.Category != nil {
		category = *req.Category
	}
	if req.Entries != nil {
		entriesJSON = *req.Entries
	}
	entriesJSON = normalizeIPListEntriesJSON(entriesJSON)
	var entries []models.IPListEntry
	var prunedExpired int
	if req.Entries != nil {
		entries, prunedExpired, err = validateIPListShape(name, description, category, entriesJSON)
		if err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
		stampNewIPListEntryTimes(entries)
		// 落库形态=生效条目（到期条目已剔除）：原始条数与生效条数不再有两个
		// 口径，后续保存不会再被到期残留顶到上限。
		marshaled, merr := json.Marshal(entries)
		if merr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", merr))
			return
		}
		entriesJSON = string(marshaled)
	} else {
		// 元数据-only：存量条目不是本次输入，不重跑条目校验——存量含脏值
		// （导入遗留/带外改库）时改名/改描述不得被「条目 N 包含无效的
		// IP/CIDR」400 挡死（用户动作与错误文案不匹配，且无自助修复入口）。
		// 审计条数取存量行数（与导出/删除口径一致），而非到期剔除后的生效集
		// 条数——此前「（N 条）」可能小于库内真实行数。
		if err := validateIPListMetadataShape(name, description, category); err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
		if uerr := json.Unmarshal([]byte(entriesJSON), &entries); uerr != nil {
			// 存量条目无法解析（带外脏行）：元数据维护照常放行，审计条数记 0
			// （entries 置 nil，len=0）；条目文本原样写回，不丢数据。
			entries = nil
		}
	}
	// 条目清空 + 本列表被 allow 模式策略引用 → 该策略
	// 生效名单变空 → 渲染侧对空交集恒发 deny（fail-closed：拒绝所有请求，
	// 而非旧文档所称的「放行全部」），UI 却仍宣称 IP 控制已启用。判据必须与
	// RemoveIPListEntry 同源——
	// 走 allowEmptyingBlockedByPolicies 的「并集是否为空」语义（策略内联或
	// 其他引用名单仍有条目时清空本列表不会锁死全部请求），此前按「是否被
	// 引用」一律 409 的偏严口径给出的文案在并集非空时是假的。
	// entries 已是生效集合（到期条目在 validateIPListShape 剔除），因此
	// 「仅剩已到期条目」的保存同样走本门——否则渲染侧
	// （AutobanActiveEntries）生效集为空 = allow 策略恒拒全部请求。
	if req.Entries != nil && len(entries) == 0 {
		blocked, berr := allowEmptyingBlockedByPolicies(tx, listID, nil)
		if berr != nil {
			// 守卫查询失败 fail-closed——静默放行「清空被 allow 引用的列表」
			// 正是要防的「保存即全站 403」形态。
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.ipListReferencesValidateFailed", berr))
			return
		}
		if blocked {
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListClearWouldEmptyWhitelist"))
			return
		}
	}
	dupName, sysDup, dup, err := findDuplicateIPListName(caddyWriteCtx(c), tx, name, listID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if dup {
		// 改名撞内置名单同 Create 口径给专属提示。
		if sysDup {
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListNameReserved", builtinIPListLabel(dupName)))
			return
		}
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListNameAlreadyExists"))
		return
	}
	result, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_ip_lists SET name=?, description=?, category=?, entries=?, updated_by=?, updated_at=datetime('now') WHERE id=?`,
		name, description, category, entriesJSON, int(contextUserID(c)), id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !rowsAffectedOrRespond(c, result, "security.ipListNotFound") {
		return
	}
	// 整表保存的条目差集处置（req.Entries != nil 才有新输入）：
	//  1. 新增差集（new−old，所有名单不只预置）=主动处置——约定「手动
	//     加入任何名单=抹累犯前科+停计数」的整表编辑面：逐 IP 同事务删除
	//     累犯行（DeleteAutobanRecidivismFrom 单源，identity 经
	//     AutobanEntryIdentity 归一，与 AddIPToList/CreateIPList 同口径）+
	//     清桶/建议剔除（AutobanForgetIPs 单一入口）。基线取**生效**旧条目
	//     ——已到期条目不再构成「已在名单」，重新加入=新处置（与 AddIPToList
	//     覆盖已到期条目 added:true 同语义）。
	//  2. 预置名单移除差集（old−new）即解封（删除语义=解封起点，手动/自动
	//     条目同口径）——逐 IP 清零计数桶，否则窗口内旧计数让 autoban 下一轮
	//     零新流量重封、解封被 ≤1 tick 撤销。
	// 清桶先于提交无回滚副作用（同 remove-ip 路径注释）：事务失败回滚时
	// 计数桶已清只重置旧计数，新流量重新计数，不产生行为分叉。
	if req.Entries != nil {
		var oldEntries []models.IPListEntry
		if err := json.Unmarshal([]byte(oldEntriesJSON), &oldEntries); err == nil {
			oldValues := make(map[string]struct{}, len(oldEntries))
			for _, e := range services.AutobanActiveEntries(oldEntries) {
				oldValues[e.Value] = struct{}{}
			}
			// forget 承载本次保存的全部处置集：新增差集（所有名单）+
			// 预置名单移除差集（解封）——同一 AutobanForgetIPs 入口一次消费。
			forget := make([]string, 0, len(entries)+len(oldEntries))
			seen := make(map[string]struct{}, len(entries))
			for _, e := range entries {
				if _, existed := oldValues[e.Value]; existed {
					continue
				}
				if _, dup := seen[e.Value]; dup {
					continue
				}
				seen[e.Value] = struct{}{}
				forget = append(forget, e.Value)
				if err := services.DeleteAutobanRecidivismFrom(caddyWriteCtx(c), tx, services.AutobanEntryIdentity(e.Value)); err != nil {
					c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
					return
				}
			}
			if autobanPreset {
				newValues := make(map[string]struct{}, len(entries))
				for _, e := range entries {
					newValues[e.Value] = struct{}{}
				}
				for _, e := range oldEntries {
					if _, kept := newValues[e.Value]; !kept {
						forget = append(forget, e.Value)
					}
				}
			}
			services.AutobanForgetIPs(forget)
		}
	}
	return ipListUpdateOutcome{
		name:           name,
		entryCount:     len(entries),
		prunedExpired:  prunedExpired,
		entriesChanged: ipListEntriesChanged(oldEntriesJSON, entriesJSON),
	}, true
}

func (h *Handlers) DeleteIPList(c *gin.Context) {
	// 门必须先于取锁：导入全程持 caddyOpMu，排队到提交后按陈旧 id 删除会
	// 删掉刚由导入恢复的名单。
	if rejectWriteDuringImport(c, "backup.importInProgressIpListWrite") {
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()

	id := c.Param("id")
	// 非规范 ID 门与家族同序（UpdateIPList/AddIPToList/RemoveIPFromList 先
	// 400 再读列）——先用原始路由段做 system/name 读取会被 SQLite 数值亲和
	// 命中（"5.0"→行 5），错误码文案与家族分叉。
	listID, idOK := parsePositiveNumericID(id)
	if !idOK {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpListId"))
		return
	}
	// 引用检查与删除同事务（镜像 DeleteSecurityBlockPage 的口径）
	// 检查通过后、DELETE 之前并发的策略更新不得插入新引用。
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	// 存在性判定与读列合并为单条查询——ErrNoRows=404，其余=500
	//（此前先 COUNT 再 SELECT 同一行，同事务内多一次往返与两套分支）。
	var system int
	var listName, scenarioKey string
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COALESCE(system,0), COALESCE(name,''), COALESCE(scenario_key,'') FROM security_ip_lists WHERE id=?", id).Scan(&system, &listName, &scenarioKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.ipListNotFound"))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if system != 0 {
		// 预置「自动封禁名单」禁删（自动封禁任务按名定位+策略引用目标），
		// 与威胁名单只读门文案区分——放行路径=移除对应条目。
		if listName == services.AutobanPresetListName {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.autoBanListCannotBeDeleted"))
			return
		}
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.builtinIpListReadOnly"))
		return
	}
	// 场景拥有的名单禁删（与托管策略同口径）：此前只靠「被托管策略引用」
	// 间接拦——场景一关就能删，下次应用又被重建。条目的增删仍走名单编辑。
	if scenarioKey != "" {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.scenarioPolicyLocked", scenarioKey, id))
		return
	}
	// 仅 enabled=1 策略的引用阻止删除，与
	// DeleteSecurityCustomRule/DeleteSecurityBlockPage 同口径——禁用策略的
	// 悬空引用由重启用门兜底（重启用按有效形态过
	// validateIPListRefsExistence，禁用期间被删的列表不得静默激活）。
	rows, err := tx.QueryContext(caddyWriteCtx(c), "SELECT id, COALESCE(ip_acl_list_refs,'[]'), COALESCE(ip_whitelist_refs,'[]'), COALESCE(crs_excluded_rules,'[]'), COALESCE(rule_pack_refs,'[]') FROM security_policies WHERE enabled=1")
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	referencingPolicyIDs := make(map[int64]struct{})
	for rows.Next() {
		var policyID int64
		var aclRefs, wlRefs, crsExcluded, rulePackRefs string
		if err := rows.Scan(&policyID, &aclRefs, &wlRefs, &crsExcluded, &rulePackRefs); err != nil {
			rows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
		for _, raw := range []string{aclRefs, wlRefs} {
			for _, refID := range parseIPListRefsIDs(raw) {
				if refID == listID {
					referencingPolicyIDs[policyID] = struct{}{}
				}
			}
		}
		// crs_excluded_rules 作用域条目的 listRefs 同为引用（JSON 对象数组，
		// 读侧双格式归一后收集；旧 []string 格式恒无引用）。
		for _, refID := range crsExcludedListRefs(crsExcluded) {
			if refID == listID {
				referencingPolicyIDs[policyID] = struct{}{}
			}
		}
		selections, parseErr := services.ParseRulePackSelections(rulePackRefsOrDefault(rulePackRefs))
		if parseErr != nil {
			rows.Close()
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", parseErr))
			return
		}
		for _, refID := range services.RulePackIPListRefs(selections) {
			if refID == listID {
				referencingPolicyIDs[policyID] = struct{}{}
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if len(referencingPolicyIDs) > 0 {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListInUseByPolicies", len(referencingPolicyIDs)))
		return
	}
	// 启用中的自定义规则通过「来源 IP」条件引用该名单：与策略引用同口径阻止删除
	// （禁用规则的悬挂引用由重新启用时的保存校验兜底）。与删除同事务，防并发插入引用。
	if refRuleIDs, refErr := customRuleIDsReferencingIPListTx(tx, listID); refErr != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", refErr))
		return
	} else if len(refRuleIDs) > 0 {
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListInUseByCustomRules", len(refRuleIDs)))
		return
	}
	// 受信代理引用面守卫（2026-10-12，参照 crs_excluded 引用面守卫）：
	// 被 trusted_proxy_range_refs 引用的名单删除会使受信网段渲染静默缺
	// 条目（保存侧存在性门只拦新写入，不追存量悬空）——同事务内检查，
	// 解除引用（Caddy 全局设置）后方可删除。两侧口径不同且为有意设计：
	// 查询失败 fail-closed（500 拒绝删除）；refs 解析失败按空集放行
	// （parseIPListRefsIDs 宽松解析——本处只读存量值，异形 refs 只能来自
	// 带外写入，按空集不虚构引用关系；保存侧对提交的非法 refs 显式 400）。
	var trustedRefs string
	if err := tx.QueryRowContext(caddyWriteCtx(c), `SELECT COALESCE(trusted_proxy_range_refs,'[]') FROM global_config WHERE id=1`).Scan(&trustedRefs); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.trustedProxyRefsCheckFailed"))
		return
	}
	for _, refID := range parseIPListRefsIDs(trustedRefs) {
		if refID == listID {
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListInUseByTrustedProxy"))
			return
		}
	}
	// 快照条目数须在 DELETE 前取（名称已在前置门 listName 取得；同事务无写点）
	// 快照读/解析失败降级为「条目数未知」并留 warn——
	// 此前 `_ =` 双吞错会把 DB 瞬时故障记成「0 条」，删除审计与实际删除量不符。
	var delEntries string
	delEntriesKnown := true
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COALESCE(entries,'[]') FROM security_ip_lists WHERE id=?", id).Scan(&delEntries); err != nil {
		services.Logf("warn", "security: 删除 IP 列表 #%s 前读取条目快照失败（审计条目数记未知）: %v", id, err)
		delEntriesKnown = false
	}
	var delParsed []models.IPListEntry
	if delEntriesKnown {
		if err := json.Unmarshal([]byte(delEntries), &delParsed); err != nil {
			services.Logf("warn", "security: 删除 IP 列表 #%s 前解析条目快照失败（审计条目数记未知）: %v", id, err)
			delEntriesKnown = false
		}
	}
	result, err := tx.ExecContext(caddyWriteCtx(c), "DELETE FROM security_ip_lists WHERE id=?", id)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if !rowsAffectedOrRespond(c, result, "security.ipListNotFound") {
		return
	}
	entryCountLabel := "条目数未知"
	if delEntriesKnown {
		entryCountLabel = fmt.Sprintf("%d 条", len(delParsed))
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "IP 地址列表", AuditAction: "删除",
		Notify:      &notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "删除了", "3": listName}},
		AuditDetail: fmt.Sprintf("名称：%s（#%s，%s）", listName, id, entryCountLabel),
		SuccessMsg:  apimsg.T("security.ipListDeleted"), MessageKey: "security.ipListDeleted",
	})
}

func (h *Handlers) AddIPToList(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressIpListWrite") {
		return
	}
	id := c.Param("id")
	listID, idOK := parsePositiveNumericID(id)
	if !idOK {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpListId"))
		return
	}
	var req models.AddIPToListRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	if !validIPOrCIDR(req.Value) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpCidr", req.Value))
		return
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	var entriesJSON, listName string
	var system int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COALESCE(name,''), COALESCE(entries,'[]'), COALESCE(system,0) FROM security_ip_lists WHERE id=?", id).Scan(&listName, &entriesJSON, &system); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.ipListNotFound"))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if system != 0 {
		// 例外：自动封禁预置名单允许手动追加（手动封禁条目，任务 merge
		// 永不挤出）；威胁情报名单保持只读。
		if listName != services.AutobanPresetListName {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.builtinIpListReadOnly"))
			return
		}
	}
	entriesJSON = normalizeIPListEntriesJSON(entriesJSON)
	var entries []models.IPListEntry
	if err := json.Unmarshal([]byte(entriesJSON), &entries); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.ipListEntriesCorruptedOnEntryChange"))
		return
	}
	// 预置名单手动追加条目的默认备注：手动封禁（任务 merge 的挤出豁免判据
	// 是 remark=自动封禁，手动条目天然豁免；备注区分来源便于面板展示）。
	newEntryRemark := "事件处置"
	if system != 0 {
		newEntryRemark = services.AutobanManualUnbanRemark
	}
	// 同值判重必须区分「生效中」与「已到期未清理」——
	// 自动封禁关闭时过期条目永不清理，旧实现命中即 added:false，手动封禁成为
	// 静默 no-op（渲染生效集仍为空）。到期条目原位覆盖为手动条目（清空
	// expires_at），生效条目保持幂等返回。
	added := true
	for i, entry := range entries {
		if entry.Value != req.Value {
			continue
		}
		if len(services.AutobanActiveEntries([]models.IPListEntry{entry})) > 0 {
			// 幂等无损路径：事务内只有 SELECT 与内存比较，无写语句——
			// 直接回滚（defer 已覆盖，这里显式表达意图）后返回「确定未变更」。
			// 旧实现在此 Commit，把「不可能发生的提交错误」写成
			// 「提交结果不确定」，误导调用方按已写入处理；Commit 失败还会
			// 把事务以未回收形态留下，占住 SQLite 连接锁。
			_ = tx.Rollback()
			c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"added": false}})
			return
		}
		entries[i] = models.IPListEntry{Value: req.Value, Remark: newEntryRemark, CreatedAt: time.Now().UTC().Format("2006-01-02 15:04:05")}
		added = false
		break
	}
	if added {
		// 上限按生效条目计（与读取/渲染口径 AutobanActiveEntries 同源）——
		// 自动封禁关闭期间滞留的已到期条目不占名额（清理只在启用收尾/任务
		// merge 时发生，按原始长度计会把生效远未达上限的手动封禁 400 挡下）。
		if len(services.AutobanActiveEntries(entries)) >= ipListMaxEntries {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ipListActiveEntryLimitReached", ipListMaxEntries))
			return
		}
		entries = append(entries, models.IPListEntry{Value: req.Value, Remark: newEntryRemark, CreatedAt: time.Now().UTC().Format("2006-01-02 15:04:05")})
	}
	mergedJSON, err := json.Marshal(entries)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if _, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_ip_lists SET entries=?, updated_by=?, updated_at=datetime('now') WHERE id=?`, string(mergedJSON), int(contextUserID(c)), id); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// 手动加入任何名单=主动处置（约定）：抹累犯前科+停当前计数——
	// 信任名单豁免后旧前科仍会让下次达阈值按升级档执法；黑名单手动封禁
	// 与 autoban 累犯是双重处置，同样中断。预置名单手动封禁走同一路径。
	// 累犯行删除与名单写入同事务（事务外 DELETE 会与持写锁的本事务争
	// SQLITE_BUSY；同事务原子提交/回滚，处置语义不分裂），复用单条删除
	// 服务的事务形态（DeleteAutobanRecidivismFrom，与 DELETE 端点同一 SQL
	// 单源）。identity 经 AutobanEntryIdentity 归一，与 merge 记账键同形。
	if err := services.DeleteAutobanRecidivismFrom(caddyWriteCtx(c), tx, services.AutobanEntryIdentity(req.Value)); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// 清桶/建议剔除经 AutobanForgetIPs 单一入口（与 remove-ip/差集保存同族；
	// 纯内存操作无库锁）。先于提交无回滚副作用（同 remove-ip 路径口径）：
	// 事务失败回滚时计数桶已清只重置旧计数，新流量重新计数，不产生行为分叉。
	// 幂等 no-op 路径（生效条目已在）在上方提前返回，不经过本清理。
	services.AutobanForgetIPs([]string{req.Value})

	// 覆盖已到期条目的动作在审计中显式区分（不是「新增」）——响应仍为
	// added:true（该 IP 已进入生效集），审计标签与之一致地表述为「新增
	// （覆盖已到期条目）」：同一动作不再出现「新增」与「覆盖」两种口径。
	actionLabel := "新增"
	if !added {
		actionLabel = "新增（覆盖已到期条目）"
	}
	if h.tryIPListHotPathApply(c, tx, listID, true, txApplyFinish{
		Resource: "IP 地址列表", AuditAction: "写入",
		Notify:      &notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "变更了条目", "3": listName}},
		AuditDetail: fmt.Sprintf("名称：%s（#%s）追加 IP %s（%s，现共 %d 条）", listName, id, req.Value, actionLabel, len(entries)),
		SuccessMsg:  apimsg.T("security.ipListEntryAdded"), MessageKey: "security.ipListEntryAdded",
		Data: gin.H{"added": true},
	}) {
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "IP 地址列表", AuditAction: "写入",
		// 全量链回退必须发事件（与上方热路径同参数）。
		Notify:      &notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "变更了条目", "3": listName}},
		AuditDetail: fmt.Sprintf("名称：%s（#%s）追加 IP %s（%s，现共 %d 条）", listName, id, req.Value, actionLabel, len(entries)),
		SuccessMsg:  apimsg.T("security.ipListEntryAdded"), MessageKey: "security.ipListEntryAdded",
		Data: gin.H{"added": true},
	})
}

// BatchAddIPsToList POST /security/ip-lists/:id/ips/batch 原子批量向地址列表追加条目：
// 所有值先在同一事务内完成 IP/CIDR 合法性全量校验——任一非法立即回滚零落库（不留下前半批），
// 已生效条目与批次内重复项幂等跳过；全部成功才一次 UPDATE 并复用单条相同的投影热路径/全量
// 重载/审计/通知收尾。自动封禁预置名单允许手动追加（备注手动封禁），其余系统名单只读拒绝。
func (h *Handlers) BatchAddIPsToList(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressIpListWrite") {
		return
	}
	id := c.Param("id")
	listID, idOK := parsePositiveNumericID(id)
	if !idOK {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpListId"))
		return
	}
	var req struct {
		Values []string `json:"values"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil || len(req.Values) == 0 || len(req.Values) > 2000 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()

	// 事务外先行形态预检（无副作用快速失败）。
	cleaned := make([]string, 0, len(req.Values))
	seenInput := map[string]bool{}
	for _, raw := range req.Values {
		v := strings.TrimSpace(raw)
		if !validIPOrCIDR(v) {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpCidr", v))
			return
		}
		if !seenInput[v] {
			seenInput[v] = true
			cleaned = append(cleaned, v)
		}
	}

	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	var entriesJSON, listName string
	var system int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COALESCE(name,''), COALESCE(entries,'[]'), COALESCE(system,0) FROM security_ip_lists WHERE id=?", id).Scan(&listName, &entriesJSON, &system); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.ipListNotFound"))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if system != 0 && listName != services.AutobanPresetListName {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.builtinIpListReadOnly"))
		return
	}
	entriesJSON = normalizeIPListEntriesJSON(entriesJSON)
	var entries []models.IPListEntry
	if err := json.Unmarshal([]byte(entriesJSON), &entries); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.ipListEntriesCorruptedOnEntryChange"))
		return
	}
	newEntryRemark := "事件处置"
	if system != 0 {
		newEntryRemark = services.AutobanManualUnbanRemark
	}
	nowStr := time.Now().UTC().Format("2006-01-02 15:04:05")
	addedCount := 0
	skippedCount := len(req.Values) - len(cleaned)
	changedValues := make([]string, 0, len(cleaned))
	entryIndexByValue := make(map[string]int, len(entries))
	for i, entry := range entries {
		if _, ok := entryIndexByValue[entry.Value]; !ok {
			entryIndexByValue[entry.Value] = i
		}
	}
	activeCount := len(services.AutobanActiveEntries(entries))
	for _, value := range cleaned {
		foundIdx, exists := entryIndexByValue[value]
		if !exists {
			foundIdx = -1
		}
		if foundIdx >= 0 {
			if len(services.AutobanActiveEntries([]models.IPListEntry{entries[foundIdx]})) > 0 {
				skippedCount++
				continue
			}
		}
		// 覆盖已到期条目与全新追加同为净增生效，统一先过上限门再累加 activeCount。
		if activeCount+1 > ipListMaxEntries {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.ipListActiveEntryLimitReached", ipListMaxEntries))
			return
		}
		if foundIdx >= 0 {
			entries[foundIdx] = models.IPListEntry{Value: value, Remark: newEntryRemark, CreatedAt: nowStr}
		} else {
			entries = append(entries, models.IPListEntry{Value: value, Remark: newEntryRemark, CreatedAt: nowStr})
		}
		activeCount++
		addedCount++
		changedValues = append(changedValues, value)
	}
	if addedCount == 0 {
		// 全部重复：零写入直接回滚，返回幂等计数。
		_ = tx.Rollback()
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"added": 0, "skipped": skippedCount}})
		return
	}
	mergedJSON, err := json.Marshal(entries)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if _, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_ip_lists SET entries=?, updated_by=?, updated_at=datetime('now') WHERE id=?`, string(mergedJSON), int(contextUserID(c)), id); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	for _, v := range changedValues {
		if err := services.DeleteAutobanRecidivismFrom(caddyWriteCtx(c), tx, services.AutobanEntryIdentity(v)); err != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
			return
		}
	}
	services.AutobanForgetIPs(changedValues)

	detail := fmt.Sprintf("名称：%s（#%s）批量追加 IP %d 条（跳过重复 %d 条，现共 %d 条）", listName, id, addedCount, skippedCount, len(entries))
	finish := txApplyFinish{
		Resource: "IP 地址列表", AuditAction: "写入",
		Notify:      &notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "变更了条目", "3": listName}},
		AuditDetail: detail,
		SuccessMsg:  apimsg.T("security.ipListEntryAdded"), MessageKey: "security.ipListEntryAdded",
		Data: gin.H{"added": addedCount, "skipped": skippedCount},
	}
	if h.tryIPListHotPathApply(c, tx, listID, true, finish) {
		return
	}
	h.finishTxApply(c, tx, finish)
}

// sameIPListEntryValue 判等 IP 名单条目：地址按 netip 规范化（忽略 IPv6 十六进制
// 大小写与压缩写法差异）比较，非 IP/CIDR 形态回退原字符串精确比较。
func sameIPListEntryValue(a, b string) bool {
	if a == b {
		return true
	}
	pa, errA := netip.ParseAddr(a)
	pb, errB := netip.ParseAddr(b)
	if errA != nil || errB != nil {
		return false
	}
	return pa.Unmap() == pb.Unmap()
}

// RemoveIPFromList POST /security/ip-lists/:id/remove-ip 从地址列表移除单条 IP
// （弹框重构配套端点，约定：加入/移除统一走地址列表，内置威胁
// 名单只读）。与追加幂等对称：值不在名单时 200 {removed:false}（重复移除
// 无害）；成功移除 200 {removed:true}。移除/追加经 finishTxApply 同链触发
// 引用策略重载。
func (h *Handlers) RemoveIPFromList(c *gin.Context) {
	if rejectWriteDuringImport(c, "backup.importInProgressIpListWrite") {
		return
	}
	id := c.Param("id")
	listID, idOK := parsePositiveNumericID(id)
	if !idOK {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpListId"))
		return
	}
	var req models.AddIPToListRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.invalidRequestParams"))
		return
	}
	// 名单写路径统一持锁（同文件 Create/Update/Delete/Add 均持，
	// 唯本端点历史新增时漂移漏锁——apply 与持锁写并发交错可丢配置更新）
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	if !validIPOrCIDR(req.Value) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.invalidIpCidr", req.Value))
		return
	}
	tx, err := beginCaddyWriteTx(c)
	if err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.dbTransactionBeginFailed"))
		return
	}
	defer tx.Rollback()
	var entriesJSON, listName string
	var system int
	if err := tx.QueryRowContext(caddyWriteCtx(c), "SELECT COALESCE(name,''), COALESCE(entries,'[]'), COALESCE(system,0) FROM security_ip_lists WHERE id=?", id).Scan(&listName, &entriesJSON, &system); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.ipListNotFound"))
			return
		}
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if system != 0 {
		// 例外：自动封禁预置名单允许条目管理（删除条目即解封——
		// 2026-10-15 约定：无抑制窗口，IP 重新达标会被再次封禁）；
		// 威胁情报名单保持只读。
		if listName != services.AutobanPresetListName {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.builtinIpListReadOnly"))
			return
		}
	}
	entriesJSON = normalizeIPListEntriesJSON(entriesJSON)
	var entries []models.IPListEntry
	if err := json.Unmarshal([]byte(entriesJSON), &entries); err != nil {
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.ipListEntriesCorruptedOnEntryChange"))
		return
	}
	kept := make([]models.IPListEntry, 0, len(entries))
	removed := false
	for _, entry := range entries {
		// 按 value 移除**所有**同值条目（旧实现!removed 门只删
		// 第一条，重复行残留需多次操作；前端已有重复行入口，端点侧收敛）。
		if sameIPListEntryValue(entry.Value, req.Value) {
			removed = true
			continue
		}
		kept = append(kept, entry)
	}
	if !removed {
		// 幂等无损路径：事务内无写语句，回滚即「确定未变更」（同追加侧）。
		_ = tx.Rollback()
		c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"removed": false}})
		return
	}
	// 删后形态若使任一启用 allow 策略的生效集合为空，
	// 拒绝移除（409）；只有策略 inline 或其他引用名单仍有条目时才允许清空。
	// 判据必须用**过滤到期后**的有效集合——导入/带外
	// 名单可含 expires_at，移除最后一个未到期条目后仅剩过期条目，原始 len>0
	// 会绕过守卫；渲染侧（AutobanActiveEntries）的生效集合已为空。
	keptValues := make([]string, 0, len(kept))
	for _, entry := range services.AutobanActiveEntries(kept) {
		if entry.Value != "" {
			keptValues = append(keptValues, entry.Value)
		}
	}
	if len(keptValues) == 0 {
		blocked, berr := allowEmptyingBlockedByPolicies(tx, listID, keptValues)
		if berr != nil {
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.ipListReferencesValidateFailed", berr))
			return
		}
		if blocked {
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "security.ipListEntryRemovalWouldEmptyWhitelist"))
			return
		}
	}
	mergedJSON, err := json.Marshal(kept)
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	if _, err := tx.ExecContext(caddyWriteCtx(c), `UPDATE security_ip_lists SET entries=?, updated_by=?, updated_at=datetime('now') WHERE id=?`, string(mergedJSON), int(contextUserID(c)), id); err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	// （约定「删除即解封」语义闭环）：预置名单移除条目
	// 即解封——同步清零该 IP 计数桶（经 services.AutobanForgetIPs 单一入口，
	// 与差集保存路径同族收敛）。不清桶则窗口内旧计数让 autoban 下一轮在零
	// 新流量下立即重封，解封被 ≤1 tick 撤销。清桶先于提交无回滚副作用：事务
	// 失败回滚时条目仍在名单，merge 的已在名单过滤使空桶无行为影响。
	if listName == services.AutobanPresetListName {
		services.AutobanForgetIPs([]string{req.Value})
	}
	if h.tryIPListHotPathApply(c, tx, listID, true, txApplyFinish{
		Resource: "IP 地址列表", AuditAction: "写入",
		Notify:      &notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "变更了条目", "3": listName}},
		AuditDetail: fmt.Sprintf("名称：%s（#%s）移除 IP %s（现共 %d 条）", listName, id, req.Value, len(kept)),
		SuccessMsg:  apimsg.T("security.ipListEntryRemoved"), MessageKey: "security.ipListEntryRemoved",
		Data: gin.H{"removed": true},
	}) {
		return
	}
	h.finishTxApply(c, tx, txApplyFinish{
		Resource: "IP 地址列表", AuditAction: "写入",
		// 全量链回退必须发事件（与上方热路径同参数）。
		Notify:      &notify.Event{Type: notify.EvtIPListChanged, Fields: map[string]string{"1": c.GetString("username"), "2": "变更了条目", "3": listName}},
		AuditDetail: fmt.Sprintf("名称：%s（#%s）移除 IP %s（现共 %d 条）", listName, id, req.Value, len(kept)),
		SuccessMsg:  apimsg.T("security.ipListEntryRemoved"), MessageKey: "security.ipListEntryRemoved",
		Data: gin.H{"removed": true},
	})
}

// ipListCommitTxForTest 仅测试注入 commit 失败（nil=生产直通）。测试实现应
// 先回滚事务再返回错误，确保恢复逻辑读到已提交视图。
var ipListCommitTxForTest func(*sql.Tx) error

func commitIPListTx(tx *sql.Tx) error {
	if ipListCommitTxForTest != nil {
		return ipListCommitTxForTest(tx)
	}
	if txCommitForTest != nil {
		return txCommitForTest(tx)
	}
	return tx.Commit()
}

// publishTxApplyNotify 发布收尾事件（f.Notify 为空则跳过）。热路径与全量
// 链同口径：只有事务真正提交（成功/退化提交）后发布，渲染拒绝/提交失败不发。
func publishTxApplyNotify(f txApplyFinish) {
	if f.Notify != nil {
		notifyPublish(*f.Notify)
	}
}

// tryIPListHotPathApply 名单-only 变更的投影热路径（2026-10-15 约定）。
// 资格 = 条目实际变化 ∧ 被启用策略引用 ∧ 被受信代理/CRS 排除引用面覆盖
// （引用面判定单源 IPListsReferencedByEnabledPolicy，补全
// trusted_proxy_range_refs 与 crs_excluded_rules scope=ip/list 的 ListRefs；
// tp.txt 经 http.ip_sources.lb_file ≤1s stat 热感知）。
// 资格内以事务视图渲染重写投影文件（原子 tmp+rename）并按三态收敛
// （IPListProjectionOutcome）
//   - Converged：提交+业务审计+热路径说明（零 /load，@ipListFast 匹配器
//     ≤1s stat 热感知；不落「重载」审计——审计真实性）；
//   - NeedForce：本轮渲染物化了证书文件而 JSON 字节一致——强制重载收敛
//     （ApplyConfigFromTxCertAwareForce，击穿 errSameConfig），收尾镜像
//     finishTxApply 三分支，落「重载」审计（确有真实重载）；
//   - Fallback / 渲染被拒 / 运行配置不可读：返回 false 落回 finishTxApply
//     全量链（拒绝同口径 400+回滚）。
//
// 已持 caddyOpMu（=CaddyOpLock，调用方写路径临界区），渲染与 /load 永不交错。
// 返回 true = 请求已终结（调用方立即 return）。
func (h *Handlers) tryIPListHotPathApply(c *gin.Context, tx *sql.Tx, listID int64, entriesChanged bool, f txApplyFinish) bool {
	if !entriesChanged {
		return false // 元数据-only 变更零发射面影响，维持既有全量链（同字节短路）
	}
	if listID <= 0 {
		return false
	}
	if !services.IPListsReferencedByEnabledPolicy([]int{int(listID)}) {
		return false
	}
	hot, err := h.caddyService.RefreshIPListProjectionsFromTxInLock(tx)
	if err != nil {
		return false
	}
	if hot == services.ProjectionFallback {
		// 发射面变化/运行配置不可读 → 回退既有全量链（非强制形态足够：字节
		// 不一致时真实 /load 必然发生，errSameConfig 不可能短路）。
		return false
	}
	if hot == services.ProjectionNeedForce {
		// 本轮渲染经 MaterializeCertPairs 物化了证书文件
		// 而配置 JSON 字节一致——零 /load 收尾会把新证书留在磁盘、旧证书留在
		// Caddy 内存。走强制重载收敛：ApplyConfigFromTxCertAwareForce
		// 以同一事务视图渲染+强制 /load（must-revalidate 击穿
		// errSameConfig），收尾分支镜像 finishTxApply 三分支（拒绝回滚/系统
		// 失败退化提交/成功提交），重载审计照常落「重载」行（审计真实性：
		// 本次确有真实重载）。
		hotMeta := reloadAuditMetaFor(c, "manual")
		hotMeta.Detail = services.AuditTextDetail("audit.hotPathCertMaterialized")
		appliedConfig, applyErr := h.caddyService.ApplyConfigFromTxCertAwareForce(tx, hotMeta)
		if applyErr != nil {
			if services.IsConfigRejected(applyErr) {
				// 强制被拒=tx 回滚——refresh 渲染已按
				// 未提交条目重写投影，磁盘回退到已提交态（证书物化内容本即已提交
				// PEM，物化无需撤销；见 RollbackIPListProjectionsToCommittedInLock 披露）。
				h.caddyService.RollbackIPListProjectionsToCommittedInLock()
				recordAudit(c, f.AuditAction+"失败", f.Resource, caddyFailureAuditDetail(services.AuditTextPart("audit.caddyConfigCheckFailed"), applyErr))
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "security.caddyValidationFailedNotSaved", f.Resource, applyErr.Error()))
				return true
			}
			// 传输/系统失败 → 退化语义（与 finishTxApply 同口径）：提交 + 业务审计 + 重载失败审计
			// + caddy_apply_error 标记 + 200 带告警（与 finishTxApply 同口径）。
			if err := commitIPListTx(tx); err != nil {
				recovery := h.recoverCommittedViewAfterCommitFailure(tx)
				// 恢复失败=运行配置可能停留候选且 DB 已回滚——横幅必须落盘
				// （看门狗只比对路由 @id，名单/证书变化不触发漂移->分叉不可见）。
				// 本条 apply 已失败，不得补「重载」审计。
				h.recordPostCommitRestoreFailure(commitSaveFailedSubject, err, recovery.runtime, recovery.db)
				joined := errors.Join(err, recovery.err())
				recordAudit(c, f.AuditAction+"失败", f.Resource, caddyFailureAuditDetail(services.AuditTextPart("audit.commitUncertain"), joined))
				c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.commitResultUncertainWithDetail", joined.Error()))
				return true
			}
			// 退化提交（DB 已提交、运行配置未生效）与 finishTxApply 同一横幅
			// 形态：「已保存但未生效」；失败横幅的「旧配置已保留」会被误读为
			// 未保存 → 重复提交。200 响应与 finishTxApply 同口径经
			// RedactCaddyAdminEndpoint 脱敏（/load 传输错误携带 admin 地址）。
			h.recordCaddyApplySavedNotLive(applyErr)
			recordAudit(c, f.AuditAction, f.Resource, services.AuditRawDetail(f.AuditDetail) /* audit-detail raw */)
			// 退化提交（DB 已提交）与 finishTxApply 成功分支同口径发布事件。
			publishTxApplyNotify(f)
			services.Logf("warn", "IP 名单热路径：%s（#%d）投影已重写，证书物化触发的强制重载失败: %v", f.Resource, listID, applyErr)
			status := f.SuccessStatus
			if status == 0 {
				status = http.StatusOK
			}
			c.JSON(status, apimsg.Envelope(0, "security.savedButCaddyApplyFailed", f.SuccessMsg, services.RedactCaddyAdminEndpoint(applyErr.Error())).WithData(f.Data))
			return true
		}
		if err := commitIPListTx(tx); err != nil {
			recovery := h.recoverCommittedViewAfterCommitFailure(tx)
			// 强制 /load 已真实成功——通过重载方法回执落盘一次重载记录。
			h.caddyService.RecordPendingReloadAudit(tx)
			h.recordPostCommitRestoreFailure(commitSaveFailedSubject, err, recovery.runtime, recovery.db)
			joined := errors.Join(err, recovery.err())
			recordAudit(c, f.AuditAction+"失败", f.Resource, caddyFailureAuditDetail(services.AuditTextPart("audit.commitUncertain"), joined))
			c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.commitResultUncertainWithDetail", joined.Error()))
			return true
		}
		h.caddyService.PersistLastGoodBytesInLock(appliedConfig)
		h.recordCaddyApplyResult(nil)
		recordAudit(c, f.AuditAction, f.Resource, services.AuditRawDetail(f.AuditDetail) /* audit-detail raw */)
		h.caddyService.RecordPendingReloadAudit(tx)
		publishTxApplyNotify(f)
		services.Logf("info", "IP 名单热路径：%s（#%d）投影文件已重写；本轮渲染物化了证书文件，已强制重载收敛", f.Resource, listID)
		status := f.SuccessStatus
		if status == 0 {
			status = http.StatusOK
		}
		c.JSON(status, models.APIResponse{Code: 0, Message: f.SuccessMsg, MessageKey: f.MessageKey, Data: f.Data})
		return true
	}
	// 热路径收尾：镜像 finishTxApply 成功分支，但零 /load（无重载审计）。
	if err := commitIPListTx(tx); err != nil {
		// 提交失败后 database/sql 已把 Tx 标记为 done、不再调用 driver.Rollback：
		// SQLite 的 deferred 约束/IO 类失败会让底层事务保持活动（写锁滞留，
		// 刚归还的池连接仍可见未提交数据）。统一走 rollbackLeakedTx 补发
		// ROLLBACK，再从已提交 DB 视图重写投影；本分支没有 /load 副作用，
		// 保持零重载恢复语义。不得自造 tx.Rollback 分支——那会吞掉 ErrTxDone
		// 且泄漏事务无人释放。
		rollbackLeakedTx()
		h.caddyService.RollbackIPListProjectionsToCommittedInLock()
		recordAudit(c, f.AuditAction+"失败", f.Resource, services.FormatAuditDetail(services.AuditRawPart(commitUncertainLabel) /* audit-detail raw */, services.AuditRawPart(err.Error()), services.AuditResultPart("failure")))
		c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "common.commitResultUncertainWithDetail", err.Error()))
		return true
	}
	h.recordCaddyApplyResult(nil) // 比对证实运行配置=已提交 DB 视图，清除既往失败标记
	recordAudit(c, f.AuditAction, f.Resource, services.AuditRawDetail(f.AuditDetail) /* audit-detail raw */)
	publishTxApplyNotify(f)
	services.Logf("info", "IP 名单热路径：%s（#%d）投影文件已重写，零 Caddy 重载（匹配器 ≤1s 热感知生效）", f.Resource, listID)
	status := f.SuccessStatus
	if status == 0 {
		status = http.StatusOK
	}
	c.JSON(status, models.APIResponse{Code: 0, Message: f.SuccessMsg, MessageKey: f.MessageKey, Data: f.Data})
	return true
}

// ExportIPList GET /security/ip-lists/:id/export：名单导出为 TXT（每行
// 「IP/CIDR 备注」，备注为空仅 IP）。自定义名单读 DB entries；威胁名单
// （entries 空）回退读 .iplist 文件条目（无备注列，仅 IP）。文本附件下载
// ，读路径全员可用（business 组）。
func (h *Handlers) ExportIPList(c *gin.Context) {
	id := c.Param("id")
	// 已声明例外：本端点容忍非规范数字路由段（"5.0" 经 SQLite 亲和命中
	// id=5）——文本附件下载无歧义面，且文件名取库内行 ID 而非路由段。
	// 详情读路径（GetIPList）与全部写路径已统一 parsePositiveNumericID 400 门，
	// 此处刻意不加（ExportIPList 容忍形态回归钉测：
	// TestExportIPList_filenameUsesListRowID）。
	var name, entriesJSON string
	var system int
	// 文件名恒为「名单 ID」形态——此前以 name 非空作
	// 条件却仍用 id 组名，死分支误导（阅读者以为名称参与文件名）。取库内行 ID
	// 而非路由段，避免非规范路由段（"5.0"）导出成 ip-list-0.txt。
	var listID int64
	err := db.DB.QueryRowContext(c.Request.Context(),
		`SELECT id, COALESCE(name,''), COALESCE(entries,'[]'), COALESCE(system,0) FROM security_ip_lists WHERE id=?`, id).
		Scan(&listID, &name, &entriesJSON, &system)
	if errors.Is(err, sql.ErrNoRows) {
		c.JSON(http.StatusNotFound, apimsg.Envelope(404, "security.ipListNotFound"))
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "common.serverInternalError", err))
		return
	}
	var entries []models.IPListEntry
	if system == 1 && services.IsThreatSystemListName(name) {
		// 威胁名单以 .iplist/.fast 代际文件为唯一真相；DB entries 可能
		// 是文件化前遗留内容，不得优先导出。文件缺失按空导出。
		vals, ferr := services.ReadThreatIplistForUI(name)
		if ferr != nil {
			// 只有「文件不存在」按空导出；读取/解析
			// 故障必须显式 500——否则调用方拿到 200 空文件无法区分「名单为空」，
			// 与同域读端点（GetIPList）的失败口径一致。
			services.Logf("error", "导出威胁名单 %q 读取失败: %v", name, ferr)
			c.JSON(http.StatusInternalServerError, securityErrKeyed(http.StatusInternalServerError, "security.threatListFileReadFailed", ferr))
			return
		}
		entries = make([]models.IPListEntry, 0, len(vals))
		for _, v := range vals {
			entries = append(entries, models.IPListEntry{Value: v})
		}
	} else {
		// 自定义/自动封禁/爬虫名单：DB entries（空串按空导出，畸形显式 500——
		// 200 空文件无法与「名单为空」区分，与 GetIPList/威胁导出同口径）。
		if strings.TrimSpace(entriesJSON) != "" {
			if err := json.Unmarshal([]byte(entriesJSON), &entries); err != nil {
				services.Logf("error", "导出名单 %q entries 解析失败: %v", name, err)
				c.JSON(http.StatusInternalServerError, apimsg.Envelope(500, "security.ipListEntriesCorruptedOnExport"))
				return
			}
		}
	}
	var b strings.Builder
	for _, e := range entries {
		v := strings.TrimSpace(e.Value)
		if v == "" {
			continue
		}
		b.WriteString(v)
		if remark := strings.TrimSpace(e.Remark); remark != "" {
			b.WriteString(" ")
			b.WriteString(remark)
		}
		b.WriteString("\n")
	}
	filename := "ip-list-" + strconv.FormatInt(listID, 10) + ".txt"
	c.Header("Content-Disposition", `attachment; filename="`+filename+`"`)
	c.Data(http.StatusOK, "text/plain; charset=utf-8", []byte(b.String()))
}
