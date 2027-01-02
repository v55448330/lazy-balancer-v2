package services

// 商业规则包 .lbpack 密文包的主→从分发与手动同步诚实状态支撑：
// - 快照只携带被 rule_pack_refs 引用且主端已安装包的轻量引用（PackID/Version/SHA256/Size），
//   密文包体不塞进每次快照 canonical；从端按需复用受信任的集群机器端点
//   （/api/v1/cluster/sync/waf-files?kind=rulepacks，已有集群令牌鉴权 + requireMaster +
//   机器端点限流 + TOFU/HMAC 链路）拉取包体字节，先核对快照引用 SHA-256 与大小，
//   再交既有 entitlement.InstallRulePack 验签、解密并原子落盘（不裸写规则文本）。
// - 幂等：本地文件 SHA 与目录版本均已匹配引用时不拉取、不调用安装器。
// - 非托管本地文件不由本通道删除；旧版本清理交给既有安装器自身的按包收敛语义。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// ClusterRulePackFile 是规则包按需包体内的单个密文包条目（Content 原始字节由
// encoding/json 编码为 base64；仅加密态字节离开主端）。
type ClusterRulePackFile struct {
	PackID  string `json:"pack_id"`
	Version string `json:"version"`
	Sha256  string `json:"sha256"`
	Content []byte `json:"content"`
}

// ClusterRulePackBundle 是主端按需下发的规则包包体集合。
type ClusterRulePackBundle struct {
	Packs []ClusterRulePackFile `json:"packs"`
}

const (
	// maxClusterRulePackBytes 单个 .lbpack 密文包原始字节上限。
	maxClusterRulePackBytes int64 = 64 << 20
	// maxClusterRulePackBundleBodyBytes 按需包体 JSON 响应体上限（含 base64 膨胀）。
	maxClusterRulePackBundleBodyBytes int64 = 128 << 20
)

// clusterRulePacksDir 与 Pro provider 的 packsDir 同一解析口径
// （LBPRO_DATA_DIR/license/rulepacks，未设 env 时 /app/data/license/rulepacks）。
func clusterRulePacksDir() string {
	base := strings.TrimSpace(os.Getenv("LBPRO_DATA_DIR"))
	if base == "" {
		base = "/app/data"
	}
	return filepath.Join(base, "license", "rulepacks")
}

// validClusterPackToken 校验包 ID / 版本号能否安全拼进文件名，防路径穿越。
func validClusterPackToken(s string) bool {
	if s == "" || len(s) > 128 || s == "." || s == ".." || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			continue
		default:
			return false
		}
	}
	return true
}

// rulePackDirSignature 返回已安装 .lbpack 文件的廉价 stat 签名，并入快照缓存键，
// 使规则包版本原地更新（即便未 bump cluster_version）也能失效快照引用缓存。
func rulePackDirSignature() string {
	if !RulePackFeatureEnabled() {
		return ""
	}
	entries, err := os.ReadDir(clusterRulePacksDir())
	if err != nil {
		return ""
	}
	var parts []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".lbpack") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s:%d:%d", entry.Name(), info.Size(), info.ModTime().UnixNano()))
	}
	return strings.Join(parts, ";")
}

// referencedRulePackIDs 从 security_policies 快照 JSON 提取全部引用的 PackID 集合。
func referencedRulePackIDs(policiesRaw json.RawMessage) map[string]bool {
	if len(policiesRaw) == 0 {
		return nil
	}
	var rows []map[string]interface{}
	if err := json.Unmarshal(policiesRaw, &rows); err != nil {
		Logf("warn", "解析快照 security_policies 以收集规则包引用失败: %v", err)
		return nil
	}
	wanted := map[string]bool{}
	for _, row := range rows {
		rawText, ok := row["rule_pack_refs"].(string)
		if !ok || strings.TrimSpace(rawText) == "" {
			continue
		}
		selections, err := ParseRulePackSelections(rawText)
		if err != nil {
			Logf("warn", "策略规则包选择无法解析，跳过其包体引用收集: %v", err)
			continue
		}
		for _, sel := range selections {
			if validClusterPackToken(sel.PackID) {
				wanted[sel.PackID] = true
			}
		}
	}
	if len(wanted) == 0 {
		return nil
	}
	return wanted
}

// buildClusterRulePackRefs 收集策略 rule_pack_refs 引用且主端已安装落盘的包引用
// （按 PackID 排序保证快照 canonical/指纹确定）。主端未安装某引用包时该包不进
// 引用清单（主端自身渲染缺包错误不在此处掩盖，从端渲染有缺包容错兜底）。
func buildClusterRulePackRefs(policiesRaw json.RawMessage) []models.ClusterRulePackRef {
	if !RulePackFeatureEnabled() {
		return nil
	}
	wanted := referencedRulePackIDs(policiesRaw)
	if len(wanted) == 0 {
		return nil
	}
	dir := clusterRulePacksDir()
	var refs []models.ClusterRulePackRef
	for _, info := range entitlement.RulePackCatalog() {
		if !wanted[info.PackID] || !validClusterPackToken(info.PackID) || !validClusterPackToken(info.Version) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, info.PackID+"-"+info.Version+".lbpack"))
		if err != nil || len(raw) == 0 || int64(len(raw)) > maxClusterRulePackBytes {
			Logf("warn", "已安装规则包 %s@%s 密文文件读取失败或尺寸异常，暂不纳入集群引用: %v", info.PackID, info.Version, err)
			continue
		}
		sum := sha256.Sum256(raw)
		refs = append(refs, models.ClusterRulePackRef{
			PackID: info.PackID, Version: info.Version,
			Sha256: hex.EncodeToString(sum[:]), Size: int64(len(raw)),
		})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].PackID < refs[j].PackID })
	return refs
}

// BuildClusterRulePackBundleResponse 构建主端按需规则包端点的响应体：返回主端
// 当前全部已安装且文件可读的密文包；从端只按自身快照引用挑选并核验对应条目。
// 无可用包或序列化失败返回 nil（端点回 404，与 WAF bundle 一致）。
func BuildClusterRulePackBundleResponse() []byte {
	if !RulePackFeatureEnabled() {
		return nil
	}
	dir := clusterRulePacksDir()
	catalog := entitlement.RulePackCatalog()
	packs := make([]ClusterRulePackFile, 0, len(catalog))
	for _, info := range catalog {
		if !validClusterPackToken(info.PackID) || !validClusterPackToken(info.Version) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, info.PackID+"-"+info.Version+".lbpack"))
		if err != nil || len(raw) == 0 || int64(len(raw)) > maxClusterRulePackBytes {
			continue
		}
		sum := sha256.Sum256(raw)
		packs = append(packs, ClusterRulePackFile{
			PackID: info.PackID, Version: info.Version,
			Sha256: hex.EncodeToString(sum[:]), Content: raw,
		})
	}
	if len(packs) == 0 {
		return nil
	}
	sort.Slice(packs, func(i, j int) bool { return packs[i].PackID < packs[j].PackID })
	body, err := json.Marshal(models.APIResponse{Code: 0, Data: ClusterRulePackBundle{Packs: packs}})
	if err != nil {
		Logf("error", "序列化集群规则包包体失败: %v", err)
		return nil
	}
	return body
}

// localRulePackInstalledForSelection 判断本地目录是否已有满足该 selection 版本要求的包。
func localRulePackInstalledForSelection(sel entitlement.RulePackSelection) bool {
	for _, info := range entitlement.RulePackCatalog() {
		if info.PackID != sel.PackID {
			continue
		}
		if sel.Version == "" || info.Version == sel.Version {
			return true
		}
	}
	return false
}

// localRulePackRefConverged 判断本地文件与 provider 目录均已与引用一致（SHA 与版本双核对）。
func localRulePackRefConverged(ref models.ClusterRulePackRef, catalog []entitlement.RulePackInfo) bool {
	catOK := false
	for _, info := range catalog {
		if info.PackID == ref.PackID && info.Version == ref.Version {
			catOK = true
			break
		}
	}
	if !catOK {
		return false
	}
	raw, err := os.ReadFile(filepath.Join(clusterRulePacksDir(), ref.PackID+"-"+ref.Version+".lbpack"))
	if err != nil {
		return false
	}
	sum := sha256.Sum256(raw)
	return strings.EqualFold(hex.EncodeToString(sum[:]), ref.Sha256)
}

// fetchClusterRulePackBundle 从主节点按需拉取规则包密文包体（复用 waf-files 机器
// 端点与既有 s.do 传输/TOFU 客户端，带传输截止与体积上限）。
func (s *SyncService) fetchClusterRulePackBundle(ctx context.Context) (*ClusterRulePackBundle, error) {
	callCtx, cancel := newClusterTransferContext(ctx)
	defer cancel()
	var masterURL, token string
	if err := s.db.QueryRowContext(callCtx, `SELECT COALESCE(master_url,''), COALESCE(cluster_token,'') FROM global_config WHERE id=1`).Scan(&masterURL, &token); err != nil {
		return nil, fmt.Errorf("读取主节点地址: %w", err)
	}
	req, err := http.NewRequestWithContext(callCtx, http.MethodGet, strings.TrimRight(masterURL, "/")+"/api/v1/cluster/sync/waf-files?kind=rulepacks", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Cluster-Token", token)
	resp, err := s.do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取规则包包体: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return nil, fmt.Errorf("拉取规则包包体失败(%d): %s", resp.StatusCode, string(truncateValidUTF8Tail(body)))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxClusterRulePackBundleBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("读取规则包包体: %w", err)
	}
	if int64(len(body)) > maxClusterRulePackBundleBodyBytes {
		return nil, fmt.Errorf("规则包包体超过 %dMB 上限，已拒绝", maxClusterRulePackBundleBodyBytes>>20)
	}
	var envelope struct {
		Code int                   `json:"code"`
		Data ClusterRulePackBundle `json:"data"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("解析规则包包体: %w", err)
	}
	if envelope.Code != 0 {
		return nil, fmt.Errorf("规则包包体响应错误码 %d", envelope.Code)
	}
	return &envelope.Data, nil
}

// syncRulePacksForSnapshot 在从端快照事务提交前把引用涉及的缺失/过期规则包安装到
// 本地。任一缺失包拉取失败、SHA 不符或验签/安装失败都会返回错误，使调用方回滚
// 快照事务并记录 last_sync_error，不把引用了缺包的策略推进到坏状态。
func (s *SyncService) syncRulePacksForSnapshot(ctx context.Context, refs []models.ClusterRulePackRef) (bool, error) {
	if len(refs) == 0 || !RulePackFeatureEnabled() {
		return false, nil
	}
	// 去重并校验引用形状（快照已过 HMAC 验签，畸形引用直接拒绝本轮 apply）。
	unique := map[string]models.ClusterRulePackRef{}
	for _, ref := range refs {
		if !validClusterPackToken(ref.PackID) || !validClusterPackToken(ref.Version) ||
			ref.Size <= 0 || ref.Size > maxClusterRulePackBytes || len(ref.Sha256) != 64 {
			return false, fmt.Errorf("规则包引用参数非法: %+v", ref)
		}
		if _, err := hex.DecodeString(ref.Sha256); err != nil {
			return false, fmt.Errorf("规则包引用摘要非法: %s", ref.PackID)
		}
		if prev, ok := unique[ref.PackID]; ok && (prev.Version != ref.Version || !strings.EqualFold(prev.Sha256, ref.Sha256)) {
			return false, fmt.Errorf("同一策略同步内规则包 %s 出现冲突版本引用", ref.PackID)
		}
		unique[ref.PackID] = ref
	}
	catalog := entitlement.RulePackCatalog()
	var missing []models.ClusterRulePackRef
	for _, ref := range unique {
		if !localRulePackRefConverged(ref, catalog) {
			missing = append(missing, ref)
		}
	}
	if len(missing) == 0 {
		return false, nil
	}
	sort.Slice(missing, func(i, j int) bool { return missing[i].PackID < missing[j].PackID })

	bundle, err := s.fetchClusterRulePackBundle(ctx)
	if err != nil {
		return false, err
	}
	type packKey struct{ id, version string }
	entries := make(map[packKey]ClusterRulePackFile, len(bundle.Packs))
	for _, entry := range bundle.Packs {
		entries[packKey{entry.PackID, entry.Version}] = entry
	}
	for _, ref := range missing {
		entry, ok := entries[packKey{ref.PackID, ref.Version}]
		if !ok {
			return false, fmt.Errorf("主节点规则包包体缺少引用包 %s@%s", ref.PackID, ref.Version)
		}
		if int64(len(entry.Content)) != ref.Size || int64(len(entry.Content)) > maxClusterRulePackBytes {
			return false, fmt.Errorf("规则包 %s@%s 包体大小与快照引用不符", ref.PackID, ref.Version)
		}
		sum := sha256.Sum256(entry.Content)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), ref.Sha256) {
			return false, fmt.Errorf("规则包 %s@%s 包体 SHA-256 与快照引用不符", ref.PackID, ref.Version)
		}
		// 验签、解密与原子落盘全部由既有授权能力安装入口完成。
		if _, err := entitlement.InstallRulePack(entry.Content); err != nil {
			return false, fmt.Errorf("安装规则包 %s@%s 失败: %w", ref.PackID, ref.Version, err)
		}
	}
	// 安装后复核 provider 目录确已加载目标版本（防「落盘但未生效」假安装）。
	after := entitlement.RulePackCatalog()
	for _, ref := range missing {
		if !localRulePackRefConverged(ref, after) {
			return false, fmt.Errorf("规则包 %s@%s 安装后目录或文件校验未通过", ref.PackID, ref.Version)
		}
	}
	Logf("info", "集群同步：已为从节点安装/更新 %d 个商业规则包", len(missing))
	return true, nil
}

// PostApplySyncMarkerError 供手动同步端点在 Pull 正常返回后复核是否仍存在
// 「快照已提交但后置副作用未收敛」补偿标记（apply_ok_reload_failed 等）。
// 后台自动同步的 Pull 语义与标记保留机制完全不变；手动端点据此如实返回失败。
func (s *SyncService) PostApplySyncMarkerError(ctx context.Context) error {
	if s == nil || s.db == nil {
		return nil
	}
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	var stored string
	if err := s.db.QueryRowContext(readCtx, `SELECT COALESCE(last_sync_error,'') FROM global_config WHERE id=1`).Scan(&stored); err != nil {
		return fmt.Errorf("读取同步后置状态失败: %w", err)
	}
	if stored == "" {
		return nil
	}
	msg, _ := decodeSyncError(stored)
	if syncPostCommitMarkerPrefix(msg) != "" {
		return errors.New(msg)
	}
	return nil
}
