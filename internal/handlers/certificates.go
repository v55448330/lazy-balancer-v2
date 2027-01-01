package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/apimsg"
	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/notify"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/services/dnsproviders"
)

// maskedDNSCredentialsSentinel：非 admin 响应中 DNS 凭证值的
// 掩码占位。更新路径识别到全掩码形态按「未提交」处理（保持原值）——前端
// FreeCertificates 的编辑表单会原样回传 GET 到的值。
const maskedDNSCredentialsSentinel = "***"

// certificateConfigNameMaxRunes 与 CA 提供商名称校验同口径（services
// ErrCAProviderNameTooLong=100 rune）。binding:"required" 不拦纯空白，SQLite
// 也不强制 VARCHAR(100)——校验必须在这里做。
const certificateConfigNameMaxRunes = 100

// maxParseCertificateBytes 是证书解析端点（POST /certificates/parse）的请求体
// 上限：入参是 PEM 文本（证书链+私钥），与普通 JSON 配置写端点的「请求体大小」
// 配置项无关——2MB 足以容纳最长链，且对齐 admin-tls inspect 的量级。
const maxParseCertificateBytes = 2 << 20

// maxBatchIssueTargets 是批量签发（{"all":true}）单次目标数上限：该分支在
// 全局 caddyOpMu 内逐目标做查询+upsert/入队（原子性所需），规则数百条时
// 规则写、配置写与 Caddy 启停全部排队且 failed 切片无界。超上限显式 400
// 提示分批执行，而不是静默截断或让全局锁无限期占用。
const maxBatchIssueTargets = 500

// normalizeCertificateConfigName 统一 trim + 非空 + 长度校验，写入 trimmed 值。
func normalizeCertificateConfigName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", errors.New("DNS 配置名称不能为空")
	}
	if len([]rune(name)) > certificateConfigNameMaxRunes {
		return "", fmt.Errorf("DNS 配置名称不能超过 %d 个字符", certificateConfigNameMaxRunes)
	}
	return name, nil
}

// maskDNSCredentialsJSON 把凭证 JSON 串的每个值替换为掩码（保留键形态，
// 前端表单按 provider 字段渲染）。解析失败时整体掩码（防御性）。
func maskDNSCredentialsJSON(raw string) string {
	if raw == "" {
		return ""
	}
	var m map[string]string
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return maskedDNSCredentialsSentinel
	}
	masked := make(map[string]string, len(m))
	for k, v := range m {
		if v == "" {
			masked[k] = ""
			continue
		}
		masked[k] = maskedDNSCredentialsSentinel
	}
	out, err := json.Marshal(masked)
	if err != nil {
		return maskedDNSCredentialsSentinel
	}
	return string(out)
}

// isMaskedDNSCredentials 判断提交的凭证是否为「GET 掩码原样回传」（未改动）。
// 只有**全部值均为掩码哨兵**（且至少一个键）才算未改动。
// 旧口径把空串视为「可以共存」，`{"app_id":"","app_token":"***"}` 被整体吞成未修改
// ——用户显式清空 app_id 的意图静默丢失。含空串/真实值的回传一律走
// mergeMaskedDNSCredentials（空串保留为空 = 显式清空，哨兵逐字段取库值）。
func isMaskedDNSCredentials(m map[string]string) bool {
	if len(m) == 0 {
		return false
	}
	for _, v := range m {
		if v != maskedDNSCredentialsSentinel {
			return false
		}
	}
	return true
}

// mergeMaskedDNSCredentials:部分掩码回传逐字段合并——值为掩码
// 占位的字段取库中原值,非占位取提交值;库中亦无该字段时占位无处可取,
// 返回错误(防掩码串覆盖真实凭证)。
//
// preserveUnsubmitted 控制「提交中缺失的键」语义（与 provider 是否变更绑定）：
//   - true（同一 provider）：缺失键继承库值——稀疏 PATCH 不得静默抹掉未提交的
//     凭证字段。整体缺省 dns_credentials（nil）早已是「保持」语义，字段缺省却
//     「删除」会让同一端点两种缺省含义相反。
//   - false（provider 变更）：不继承旧 provider 的字段——旧键（如 auth_mode）
//     混入新 provider 载荷会被凭据归一误判为旧模式，导致保存失败或语义漂移。
func mergeMaskedDNSCredentials(submitted, stored map[string]string, preserveUnsubmitted bool) (map[string]string, error) {
	merged := make(map[string]string, len(submitted)+len(stored))
	if preserveUnsubmitted {
		for k, v := range stored {
			merged[k] = v
		}
	}
	for k, v := range submitted {
		if v == maskedDNSCredentialsSentinel {
			storedVal, ok := stored[k]
			if !ok || storedVal == "" {
				return nil, fmt.Errorf("凭证字段不能为掩码占位符")
			}
			merged[k] = storedVal
		} else {
			merged[k] = v
		}
	}
	return merged, nil
}

// hasMaskedDNSCredentialValue 报告提交值中是否含掩码占位（区别于
// isMaskedDNSCredentials 的「全部为占位」）。库内凭证损坏时，只有「一个占位都
// 没有」的完整新凭据才能整列覆写；含占位必须回库值取值，500 才是诚实的。
func hasMaskedDNSCredentialValue(m map[string]string) bool {
	for _, v := range m {
		if v == maskedDNSCredentialsSentinel {
			return true
		}
	}
	return false
}

// dnsCredentialFamilyMode 归一凭证 map 的认证族：auth_mode（UI 形态）优先，
// 兼容 canonical 形态的 mode；tencent_cloud 与 tencent 同族。无显式 mode 的
// 存量行（早于 mode/auth_mode 落库的迁移行/导入行）按字段形态推断，与
// CanonicalCredentials 的无 mode 推断同向（app 对或裸 api_token→dnspod、
// secret 对→tencent、access 对→aliyun）。多族并存（Canonical 会判歧义）与
// 全缺/不完整返回空串——剪枝侧以空串为「跳过」信号：推断不了族就绝不动
// 手，宁可少剪（残留维持现状）不可误删新族字段。
func dnsCredentialFamilyMode(m map[string]string) string {
	mode := strings.ToLower(strings.TrimSpace(m["auth_mode"]))
	if mode == "" {
		mode = strings.ToLower(strings.TrimSpace(m["mode"]))
	}
	switch mode {
	case "dnspod":
		return "dnspod"
	case "tencent", "tencent_cloud":
		return "tencent"
	case "aliyun":
		return "aliyun"
	case "cloudflare":
		return "cloudflare"
	}
	// 字段形态推断（镜像 Canonical 的判定面）：app 对折叠优先于游离
	// api_token，两类并存仍是 dnspod 单族；secret 对、access 对各自单族。
	hasToken := (m["app_id"] != "" && m["app_token"] != "") || m["api_token"] != ""
	hasSecret := m["secret_id"] != "" && m["secret_key"] != ""
	hasAccess := m["access_key_id"] != "" && m["access_key_secret"] != ""
	families := 0
	for _, present := range []bool{hasToken, hasSecret, hasAccess} {
		if present {
			families++
		}
	}
	if families != 1 {
		return ""
	}
	switch {
	case hasToken:
		return "dnspod"
	case hasSecret:
		return "tencent"
	default:
		return "aliyun"
	}
}

// dnsCredentialFamilyProviderCode 把凭证认证族归一到提供商注册表口径：
// tencent 族（腾讯云 API）由 dnspod 提供商消费（auth_mode=tencent_cloud 是其
// 合法认证方式，见 dnsproviders.DNSPod.CredentialFieldOptions），其余族与
// 提供商代码同名。仅供跨族掩码继承守卫比较使用——dnsCredentialFamilyMode
// 的族语义（剪枝与 credentialsSemanticallyEqual 消费）不得随之改变。
func dnsCredentialFamilyProviderCode(family string) string {
	if family == "tencent" {
		return "dnspod"
	}
	return family
}

// pruneSupersededDNSCredentialFamily 在维护请求把认证族从 stored 切到 creds 时
// 删除旧族字段，返回被删除的键名（未切换返回 nil）。
//
// 合并语义（mergeMaskedDNSCredentials 的 preserveUnsubmitted）目标是「稀疏
// PATCH 不抹掉未提交字段」，但认证族切换不是稀疏 PATCH：旧族密钥已无消费方
// （Canonical 按 auth_mode 只取新族），遗留只会随集群快照/备份扩散，并在切回
// 旧族时被再次启用。前端切换 auth_mode 已按 visible_when 删掉隐藏字段，后端
// 若再从库值继承回来，等于把用户刚清掉的密钥写回去。
func pruneSupersededDNSCredentialFamily(creds, stored map[string]string) []string {
	storedMode, submittedMode := dnsCredentialFamilyMode(stored), dnsCredentialFamilyMode(creds)
	if storedMode == "" || submittedMode == "" || storedMode == submittedMode {
		return nil
	}
	var stale []string
	switch submittedMode {
	case "dnspod":
		stale = []string{"secret_id", "secret_key", "access_key_id", "access_key_secret"}
		// api_token 归 dnspod/cloudflare 两族共有：仅当存量侧是 cloudflare
		// 时，继承值才是旧族 token，须随切换清除；存量是 dnspod 自身的
		// token 形态属同族遗留（Canonical 折叠下 app 对压过游离 token），
		// 由同族语义保持，不在此剪。裸 api_token / canonical api_token 形态
		// 的存量跨族切换：掩码继承保存不拦（跨族守卫只在 UI app 对形态命中），
		// 凭据测试/签发期暴露后由用户显式重新提交收口。
		if storedMode == "cloudflare" {
			stale = append(stale, "api_token")
		}
	case "tencent":
		stale = []string{"app_id", "app_token", "api_token", "access_key_id", "access_key_secret"}
	case "aliyun":
		stale = []string{"app_id", "app_token", "api_token", "secret_id", "secret_key"}
	case "cloudflare":
		// cloudflare 只消费 api_token（提交侧的新值），其余各族字段均为旧族
		// 残留。api_token 绝不入列：可能是刚提交的新 token，误删会让保存
		// 400；掩码继承的旧 token 复用属掩码合并语义（保存 400 暴露），剪枝
		// 不代管。
		stale = []string{"app_id", "app_token", "secret_id", "secret_key", "access_key_id", "access_key_secret"}
	}
	// 冗余的 legacy mode 与认证族同义：提交带 auth_mode 时由后者表达，删除
	// 避免「auth_mode=新族、mode=旧族」的并存形态误导后续推断。
	if strings.TrimSpace(creds["auth_mode"]) != "" {
		stale = append(stale, "mode")
	}
	removed := make([]string, 0, len(stale))
	for _, key := range stale {
		if _, ok := creds[key]; !ok {
			continue
		}
		delete(creds, key)
		removed = append(removed, key)
	}
	return removed
}

// respondStoredDNSCredentialsCorrupted 处理「库内 dns_credentials 不是合法
// JSON」的存储损坏形态（带外改库/旧版本遗留；导入通道已校验 JSON 对象，正常
// 写入不会产生）：与保存前测试端点（TestCertificateConfig）的
// storage_corrupted 口径同源——500 + 固定中文文案，解析错误只进运行日志。
// 不得折成 400（「Invalid stored DNS credentials」/「凭证字段不能为掩码占位符」
// 等请求类文案），否则运维会把存储损坏误判成自己的表单填写问题并反复重填。
// 文案必须指向唯一可执行动作：提交完整新凭据即整列覆写（损坏行由此自愈），
// 原「请重新保存配置」在省略/掩码载荷上仍会 500，用户照做只会反复失败。
func respondStoredDNSCredentialsCorrupted(c *gin.Context, configID int, cause error) {
	recordAudit(c, "更新失败", "DNS配置", services.FormatAuditDetail(services.AuditTextPart("audit.configNumber", configID), services.AuditResultPart("storage_corrupted")))
	writeInternalErrorKey(c, http.StatusInternalServerError, "cert.storedDnsCredentialsCorrupted", cause)
}

func (h *Handlers) ListCertificateConfigs(c *gin.Context) {
	// updated_by 关联 users 取用户名/显示名（列表“更新者”列；0=系统/历史行）。
	rows, err := db.DB.Query("SELECT c.id, c.name, c.dns_provider, COALESCE(c.dns_credentials,''), COALESCE(c.enabled,1), c.created_at, c.updated_at, COALESCE(c.updated_by,0), COALESCE(u.username,''), COALESCE(u.display_name,'') FROM certificate_configs c LEFT JOIN users u ON u.id = c.updated_by ORDER BY c.id")
	if err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configListQueryFailed", err)
		return
	}
	defer rows.Close()

	isAdmin := false
	if role, ok := c.Get("role"); ok && role == "admin" {
		isAdmin = true
	}
	// 凭证最小可见性——非 admin 只见掩码形态。
	// admin 属主的只读 API Key 同样只见掩码——apiKeyAuth 注入的
	// api_key_read_only 标志(机器身份,密钥泄露面大于会话)独立于属主角色
	// 生效;admin JWT 会话路径不受影响。
	maskCredentials := !isAdmin || c.GetBool("api_key_read_only")
	var configs []models.CertificateConfig
	for rows.Next() {
		var cfg models.CertificateConfig
		var updaterUsername, updaterDisplayName string
		if err := rows.Scan(&cfg.ID, &cfg.Name, &cfg.DNSProvider, &cfg.DNSCredentials, &cfg.Enabled, &cfg.CreatedAt, &cfg.UpdatedAt, &cfg.UpdatedBy, &updaterUsername, &updaterDisplayName); err != nil {
			writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configQueryFailed", err)
			return
		}
		cfg.UpdatedByUsername, cfg.UpdatedByDisplayName = updaterUsername, updaterDisplayName
		if maskCredentials {
			cfg.DNSCredentials = maskDNSCredentialsJSON(cfg.DNSCredentials)
		}
		configs = append(configs, cfg)
	}
	if err := rows.Err(); err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configQueryFailed", err)
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: configs})
}

func (h *Handlers) CreateCertificateConfig(c *gin.Context) {
	// 导入窗口内写入会被全量替换静默覆盖。
	if rejectWriteDuringImport(c, "backup.importInProgressSaveCertificateConfig") {
		return
	}

	var req models.CreateCertificateConfigRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.invalidRequest"))
		return
	}

	// 名称与 CA 提供商同族校验：trim 后非空且 ≤100 rune，写 trimmed 值入库。
	name, nameErr := normalizeCertificateConfigName(req.Name)
	if nameErr != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(nameErr)})
		return
	}

	// 删除「空则默认 dnspod」死代码——binding:"required"
	// 保证 dns_provider 非空，兜底不可达；缺字段请求由 400 契约拒绝。
	provider, ok := dnsproviders.Get(req.DNSProvider)
	if !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.unknownDnsProvider"))
		return
	}

	// Create 无库值可取,含掩码占位直接拒绝。
	for _, v := range req.DNSCredentials {
		if v == maskedDNSCredentialsSentinel {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.maskedCredentialPlaceholderNotAllowed"))
			return
		}
	}

	if _, err := provider.BuildCredentialsJSON(req.DNSCredentials); err != nil {
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}

	credsJSON, _ := json.Marshal(req.DNSCredentials)
	// enabled 缺省 true（「配置默认可用」）：*bool 区分「未提交」与显式 false。
	enabled := req.Enabled == nil || *req.Enabled
	// 刻意无 ctx 豁免（登记表=auth_oidc_write_ctx_guard_test.go）：单行 INSERT
	// 自洽无半途态；写失败已 writeInternalErrorKey 500 点名，取消无一致性收益。
	// updated_by：创建者即首个更新者（0=机器/无会话身份）。
	creatorID, _ := userIDFromContext(c)
	result, err := db.DB.Exec(`
		INSERT INTO certificate_configs (name, dns_provider, dns_credentials, enabled, updated_by)
		VALUES (?, ?, ?, ?, ?)
	`, name, req.DNSProvider, string(credsJSON), enabled, creatorID)

	if err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configCreateFailed", err)
		return
	}

	// LastInsertId 失败时审计会落「配置 0」——失败留痕后按 0 继续（行已落库，
	// 不能因审计 id 丢失而回滚）。
	id, idErr := result.LastInsertId()
	if idErr != nil {
		services.Logf("error", "CreateCertificateConfig: 读取新配置 ID 失败（审计将记为 0）: %v", idErr)
	}
	// 布尔在写点预格式化（模板动词只允许 %s/%d/%v/%q，前端按同一模板重装；%t 会让
	// 前端原样直出并丢失参数）。
	recordAudit(c, "创建", "DNS配置", services.FormatAuditDetail(services.AuditTextPart("audit.configNumber", id), services.AuditRawPart(name) /* audit-detail raw */, services.AuditRawPart(req.DNSProvider), services.AuditTextPart("audit.enabledBool", fmt.Sprintf("%t", enabled))))
	publishCertConfigChanged(c, "创建了 DNS 配置", fmt.Sprintf("%s（%s）", name, req.DNSProvider))
	c.JSON(http.StatusCreated, models.APIResponse{Code: 0, Message: apimsg.T("cert.configCreated"), MessageKey: "cert.configCreated", Data: gin.H{"id": id}})
}

// publishCertConfigChanged 免费证书域配置变更统一事件（CA 提供商 / DNS 配置 /
// 证书基础配置）：不再逐项拆事件，规则列表只有一个「免费证书配置变更」。
func publishCertConfigChanged(c *gin.Context, action, target string) {
	notify.Publish(notify.Event{Type: notify.EvtCertConfigChanged, Fields: map[string]string{
		"1": c.GetString("username"), "2": action, "3": target,
	}})
}

const certificateConfigMaxListedReferences = 5

type certificateConfigRuleRef struct {
	caddyID string
	domain  string
}

// queryCertificateConfigRuleRefs 读取引用某证书配置的规则（caddy_id + domain）。
// 禁用守卫（事务视图）与删除守卫（已提交视图）曾各有一份 24 行同构实现
// （Query → 逐行 Scan → Err → Close 四道收口各写一遍），改一处漏一处的风险
// 与错误映射分叉都随份数增长——收敛为单一实现，出口错误由调用方统一映射。
// q 传 *sql.Tx（守卫与写入同事务）或 *sql.DB（无事务视图）。
func queryCertificateConfigRuleRefs(ctx context.Context, q rowsQueryer, query string, args ...any) ([]certificateConfigRuleRef, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	references := make([]certificateConfigRuleRef, 0, 4)
	for rows.Next() {
		var ref certificateConfigRuleRef
		if err := rows.Scan(&ref.caddyID, &ref.domain); err != nil {
			return nil, err
		}
		references = append(references, ref)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 显式 Close 的错误同样上抛（defer 那次是幂等的兜底）。
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return references, nil
}

// certificateConfigReferencesParams 生成引用冲突响应的模板参数：引用条数 +
// 规则清单文本（超过展示上限时把「等 N 条规则」并入清单文本，与迁移前逐字
// 一致；清单本身是规则标识，语言无关）。冲突文案（含「启用中的 ACME 规则 /
// 禁用」等固定修饰）由调用方按场景选键：zh 母本在 i18n 目录、英文归前端词条。
func certificateConfigReferencesParams(references []certificateConfigRuleRef) (int, string) {
	listed := make([]string, 0, min(len(references), certificateConfigMaxListedReferences))
	for _, ref := range references {
		if len(listed) == certificateConfigMaxListedReferences {
			break
		}
		if ref.domain != "" {
			listed = append(listed, fmt.Sprintf("%s (%s)", ref.domain, ref.caddyID))
		} else {
			listed = append(listed, ref.caddyID)
		}
	}
	text := strings.Join(listed, "、")
	if len(references) > certificateConfigMaxListedReferences {
		text += fmt.Sprintf(" 等 %d 条规则", len(references))
	}
	return len(references), text
}

func (h *Handlers) UpdateCertificateConfig(c *gin.Context) {
	// 导入窗口内写入会被全量替换静默覆盖（本表在导入全量替代表清单内）。
	// 门必须早于 caddyOpMu：导入事务全程持有该锁，排队等待后再按陈旧 id 落库
	// 等价于「导入完成后被旧请求改写导入结果」。
	if rejectWriteDuringImport(c, "backup.importInProgressSaveCertificateConfig") {
		return
	}

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.invalidIdParam"))
		return
	}

	var req models.UpdateCertificateConfigRequest
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.invalidRequest"))
		return
	}

	// 与规则写/删除配置共用临界区：引用检查与 enabled 写入必须相对规则绑定原子。
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()

	// 旧行读取与动态 UPDATE 收敛到同一事务
	//（_txlock=immediate → BEGIN IMMEDIATE 先取写锁）——审计 changed 清单的
	//比对基线即写入前那一刻的真实行，消除「事务外预读 → 写入」窗口内并发
	//提交导致的清单失真（镜像 事务内旧行模式）。
	tx, err := db.DB.BeginTx(c.Request.Context(), nil)
	if err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configUpdateFailed", err)
		return
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	var oldName, oldProvider, oldCredentials string
	var oldEnabled bool
	if err := tx.QueryRowContext(c.Request.Context(), "SELECT name, dns_provider, COALESCE(dns_credentials,''), COALESCE(enabled,1) FROM certificate_configs WHERE id=?", id).Scan(&oldName, &oldProvider, &oldCredentials, &oldEnabled); dbQueryNotFoundKey(c, err, "cert.configNotFound", "UpdateCertificateConfig query config") {
		return
	}
	effectiveProvider := oldProvider
	if req.DNSProvider != "" {
		effectiveProvider = req.DNSProvider
	}
	effectiveCredentials := req.DNSCredentials
	// 认证族切换时被清除的旧族字段（见 pruneSupersededDNSCredentialFamily），
	// 供审计 detail 披露「这次保存删掉了哪些存量凭据」。
	var prunedStaleCredentialFields []string
	switch {
	case effectiveCredentials == nil || len(effectiveCredentials) == 0:
		// 省略或空对象（表单未编辑任何凭证字段）等价于「未提交」：以库值参与
		// 校验，且不回写凭证列——空对象不得按「清空全部凭证」落库。
		req.DNSCredentials = nil
		effectiveCredentials = map[string]string{}
		if oldCredentials != "" {
			if err := json.Unmarshal([]byte(oldCredentials), &effectiveCredentials); err != nil {
				respondStoredDNSCredentialsCorrupted(c, id, err)
				return
			}
		}
	case isMaskedDNSCredentials(effectiveCredentials):
		// 全掩码回传(GET 掩码→未改动即保存)按未提交处理——校验
		// 路径以库中旧值为准(掩码串进 BuildCredentialsJSON 会 400「请选择
		// 认证方式」);落库侧下方 isMasked 分支保留作防御(req.DNSCredentials
		// 置 nil 不更新凭证列)。
		effectiveCredentials = map[string]string{}
		if oldCredentials != "" {
			if err := json.Unmarshal([]byte(oldCredentials), &effectiveCredentials); err != nil {
				respondStoredDNSCredentialsCorrupted(c, id, err)
				return
			}
		}
	default:
		// 部分掩码回传先逐字段合并——下方早期校验与最终落库都以
		// 合并结果为准(掩码字段取库值),掩码串不得进入校验/落库。
		stored := map[string]string{}
		var storedCorruptErr error
		if oldCredentials != "" {
			if uerr := json.Unmarshal([]byte(oldCredentials), &stored); uerr != nil {
				storedCorruptErr = uerr
			}
		}
		if storedCorruptErr != nil {
			// 完整新凭据（无掩码占位）是整列覆写，合并语义用不上库值——存储
			// 损坏不构成阻断，否则损坏行永久不可编辑（名称/启用态/凭据都改
			// 不了）。含掩码的载荷仍需库值逐字段取值，只能维持 500。
			if hasMaskedDNSCredentialValue(effectiveCredentials) {
				respondStoredDNSCredentialsCorrupted(c, id, storedCorruptErr)
				return
			}
			stored = map[string]string{}
		}
		merged, merr := mergeMaskedDNSCredentials(effectiveCredentials, stored, effectiveProvider == oldProvider)
		if merr != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(merr)})
			return
		}
		prunedStaleCredentialFields = pruneSupersededDNSCredentialFamily(merged, stored)
		req.DNSCredentials = merged
		effectiveCredentials = merged
	}
	// 表单形态的空对象（用户未编辑任何凭证字段）与省略等价：归一为「未提交」，
	// 否则遗留空凭据配置的改名/禁用会被旧空值阻断（前端表单恒提交凭证对象）。
	// 只含认证方式而无凭证值的载荷长度非零，仍必须过下方 provider 校验。
	if req.DNSCredentials != nil && len(effectiveCredentials) == 0 {
		req.DNSCredentials = nil
	}
	// 跨族掩码继承守卫（fail-visible）：provider 切换后若合并后凭证经掩码
	// 继承携带了与新族不一致的旧族 token（裸 api_token / canonical api_token
	// 形态的存量经掩码合并而来），保存时点名拒绝——旧族 token 静默沿用会让
	// 失败推迟到签发/测试端点，且旧族密钥在窗口期随快照/备份扩散。省略凭据
	// + provider 变更路径不受影响（旧值携带旧 mode → buildCredentials 族门 400）。
	// 比较前把族归一到提供商口径（tencent→dnspod）：腾讯云 API 凭证是 dnspod
	// 提供商的合法认证方式，按族名直比会把该合法切换恒 400 误拒。
	if effectiveProvider != oldProvider {
		if family := dnsCredentialFamilyMode(effectiveCredentials); family != "" && dnsCredentialFamilyProviderCode(family) != effectiveProvider {
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.dnsCredentialFamilyProviderMismatch"))
			return
		}
	}
	provider, ok := dnsproviders.Get(effectiveProvider)
	if !ok {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.unknownDnsProvider"))
		return
	}
	// 遗留 NULL/空串表示「尚未配置凭据」，不是损坏 JSON：改名、禁用及保持
	// 原启用态时不借旧空值阻断；但从禁用转为启用、变更 provider 或显式提交
	// 凭据仍必须过 provider 校验。非空损坏 JSON 与其他无效存量行维持 400。
	legacyEmptyUnchanged := oldCredentials == "" && req.DNSCredentials == nil && effectiveProvider == oldProvider
	enabling := req.Enabled != nil && *req.Enabled && !oldEnabled
	enablingLegacyEmpty := legacyEmptyUnchanged && enabling
	// 生效凭证与库值语义相等（显式提交但未改动凭证）时不重新校验：历史行
	// （导入/旧版本）可能存有当前 provider 不再接受的形态（如部分空串），非
	// admin 编辑表单原样回传（省略键/掩码/空串）不得 400——这是「保持库值」而
	// 非新写入。显式改动、启用与 provider 变更仍走完整校验；未提交凭证的
	// 改名/其它字段更新沿用下方 legacyEmpty/既有校验口径。
	effectiveCredentialsJSON, _ := json.Marshal(effectiveCredentials)
	credentialsUnchangedFromStored := req.DNSCredentials != nil && oldCredentials != "" && effectiveProvider == oldProvider &&
		services.CredentialsSemanticallyEqual(string(effectiveCredentialsJSON), oldCredentials) && !enabling
	if (!legacyEmptyUnchanged || enablingLegacyEmpty) && !credentialsUnchangedFromStored {
		if _, err := provider.BuildCredentialsJSON(effectiveCredentials); err != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
			return
		}
	}

	// 禁用会使启用中的 ACME 规则在下一次签发/续期才失败；与删除路径一样
	// 提前 409 点名引用方。禁用规则的历史绑定不阻止停用，重新启用规则时
	// 仍由 validateRuleACMEReferences 拒绝绑定已禁用配置。守卫只点名
	// enable_tls=1 的规则：TLS 关闭的规则不消费 ACME 证书
	//（签发/续期/渲染证书门均以 enable_tls=1 为前提），点名它属误报。
	if req.Enabled != nil && !*req.Enabled && oldEnabled {
		references, refsErr := queryCertificateConfigRuleRefs(c.Request.Context(), tx,
			`SELECT caddy_id, COALESCE(domain,'') FROM lb_rules WHERE acme_config_id=? AND enabled=1 AND tls_source='acme_dns' AND `+enableTLSEnabledSQLPredicate+` ORDER BY caddy_id`, id)
		if refsErr != nil {
			writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configRuleReferenceCheckFailed", refsErr)
			return
		}
		if len(references) > 0 {
			count, listed := certificateConfigReferencesParams(references)
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.dnsConfigReferencedByEnabledAcmeRules", count, listed))
			return
		}
	}

	changed := []string{}
	query := "UPDATE certificate_configs SET "
	var args []interface{}

	if req.Name != "" {
		normalizedName, nameErr := normalizeCertificateConfigName(req.Name)
		if nameErr != nil {
			c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(nameErr)})
			return
		}
		req.Name = normalizedName
	}
	if req.Name != "" && req.Name != oldName {
		query += "name = ?, "
		args = append(args, req.Name)
		changed = append(changed, "名称")
	}
	if req.DNSProvider != "" && req.DNSProvider != oldProvider {
		query += "dns_provider = ?, "
		args = append(args, req.DNSProvider)
		changed = append(changed, "DNS提供商")
	}

	if req.DNSCredentials != nil {
		// 全掩码回传（非 admin GET 后未改动即保存）按未提交
		// 处理——否则掩码串会覆盖真实凭证。部分掩码已在上方合并进
		// req.DNSCredentials。
		if isMaskedDNSCredentials(req.DNSCredentials) {
			req.DNSCredentials = nil
		} else {
			credsJSON, _ := json.Marshal(req.DNSCredentials)
			// 语义比较（键序/空白无关），与 CA 提供商写路径共用同一判定：
			// 带外写入的非规范 JSON 或前端重排键序不得被记成「凭证变更」。
			if !services.CredentialsSemanticallyEqual(string(credsJSON), oldCredentials) {
				query += "dns_credentials = ?, "
				args = append(args, string(credsJSON))
				changed = append(changed, "凭证")
			}
		}
	}
	if len(prunedStaleCredentialFields) > 0 {
		// 切换认证方式会真删旧族凭据（不是「保留」）：必须在审计里点名删除
		// 了哪些字段，否则事后只能看到一条「凭证」变更。
		changed = append(changed, fmt.Sprintf("清除旧认证方式凭据（%s）", strings.Join(prunedStaleCredentialFields, "、")))
	}
	if req.Enabled != nil && *req.Enabled != oldEnabled {
		query += "enabled = ?, "
		args = append(args, *req.Enabled)
		changed = append(changed, "启用状态")
	}

	if len(changed) == 0 {
		recordAudit(c, "更新", "DNS配置", services.FormatAuditDetail(services.AuditTextPart("audit.configNumber", id), services.AuditTextPart("audit.noChanges")))
		c.JSON(http.StatusOK, apimsg.Envelope(0, "cert.configUnchanged"))
		return
	}

	// 更新者来自会话；无会话身份（0）保留原值。
	updaterID, _ := userIDFromContext(c)
	if updaterID > 0 {
		query += "updated_by = ?, "
		args = append(args, updaterID)
	}
	query += "updated_at = datetime('now') WHERE id = ?"
	args = append(args, id)

	if _, err := tx.ExecContext(c.Request.Context(), query, args...); err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configUpdateFailed", err)
		return
	}
	if err := tx.Commit(); err != nil {
		// Commit 失败 Tx 已 done，defer Rollback 不触达 driver——池级补发。
		rollbackLeakedTx()
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configChangeCommitFailed", err)
		return
	}
	committed = true
	recordAudit(c, "更新", "DNS配置", services.FormatAuditDetail(services.AuditTextPart("audit.configNumber", id), services.AuditTextPart("audit.changeSummary", strings.Join(changed, "、"))))
	publishCertConfigChanged(c, "更新了 DNS 配置", fmt.Sprintf("配置 %d：%s", id, strings.Join(changed, "、")))
	c.JSON(http.StatusOK, apimsg.Envelope(0, "cert.configUpdated"))
}

// deleteCertificateConfigPreDeleteHook 测试钩子：在引用查询完成、
// DELETE 执行前运行——用于断言「查询→DELETE」窗口仍持有 caddyOpMu，且并发
// UpdateRule 无法在该窗口提交绑定。生产恒 nil。
var deleteCertificateConfigPreDeleteHook func()

// createOrRequeueCertJob 是 IssueCertificate 的入队接缝（测试注入队列族错误，
// 与 issueCertificateBatchSnapshotHook 同型）。生产实现直连服务层，签发端点
// 不得另写一套入队语义。
var createOrRequeueCertJob = services.CreateOrRequeueCertJobWithChange

// issueCertificateBatchSnapshotHook 是测试钩子：批量签发目标快照完成、取
// caddyOpMu 之前运行（生产恒 nil）。测试用它确定性地模拟「快照已取、规则在
// 取锁前被删除」，替代依赖墙钟 sleep 的时序假设。
var issueCertificateBatchSnapshotHook func()

func (h *Handlers) DeleteCertificateConfig(c *gin.Context) {
	// 与 UpdateCertificateConfig 同门：导入窗口内删除会作用到导入后的同 id
	// 行（或阻塞至 busy_timeout 后 500），必须 409 fast-fail。
	if rejectWriteDuringImport(c, "backup.importInProgressDeleteCertificateConfig") {
		return
	}

	id, err := strconv.Atoi(c.Param("id"))
	if err != nil || id <= 0 {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.invalidIdParam"))
		return
	}
	// 引用查询与 DELETE 必须同一临界区——lb_rules.
	// acme_config_id 上没有外键约束（certificate_configs 的引用无 FK 兜底，SQLite
	// DDL 亦未声明），并发的 UpdateRule（持 caddyOpMu、锁内 validateRuleACMEReferences
	// 查询本表）会在「查到零引用 → DELETE」窗口提交绑定，留下悬空引用（续签/首签
	// 静默失败）。与规则写路径共用 caddyOpMu 串行化；查询在锁内即读，DELETE 在锁内落库。
	h.caddyOpMu.Lock()
	defer h.caddyOpMu.Unlock()
	var name, provider string
	if err := db.DB.QueryRow("SELECT name, dns_provider FROM certificate_configs WHERE id = ?", id).Scan(&name, &provider); dbQueryNotFoundKey(c, err, "cert.configNotFound", "DeleteCertificateConfig query config") {
		return
	}
	// （2026-09-05 证书域约定）：删除前检查规则引用（全部规则，不限
	// enabled）——被引用的配置删除后，关联规则下一次续签/首签会以
	//「未选择可用的 DNS 提供商」静默失败，必须 409 显式列出引用方。
	references, refErr := queryCertificateConfigRuleRefs(c.Request.Context(), db.DB,
		`SELECT caddy_id, COALESCE(domain,'') FROM lb_rules WHERE acme_config_id=? ORDER BY caddy_id`, id)
	if refErr != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configRuleReferenceCheckFailed", refErr)
		return
	}
	if len(references) > 0 {
		count, listed := certificateConfigReferencesParams(references)
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.dnsConfigReferencedByRules", count, listed))
		return
	}
	if deleteCertificateConfigPreDeleteHook != nil {
		deleteCertificateConfigPreDeleteHook()
	}
	// 刻意无 ctx 豁免（登记表=auth_oidc_write_ctx_guard_test.go）：上方引用
	// 查询与 DELETE 分离两语句、无事务包裹（deleteAPIKey 既有已披露的同族
	// 分离形态）；单行 DELETE 自洽，写失败已 500 点名，取消无一致性收益。
	if _, err := db.DB.Exec("DELETE FROM certificate_configs WHERE id = ?", id); err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.configDeleteFailed", err)
		return
	}
	recordAudit(c, "删除", "DNS配置", services.FormatAuditDetail(services.AuditTextPart("audit.configNumber", id), services.AuditRawPart(name) /* audit-detail raw */, services.AuditRawPart(provider) /* audit-detail raw */))
	publishCertConfigChanged(c, "删除了 DNS 配置", fmt.Sprintf("%s（%s）", name, provider))
	c.JSON(http.StatusOK, apimsg.Envelope(0, "cert.configDeleted"))
}

func (h *Handlers) ListDNSProviders(c *gin.Context) {
	providers := dnsproviders.List()
	var result []gin.H
	for _, p := range providers {
		fields := p.CredentialFields()
		var fieldList []gin.H
		for _, f := range fields {
			field := gin.H{
				"name":        f.Name,
				"label":       f.Label,
				"type":        f.Type,
				"required":    f.Required,
				"placeholder": f.Placeholder,
				"options":     p.CredentialFieldOptions(f.Name),
			}
			// 可见性/选项文案/字段描述元数据（前端表单渲染单源，替代 provider 硬编码）
			if len(f.VisibleWhen) > 0 {
				field["visible_when"] = f.VisibleWhen
			}
			if len(f.OptionLabels) > 0 {
				field["option_labels"] = f.OptionLabels
			}
			if f.Description != "" {
				field["description"] = f.Description
			}
			fieldList = append(fieldList, field)
		}
		result = append(result, gin.H{
			"code":              p.Code(),
			"name":              p.Name(),
			"credential_fields": fieldList,
		})
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: result})
}

func (h *Handlers) TestCertificateConfig(c *gin.Context) {
	var provider, credentials string
	var creds map[string]string

	var req struct {
		Domain         string            `json:"domain"`
		DNSProvider    string            `json:"dns_provider"`
		DNSCredentials map[string]string `json:"dns_credentials"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.invalidRequest"))
		return
	}

	idParam := c.Param("id")
	id, idErr := strconv.Atoi(idParam)
	if idParam != "" && (idErr != nil || id <= 0) {
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.invalidIdParam"))
		return
	}
	var configName string
	if idParam != "" {
		err := db.DB.QueryRow("SELECT name, dns_provider, COALESCE(dns_credentials,'') FROM certificate_configs WHERE id=?", id).Scan(&configName, &provider, &credentials)
		if errors.Is(err, sql.ErrNoRows) {
			recordAudit(c, "测试失败", "DNS配置", services.FormatAuditDetail(services.AuditTextPart("audit.configNumber", id), services.AuditResultPart("not_found")))
		} else if err != nil {
			// 预查询本身失败（库故障）也是一次已发生的测试尝试：与 not_found 分支
			// 同样留痕（成功/失败测试均记录的口径）。
			recordAudit(c, "测试失败", "DNS配置", services.FormatAuditDetail(services.AuditTextPart("audit.configNumber", id), services.AuditResultPart("query_failed")))
		}
		if dbQueryNotFoundKey(c, err, "cert.configNotFound", "TestCertificateConfig query config") {
			return
		}
		// 存储凭证「非空但解析失败」与「凭证填错」是不同故障——
		// unmarshal 错误此前被吞，creds=nil 走到 Validate 报「缺少凭证」，被误
		// 归因为 credentials_invalid（400），运营方会反复重改凭证。损坏归 500 +
		// 独立审计类别；空凭证（未填写/NULL）仍走 Validate 的缺凭证 400 原语义。
		if credentials != "" {
			if uerr := json.Unmarshal([]byte(credentials), &creds); uerr != nil {
				recordAudit(c, "测试失败", "DNS配置", services.FormatAuditDetail(services.AuditTextPart("audit.configNumber", id), services.AuditRawPart(configName) /* audit-detail raw */, services.AuditRawPart(provider) /* audit-detail raw */, services.AuditResultPart("storage_corrupted")))
				writeInternalErrorKey(c, http.StatusInternalServerError, "cert.storedDnsCredentialsCorrupted", uerr)
				return
			}
		}
	} else {
		provider = req.DNSProvider
		creds = req.DNSCredentials
	}
	// （2026-09-05 证书域约定）：无 id 的保存前凭证测试（前端 saveConfig
	// 先调本端点验证）此前审计 detail 落「配置 0」——改为语义化来源标注；
	// 有 id 路径保留「配置 N」。
	auditTarget := services.AuditTextPart("audit.configNumber", id)
	if idParam == "" {
		auditTarget = services.AuditSourcePart("保存前测试")
	}
	// Cloudflare Validate 只走 VerifyToken 校验凭据、不写 TXT，无需测试域名；其余厂商仍需域名做临时 TXT 验证
	if req.Domain == "" && provider != "cloudflare" {
		recordAudit(c, "测试失败", "DNS配置", services.FormatAuditDetail(auditTarget, services.AuditRawPart(configName) /* audit-detail raw */, services.AuditRawPart(provider) /* audit-detail raw */, services.AuditResultPart("missing_domain")))
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.testDomainRequired"))
		return
	}

	p, ok := dnsproviders.Get(provider)
	if !ok {
		recordAudit(c, "测试失败", "DNS配置", services.FormatAuditDetail(auditTarget, services.AuditRawPart(configName) /* audit-detail raw */, services.AuditRawPart(provider) /* audit-detail raw */, services.AuditResultPart("unknown_provider")))
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.unknownProvider"))
		return
	}
	if err := p.Validate(c.Request.Context(), creds, req.Domain); err != nil {
		recordAudit(c, "测试失败", "DNS配置", services.FormatAuditDetail(auditTarget, services.AuditRawPart(configName) /* audit-detail raw */, services.AuditRawPart(provider) /* audit-detail raw */, services.AuditRawPart(req.Domain), services.AuditResultPart("credentials_invalid")))
		c.JSON(http.StatusBadRequest, models.APIResponse{Code: 400, Message: apimsg.ErrMsg(err)})
		return
	}
	recordAudit(c, "测试成功", "DNS配置", services.FormatAuditDetail(auditTarget, services.AuditRawPart(configName) /* audit-detail raw */, services.AuditRawPart(provider) /* audit-detail raw */, services.AuditRawPart(req.Domain), services.AuditResultPart("success")))
	c.JSON(http.StatusOK, apimsg.Envelope(0, "cert.dnsCredentialsValid"))
}

// ListCertificates 返回证书任务聚合清单（2026-09-10:原实现请求
// Caddy /pki/ca/local 返回内部 local CA 信息——与业务证书无关(autoHTTPS 已
// disable_certificates,证书由 cert_jobs 落盘经 load_files 加载),前端零消费、
// MCP 描述误导。改为从 cert_jobs 聚合每规则、每域名最新任务；同域不同规则
// 不得互相折叠，disabled/历史行也不能遮蔽其他规则的已签发证书。
// 每 (rule_id, domain) 唯一由 idx_cert_jobs_rule_domain_unique 保证——原
// MAX(id) 子查询在该唯一索引下恒等于本行（同一键不可能有更小的 id），
// 属恒等冗余，直读行即可。
func (h *Handlers) ListCertificates(c *gin.Context) {
	// 可选 rule_id 过滤（附加参数，默认行为不变）：全表扫描 + 临时排序在大规模
	// 部署下是每请求一次 O(N)，而 UI/MCP 的常见消费面是「按规则查证书」。
	// 分页与 /certificates/jobs 同口径（parsePaginationParam，缺省即全量上限）：
	// 此前无 LIMIT，规则数×域名数增长后单请求全表扫描+全量序列化。默认
	// page_size=maxCertJobPage（1000）对常规部署等价于原「全量」，响应新增
	// total 报告匹配总数，超出时调用方可翻页。
	pageValue, ok := parsePaginationParam(c, "page", 1, maxCertJobPage)
	if !ok {
		return
	}
	pageSize, ok := parsePaginationParam(c, "page_size", maxCertJobPage, maxCertJobPage)
	if !ok {
		return
	}
	page := int64(pageValue)
	offset := (page - 1) * int64(pageSize)
	whereClause := ""
	var args []any
	if ruleID := strings.TrimSpace(c.Query("rule_id")); ruleID != "" {
		whereClause = ` WHERE j.rule_id = ?`
		args = append(args, ruleID)
	}
	// total 与分页语句同过滤条件：非快照隔离（两条语句），但同一响应内
	// 「total 大于本页条数」始终表示存在更多行。
	var total int64
	if err := db.DB.QueryRow("SELECT COUNT(*) FROM cert_jobs j"+whereClause, args...).Scan(&total); err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.jobCountFailed", err)
		return
	}
	// cert_pem 只取首证书块（与 /certificates/jobs 同一单源投影）：expires_at
	// 为 NULL 的历史行（导入/旧备份/集群快照遗留的 downloaded/cleanup_*）需要由
	// PEM 派生到期时间，否则同一任务在两个证书清单端点给出分叉结论。
	// expires_at 直取列值（不 COALESCE 成字符串）：与任务列表同一条驱动 DATETIME
	// 解析链路，派生口径由此单源（certJobNotAfter），不再维护第二套手工布局表。
	query := `
		SELECT j.id, j.rule_id, j.domain, j.status, COALESCE(j.message,''), j.expires_at, COALESCE(j.updated_at,''),
			` + certJobFirstCertBlockSQL + ` AS cert_pem
		FROM cert_jobs j` + whereClause
	// ORDER BY 与唯一索引 (rule_id, domain) 的最左前缀对齐，避免临时排序 B-tree。
	query += ` ORDER BY j.rule_id, j.domain LIMIT ? OFFSET ?`
	queryArgs := append(append([]any{}, args...), pageSize, offset)
	rows, err := db.DB.Query(query, queryArgs...)
	if err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.jobQueryFailed", err)
		return
	}
	defer rows.Close()
	certs := make([]gin.H, 0)
	for rows.Next() {
		var id int
		var ruleID, domain, status, message, updatedAt, certPEM string
		var expiresAt models.JSONNullTime
		if err := rows.Scan(&id, &ruleID, &domain, &status, &message, &expiresAt, &updatedAt, &certPEM); err != nil {
			// 单行读失败必须 fail-visible（与 /certificates/jobs 同语义）：静默
			// 跳过会让「本页少一行但 total 仍按 COUNT(*) 计入」，翻页集合与 total
			// 不闭合，且运维只能从应用日志发现；同一坏行在任务页是显式 500。
			writeInternalErrorKey(c, http.StatusInternalServerError, "rule.certJobReadFailed", err)
			return
		}
		// not_after 与 /certificates/jobs 同语义（优先库值 expires_at，缺失时由
		// PEM 派生）；expires_at 字段本身保持原契约（UTC 墙钟串，NULL 下发空串）。
		expiresAtText := ""
		if expiresAt.Valid {
			expiresAtText = services.CanonicalDatetimeValue(expiresAt.Time)
		}
		certs = append(certs, gin.H{"id": id, "rule_id": ruleID, "domain": domain, "status": status, "message": message,
			"expires_at": expiresAtText, "not_after": certJobNotAfter(expiresAt.NullTime, certPEM), "updated_at": updatedAt})
	}
	if err := rows.Err(); err != nil {
		writeInternalErrorKey(c, http.StatusInternalServerError, "cert.jobIterateFailed", err)
		return
	}
	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: gin.H{"certificates": certs, "total": total, "page": page, "page_size": pageSize}})
}

// formulaSkippedNote 生成批量签发跳过归因片段：仅列出非零项，
// 全零返回空串。计数全部来自 changed=false/冷却门出口，响应与审计共用。
// retired（已退役任务，disabled 行）必须与冷却分开：它是永久条件，不是限流。
func formulaSkippedNote(cooldown, inFlight, blocked, unsupported, retired int) string {
	parts := make([]string, 0, 5)
	if cooldown > 0 {
		parts = append(parts, fmt.Sprintf("冷却跳过 %d 个", cooldown))
	}
	if inFlight > 0 {
		parts = append(parts, fmt.Sprintf("在途跳过 %d 个", inFlight))
	}
	if blocked > 0 {
		parts = append(parts, fmt.Sprintf("规则屏障跳过 %d 个", blocked))
	}
	if retired > 0 {
		parts = append(parts, fmt.Sprintf("已退役任务 %d 个", retired))
	}
	if unsupported > 0 {
		parts = append(parts, fmt.Sprintf("状态不支持重排 %d 个", unsupported))
	}
	return strings.Join(parts, "，")
}

func (h *Handlers) IssueCertificate(c *gin.Context) {
	// 导入窗口 fast-fail：导入全程持有 caddyOpMu（可达分钟级，含 30s 在途
	// 任务排空等待），签发请求排队到导入后再按导入前快照/导入后库校验会产生
	// 语义错乱。与 DNS 配置/CA 提供商/任务重试删除共用同一门。
	if rejectWriteDuringImport(c, "backup.importInProgressTriggerCertificateIssuance") {
		return
	}
	var req struct {
		CaddyID string `json:"caddy_id"`
		Domain  string `json:"domain"`
		// （2026-09-06 约定）：批量全量重签须显式 {"all":true} 确认（含已签发任务、消耗 CA 配额）；caddy_id 与 all 同传以 caddy_id 为准
		All bool `json:"all"`
	}
	if !guardConfiguredJSONBody(c) {
		return
	}
	bindErr := c.ShouldBindJSON(&req)
	scope := services.AuditTextPart("audit.scopeAllAcmeRules")
	if req.CaddyID != "" {
		scope = services.AuditTextPart("audit.scopeRule", req.CaddyID)
	}
	auditFailure := func(result string, detail ...services.AuditPart) {
		parts := append([]services.AuditPart{scope}, detail...)
		parts = append(parts, services.AuditResultPart(result))
		recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(parts...))
	}
	if bindErr != nil && !(errors.Is(bindErr, io.EOF) && c.Request.ContentLength == 0) {
		auditFailure("invalid_request")
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	if req.CaddyID == "" && req.Domain != "" {
		auditFailure("invalid_request")
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "common.malformedRequest"))
		return
	}
	qm := services.GetCAQueueManager()
	if qm == nil {
		auditFailure("failed", services.AuditTextPart("audit.caQueueNotInitialized"))
		writeInternalErrorKey(c, http.StatusInternalServerError, "rule.caQueueNotInitialized", errors.New("CA queue manager not initialized"))
		return
	}
	// 队列暂停必须 409 点名原因——EnqueueIfActive 的
	// !active 出口返回 changed=false（jobID=0 时上游再折成 "CA queue is paused"
	// 错误），原实现走「200 已创建 0 个任务」的假成功或 500。规则屏障与在途
	// 两条 changed=false 出口在下方定向/批量分支分别归因。
	if !qm.IsActive() {
		auditFailure("skipped", services.AuditTextPart("audit.certQueuePaused"))
		c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.issuanceQueuePaused"))
		return
	}
	// 手动签发的 规则当前态读取→冷却门→upsert/入队
	// 全程与规则写/删除/改域共用 caddyOpMu 临界区——此前无锁读取后与
	// UpdateRule 改域迁移（任务行已改到新域）交错，本次仍按旧域 INSERT
	// 新行并入队，对旧域实际发起 CA 签发（部署期域不匹配拒绝，job 滞留
	// downloaded 至 6h sweep）；与 DeleteRule 交错可留孤儿任务行。
	// 请求体已在锁外绑定（bind-before-lock 序）；EnqueueIfActive 只取队列
	// 叶锁（m.mu/q.mu），execute 在锁外 goroutine 运行，无反向锁序。
	//
	// 批量目标快照刻意留在锁外：{"all":true} 的查询/遍历是 O(规则数)，
	// 持全局锁做只会让所有规则写与 Caddy 应用随批量规模线性排队。快照只决定
	// 候选集合，逐目标的当前态复核与 upsert 仍在锁内——已删除/禁用/改域的
	// 规则由 upsert 落库闸按冲突拒绝（ErrCertRuleStateConflict → failed）。
	type certTarget struct {
		ruleID string
		domain string
	}
	var batchTargets []certTarget
	if req.CaddyID == "" && req.All {
		rows, err := db.DB.Query("SELECT caddy_id, COALESCE(domain,'') FROM lb_rules WHERE enabled=1 AND " + enableTLSEnabledSQLPredicate + " AND tls_source='acme_dns' AND protocol='http' AND COALESCE(domain,'') != ''")
		if err != nil {
			// 审计详情/响应体都只放固定归因，底层驱动文本只进运行日志
			// （writeInternalErrorKey 记录 cause）——business 组任意登录用户可读。
			auditFailure("failed", services.AuditTextPart("audit.acmeRuleQueryFailed"))
			writeInternalErrorKey(c, http.StatusInternalServerError, "cert.acmeRulesQueryFailed", err)
			return
		}
		for rows.Next() {
			var ruleID, domain string
			if err := rows.Scan(&ruleID, &domain); err != nil {
				err = errors.Join(err, rows.Close())
				auditFailure("failed", services.AuditTextPart("audit.acmeRuleReadFailed"))
				writeInternalErrorKey(c, http.StatusInternalServerError, "cert.acmeRuleReadFailed", err)
				return
			}
			batchTargets = append(batchTargets, certTarget{ruleID: ruleID, domain: domain})
		}
		if err := rows.Err(); err != nil {
			err = errors.Join(err, rows.Close())
			auditFailure("failed", services.AuditTextPart("audit.acmeRuleIterateFailed"))
			writeInternalErrorKey(c, http.StatusInternalServerError, "cert.acmeRulesIterateFailed", err)
			return
		}
		if err := rows.Close(); err != nil {
			auditFailure("failed", services.AuditTextPart("audit.acmeRuleCloseFailed"))
			writeInternalErrorKey(c, http.StatusInternalServerError, "cert.acmeRulesCloseFailed", err)
			return
		}
		if issueCertificateBatchSnapshotHook != nil {
			issueCertificateBatchSnapshotHook()
		}
		// 规模上限必须在取全局锁之前拒绝：批量分支的逐目标查询+upsert 在
		// caddyOpMu 临界区内执行（保持「当前态复核→upsert 同临界区」不变量），
		// 无上限时一次请求可让全部规则写/Caddy 应用线性排队。
		if len(batchTargets) > maxBatchIssueTargets {
			auditFailure("failed", services.AuditTextPart("audit.batchTargetsOverLimit", len(batchTargets), maxBatchIssueTargets))
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.batchIssuanceTooManyRules", maxBatchIssueTargets, len(batchTargets)))
			return
		}
	}
	h.caddyOpMu.Lock()
	// 部署重试登记（scheduleDeploymentRetry）可能对在途部署回调做有界等待，
	// 而回调自身要取 caddyOpMu 完成规则写/Caddy 应用——登记必须在锁外执行，
	// 否则互等到 busy 超时（30-60s），拖住全部规则写与 Caddy 启停。
	// 「只差部署」快速路径（定向/批量）会显式解锁并清标记后登记；defer 兜底
	// 其余出口。
	caddyOpHeld := true
	defer func() {
		if caddyOpHeld {
			h.caddyOpMu.Unlock()
		}
	}()
	queued := 0
	// 批量路径套用与定向签发同款冷却门，冷却中
	// 任务跳过并单列计数（仅批量分支产生非零值）。
	skippedCooldown := 0
	// waiting_ca 冷却中的目标单列（批量分支）；语义同冷却跳过，计入文案合计
	// 但响应里可分辨「CA 退避」与「失败/在途冷却」。
	skippedWaitingCA := 0
	// 其余 changed=false 出口的归因计数（仅批量分支产生非零值）。
	skippedInFlight := 0
	skippedBlocked := 0
	skippedUnsupported := 0
	// disabled 任务行（历史残留/脏快照）是永久不可重试条件，必须与冷却分开
	// 计数——把 409 永久条件折进「冷却跳过」会误导用户等待限流恢复。
	skippedRetired := 0
	// force=true 显式越过 CA 冷却（与任务重试同一契约），仅在实际越过时留痕。
	forceCAOverride := false
	// failed 通用冷却越冷留痕延迟到入队实际发生（changed=true）才记录，
	// 与 CA-force 族同口径（防 429 拒绝/入队失败残留成功通道审计行）。
	failedCooldownOverride := false
	failedCooldownMessage := ""
	forceIssue := c.Query("force") == "true"
	if req.CaddyID != "" {
		// 规则删除/迁移屏障期按冲突语义 409 点名（EnqueueIfActive 内部
		// 同判据兜底，此处给出可读原因）。
		if qm.IsRuleBlocked(req.CaddyID) {
			auditFailure("skipped", services.AuditTextPart("audit.ruleCertOperationBlocked"))
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.ruleCertificateOperationBlocked"))
			return
		}
		var enabled, enableTLS bool
		var protocol, tlsSource, ruleDomain string
		err := db.DB.QueryRow(`SELECT COALESCE(enabled,0), COALESCE(enable_tls,0), COALESCE(protocol,''), COALESCE(tls_source,''), COALESCE(domain,'') FROM lb_rules WHERE caddy_id = ?`, req.CaddyID).
			Scan(&enabled, &enableTLS, &protocol, &tlsSource, &ruleDomain)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				auditFailure("failed", services.AuditTextPart("audit.ruleNotFound"))
			} else {
				auditFailure("failed", services.AuditTextPart("audit.ruleQueryFailed"))
			}
		}
		if dbQueryNotFoundKey(c, err, "rule.ruleNotFound", "IssueCertificate query rule") {
			return
		}
		if !enabled || protocol != "http" || !enableTLS || tlsSource != "acme_dns" {
			auditFailure("failed", services.AuditTextPart("audit.ruleStateNotAcmeEligible"))
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.ruleNotEnabledAcmeHttps"))
			return
		}
		canonicalRuleDomain, canonicalErr := services.CanonicalACMEDomains(ruleDomain)
		if canonicalErr != nil {
			auditFailure("failed", services.AuditTextPart("audit.ruleDomainInvalid"))
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.ruleDomainNotAcmeEligible"))
			return
		}
		if req.Domain != "" {
			canonicalRequestDomain, canonicalErr := services.CanonicalACMEDomains(req.Domain)
			if canonicalErr != nil || canonicalRequestDomain != canonicalRuleDomain {
				auditFailure("failed", services.AuditTextPart("audit.domainSetMismatch"))
				c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.issuanceDomainMismatchWithRule"))
				return
			}
		}
		var jobID int
		var jobStatus string
		var jobUpdatedAt, jobCreatedAt, jobCAAvailableAfter sql.NullTime
		var jobMaterialUsable bool
		err = db.DB.QueryRow(`SELECT id, status, updated_at, created_at, ca_available_after,
			CASE WHEN `+services.CertJobMaterialPredicateSQL("")+` THEN 1 ELSE 0 END
			FROM cert_jobs WHERE rule_id=? AND domain=?`, req.CaddyID, canonicalRuleDomain).
			Scan(&jobID, &jobStatus, &jobUpdatedAt, &jobCreatedAt, &jobCAAvailableAfter, &jobMaterialUsable)
		if err == nil {
			// 冷却门禁与文案共用同一 now（边界 <1s 时不得出现「门禁拦截、文案 0s」）。
			now := time.Now()
			if blocked, statusCode, messageKey, messageArgs := certJobRetryBlocked(jobStatus, jobUpdatedAt, jobCreatedAt, now); blocked {
				// failed 行的通用失败冷却只约束自动通道——任务卡片重试已按同一
				// 约定豁免（RetryCertJob 的 cooldown_override 越冷留痕）；定向
				// 「触发签发」是同等知情显式操作，冷却中放行。其余形状（退役 409、
				// 在途执行中、部署退避窗口文案）不受约定影响，按原语义拒绝。
				if statusCode != http.StatusTooManyRequests || jobStatus != "failed" {
					auditFailure("blocked", services.AuditRawPart(apimsg.Tf(messageKey, messageArgs...)))
					c.JSON(statusCode, apimsg.Envelope(statusCode, messageKey, messageArgs...))
					return
				}
				// 越冷留痕以入队实际发生（changed=true）为前提（与 CA-force 族
				// 同口径）：此处仅标记，待 createOrRequeueCertJob 成功后记录——
				// 防请求最终被 CA 退避 429 拒绝/入队失败时残留成功通道审计行。
				failedCooldownOverride = true
				// 审计明细沿用中文母本（语言无关），与迁移前逐字相同。
				failedCooldownMessage = apimsg.Tf(messageKey, messageArgs...)
			}
			// waiting_ca 的 CA 退避窗口与任务重试共用同一契约：未到期且未
			// force 时 429 并给出剩余时长，否则手动「重新签发」会把退避窗口
			// 静默清零、立即再次撞上 CA 限流并继续消耗配额。
			if certJobCAcooldownActive(jobStatus, jobCAAvailableAfter, now) {
				if !forceIssue {
					cooldownKey, cooldownArgs := certJobCAcooldownKey(jobCAAvailableAfter.Time, now)
					auditFailure("blocked", services.AuditRawPart(apimsg.Tf(cooldownKey, cooldownArgs...)))
					c.JSON(http.StatusTooManyRequests, apimsg.Envelope(http.StatusTooManyRequests, cooldownKey, cooldownArgs...))
					return
				}
				forceCAOverride = true
			}
			// 部署生命周期 + 材料在库：只差部署，与证书任务重试入口同源
			// （rescheduleDownloadedCertJobDeployment）。整轮重签会丢弃已签发
			// 证书并消耗 CA 配额，且与 certjobs 的重试语义分叉。
			// 锁内只推进部署窗口（DB 决策），登记立即部署 timer 在解锁后进行
			// ——见 h.caddyOpMu 上方的锁序说明。
			if jobMaterialUsable && services.JobLifecycle(jobStatus) == services.JobLifecycleDownloaded {
				rescheduled, markErr := markDownloadedCertJobDeploymentPending(jobID, req.CaddyID, canonicalRuleDomain)
				if markErr != nil {
					statusCode, messageKey, messageArgs := deploymentRetryFailureResponse(markErr)
					if statusCode >= http.StatusInternalServerError {
						services.Logf("error", "IssueCertificate deployment retry failed for job %d: %v", jobID, markErr)
					}
					auditFailure("failed", services.AuditRawPart(apimsg.Tf(messageKey, messageArgs...)))
					c.JSON(statusCode, apimsg.Envelope(statusCode, messageKey, messageArgs...))
					return
				}
				if rescheduled {
					// 窗口已推进：解锁后登记并构造响应。登记失败仍按同一映射
					// 如实报 409/500（启动恢复/周期补扫会接手窗口）。
					h.caddyOpMu.Unlock()
					caddyOpHeld = false
					if deployErr := registerDownloadedCertJobDeploymentRetry(jobID, req.CaddyID); deployErr != nil {
						statusCode, messageKey, messageArgs := deploymentRetryFailureResponse(deployErr)
						if statusCode >= http.StatusInternalServerError {
							services.Logf("error", "IssueCertificate deployment retry failed for job %d: %v", jobID, deployErr)
						}
						auditFailure("failed", services.AuditRawPart(apimsg.Tf(messageKey, messageArgs...)))
						c.JSON(statusCode, apimsg.Envelope(statusCode, messageKey, messageArgs...))
						return
					}
					recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(scope, services.AuditTextPart("audit.redeployTriggered"), services.AuditResultPart("deployment_retry")))
					c.JSON(http.StatusOK, models.APIResponse{Code: 0, Message: apimsg.T("cert.redeployTriggeredWithoutReissue"), MessageKey: "cert.redeployTriggeredWithoutReissue", Data: gin.H{"queued": 0, "redeployed": true}})
					return
				}
				// rescheduled=false：规则/材料在窗口内刚变化，回落整轮重签。
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			auditFailure("failed", services.AuditTextPart("audit.certJobReadFailed"))
			writeInternalErrorKey(c, http.StatusInternalServerError, "rule.certJobReadFailed", err)
			return
		}
		jobID, changed, err := createOrRequeueCertJob(req.CaddyID, canonicalRuleDomain, 0, qm)
		if err != nil {
			if errors.Is(err, services.ErrCertRuleStateConflict) {
				// upsert 落库闸的规则当前态复核拒绝（防御纵深——
				// 持锁临界区内正常不可达）——409 冲突语义，不得折成 500。
				auditFailure("conflict", services.AuditTextPart("audit.ruleStateChanged"))
				c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.ruleStateChanged"))
				return
			}
			// 入队族错误（队列暂停/规则屏障）是可行动 409，与规则写/任务重试
			// 共用 certEnqueueErrorResponse 单源映射；其余才是 500，且响应只回
			// 固定键（底层错误只进运行日志）。
			statusCode, responseKey, responseParams, message := certEnqueueErrorResponse(err, "cert.issueTaskCreateFailed")
			auditMessage := message
			if changed && forceCAOverride {
				// changed=true,error 表示冷却窗口已在 provider 解析前清空；
				// 失败审计仍须留下本次实际发生的手动越冷。
				auditMessage += "，手动越过 CA 冷却"
			}
			if changed && failedCooldownOverride {
				// 与 CA-force 族同口径：失败冷却越冷实际发生（窗口已清）但收尾
				// 失败——独立 cooldown_override 行留痕（成功路径 :1267 对称）。
				recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(scope,
					services.AuditTextPart("audit.targetedReissueCooldownOverride"), services.AuditRawPart(failedCooldownMessage) /* audit-detail raw */, services.AuditResultPart("cooldown_override")))
			}
			if statusCode == http.StatusConflict {
				auditFailure("skipped", services.AuditRawPart(auditMessage))
			} else {
				auditFailure("failed", services.AuditRawPart(auditMessage))
			}
			c.JSON(statusCode, apimsg.EnvelopeKeyed(statusCode, responseKey, responseParams))
			return
		}
		if !changed {
			// changed=false 必须区分三条出口，不得统一回 200 queued=0。
			switch {
			case !qm.IsActive():
				auditFailure("skipped", services.AuditTextPart("audit.certQueuePaused"))
				c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.issuanceQueuePaused"))
			case qm.IsRuleBlocked(req.CaddyID):
				auditFailure("skipped", services.AuditTextPart("audit.ruleCertOperationBlocked"))
				c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.ruleCertificateOperationBlocked"))
			case qm.IsJobActive(jobID):
				// 在途：保留 200，但明确 queued=0 与归因（未新建任务）。
				recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(scope, services.AuditTextPart("audit.taskAlreadyRunning"), services.AuditResultPart("skipped")))
				c.JSON(http.StatusOK, models.APIResponse{Code: 0, Message: apimsg.T("cert.issuanceJobRunningNotRequeued"), MessageKey: "cert.issuanceJobRunningNotRequeued", Data: gin.H{"queued": 0, "skipped_cooldown": 0, "in_flight": true}})
			default:
				// 任务处于不可重排状态（非在途、非冷却）——如实 409，不伪装成功。
				auditFailure("skipped", services.AuditTextPart("audit.jobStateNotRequeueable"))
				c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.issuanceJobStateNotRequeueable"))
			}
			return
		}
		if failedCooldownOverride {
			recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(scope,
				services.AuditTextPart("audit.targetedReissueCooldownOverride"), services.AuditRawPart(failedCooldownMessage) /* audit-detail raw */, services.AuditResultPart("cooldown_override")))
		}
		queued++
	} else {
		if !req.All {
			auditFailure("invalid_request", services.AuditTextPart("audit.requestFormatInvalid"))
			c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.batchIssuanceExplicitConfirmRequired"))
			return
		}
		var failed []string
		// 规则当前态冲突（ErrCertRuleStateConflict）单列：全部失败且均为冲突时
		// 与定向签发同口径 409（可行动：刷新后重试），不折成 500 服务器故障。
		conflictFailed := 0
		// 入队族冲突（队列暂停/规则屏障，certEnqueueErrorResponse 判 409）的
		// 目标数与首条归因文案：这批目标没有创建任务但不是服务端故障，全部失败
		// 时必须与定向签发同口径 409，不得折成 500 让调用方按「稍后自动重试」
		// 以外的语义处理。
		enqueueConflict := 0
		enqueueConflictMessage := ""
		// 只重排部署（材料在库、未重新签发）的目标数——与 queued（新建签发任务）
		// 分列，响应文案不得把「重新部署」谎报为「已创建签发任务」。
		redeployed := 0
		// 锁内已推进部署窗口、待锁外登记立即部署的目标——登记可能等待在途
		// 部署回调（回调要取 caddyOpMu），不得在临界区内执行。
		var pendingDeployments []certJobDeploymentRetryTarget
		// 批量循环中队列被并发暂停（不可再入队）的显式信号。
		pausedMidBatch := false
		targets := batchTargets
		for _, target := range targets {
			if !qm.IsActive() {
				// 循环中队列被并发暂停——不再当失败项累积，统一 409。
				pausedMidBatch = true
				break
			}
			if qm.IsRuleBlocked(target.ruleID) {
				skippedBlocked++
				continue
			}
			canonicalDomain, canonicalErr := services.CanonicalACMEDomains(target.domain)
			if canonicalErr != nil {
				failed = append(failed, fmt.Sprintf("%s(%v)", target.domain, canonicalErr))
				continue
			}
			// 逐目标套用与定向签发同款冷却门
			// （certJobRetryBlocked）——失败 5 分钟内/执行中的任务跳过，不再
			// 被批量重签静默重排队、反复消耗 CA 配额；跳过数单列响应计数。
			var jobID int
			var jobStatus string
			var jobUpdatedAt, jobCreatedAt, jobCAAvailableAfter sql.NullTime
			var jobMaterialUsable bool
			// CA 退避窗口是否被 force 越过：置位后仍需入队成功才算真实发生。
			cooldownOverriddenThisTarget := false
			jobErr := db.DB.QueryRow(`SELECT id, status, updated_at, created_at, ca_available_after,
				CASE WHEN `+services.CertJobMaterialPredicateSQL("")+` THEN 1 ELSE 0 END
				FROM cert_jobs WHERE rule_id=? AND domain=?`, target.ruleID, canonicalDomain).
				Scan(&jobID, &jobStatus, &jobUpdatedAt, &jobCreatedAt, &jobCAAvailableAfter, &jobMaterialUsable)
			switch {
			case jobErr == nil:
				if blocked, statusCode, _, _ := certJobRetryBlocked(jobStatus, jobUpdatedAt, jobCreatedAt, time.Now()); blocked {
					if statusCode == http.StatusConflict {
						// 永久条件（disabled 行）：不是冷却，单列归因。
						skippedRetired++
					} else {
						skippedCooldown++
					}
					continue
				}
				// CA 退避窗口未到期：与定向签发/任务重试同一门（force 才越过）。
				// 是否真实越过要等入队结果：changed=false（在途/屏障/状态冲突）时
				// ca_available_after 从未被清空，不得记「手动越过 CA 冷却」。
				if certJobCAcooldownActive(jobStatus, jobCAAvailableAfter, time.Now()) {
					if !forceIssue {
						skippedWaitingCA++
						continue
					}
					cooldownOverriddenThisTarget = true
				}
				// 部署生命周期 + 材料在库：与定向签发/任务重试同源，只重排部署，
				// 不整轮重签（丢弃已签发证书 + 消耗 CA 配额）。
				// 锁内只推进部署窗口，登记延到锁外（pendingDeployments）——
				// 锁序与定向路径同源。
				if jobMaterialUsable && services.JobLifecycle(jobStatus) == services.JobLifecycleDownloaded {
					rescheduled, markErr := markDownloadedCertJobDeploymentPending(jobID, target.ruleID, canonicalDomain)
					if markErr != nil {
						statusCode, messageKey, messageArgs := deploymentRetryFailureResponse(markErr)
						if statusCode >= http.StatusInternalServerError {
							services.Logf("error", "Batch issue deployment retry failed for job %d: %v", jobID, markErr)
						}
						// 失败明细是拼进响应的归因片段（审计/日志同用）：沿用中文母本。
						failed = append(failed, fmt.Sprintf("%s(%s)", target.domain, apimsg.Tf(messageKey, messageArgs...)))
						continue
					}
					if rescheduled {
						pendingDeployments = append(pendingDeployments, certJobDeploymentRetryTarget{jobID: jobID, ruleID: target.ruleID, domain: target.domain})
						continue
					}
					// rescheduled=false：规则/材料在窗口内刚变化，回落整轮重签。
				}
			case !errors.Is(jobErr, sql.ErrNoRows):
				// 响应体只回固定分类文案：jobErr 含表名/SQL/驱动内部态，只进
				// 运行日志（与全失败 500 出口的脱敏口径一致）。
				services.Logf("error", "Batch issue job lookup failed for %s: %v", target.ruleID, jobErr)
				failed = append(failed, fmt.Sprintf("%s(%s)", target.domain, "查询签发任务失败"))
				continue
			}
			jobID, changed, err := createOrRequeueCertJob(target.ruleID, canonicalDomain, 0, qm)
			// changed=true 即表示冷却窗口已清空，即使随后 provider 解析失败，
			// 本次手动越冷也已实际发生；changed=false 不得置位。
			if changed && cooldownOverriddenThisTarget {
				forceCAOverride = true
			}
			if err != nil {
				if errors.Is(err, services.ErrCertRuleStateConflict) {
					conflictFailed++
				}
				// 入队族 409（规则状态冲突/队列暂停/规则屏障）单列计数：全部目标
				// 都是这类可行动冲突时统一按 409 回报（见下方「全部目标未入队」
				// 分支）；仍保留在 failed 清单里，部分成功出口的「N 个失败」
				// 计数与既有契约不变。失败明细恒用映射后的分类文案——err 原文
				// （SQL/队列内部态）只进运行日志，与全失败 5xx 脱敏口径一致；
				// certEnqueueErrorResponse 对非冲突错误即返回固定前缀。
				statusCode, _, _, message := certEnqueueErrorResponse(err, "cert.issueTaskCreateFailed")
				if statusCode == http.StatusConflict {
					enqueueConflict++
					if enqueueConflictMessage == "" {
						enqueueConflictMessage = message
					}
				}
				failed = append(failed, fmt.Sprintf("%s(%s)", target.domain, message))
				continue
			}
			if !changed {
				// changed=false 逐目标归因，不得静默计入「成功」。
				switch {
				case qm.IsJobActive(jobID):
					skippedInFlight++
				case qm.IsRuleBlocked(target.ruleID):
					skippedBlocked++
				case !qm.IsActive():
					pausedMidBatch = true
				default:
					skippedUnsupported++
				}
				continue
			}
			queued++
		}
		// 锁外逐个登记立即部署（与定向路径同源）：每个登记都可能等待该任务的
		// 在途部署回调，而回调需要 caddyOpMu 才能完成——先释放全局锁。
		// 登记失败按同一映射计入失败项（窗口已推进，周期补扫会接手）。
		h.caddyOpMu.Unlock()
		caddyOpHeld = false
		for _, pending := range pendingDeployments {
			if deployErr := registerDownloadedCertJobDeploymentRetry(pending.jobID, pending.ruleID); deployErr != nil {
				statusCode, messageKey, messageArgs := deploymentRetryFailureResponse(deployErr)
				if statusCode >= http.StatusInternalServerError {
					services.Logf("error", "Batch issue deployment retry failed for job %d: %v", pending.jobID, deployErr)
				}
				failed = append(failed, fmt.Sprintf("%s(%s)", pending.domain, apimsg.Tf(messageKey, messageArgs...)))
				continue
			}
			redeployed++
		}
		skippedTotal := skippedCooldown + skippedWaitingCA + skippedBlocked + skippedInFlight + skippedUnsupported + skippedRetired
		// forceNote 只在真实越过 CA 冷却时为非空；批量各出口（暂停/全部失败/
		// 全部跳过/部分成功）都必须携带——被清空 ca_available_after 的行已真实
		// 发生，留痕不能只存在于全成功出口。
		batchForceNote := ""
		if forceCAOverride {
			batchForceNote = "，手动越过 CA 冷却"
		}
		withForceNote := func(text string) string {
			if batchForceNote == "" {
				return text
			}
			if text == "" {
				return strings.TrimPrefix(batchForceNote, "，")
			}
			return text + batchForceNote
		}
		if pausedMidBatch && queued == 0 && redeployed == 0 {
			// 暂停前已失败的目标：审计带失败计数、响应 data 带失败计数与明细。
			// 此前该出口不带 data，调用方连「有目标失败」都看不到。
			detailParts := []services.AuditPart{services.AuditRawPart(withForceNote(formulaSkippedNote(skippedCooldown+skippedWaitingCA, skippedInFlight, skippedBlocked, skippedUnsupported, skippedRetired)))}
			if len(failed) > 0 {
				detailParts = append(detailParts, services.AuditRawPart(fmt.Sprintf("失败 %d 个", len(failed))))
			}
			detailParts = append(detailParts, services.AuditTextPart("audit.certQueuePaused"))
			auditFailure("skipped", detailParts...)
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.issuanceQueuePaused").WithData(gin.H{
				"queued":             0,
				"redeployed":         0,
				"failed":             len(failed),
				"failed_detail":      append([]string{}, failed...),
				"skipped_cooldown":   skippedCooldown,
				"skipped_waiting_ca": skippedWaitingCA,
				"skipped_in_flight":  skippedInFlight,
				"skipped_blocked":    skippedBlocked,
				"skipped_other":      skippedUnsupported,
				"skipped_retired":    skippedRetired,
			}))
			return
		}
		if pausedMidBatch && (queued > 0 || redeployed > 0) {
			// 已入队/重排后队列被并发暂停：按部分成功返回，不能 409 谎报全失败
			// 剩余目标留给下次触发。
			skipNote := formulaSkippedNote(skippedCooldown+skippedWaitingCA, skippedInFlight, skippedBlocked, skippedUnsupported, skippedRetired)
			suffix := batchForceNote
			if skipNote != "" {
				suffix = "（" + skipNote + "）" + batchForceNote
			}
			// 暂停前已失败的目标：审计带失败计数、响应 message 带「N 个失败: 明细」
			// ——与未暂停的部分成功出口同口径（此前暂停出口不带）。
			failedSuffix := ""
			if len(failed) > 0 {
				failedSuffix = fmt.Sprintf("；%d 个失败: %s", len(failed), strings.Join(failed, "; "))
			}
			// 审计明细沿用迁移前的中文整句（语言无关）；响应按键 + 参数渲染。
			message := fmt.Sprintf("已创建 %d 个签发任务，已触发重新部署 %d 个；证书签发队列被暂停，剩余目标未处理", queued, redeployed) + suffix
			if len(failed) > 0 {
				message += fmt.Sprintf("，失败 %d 个", len(failed))
			}
			recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(scope, services.AuditRawPart(message) /* audit-detail raw */, services.AuditResultPart("partial")))
			c.JSON(http.StatusOK, apimsg.Envelope(0, "cert.batchIssuancePausedMidBatch", queued, redeployed, suffix+failedSuffix).WithData(gin.H{
				"queued":             queued,
				"redeployed":         redeployed,
				"failed":             len(failed),
				"failed_detail":      append([]string{}, failed...),
				"skipped_cooldown":   skippedCooldown,
				"skipped_waiting_ca": skippedWaitingCA,
				"skipped_in_flight":  skippedInFlight,
				"skipped_blocked":    skippedBlocked,
				"skipped_other":      skippedUnsupported,
				"skipped_retired":    skippedRetired,
				"paused_mid_batch":   true,
			}))
			return
		}
		if queued == 0 && len(failed) > 0 && redeployed == 0 {
			// 全部失败且都是可行动冲突（规则状态已变更/队列暂停/规则屏障）：
			// 与定向签发同口径 409——批量快照取于锁外，期间规则被删除/禁用/
			// 改域或队列被并发暂停都不是服务端故障，刷新/恢复后重试即可。
			// 入队族判定与定向签发共用 certEnqueueErrorResponse 单源。
			if enqueueConflict == len(failed) {
				if conflictFailed == enqueueConflict {
					auditFailure("conflict", services.AuditTextPart("audit.ruleStateChanged"))
					c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.ruleStateChanged"))
					return
				}
				auditFailure("skipped", services.AuditRawPart(enqueueConflictMessage))
				c.JSON(http.StatusConflict, models.APIResponse{Code: 409, Message: enqueueConflictMessage})
				return
			}
			skipNote := formulaSkippedNote(skippedCooldown+skippedWaitingCA, skippedInFlight, skippedBlocked, skippedUnsupported, skippedRetired)
			detail := ""
			if batchForceNote != "" {
				detail = strings.TrimPrefix(batchForceNote, "，")
			}
			if skipNote != "" {
				if detail != "" {
					detail += "；"
				}
				detail += skipNote
			}
			auditFailure("failed", services.AuditRawPart(detail))
			// 响应体只回固定文案：failed 明细含 SQL 片段/队列内部态，只进运行
			// 日志（business 组任意登录用户可读，5xx 不得直出底层错误）。
			services.Logf("error", "IssueCertificate batch: 全部签发任务创建失败: %s", strings.Join(failed, "; "))
			message := "全部签发任务创建失败"
			if skipNote != "" {
				// 混合形态（部分目标失败 + 部分目标被冷却/退役跳过）必须同时
				// 交代跳过归因，否则用户会把「冷却/退役跳过」误判为系统故障。
				message += "；" + skipNote
			}
			// 底层明细（SQL/队列内部态）已在上方 Logf 单点留痕，这里走 internalError
			// 装配（cause=nil 表示已就地记过），再补 Data 计数——5xx 的自定义
			// payload 与统一留痕口径并存。
			response := internalError("", message, nil)
			response.Data = gin.H{
				"queued":             0,
				"redeployed":         0,
				"failed":             len(failed),
				"skipped_cooldown":   skippedCooldown,
				"skipped_waiting_ca": skippedWaitingCA,
				"skipped_in_flight":  skippedInFlight,
				"skipped_blocked":    skippedBlocked,
				"skipped_other":      skippedUnsupported,
				"skipped_retired":    skippedRetired,
				"enqueue_conflict":   enqueueConflict,
			}
			c.JSON(response.Code, response)
			return
		}
		if queued == 0 && redeployed > 0 {
			// 全部目标都只差部署：如实回报「重新部署」而不是「创建签发任务」。
			skipNote := withForceNote(formulaSkippedNote(skippedCooldown+skippedWaitingCA, skippedInFlight, skippedBlocked, skippedUnsupported, skippedRetired))
			suffix := ""
			if len(failed) > 0 {
				suffix += fmt.Sprintf("；%d 个失败: %s", len(failed), strings.Join(failed, "; "))
			}
			if skipNote != "" {
				suffix += "；" + skipNote
			}
			// 审计明细沿用迁移前的中文整句（语言无关）；响应按键 + 参数渲染。
			message := fmt.Sprintf("已触发重新部署 %d 个（不重新签发）", redeployed) + suffix
			recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(scope, services.AuditRawPart(message) /* audit-detail raw */, services.AuditResultPart("deployment_retry")))
			c.JSON(http.StatusOK, apimsg.Envelope(0, "cert.batchIssuanceRedeployedOnly", redeployed, suffix).WithData(gin.H{
				"queued":             0,
				"redeployed":         redeployed,
				"failed":             len(failed),
				"skipped_cooldown":   skippedCooldown,
				"skipped_waiting_ca": skippedWaitingCA,
				"skipped_in_flight":  skippedInFlight,
				"skipped_blocked":    skippedBlocked,
				"skipped_other":      skippedUnsupported,
				"skipped_retired":    skippedRetired,
			}))
			return
		}
		if queued == 0 && redeployed == 0 {
			// 批量全部跳过（冷却/在途/屏障/状态不支持）→ 409，不得 200 假成功。
			// 零目标（尚无启用中的 ACME 规则）时 skipNote 为空，
			// 不能返回以冒号结尾的空原因——单列文案。
			skipNote := formulaSkippedNote(skippedCooldown+skippedWaitingCA, skippedInFlight, skippedBlocked, skippedUnsupported, skippedRetired)
			if skipNote == "" {
				skipNote = "当前没有处于启用状态的 ACME 签发规则"
			}
			skipNote = withForceNote(skipNote)
			auditFailure("skipped", services.AuditRawPart(skipNote))
			c.JSON(http.StatusConflict, apimsg.Envelope(409, "cert.batchIssuanceNoJobsCreated", skipNote).WithData(gin.H{
				"queued":             0,
				"failed":             len(failed),
				"skipped_cooldown":   skippedCooldown,
				"skipped_waiting_ca": skippedWaitingCA,
				"skipped_in_flight":  skippedInFlight,
				"skipped_blocked":    skippedBlocked,
				"skipped_other":      skippedUnsupported,
				"skipped_retired":    skippedRetired,
			}))
			return
		}
		if len(failed) > 0 || skippedTotal > 0 || redeployed > 0 {
			skipNote := formulaSkippedNote(skippedCooldown+skippedWaitingCA, skippedInFlight, skippedBlocked, skippedUnsupported, skippedRetired)
			// format/args 仅供审计明细（迁移前的中文整句，语言无关）；响应按键 +
			// 同一组参数渲染——suffix 与 args 同序拼接，逐字等价。
			format := "入队 %d 个任务"
			suffix := ""
			if redeployed > 0 {
				format += "，重新部署 %d 个"
				suffix += fmt.Sprintf("，已触发重新部署 %d 个（不重新签发）", redeployed)
			}
			if len(failed) > 0 {
				format += "，失败 %d 个"
				suffix += fmt.Sprintf("，%d 个失败: %s", len(failed), strings.Join(failed, "; "))
			}
			if skipNote != "" {
				format += "，" + skipNote
				suffix += "，" + skipNote
			}
			format += batchForceNote
			suffix += batchForceNote
			args := []any{queued}
			if redeployed > 0 {
				args = append(args, redeployed)
			}
			if len(failed) > 0 {
				args = append(args, len(failed))
			}
			recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(scope, services.AuditRawPart(fmt.Sprintf(format, args...)), services.AuditResultPart("partial")))
			c.JSON(http.StatusOK, apimsg.Envelope(0, "cert.batchIssuancePartial", queued, suffix).WithData(gin.H{
				"queued":             queued,
				"redeployed":         redeployed,
				"failed":             len(failed),
				"skipped_cooldown":   skippedCooldown,
				"skipped_waiting_ca": skippedWaitingCA,
				"skipped_in_flight":  skippedInFlight,
				"skipped_blocked":    skippedBlocked,
				"skipped_other":      skippedUnsupported,
				"skipped_retired":    skippedRetired,
			}))
			return
		}

	}
	forceNote := ""
	if forceCAOverride {
		forceNote = "，手动越过 CA 冷却"
	}
	recordAudit(c, "触发签发", "证书", services.FormatAuditDetail(scope, services.AuditTextPart("audit.tasksEnqueued", queued, forceNote), services.AuditResultPart("requested")))
	// 入队后渲染输入零变化——签发完成由 worker 链路自行应用，去掉强制重载
	c.JSON(http.StatusOK, apimsg.Envelope(0, "cert.issuanceJobsCreated", queued).WithData(gin.H{"queued": queued, "skipped_cooldown": skippedCooldown}))
}

func (h *Handlers) ParseCertificate(c *gin.Context) {
	// 证书解析入参 PEM 上限独立于「请求体大小」配置项（见
	// maxParseCertificateBytes 注释）：任何持凭证者（含只读 API key，
	// 本端点在 readOnlyWriteRoutes）可投递 body，必须有硬上限。
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxParseCertificateBytes)
	var req struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		// 体积超限是与「PEM 格式非法」不同的可重试语义——与 ca-providers 等
		// 同域写端点同口径映射 413。
		if isRequestBodyTooLarge(err) {
			c.JSON(http.StatusRequestEntityTooLarge, apimsg.Envelope(413, "common.requestBodyTooLarge"))
			return
		}
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.invalidRequest"))
		return
	}

	info, err := parseTLSCertificate(req.CertPEM, req.KeyPEM)
	if err != nil {
		// 解析错误含 tls/x509 英文内部文本（仅只读白名单端点也须固定中文文案）：
		// 细节只进运行日志，响应固定为可行动的用户语义。
		services.Logf("warn", "ParseCertificate: 证书解析失败: %v", err)
		c.JSON(http.StatusBadRequest, apimsg.Envelope(400, "cert.certificateKeyPairInvalid"))
		return
	}

	c.JSON(http.StatusOK, models.APIResponse{Code: 0, Data: info})
}
