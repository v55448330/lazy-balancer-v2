package services

// LazySoft 云端客户端：节点侧访问云端（授权激活、商业规则包与威胁情报分发、
// 版本清单）的唯一出口。它只做三件事——把节点凭据送到配置的源、原样带回签名
// 应答（签名由授权能力校验，这里一个字节都不改）、把云端错误整理成带状态码与
// 稳定码的错误。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// LazySoftCloudTimeout 单次云端请求的上限；激活与下载都在这一次往返内完成。
const LazySoftCloudTimeout = 20 * time.Second

// LazySoftCloudError 云端以非 2xx 应答：Status 是 HTTP 状态，Code 是云端的稳定
// 业务码（网关等非 JSON 应答为 http_<状态>），Message 是云端的原文原因。
type LazySoftCloudError struct {
	Status  int
	Code    string
	Message string
}

func (e *LazySoftCloudError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("lazysoft cloud: HTTP %d", e.Status)
}

// LazySoftActivateRequest 在线激活请求。
type LazySoftActivateRequest struct {
	LicenseKey         string `json:"license_key"`
	MachineFingerprint string `json:"machine_fingerprint"`
	NodeName           string `json:"node_name"`
	LBVersion          string `json:"lb_version"`
}

// LazySoftRulePack 云端公布的一个商业规则包目录项（不含任何规则正文）。
type LazySoftRulePack struct {
	ID            string   `json:"id"`
	Slug          string   `json:"slug"`
	NameEN        string   `json:"name_en"`
	NameZH        string   `json:"name_zh"`
	DescriptionEN string   `json:"description_en"`
	DescriptionZH string   `json:"description_zh"`
	Tier          string   `json:"tier"`
	Version       string   `json:"version"`
	UpdatedAt     string   `json:"updated_at"`
	RuleCount     int      `json:"rule_count"`
	CategoryCount int      `json:"category_count"`
	SHA256        string   `json:"sha256"`
	DeliveryModes []string `json:"delivery_modes"`
	MinLBVersion  string   `json:"min_lb_version,omitempty"`
}

// CheckRulePackMinLBVersion verifies lbVersion satisfies minLBVersion.
func CheckRulePackMinLBVersion(minLBVersion, lbVersion string) error {
	minLBVersion = strings.TrimSpace(minLBVersion)
	if minLBVersion == "" {
		return nil
	}
	lbVersion = strings.TrimSpace(lbVersion)
	if lbVersion == "" || strings.EqualFold(lbVersion, "unknown") || compareLibraryVersion(lbVersion, minLBVersion) < 0 {
		return fmt.Errorf("min_lb_version_required: 规则包要求 lb_version >= %s（当前 %q）", minLBVersion, lbVersion)
	}
	return nil
}

// FilterLBVersionCompatibleRulePacks splits catalog packs by min_lb_version compatibility.
func FilterLBVersionCompatibleRulePacks(packs []LazySoftRulePack, lbVersion string) (kept, skipped []LazySoftRulePack) {
	kept = make([]LazySoftRulePack, 0, len(packs))
	for _, p := range packs {
		if CheckRulePackMinLBVersion(p.MinLBVersion, lbVersion) == nil {
			kept = append(kept, p)
		} else {
			skipped = append(skipped, p)
		}
	}
	return kept, skipped
}

// ValidateOfflineRulePacksMinLBVersion checks rule_packs in a .lboffline JSON archive against lbVersion.
func ValidateOfflineRulePacksMinLBVersion(archiveJSON []byte, lbVersion string) error {
	var archive struct {
		RulePacks []struct {
			Manifest struct {
				PackID       string `json:"pack_id"`
				MinLBVersion string `json:"min_lb_version"`
			} `json:"manifest"`
		} `json:"rule_packs"`
	}
	if err := json.Unmarshal(archiveJSON, &archive); err != nil {
		return fmt.Errorf("解析离线授权包规则包清单失败: %w", err)
	}
	for _, rp := range archive.RulePacks {
		if err := CheckRulePackMinLBVersion(rp.Manifest.MinLBVersion, lbVersion); err != nil {
			return fmt.Errorf("离线规则包 %s 最低版本不兼容: %w", rp.Manifest.PackID, err)
		}
	}
	return nil
}

// LazySoftCloudClient 访问一个云端源的客户端。token 返回节点凭据，可为 nil。
type LazySoftCloudClient struct {
	// HTTPClient 可替换（测试收紧超时）；生产使用带 LazySoftCloudTimeout 的客户端。
	HTTPClient *http.Client

	base  string
	token func() string
}

// NewLazySoftCloudClient 以给定的云端源建客户端；末尾斜杠归一。
func NewLazySoftCloudClient(baseURL string, token func() string) *LazySoftCloudClient {
	return &LazySoftCloudClient{
		HTTPClient: &http.Client{Timeout: LazySoftCloudTimeout},
		base:       strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		token:      token,
	}
}

// Activate 向云端激活一把授权密钥，原样返回签名应答。
func (c *LazySoftCloudClient) Activate(ctx context.Context, req LazySoftActivateRequest) (json.RawMessage, error) {
	return c.do(ctx, http.MethodPost, "/api/v1/edge/activate", req, false)
}

// DeactivateCloudBinding 通知云控解除本机（scope=self）或整个集群（scope=cluster）的节点绑定，
// 释放云端机器指纹与配额。若云端已是吊销态（410）视为已达解绑终态幂等返回成功。
func (c *LazySoftCloudClient) DeactivateCloudBinding(ctx context.Context, scope string) error {
	if scope != "cluster" {
		scope = "self"
	}
	dctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	_, err := c.do(dctx, http.MethodPost, "/api/v1/edge/deactivate", map[string]any{"scope": scope}, true)
	if err != nil {
		var ce *LazySoftCloudError
		if errors.As(err, &ce) && ce.Status == http.StatusGone {
			return nil
		}
		return err
	}
	return nil
}

// PostCloudNotification 向云控上报一条云端通知通道事件（需节点凭据）。
func (c *LazySoftCloudClient) PostCloudNotification(ctx context.Context, payload any) (json.RawMessage, error) {
	return c.do(ctx, http.MethodPost, "/api/v1/edge/notifications", payload, true)
}

// ListRulePacks 列出云端公布的商业规则包目录（需节点凭据）。
func (c *LazySoftCloudClient) ListRulePacks(ctx context.Context) ([]LazySoftRulePack, error) {
	raw, err := c.do(ctx, http.MethodGet, "/api/v1/edge/rule-packs", nil, true)
	if err != nil {
		return nil, err
	}
	var listing struct {
		Items []LazySoftRulePack `json:"items"`
	}
	if err := json.Unmarshal(raw, &listing); err != nil {
		return nil, err
	}
	return listing.Items, nil
}

// DownloadRulePack 下载一个商业规则包的原始字节（签名且加密的 .lbpack）及其 SHA-256。
func (c *LazySoftCloudClient) DownloadRulePack(ctx context.Context, packID string) (raw []byte, sha256 string, err error) {
	resp, err := c.send(ctx, http.MethodGet, "/api/v1/edge/rule-packs/"+url.PathEscape(packID)+"/download", nil, true)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	raw, err = io.ReadAll(io.LimitReader(resp.Body, lazySoftDownloadLimit))
	if err != nil {
		return nil, "", err
	}
	return raw, resp.Header.Get("X-LazySoft-SHA256"), nil
}

// DownloadIPFeed 下载商业 IP 威胁库的签名数据包，原样返回（签名由校验方核对）。
func (c *LazySoftCloudClient) DownloadIPFeed(ctx context.Context) (json.RawMessage, error) {
	return c.do(ctx, http.MethodGet, "/api/v1/edge/ip-feed/download", nil, true)
}

// LazySoftCrowdReportItem 一条已脱敏的拦截观测：只有来源 IP、攻击类别、
// 规则号、命中次数与观测时间——不含域名、URI、请求头或请求体。
type LazySoftCrowdReportItem struct {
	SourceIP   string `json:"source_ip"`
	Category   string `json:"category"`
	RuleID     string `json:"rule_id,omitempty"`
	HitCount   int    `json:"hit_count"`
	ObservedAt string `json:"observed_at,omitempty"`
}

// LazySoftCrowdIngestSummary 云端对一批上报的处理摘要。
type LazySoftCrowdIngestSummary struct {
	Accepted    int      `json:"accepted"`
	Skipped     int      `json:"skipped"`
	Promoted    int      `json:"promoted"`
	PromotedIPs []string `json:"promoted_ips"`
	Region      string   `json:"region,omitempty"` // 接收上报的云端区域
}

// LazySoftCrowdConsent 众包隐私授权记录：文本版本、同意时间与同意时的界面语言。
// 授权文本本身只存在于前端词条，节点与云端只记录版本。
type LazySoftCrowdConsent struct {
	TextVersion string `json:"text_version"`
	ConsentedAt string `json:"consented_at"`
	Locale      string `json:"locale"`
}

// ReportCrowdConsented 上报一批观测并附上同意记录（需节点凭据）。
func (c *LazySoftCloudClient) ReportCrowdConsented(ctx context.Context, reporterHash string, items []LazySoftCrowdReportItem, consent LazySoftCrowdConsent) (LazySoftCrowdIngestSummary, error) {
	var out LazySoftCrowdIngestSummary
	if items == nil {
		items = []LazySoftCrowdReportItem{}
	}
	raw, err := c.do(ctx, http.MethodPost, "/api/v1/crowd/report", struct {
		ReporterHash string                    `json:"reporter_hash"`
		Consent      LazySoftCrowdConsent      `json:"consent"`
		Items        []LazySoftCrowdReportItem `json:"items"`
	}{ReporterHash: reporterHash, Consent: consent, Items: items}, true)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(raw, &out)
}

// RequestCrowdDeletion 用户撤回同意时请求删除本节点已上报的观测；返回云端删除的条数。
func (c *LazySoftCloudClient) RequestCrowdDeletion(ctx context.Context, reporterHash string) (int, error) {
	var out struct {
		Deleted int `json:"deleted"`
	}
	raw, err := c.do(ctx, http.MethodPost, "/api/v1/crowd/report", struct {
		ReporterHash   string                    `json:"reporter_hash"`
		DeleteReported bool                      `json:"delete_reported"`
		Items          []LazySoftCrowdReportItem `json:"items"`
	}{ReporterHash: reporterHash, DeleteReported: true, Items: []LazySoftCrowdReportItem{}}, true)
	if err != nil {
		return 0, err
	}
	return out.Deleted, json.Unmarshal(raw, &out)
}

// ReportCrowd 上报一批已脱敏的拦截观测（需节点凭据）。reporterHash 是节点
// 身份的散列，云端按它区分独立上报者。
func (c *LazySoftCloudClient) ReportCrowd(ctx context.Context, reporterHash string, items []LazySoftCrowdReportItem) (LazySoftCrowdIngestSummary, error) {
	var out LazySoftCrowdIngestSummary
	if items == nil {
		items = []LazySoftCrowdReportItem{}
	}
	raw, err := c.do(ctx, http.MethodPost, "/api/v1/crowd/report", struct {
		ReporterHash string                    `json:"reporter_hash"`
		Items        []LazySoftCrowdReportItem `json:"items"`
	}{ReporterHash: reporterHash, Items: items}, true)
	if err != nil {
		return out, err
	}
	return out, json.Unmarshal(raw, &out)
}

// IsCloudUnreachableError 网络层失败（拨号、超时、TLS）或云端/网关 5xx——
// 与「云端明确拒绝（4xx）」区分开：前者报不可达，后者带原因报失败。
func IsCloudUnreachableError(err error) bool {
	var cloudErr *LazySoftCloudError
	if errors.As(err, &cloudErr) {
		return cloudErr.Status >= http.StatusInternalServerError
	}
	var transportErr *url.Error
	return errors.As(err, &transportErr)
}

// lazySoftDownloadLimit 单次下载的字节上限（规则包与情报库都远小于此）。
const lazySoftDownloadLimit = 64 << 20

// do 发一次请求并把 2xx 应答体原样返回；withAuth 时附带节点凭据。
func (c *LazySoftCloudClient) do(ctx context.Context, method, path string, body any, withAuth bool) (json.RawMessage, error) {
	var payload []byte
	var err error
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	resp, err := c.send(ctx, method, path, payload, withAuth)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, lazySoftDownloadLimit))
}

func (c *LazySoftCloudClient) send(ctx context.Context, method, path string, payload []byte, withAuth bool) (*http.Response, error) {
	return c.sendTyped(ctx, method, path, payload, "application/json", withAuth)
}

// sendTyped 发一次请求；contentType 用于区分 JSON 与原始二进制（备份分块）。
func (c *LazySoftCloudClient) sendTyped(ctx context.Context, method, path string, payload []byte, contentType string, withAuth bool) (*http.Response, error) {
	var reader io.Reader
	if payload != nil {
		reader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	if withAuth && c.token != nil {
		if token := strings.TrimSpace(c.token()); token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: LazySoftCloudTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		return nil, cloudError(resp)
	}
	return resp, nil
}

// cloudError 把一次失败应答整理成 LazySoftCloudError：优先取云端信封里的稳定码与
// 原因，网关等非 JSON 应答只按状态码命名。
func cloudError(resp *http.Response) error {
	cloudErr := &LazySoftCloudError{Status: resp.StatusCode, Code: fmt.Sprintf("http_%d", resp.StatusCode)}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return cloudErr
	}
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &envelope) == nil && envelope.Error.Code != "" {
		cloudErr.Code = envelope.Error.Code
		cloudErr.Message = envelope.Error.Message
	}
	return cloudErr
}
