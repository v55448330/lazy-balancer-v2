package services

// LazySoft 商业 IP 情报库：云端签名的清单 → 验签 → 落成一级/二级两个内置只读
// 名单。这里钉住四件事：验签失败与畸形条目一律不落盘；内容未变零写入；空的
// 分级清掉旧名单并按空集读取；名单文件在非空同步后丢失时读取报错（fail-closed）。

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/models"
	"lazy-balancer-v2/internal/taskengine"
)

// lazysoftFakeProvider 带全部 Pro 特性的授权能力：token 模拟已激活节点的云端
// 凭据，install 记录规则包同步装进来的包。
type lazysoftFakeProvider struct {
	token string
	// inactive：如实报告社区版（未激活）。默认是「专业版已激活」——此时 token 为空
	// 的组合含义是离线授权（已激活、无云端凭据），与未激活是两种状态。
	inactive bool
	mu       sync.Mutex
	install  [][]byte
	instErr  error
	catalog  []entitlement.RulePackInfo
	// includes 是规则包渲染钩子的替身：按策略选择返回不透明指令行；nil=不出行。
	includes     func(selection entitlement.RulePackSelection) ([]string, error)
	includesSeen []entitlement.RulePackSelection
	// frozen：永久授权的更新服务已到期（内容冻结：功能保留、内容不再下发）。
	frozen bool
	// expiresAt：按年授权的到期时刻（nil = 无到期时刻）。
	expiresAt *time.Time
	// activated：经 Activate 收到的原始应答（授权刷新用例据此断言）。
	activated [][]byte
	// 集群身份只用于集群同步/心跳测试；零值表示旧版未携带这些能力。
	clusterID       string
	enrollmentToken string
	nodeKey         string
	// contentKey：授权声明携带的商业内容密钥；未设置时用用例间固定密钥。keyless=true
	// 如实模拟声明不带密钥（或密钥轮换后旧信封解不开）。
	contentKey []byte
	keyless    bool
}

// CommercialContentKey 商业地址库加密落盘所用的内容密钥：声明不带密钥（keyless）
// 或未激活时如实返回 nil，其余情况取用例指定值或用例间固定密钥。
func (p *lazysoftFakeProvider) CommercialContentKey() []byte {
	if p.inactive || p.keyless {
		return nil
	}
	if len(p.contentKey) == commercialSealKeyLen {
		return p.contentKey
	}
	return lazySoftTestContentKey()
}

func (p *lazysoftFakeProvider) ClusterID() string       { return p.clusterID }
func (p *lazysoftFakeProvider) EnrollmentToken() string { return p.enrollmentToken }
func (p *lazysoftFakeProvider) NodeKey() string         { return p.nodeKey }

func (p *lazysoftFakeProvider) Status() entitlement.Status {
	if p.inactive {
		return entitlement.Status{Edition: "community"}
	}
	status := entitlement.Status{
		Edition: "pro", Active: true, ActivationSupported: true, Features: entitlement.AllFeatures, MaxSlaveNodes: 0,
		TermType: "perpetual", UpdateServiceExpired: p.frozen,
	}
	if p.expiresAt != nil {
		status.TermType = "annual"
		status.ExpiresAt = p.expiresAt
	}
	return status
}
func (p *lazysoftFakeProvider) FeatureEnabled(string) bool { return !p.inactive }
func (p *lazysoftFakeProvider) SlaveNodeLimit() int        { return 0 }
func (p *lazysoftFakeProvider) Fingerprint() string        { return "fp:lazysoft-test" }
func (p *lazysoftFakeProvider) Activate(raw json.RawMessage) (entitlement.Status, error) {
	p.mu.Lock()
	p.activated = append(p.activated, append([]byte(nil), raw...))
	p.mu.Unlock()
	return p.Status(), nil
}
func (p *lazysoftFakeProvider) ImportOffline(json.RawMessage) (entitlement.OfflineSummary, error) {
	return entitlement.OfflineSummary{}, nil
}
func (p *lazysoftFakeProvider) Deactivate() error { return nil }
func (p *lazysoftFakeProvider) AgentToken() string {
	return p.token
}
func (p *lazysoftFakeProvider) InstallRulePack(pack []byte) (entitlement.RulePackInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.instErr != nil {
		return entitlement.RulePackInfo{}, p.instErr
	}
	p.install = append(p.install, append([]byte(nil), pack...))
	return entitlement.RulePackInfo{PackID: "pack-" + string(pack), Version: "1"}, nil
}
func (p *lazysoftFakeProvider) RulePackCatalog() []entitlement.RulePackInfo {
	return p.catalog
}
func (p *lazysoftFakeProvider) RulePackIncludes(selection entitlement.RulePackSelection) ([]string, error) {
	if p.inactive {
		return nil, nil
	}
	p.mu.Lock()
	p.includesSeen = append(p.includesSeen, selection)
	render := p.includes
	p.mu.Unlock()
	if render == nil {
		return nil, nil
	}
	return render(selection)
}
func (p *lazysoftFakeProvider) installed() [][]byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([][]byte(nil), p.install...)
}

func useLazySoftFakeProvider(t *testing.T, provider *lazysoftFakeProvider) {
	t.Helper()
	entitlement.SetProvider(provider)
	// 分级缓存是进程级的：换提供方即换密钥，上一个用例解封的名单不得被带进来。
	resetCommercialTierCacheForTest()
	t.Cleanup(func() {
		entitlement.SetProvider(nil)
		resetCommercialTierCacheForTest()
	})
}

// useLazySoftOnlineNode 在线专业版节点夹具：持云端凭据且已开启云服务。云服务是在线节点使用
// 云端功能（内容同步与引用、云备份、威胁数据共享、统计上报、版本检查）的前置条件，这些
// 功能的用例从「云服务已开启」出发；开关自身与离线授权的用例仍用 useLazySoftFakeProvider。
func useLazySoftOnlineNode(t *testing.T, provider *lazysoftFakeProvider) {
	t.Helper()
	useLazySoftFakeProvider(t, provider)
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("enable cloud services: %v", err)
	}
}

func lazySoftSigningKeyForTest(t *testing.T) (ed25519.PrivateKey, string) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return private, base64.StdEncoding.EncodeToString(public)
}

func signedIPFeedForTest(t *testing.T, private ed25519.PrivateKey, feed CommercialIPFeed) []byte {
	t.Helper()
	digest, err := lazysoftsig.IPFeedDigest(lazysoftsig.IPFeedManifest{
		Version: feed.Version, GeneratedAt: feed.GeneratedAt,
		Tier1CIDRs: feed.Tier1CIDRs, Tier2CIDRs: feed.Tier2CIDRs, WhitelistCIDRs: feed.WhitelistCIDRs,
	})
	if err != nil {
		t.Fatal(err)
	}
	feed.SHA256 = hex.EncodeToString(digest)
	feed.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	raw, err := json.Marshal(feed)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func sampleIPFeed() CommercialIPFeed {
	return CommercialIPFeed{
		Version: "2026.12.14.0900", GeneratedAt: "2026-12-14T09:00:00Z",
		Tier1CIDRs:     []string{"203.0.113.0/24", "203.0.113.0/25", "192.0.2.0/24"},
		Tier2CIDRs:     []string{"198.51.100.0/24"},
		WhitelistCIDRs: []string{"203.0.113.128/25"},
	}
}

func TestParseAndVerifyIPFeed_acceptsSignedFeedAndRejectsEverythingElse(t *testing.T) {
	private, public := lazySoftSigningKeyForTest(t)
	signed := signedIPFeedForTest(t, private, sampleIPFeed())

	feed, err := ParseAndVerifyIPFeed(signed, public)
	if err != nil {
		t.Fatalf("合法清单被拒: %v", err)
	}
	if feed.Version != "2026.12.14.0900" || len(feed.Tier1CIDRs) != 3 {
		t.Fatalf("清单内容不符: %+v", feed)
	}

	_, otherPublic, _ := ed25519.GenerateKey(rand.Reader)
	tampered := sampleIPFeed()
	tampered.Tier1CIDRs = append(append([]string(nil), tampered.Tier1CIDRs...), "9.9.9.0/24")
	tamperedRaw := signedIPFeedForTest(t, private, sampleIPFeed())
	var asMap map[string]any
	_ = json.Unmarshal(tamperedRaw, &asMap)
	asMap["tier1_cidrs"] = tampered.Tier1CIDRs
	tamperedRaw, _ = json.Marshal(asMap)

	digestMismatch := sampleIPFeed()
	digestMismatchRaw := signedIPFeedForTest(t, private, digestMismatch)
	_ = json.Unmarshal(digestMismatchRaw, &asMap)
	asMap["sha256"] = strings.Repeat("0", 64)
	digestMismatchRaw, _ = json.Marshal(asMap)

	malformedEntry := sampleIPFeed()
	malformedEntry.Tier2CIDRs = []string{"not-a-cidr"}
	malformedEntry.Version = "v2"

	cases := map[string]struct {
		raw       []byte
		publicKey string
		wantErr   error
	}{
		"条目被篡改（签名不匹配）":  {tamperedRaw, public, nil},
		"清单自述摘要不符":      {digestMismatchRaw, public, nil},
		"换一把公钥":         {signed, base64.StdEncoding.EncodeToString(otherPublic), nil},
		"签名为空":          {withField(t, signed, "signature_b64", ""), public, nil},
		"不是 JSON":       {[]byte("<html>"), public, nil},
		"签名清单里有畸形条目":    {signedIPFeedForTest(t, private, malformedEntry), public, nil},
		"未配置签名公钥":       {signed, "", ErrLazySoftManifestKeyMissing},
		"签名公钥不是 base64": {signed, "not base64!", ErrLazySoftManifestKeyMissing},
	}
	for name, tc := range cases {
		got, err := ParseAndVerifyIPFeed(tc.raw, tc.publicKey)
		if err == nil || got != nil {
			t.Errorf("%s: 应拒绝且不返回清单，实际 feed=%v err=%v", name, got, err)
			continue
		}
		if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: 错误应为 %v，实际 %v", name, tc.wantErr, err)
		}
	}
}

func withField(t *testing.T, raw []byte, key string, value any) []byte {
	t.Helper()
	var asMap map[string]any
	if err := json.Unmarshal(raw, &asMap); err != nil {
		t.Fatal(err)
	}
	asMap[key] = value
	out, err := json.Marshal(asMap)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func commercialListIDsForTest(t *testing.T) []int64 {
	t.Helper()
	ids := []int64{}
	for _, sl := range db.CommercialSystemLists() {
		rows, err := db.DB.Query(`SELECT id FROM security_ip_lists WHERE name=? ORDER BY id`, sl.Name)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		rows.Close()
	}
	return ids
}

func clusterVersionForTest(t *testing.T) int64 {
	t.Helper()
	var version int64
	if err := db.DB.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&version); err != nil {
		t.Fatal(err)
	}
	return version
}

func readIPFeedStateForTest(t *testing.T) IPFeedState {
	t.Helper()
	state, err := CommercialIPFeedState()
	if err != nil {
		t.Fatalf("读取情报库状态: %v", err)
	}
	return state
}

func TestApplyCommercialIPFeed_writesSystemListsAndSkipsUnchanged(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	private, public := lazySoftSigningKeyForTest(t)

	feed, err := ParseAndVerifyIPFeed(signedIPFeedForTest(t, private, sampleIPFeed()), public)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := applyCommercialIPFeed(feed)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !applied.Tier1Changed || !applied.Tier2Changed {
		t.Fatalf("首次落盘两个分级都应变化: %+v", applied)
	}
	// 重叠网段归一：203.0.113.0/25 被 /24 吸收。
	if applied.Tier1Count != 2 || applied.Tier2Count != 1 {
		t.Fatalf("归一后条数不符: %+v", applied)
	}
	// 落盘的只有密文：文本文件不出现，原 .fast 路径上是信封，字节里没有名单明文。
	if _, err := os.Stat(filepath.Join(wafDir, "threat-lazysoft_tier1.iplist")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("名单明文文本文件不得落盘: %v", err)
	}
	raw, err := os.ReadFile(commercialTierSealPath(commercialTier1Source))
	if err != nil || !isCommercialSealEnvelope(raw) {
		t.Fatalf("一级名单信封未落盘: err=%v", err)
	}
	assertNoPlaintextUnder(t, wafDir, "192.0.2.0/24", "203.0.113.0/24")
	for _, sl := range db.CommercialSystemLists() {
		var system int
		if err := db.DB.QueryRow(`SELECT system FROM security_ip_lists WHERE name=?`, sl.Name).Scan(&system); err != nil || system != 1 {
			t.Fatalf("内置名单 %q 未创建为系统名单: system=%d err=%v", sl.Name, system, err)
		}
	}
	state := readIPFeedStateForTest(t)
	if state.Version != "2026.12.14.0900" || state.Tier1Count != 2 || state.Tier2Count != 1 || state.SyncedAt == "" {
		t.Fatalf("同步状态未落库: %+v", state)
	}
	entries, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name)
	if err != nil || !slices.Equal(entries, []string{"192.0.2.0/24", "203.0.113.0/24"}) {
		t.Fatalf("渲染层应能按名单名读到商业名单: %v %v", entries, err)
	}

	// 同一份清单再落一次：零写入。
	applied, err = applyCommercialIPFeed(feed)
	if err != nil {
		t.Fatalf("apply again: %v", err)
	}
	if applied.Tier1Changed || applied.Tier2Changed {
		t.Fatalf("内容未变不得标记变化: %+v", applied)
	}

	// 只有二级变化：一级零写入，二级重写（取不相邻网段，归一后仍是 2 条）。
	changed := sampleIPFeed()
	changed.Tier2CIDRs = []string{"198.51.100.0/24", "198.51.110.0/24"}
	changedFeed, err := ParseAndVerifyIPFeed(signedIPFeedForTest(t, private, changed), public)
	if err != nil {
		t.Fatal(err)
	}
	applied, err = applyCommercialIPFeed(changedFeed)
	if err != nil {
		t.Fatal(err)
	}
	if applied.Tier1Changed || !applied.Tier2Changed || applied.Tier2Count != 2 {
		t.Fatalf("仅二级应变化: %+v", applied)
	}
}

// 名单文件丢失或损坏后，哈希命中不得跳过——照常重写修复（与威胁库同口径）。
func TestApplyCommercialIPFeed_rewritesWhenFileWasLost(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	private, public := lazySoftSigningKeyForTest(t)
	feed, err := ParseAndVerifyIPFeed(signedIPFeedForTest(t, private, sampleIPFeed()), public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applyCommercialIPFeed(feed); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(commercialTierSealPath(commercialTier1Source)); err != nil {
		t.Fatal(err)
	}
	applied, err := applyCommercialIPFeed(feed)
	if err != nil {
		t.Fatal(err)
	}
	if !applied.Tier1Changed {
		t.Fatalf("文件丢失后同一清单必须重新落盘: %+v", applied)
	}
	if _, err := os.Stat(commercialTierSealPath(commercialTier1Source)); err != nil {
		t.Fatalf("名单信封未恢复: %v", err)
	}
}

// 云端合法地下发一个空分级：旧名单文件清掉，渲染层按空集读取（不是「文件丢失」）。
func TestApplyCommercialIPFeed_emptyTierClearsListAndReadsAsEmpty(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	private, public := lazySoftSigningKeyForTest(t)
	feed, err := ParseAndVerifyIPFeed(signedIPFeedForTest(t, private, sampleIPFeed()), public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applyCommercialIPFeed(feed); err != nil {
		t.Fatal(err)
	}

	emptied := sampleIPFeed()
	emptied.Tier2CIDRs = []string{}
	emptiedFeed, err := ParseAndVerifyIPFeed(signedIPFeedForTest(t, private, emptied), public)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := applyCommercialIPFeed(emptiedFeed)
	if err != nil {
		t.Fatalf("apply emptied: %v", err)
	}
	if !applied.Tier2Changed || applied.Tier2Count != 0 || applied.Tier1Changed {
		t.Fatalf("二级清空应记为变化: %+v", applied)
	}
	if _, err := os.Stat(filepath.Join(wafDir, "threat-lazysoft_tier2.iplist.fast")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("空分级的名单文件应已清除，stat err=%v", err)
	}
	entries, err := readThreatIplistEntries(db.CommercialSystemLists()[1].Name)
	if err != nil || len(entries) != 0 || entries == nil {
		t.Fatalf("空分级应按空集读取（非 nil 空切片），实际 %v %v", entries, err)
	}

	// 再落一次空分级：已空，零变化。
	applied, err = applyCommercialIPFeed(emptiedFeed)
	if err != nil {
		t.Fatal(err)
	}
	if applied.Tier2Changed {
		t.Fatalf("已清空的分级不得再标记变化: %+v", applied)
	}
}

// 非空同步之后名单文件丢失：读取必须报错，引用它的策略走严格模式，而不是
// 静默按空集放行。
func TestReadThreatIplistEntries_commercialFileLostAfterNonEmptySyncIsAnError(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	private, public := lazySoftSigningKeyForTest(t)
	feed, err := ParseAndVerifyIPFeed(signedIPFeedForTest(t, private, sampleIPFeed()), public)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := applyCommercialIPFeed(feed); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(commercialTierSealPath(commercialTier1Source))
	if entries, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err == nil || entries != nil {
		t.Fatalf("名单文件丢失必须报错，实际 entries=%v err=%v", entries, err)
	}
}

func TestThreatSourceByListName_coversCommercialLists(t *testing.T) {
	for _, sl := range db.CommercialSystemLists() {
		if got := threatSourceByListName(sl.Name); got != sl.Source {
			t.Errorf("threatSourceByListName(%q)=%q, want %q", sl.Name, got, sl.Source)
		}
		if !IsThreatSystemListName(sl.Name) {
			t.Errorf("IsThreatSystemListName(%q) 应为 true", sl.Name)
		}
	}
	if !validThreatFileName("lazysoft_tier1") || !validThreatFileName("lazysoft_tier2") {
		t.Error("商业名单源名必须在 WAF 文件同步白名单内（否则从节点永远拿不到名单文件）")
	}
	if validThreatFileName("lazysoft_tier9") || validThreatFileName("../etc") {
		t.Error("未登记的源名不得进入 WAF 文件同步白名单")
	}
}

func TestSyncCommercialIPFeed_endToEndAgainstFakeCloud(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	private, public := lazySoftSigningKeyForTest(t)
	signed := signedIPFeedForTest(t, private, sampleIPFeed())

	var requests int
	var gotAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/api/v1/edge/ip-feed/download" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(signed)
	}))
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, public)
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	t.Run("未激活的节点不发起请求", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "", inactive: true})
		if _, err := syncCommercialIPFeed(context.Background()); !errors.Is(err, ErrLazySoftNotActivated) {
			t.Fatalf("未激活应报 ErrLazySoftNotActivated，实际 %v", err)
		}
		if requests != 0 {
			t.Fatalf("未激活不得请求云端，实际 %d 次", requests)
		}
	})

	t.Run("已激活节点拉取验签并落盘，再次同步内容未变", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		result, err := syncCommercialIPFeed(context.Background())
		if err != nil {
			t.Fatalf("sync: %v", err)
		}
		if gotAuth != "Bearer tok-1" {
			t.Fatalf("下载应带节点凭据，实际 %q", gotAuth)
		}
		if result.Version != "2026.12.14.0900" || result.Tier1Count != 2 || result.Tier2Count != 1 || !result.Changed {
			t.Fatalf("同步结果不符: %+v", result)
		}
		result, err = syncCommercialIPFeed(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if result.Changed {
			t.Fatalf("内容未变的同步不得标记变化: %+v", result)
		}
	})

	t.Run("未配置签名公钥时不发起请求", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		ConfigureLazySoftCloud(server.URL, "")
		t.Cleanup(func() { ConfigureLazySoftCloud(server.URL, public) })
		before := requests
		if _, err := syncCommercialIPFeed(context.Background()); !errors.Is(err, ErrLazySoftManifestKeyMissing) {
			t.Fatalf("未配置签名公钥应报 ErrLazySoftManifestKeyMissing，实际 %v", err)
		}
		if requests != before {
			t.Fatal("验不了签的清单不该下载")
		}
	})

	t.Run("从节点不写名单", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		if _, err := db.DB.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := db.DB.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`); err != nil {
				t.Error(err)
			}
		})
		before := requests
		if _, err := syncCommercialIPFeed(context.Background()); !errors.Is(err, taskengine.ErrTaskSkipped) {
			t.Fatalf("从节点应跳过，实际 %v", err)
		}
		if requests != before {
			t.Fatal("从节点不得下载名单（从节点零写，名单由主节点同步）")
		}
	})
}

// 启动期的威胁名单孤儿对账按「源是否在威胁源表」判定。商业情报名单不在源表里
// （由云端任务维护），不是孤儿——重启不得把它们清掉，否则每次重启后到下次
// 同步之前，引用它的策略全部读取失败。
func TestPruneOrphanThreatFiles_keepsCommercialListFiles(t *testing.T) {
	withLeftoverProcessStart(t)
	if err := initSecurityEventsTestDB(t, t.TempDir()); err != nil {
		t.Fatalf("init db: %v", err)
	}
	dir := t.TempDir()
	restore := OverrideThreatWafDirForTest(dir)
	defer restore()
	if _, err := db.DB.Exec(`DELETE FROM security_threat_sources`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"threat-lazysoft_tier1.iplist", "threat-lazysoft_tier1.iplist.fast", "threat-lazysoft_tier2.iplist", "threat-removed.iplist"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("1.2.3.4\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	pruneOrphanThreatFiles()

	for _, name := range []string{"threat-lazysoft_tier1.iplist", "threat-lazysoft_tier1.iplist.fast", "threat-lazysoft_tier2.iplist"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("商业情报名单 %s 不是孤儿，不得删除: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "threat-removed.iplist")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("不在任何注册表里的残留文件仍应删除: %v", err)
	}
}

// lbbak 导出不带付费内容：商业情报名单文件从导出用 bundle 里剔除，其余不变。
func TestEntitlementChanged_communityPurgesCommercialFeedButKeepsPolicyValid(t *testing.T) {
	// Given 有效 commercial_ip 授权已写入真实名单，且一条 deny 策略引用一级名单。
	resetLicenseRuntimeObservationForTest(t)
	newWireTestEngine(t)
	database := db.DB
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftOnlineNode(t, provider)
	EntitlementChanged() // 先建立在位 Pro 基线，后面的 downgrade 才是真实过渡。
	feed := sampleIPFeed()
	if _, err := applyCommercialIPFeed(&feed); err != nil {
		t.Fatal(err)
	}
	listName := db.CommercialSystemLists()[0].Name
	var listID int64
	if err := database.QueryRow(`SELECT id FROM security_ip_lists WHERE name=?`, listName).Scan(&listID); err != nil {
		t.Fatal(err)
	}
	result, err := database.Exec(`INSERT INTO security_policies (name,mode,ip_acl_mode,ip_acl_list,ip_acl_enabled,ip_acl_list_refs,enabled)
		VALUES ('commercial-ref','off','deny','[]',1,?,1)`, fmtListIDs(listID))
	if err != nil {
		t.Fatal(err)
	}
	policyID, _ := result.LastInsertId()
	if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_commercial_ref',?)`, policyID); err != nil {
		t.Fatal(err)
	}
	policy := GetSecurityPolicyForRule("lb_commercial_ref")
	before := mustDirectives(BuildCorazaDirectives(policy, nil, "", false, 0, "lb_commercial_ref"))
	if got := readRenderedIPList(t, before, "-acl"); !strings.Contains(got, "203.0.113.0/24") {
		t.Fatalf("失权前投影必须含商业名单: %q", got)
	}

	// When 授权降为 community，统一后处理触发真实重渲染/重载。
	provider.inactive = true
	var reloaded string
	SetLazySoftReloader(func() error {
		// 真实全量重载会重新加载策略并解析 refs，不复用第一次渲染的合并缓存。
		currentPolicy := GetSecurityPolicyForRule("lb_commercial_ref")
		reloaded = mustDirectives(BuildCorazaDirectives(currentPolicy, nil, "", false, 0, "lb_commercial_ref"))
		return nil
	})
	t.Cleanup(func() { SetLazySoftReloader(nil) })
	EntitlementChanged()

	// Then 原策略/引用保留，但商业文件与同步态清零，运行投影为空而非渲染失败。
	for _, sl := range db.CommercialSystemLists() {
		for _, suffix := range []string{".iplist", ".iplist.fast"} {
			path := filepath.Join(wafDir, "threat-"+sl.Source+suffix)
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("降级后商业文件 %s 仍存在: %v", path, err)
			}
		}
	}
	if state := readIPFeedStateForTest(t); state.SyncedAt != "" || state.Version != "" || state.Tier1Count != 0 || state.Tier2Count != 0 {
		t.Fatalf("降级后商业同步态未清零: %+v", state)
	}
	if reloaded == "" {
		t.Fatal("降级未触发 Caddy 重渲染/重载")
	}
	if got := readRenderedIPList(t, reloaded, "-acl"); got != "" {
		t.Fatalf("降级后的策略投影仍含付费情报: %q", got)
	}
	var storedRefs string
	if err := database.QueryRow(`SELECT ip_acl_list_refs FROM security_policies WHERE id=?`, policyID).Scan(&storedRefs); err != nil {
		t.Fatal(err)
	}
	if storedRefs != fmtListIDs(listID) {
		t.Fatalf("为保配置有效，策略引用应保留，实际 %s", storedRefs)
	}
	if meta, _ := TaskEngine().Lookup(RulePackUpdateTaskID); meta.LoopOn {
		t.Fatal("community 必须停止托管防护更新任务")
	}
}

func TestApplyOfflineIPFeed_secondTierWriteFailureRestoresPreviousSnapshot(t *testing.T) {
	// Given 上一份离线名单已落盘。
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	oldSnapshot := LazySoftIPFeedSnapshot{Version: "old", UpdatedAt: "old-time", Tier1CIDRs: []string{"192.0.2.0/24"}, Tier2CIDRs: []string{"198.51.100.0/24"}}
	if _, err := ApplyOfflineIPFeed(oldSnapshot, lazySoftTestContentKey()); err != nil {
		t.Fatal(err)
	}
	oldRaw, err := os.ReadFile(commercialTierSealPath(commercialTier1Source))
	if err != nil {
		t.Fatal(err)
	}
	oldState := readIPFeedStateForTest(t)
	oldListIDs := commercialListIDsForTest(t)
	oldClusterVersion := clusterVersionForTest(t)

	// When 新快照已改一级名单后，二级编译写入失败。
	previousSealer := commercialTierSealer
	commercialTierSealer = func(source string, entries []string, contentKey []byte) error {
		if strings.Contains(source, "lazysoft_tier2") {
			return errors.New("注入二级写盘失败")
		}
		return writeCommercialTierSealed(source, entries, contentKey)
	}
	t.Cleanup(func() { commercialTierSealer = previousSealer })
	newSnapshot := oldSnapshot
	newSnapshot.Version = "new"
	newSnapshot.Tier1CIDRs = []string{"203.0.113.0/24"}
	newSnapshot.Tier2CIDRs = []string{"198.51.110.0/24"} // 强制第二级真实重写
	_, err = ApplyOfflineIPFeed(newSnapshot, lazySoftTestContentKey())

	// Then 整个 feed 回滚：一级字节与数据库状态均保持旧值。
	if err == nil || !strings.Contains(err.Error(), "注入二级写盘失败") {
		t.Fatalf("必须返回第二级失败，实际 %v", err)
	}
	currentRaw, readErr := os.ReadFile(commercialTierSealPath(commercialTier1Source))
	if readErr != nil || string(currentRaw) != string(oldRaw) {
		t.Fatalf("失败后一级名单未恢复旧字节: %q err=%v，want %q", currentRaw, readErr, oldRaw)
	}
	if state := readIPFeedStateForTest(t); state != oldState {
		t.Fatalf("失败后同步态未恢复: got %+v want %+v", state, oldState)
	}
	if got := commercialListIDsForTest(t); !slices.Equal(got, oldListIDs) {
		t.Fatalf("失败后原名单行集合未恢复: got %v want %v", got, oldListIDs)
	}
	if got := clusterVersionForTest(t); got != oldClusterVersion {
		t.Fatalf("失败后 cluster_version=%d, want 原值 %d", got, oldClusterVersion)
	}
}

func TestApplyOfflineIPFeed_failedFirstCommitLeavesNoRowsOrClusterVersionBump(t *testing.T) {
	// Given 全新节点没有任何商业名单行，cluster_version 已知。
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	initialVersion := clusterVersionForTest(t)
	previousSealer := commercialTierSealer
	commercialTierSealer = func(source string, entries []string, contentKey []byte) error {
		if strings.Contains(source, "lazysoft_tier2") {
			return errors.New("首次导入二级写盘失败")
		}
		return writeCommercialTierSealed(source, entries, contentKey)
	}
	t.Cleanup(func() { commercialTierSealer = previousSealer })

	// When 一级已经创建名单行/写文件并 bump，二级失败。
	_, err := ApplyOfflineIPFeed(LazySoftIPFeedSnapshot{
		Version: "first", UpdatedAt: "now", Tier1CIDRs: []string{"192.0.2.0/24"}, Tier2CIDRs: []string{"198.51.100.0/24"},
	}, lazySoftTestContentKey())

	// Then 回滚必须覆盖新增名单行与集群版本，而不只是 feed 文件/状态。
	if err == nil || !strings.Contains(err.Error(), "首次导入二级写盘失败") {
		t.Fatalf("必须返回注入失败，实际 %v", err)
	}
	if got := commercialListIDsForTest(t); len(got) != 0 {
		t.Fatalf("首次导入失败后不得残留商业名单行: %v", got)
	}
	if got := clusterVersionForTest(t); got != initialVersion {
		t.Fatalf("失败导入不得递增 cluster_version: got %d want %d", got, initialVersion)
	}
	if state := readIPFeedStateForTest(t); state.SyncedAt != "" || state.Version != "" {
		t.Fatalf("首次导入失败后 feed 状态应为空: %+v", state)
	}
	for _, sl := range db.CommercialSystemLists() {
		for _, suffix := range []string{".iplist", ".iplist.fast"} {
			if _, err := os.Stat(filepath.Join(wafDir, "threat-"+sl.Source+suffix)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("首次导入失败后不得残留 %s%s: %v", sl.Source, suffix, err)
			}
		}
	}
}

func TestStripCommercialThreatFiles(t *testing.T) {
	bundle := &WafFileBundle{ThreatFiles: []models.ThreatFileEntry{
		{Name: "ustc"}, {Name: "lazysoft_tier1"}, {Name: "lazysoft_tier2"},
	}}
	stripped := StripCommercialThreatFiles(bundle)
	if len(stripped.ThreatFiles) != 1 || stripped.ThreatFiles[0].Name != "ustc" {
		t.Fatalf("导出 bundle 应只剩威胁库源: %+v", stripped.ThreatFiles)
	}
	if len(bundle.ThreatFiles) != 3 {
		t.Fatal("不得改写调用方持有的原 bundle")
	}
	if StripCommercialThreatFiles(nil) != nil {
		t.Fatal("nil bundle 应原样返回")
	}
}

// 反向钉：放宽只属于商业名单——威胁库源（ustc）的文件缺失仍必须报错，否则
// 引用它的策略会以空名单静默放行（rdb_strict_render 的不变量）。
func TestReadThreatIplistEntries_threatSourceMissingFileStaysAnError(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	for _, sl := range db.ThreatSystemLists() {
		if entries, err := readThreatIplistEntries(sl.Name); err == nil || entries != nil {
			t.Fatalf("威胁库源 %s 文件缺失必须报错（不得按空集放行），实际 %v %v", sl.Name, entries, err)
		}
	}
}

// 本节点从未同步过商业情报库（从节点、新还原的节点）：名单文件不存在是正常
// 形态，按空集读取——引用它的策略照常渲染，而不是因「名单缺失」被整体跳过。
func TestReadThreatIplistEntries_commercialNeverSyncedReadsAsEmpty(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	for _, sl := range db.CommercialSystemLists() {
		entries, err := readThreatIplistEntries(sl.Name)
		if err != nil || entries == nil || len(entries) != 0 {
			t.Fatalf("%s 从未同步时应按空集读取，实际 %v %v", sl.Name, entries, err)
		}
	}
}
