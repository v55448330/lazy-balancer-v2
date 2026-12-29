package entitlement

import (
	"bytes"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

// 授权能力是全实例的单一运行期权威：社区版默认值、专业版提供方替换、
// 以及「本构建不带提供方」时各入口的稳定表现。

func dateUTC(year, month, day int) time.Time {
	return time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
}

func TestDefault_isCommunityEdition(t *testing.T) {
	SetProvider(nil)
	st := CurrentStatus()

	if st.Edition != "community" || st.Active || st.InGrace {
		t.Fatalf("默认状态应为未激活的社区版，实际 %+v", st)
	}
	if st.ActivationSupported {
		t.Fatal("不带提供方的构建不得声称支持激活")
	}
	if got := SlaveNodeLimit(); got != CommunitySlaveNodeLimit {
		t.Fatalf("从节点上限=%d，应为 %d", got, CommunitySlaveNodeLimit)
	}
	if st.MaxSlaveNodes != CommunitySlaveNodeLimit {
		t.Fatalf("状态里的从节点上限=%d，应为 %d", st.MaxSlaveNodes, CommunitySlaveNodeLimit)
	}
	if st.Fingerprint != "" {
		t.Fatalf("社区构建不应伪造机器指纹，实际 %q", st.Fingerprint)
	}
}

func TestDefault_noFeatureIsEnabled(t *testing.T) {
	SetProvider(nil)
	for _, feature := range AllFeatures {
		if FeatureEnabled(feature) {
			t.Fatalf("社区版不应开放特性 %q", feature)
		}
	}
	if FeatureEnabled("something-else") {
		t.Fatal("未知特性不得被判为开放")
	}
}

// contentKeyProvider 是带商业内容密钥的提供方：只实现桥接函数读取的那一个方法，
// 其余能力沿用被嵌入的提供方（本用例不触达）。
type contentKeyProvider struct {
	Provider
	key []byte
}

func (p contentKeyProvider) CommercialContentKey() []byte { return p.key }

// 商业内容密钥只有一个读取口：提供方实现了就原样返回，没实现（社区构建、旧测试替身）
// 返回 nil——调用方据此拒绝任何需要密封的写入，不得退回明文落盘。
func TestCommercialContentKey_onlyProviderThatCarriesItReturnsAKey(t *testing.T) {
	SetProvider(nil)
	if got := CommercialContentKey(); got != nil {
		t.Fatalf("社区默认提供方不得给出内容密钥，实际 %x", got)
	}
	key := bytes.Repeat([]byte{0x5a}, 32)
	SetProvider(contentKeyProvider{Provider: communityProvider{}, key: key})
	t.Cleanup(func() { SetProvider(nil) })
	if got := CommercialContentKey(); !bytes.Equal(got, key) {
		t.Fatalf("应原样返回提供方的内容密钥，实际 %x", got)
	}
}
func TestStatus_featuresSerializeAsEmptyArray(t *testing.T) {
	SetProvider(nil)
	raw, err := json.Marshal(CurrentStatus())
	if err != nil {
		t.Fatalf("序列化状态: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("反序列化状态: %v", err)
	}
	if got := string(decoded["features"]); got != "[]" {
		t.Fatalf("features 应序列化为空数组，实际 %s", got)
	}
	if _, has := decoded["expires_at"]; has {
		t.Fatal("未激活时不应输出 expires_at 字段")
	}
}

func TestDefault_activationEntriesReportNotSupported(t *testing.T) {
	SetProvider(nil)

	if _, err := Activate(json.RawMessage(`{}`)); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("Activate 应报 ErrNotSupported，实际 %v", err)
	}
	if _, err := ImportOffline(json.RawMessage(`{}`)); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("ImportOffline 应报 ErrNotSupported，实际 %v", err)
	}
	if err := Deactivate(); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("Deactivate 应报 ErrNotSupported，实际 %v", err)
	}
	if _, err := InstallRulePack([]byte(`{}`)); !errors.Is(err, ErrNotSupported) {
		t.Fatalf("InstallRulePack 应报 ErrNotSupported，实际 %v", err)
	}
	if packs := RulePackCatalog(); packs != nil {
		t.Fatalf("社区构建的规则包目录应为空，实际 %+v", packs)
	}
	includes, err := RulePackIncludes(RulePackSelection{PackID: "pack-x"})
	if err != nil || len(includes) != 0 {
		t.Fatalf("社区构建不应渲染规则包指令，实际 includes=%v err=%v", includes, err)
	}
	if AgentToken() != "" {
		t.Fatal("社区构建不应持有云端代理令牌")
	}
}

type fakeProvider struct {
	status Status
	calls  int
}

func (f *fakeProvider) Status() Status { return f.status }
func (f *fakeProvider) FeatureEnabled(feature string) bool {
	return f.status.Active && feature == FeatureOIDC
}
func (f *fakeProvider) SlaveNodeLimit() int                      { return f.status.MaxSlaveNodes }
func (f *fakeProvider) Fingerprint() string                      { return f.status.Fingerprint }
func (f *fakeProvider) Activate(json.RawMessage) (Status, error) { f.calls++; return f.status, nil }
func (f *fakeProvider) ImportOffline(json.RawMessage) (OfflineSummary, error) {
	f.calls++
	return OfflineSummary{RulePacks: []string{}}, nil
}
func (f *fakeProvider) Deactivate() error  { f.calls++; return nil }
func (f *fakeProvider) AgentToken() string { return "agent-token" }
func (f *fakeProvider) InstallRulePack([]byte) (RulePackInfo, error) {
	f.calls++
	return RulePackInfo{}, nil
}
func (f *fakeProvider) RulePackCatalog() []RulePackInfo { return []RulePackInfo{{PackID: "pack-x"}} }
func (f *fakeProvider) RulePackIncludes(RulePackSelection) ([]string, error) {
	f.calls++
	return []string{"Include /app/data/lbpack/pack-x.rules"}, nil
}

func TestSetProvider_routesEveryEntry(t *testing.T) {
	SetProvider(nil)
	t.Cleanup(func() { SetProvider(nil) })

	expires := dateUTC(2030, 1, 2)
	pro := &fakeProvider{status: Status{
		Edition: "pro", Active: true, ActivationSupported: true, LicenseKey: "LBPRO-A", Customer: "Acme",
		Features: []string{FeatureOIDC}, MaxSlaveNodes: 0, ExpiresAt: &expires, Fingerprint: "fp:1",
	}}
	SetProvider(pro)

	if got := CurrentStatus(); got.Edition != "pro" || !got.Active || got.Customer != "Acme" {
		t.Fatalf("状态应来自提供方，实际 %+v", got)
	}
	if !FeatureEnabled(FeatureOIDC) || FeatureEnabled(FeatureCommercialWAF) {
		t.Fatal("特性判定应完全交给提供方")
	}
	if got := SlaveNodeLimit(); got != 0 {
		t.Fatalf("提供方给出的上限应原样返回（0=不限），实际 %d", got)
	}
	if _, err := Activate(json.RawMessage(`{}`)); err != nil {
		t.Fatalf("Activate 应转发给提供方: %v", err)
	}
	if _, err := ImportOffline(json.RawMessage(`{}`)); err != nil {
		t.Fatalf("ImportOffline 应转发给提供方: %v", err)
	}
	if err := Deactivate(); err != nil {
		t.Fatalf("Deactivate 应转发给提供方: %v", err)
	}
	if _, err := InstallRulePack([]byte(`{}`)); err != nil {
		t.Fatalf("InstallRulePack 应转发给提供方: %v", err)
	}
	includes, err := RulePackIncludes(RulePackSelection{PackID: "pack-x"})
	if err != nil || len(includes) != 1 {
		t.Fatalf("RulePackIncludes 应转发给提供方，实际 %v %v", includes, err)
	}
	if len(RulePackCatalog()) != 1 || AgentToken() != "agent-token" {
		t.Fatal("目录与代理令牌应来自提供方")
	}
	if pro.calls != 5 {
		t.Fatalf("提供方应被调用 5 次，实际 %d", pro.calls)
	}

	SetProvider(nil)
	if CurrentStatus().Edition != "community" {
		t.Fatal("SetProvider(nil) 应恢复社区版默认")
	}
}

func TestSetProvider_concurrentReadersNeverSeeAPartialSwap(t *testing.T) {
	SetProvider(nil)
	t.Cleanup(func() { SetProvider(nil) })

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for range 500 {
				if n%2 == 0 {
					SetProvider(&fakeProvider{status: Status{Edition: "pro", MaxSlaveNodes: 0}})
				}
				// 取一次引用再读：状态与上限必须出自同一位提供方。
				snapshot := Current()
				st := snapshot.Status()
				limit := snapshot.SlaveNodeLimit()
				if st.Edition == "community" && limit != CommunitySlaveNodeLimit {
					t.Errorf("读到了撕裂的提供方: %+v limit=%d", st, limit)
					return
				}
				if st.Edition == "pro" && limit != 0 {
					t.Errorf("读到了撕裂的提供方: %+v limit=%d", st, limit)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestFeatureCatalog_usesRuntimeGatesAndCloudScopes(t *testing.T) {
	SetProvider(&fakeProvider{status: Status{
		Edition: "pro", Active: true,
		Features: []string{FeatureOIDC, FeatureSecurityAudit},
	}})
	t.Cleanup(func() { SetProvider(nil) })

	catalog := FeatureCatalog()
	if len(catalog) != len(AllFeatures) {
		t.Fatalf("catalog has %d entries, want %d", len(catalog), len(AllFeatures))
	}
	byKey := map[string]FeatureCatalogEntry{}
	for _, entry := range catalog {
		byKey[entry.Key] = entry
	}
	if !byKey[FeatureOIDC].Enabled {
		t.Fatal("OIDC must reflect the provider's open runtime gate")
	}
	if byKey[FeatureSecurityAudit].Enabled {
		t.Fatal("a decorative claim entry must not override the provider's closed runtime gate")
	}
	if byKey[FeatureSecurityAudit].Scope != "cloud" {
		t.Fatalf("security_audit scope=%q, want cloud security checks", byKey[FeatureSecurityAudit].Scope)
	}
}

func TestAllFeatures_matchesTheLicenseClaim(t *testing.T) {
	want := []string{
		FeatureUnlimitedNodes, FeatureOIDC, FeatureCommercialWAF, FeatureCommercialIP,
		FeatureCloudMgmt, FeatureSecurityAudit, FeatureCrowdTelemetry, FeatureTechnicalSupport, "traffic_autotune",
	}
	if len(AllFeatures) != len(want) {
		t.Fatalf("特性清单=%v，应为 %v", AllFeatures, want)
	}
	seen := map[string]bool{}
	for i, feature := range AllFeatures {
		if feature != want[i] {
			t.Fatalf("特性清单=%v，应为 %v", AllFeatures, want)
		}
		if seen[feature] {
			t.Fatalf("特性 %q 重复", feature)
		}
		seen[feature] = true
	}
}

// 集群授权载荷经 JSON 往返后才到从节点：无签名授权时 license 字段必须省略——nil
// 的 RawMessage 若序列化成字面量 null，接收端按长度判空会失效，整轮同步跟着失败。
func TestClusterLicenseSync_omitsLicenseWhenUnsigned(t *testing.T) {
	wire, err := json.Marshal(ClusterLicenseSync{})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wire, []byte(`"license"`)) {
		t.Fatalf("无签名授权的载荷不应携带 license 字段: %s", wire)
	}
	var back ClusterLicenseSync
	if err := json.Unmarshal(wire, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.License) != 0 {
		t.Fatalf("往返后 License 应为空, got %q", back.License)
	}
	// 回归形状：带签名授权的载荷必须原样携带。
	signed, err := json.Marshal(ClusterLicenseSync{License: json.RawMessage(`{"license":"signed"}`)})
	if err != nil || !bytes.Contains(signed, []byte(`"license":{"license":"signed"}`)) {
		t.Fatalf("带签名授权的载荷必须原样携带: %s err=%v", signed, err)
	}
}

// 技术支持是授权服务项，展示归「云端管理与持续服务」组（scope=cloud）；服务本身不依赖
// 云端连接；社区版如实为未包含。「签发了该能力的专业版按授权声明回答已包含」是专业版
// 插件的行为（它验签后按声明回答），在那里测。
func TestFeatureCatalog_technicalSupportDisplaysUnderCloudGroup(t *testing.T) {
	SetProvider(communityProvider{})
	t.Cleanup(func() { SetProvider(nil) })
	catalog := FeatureCatalog()
	if len(catalog) < 2 || catalog[len(catalog)-2].Key != FeatureTechnicalSupport {
		t.Fatalf("technical support must stay at penultimate position before traffic_autotune; got %v", catalog)
	}
	entry := catalog[len(catalog)-2]
	if entry.Enabled {
		t.Fatal("community edition must report technical support as not included")
	}
	if entry.Scope != "cloud" {
		t.Fatalf("technical_support scope=%q, want cloud (displayed under the cloud management group)", entry.Scope)
	}
}

type offlineTrafficAutoTuneProvider struct {
	communityProvider
	features map[string]bool
}

func (p offlineTrafficAutoTuneProvider) FeatureEnabled(f string) bool {
	return p.features[f]
}

func (p offlineTrafficAutoTuneProvider) Status() Status {
	return Status{Edition: "pro", Active: true, Features: []string{"traffic_autotune"}}
}

func TestTrafficAutotuneCatalogScopeAndOfflineGate(t *testing.T) {
	if len(AllFeatures) != 9 || AllFeatures[len(AllFeatures)-1] != "traffic_autotune" {
		t.Fatalf("AllFeatures must have 9 items ending with traffic_autotune, got %v", AllFeatures)
	}
	foundNodeScope := false
	for _, entry := range FeatureCatalog() {
		if entry.Key == "traffic_autotune" {
			foundNodeScope = true
			if entry.Scope != "node" {
				t.Fatalf("traffic_autotune scope=%q, want node (works offline without cloud connection)", entry.Scope)
			}
		}
	}
	if !foundNodeScope {
		t.Fatalf("FeatureCatalog() missing traffic_autotune entry")
	}

	SetProvider(offlineTrafficAutoTuneProvider{features: map[string]bool{"traffic_autotune": true}})
	t.Cleanup(func() { SetProvider(nil) })
	if !FeatureEnabled("traffic_autotune") {
		t.Fatal("offline license carrying traffic_autotune must enable it without CloudOptIn or AgentToken")
	}
	if FeatureEnabled("cloud_mgmt") {
		t.Fatal("traffic_autotune-only offline license must not implicitly unlock other features")
	}

	SetProvider(offlineTrafficAutoTuneProvider{features: map[string]bool{"oidc": true}})
	if FeatureEnabled("traffic_autotune") {
		t.Fatal("legacy license without traffic_autotune must not implicitly gain traffic_autotune")
	}
}
