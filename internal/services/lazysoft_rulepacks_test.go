package services

// 商业规则包同步：列出云端目录，版本变化的包才下载；下载字节先核对 SHA-256
// 再交给授权能力安装（签名与解密属于授权能力）；任何一个包装不上都如实报错，
// 已装好的包保留。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

type rulePackCloud struct {
	downloads atomic.Int32
	badHash   atomic.Bool
	listing   string
}

func (cloud *rulePackCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/edge/rule-packs":
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(cloud.listing))
	case "/api/v1/edge/rule-packs/" + pathAfterPrefix(r.URL.Path) + "/download":
		cloud.downloads.Add(1)
		body := []byte("pack-bytes:" + pathAfterPrefix(r.URL.Path))
		w.Header().Set("X-LazySoft-SHA256", cloud.sha256(body))
		_, _ = w.Write(body)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func pathAfterPrefix(path string) string {
	const prefix = "/api/v1/edge/rule-packs/"
	if len(path) > len(prefix) && path[:len(prefix)] == prefix {
		rest := path[len(prefix):]
		for i := 0; i < len(rest); i++ {
			if rest[i] == '/' {
				return rest[:i]
			}
		}
	}
	return ""
}

func (cloud *rulePackCloud) sha256(body []byte) string {
	if cloud.badHash.Load() {
		return "deadbeef"
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func TestSyncRulePacks_downloadsOnlyChangedPacksAndInstallsThroughProvider(t *testing.T) {
	setupIsolatedDB(t)
	provider := &lazysoftFakeProvider{token: "tok-1", catalog: []entitlement.RulePackInfo{
		{PackID: "cve-virtual-patches", Version: "2026.12.01"},
	}}
	useLazySoftFakeProvider(t, provider)
	cloud := &rulePackCloud{listing: `{"items":[
		{"id":"cve-virtual-patches","version":"2026.12.14","rule_count":42},
		{"id":"api-shield","version":"2026.11.20","rule_count":17},
		{"id":"bot-defense","version":"2026.11.20","rule_count":9}
	],"public_key_b64":""}`}
	server := httptest.NewServer(cloud)
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "key")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	result, err := syncRulePacks(context.Background())
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	// 三个包都未安装到当前版本：全部下载安装。
	if len(result.Installed) != 3 || len(result.Unchanged) != 0 {
		t.Fatalf("首次同步应安装全部 3 个包: %+v", result)
	}
	if got := cloud.downloads.Load(); got != 3 {
		t.Fatalf("应下载 3 次，实际 %d", got)
	}
	installed := provider.installed()
	if len(installed) != 3 || string(installed[0]) != "pack-bytes:cve-virtual-patches" {
		t.Fatalf("下载字节应原样交给授权能力安装: %v", installed)
	}

	// 版本未变的包不再下载。
	provider.catalog = []entitlement.RulePackInfo{
		{PackID: "cve-virtual-patches", Version: "2026.12.14"},
		{PackID: "api-shield", Version: "2026.11.20"},
		{PackID: "bot-defense", Version: "2026.11.20"},
	}
	provider.install = nil
	result, err = syncRulePacks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Installed) != 0 || len(result.Unchanged) != 3 || cloud.downloads.Load() != 3 {
		t.Fatalf("版本未变不得下载: result=%+v downloads=%d", result, cloud.downloads.Load())
	}

	// 只有一个包发了新版：只下载它。
	provider.catalog = []entitlement.RulePackInfo{
		{PackID: "cve-virtual-patches", Version: "2026.12.14"},
		{PackID: "api-shield", Version: "2026.11.20"},
		{PackID: "bot-defense", Version: "2026.11.01"},
	}
	result, err = syncRulePacks(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Installed) != 1 || result.Installed[0] != "bot-defense" || cloud.downloads.Load() != 4 {
		t.Fatalf("只有版本变化的包才下载: result=%+v downloads=%d", result, cloud.downloads.Load())
	}
}

// 下载字节的 SHA-256 与云端声明不符：这个包不安装、如实报错。
func TestSyncRulePacks_rejectsDownloadWhoseHashDiffers(t *testing.T) {
	setupIsolatedDB(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	cloud := &rulePackCloud{listing: `{"items":[{"id":"cve-virtual-patches","version":"2026.12.14"}],"public_key_b64":""}`}
	cloud.badHash.Store(true)
	server := httptest.NewServer(cloud)
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "key")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	if _, err := syncRulePacks(context.Background()); err == nil {
		t.Fatal("摘要不符应报错")
	}
	if len(provider.installed()) != 0 {
		t.Fatalf("摘要不符的包不得安装: %v", provider.installed())
	}
}

// 授权能力拒装（签名或解密不过）：如实报错，之前装好的包保留。
func TestSyncRulePacks_reportsProviderRejectionAndKeepsEarlierInstalls(t *testing.T) {
	setupIsolatedDB(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	cloud := &rulePackCloud{listing: `{"items":[{"id":"api-shield","version":"2026.11.20"}],"public_key_b64":""}`}
	server := httptest.NewServer(cloud)
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "key")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	if _, err := syncRulePacks(context.Background()); err != nil {
		t.Fatalf("首个包应安装成功: %v", err)
	}
	cloud.listing = `{"items":[{"id":"api-shield","version":"2026.11.20"},{"id":"bad-pack","version":"9"}],"public_key_b64":""}`
	provider.mu.Lock()
	provider.instErr = errors.New("lbpack signature invalid")
	provider.catalog = []entitlement.RulePackInfo{{PackID: "api-shield", Version: "2026.11.20"}}
	provider.mu.Unlock()

	_, err := syncRulePacks(context.Background())
	if err == nil || !strings.Contains(err.Error(), "bad-pack") {
		t.Fatalf("应报出装不上的包: %v", err)
	}
	if got := provider.installed(); len(got) != 1 {
		t.Fatalf("已装好的包不得回滚: %v", got)
	}
}

func TestSyncRulePacks_skipsWhenNotActivatedOrSlave(t *testing.T) {
	setupIsolatedDB(t)
	cloud := &rulePackCloud{listing: `{"items":[],"public_key_b64":""}`}
	server := httptest.NewServer(cloud)
	defer server.Close()
	ConfigureLazySoftCloud(server.URL, "key")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	t.Run("未激活", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "", inactive: true})
		if _, err := syncRulePacks(context.Background()); !errors.Is(err, ErrLazySoftNotActivated) {
			t.Fatalf("未激活应报 ErrLazySoftNotActivated，实际 %v", err)
		}
	})

	t.Run("离线授权（已激活、无云端凭据）", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: ""})
		if _, err := syncRulePacks(context.Background()); !errors.Is(err, ErrLazySoftOfflineLicensed) {
			t.Fatalf("离线授权应报 ErrLazySoftOfflineLicensed，实际 %v", err)
		}
	})
	t.Run("未配置签名公钥", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		ConfigureLazySoftCloud(server.URL, "")
		t.Cleanup(func() { ConfigureLazySoftCloud(server.URL, "key") })
		if _, err := syncRulePacks(context.Background()); !errors.Is(err, ErrLazySoftManifestKeyMissing) {
			t.Fatalf("未配置签名公钥应报 ErrLazySoftManifestKeyMissing，实际 %v", err)
		}
	})
	t.Run("从节点", func(t *testing.T) {
		useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
		if err := dbExecIsMaster(false); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = dbExecIsMaster(true) })
		if _, err := syncRulePacks(context.Background()); !errors.Is(err, taskengine.ErrTaskSkipped) {
			t.Fatalf("从节点应跳过，实际 %v", err)
		}
	})
	if cloud.downloads.Load() != 0 {
		t.Fatalf("不可用的情形不得下载，实际 %d 次", cloud.downloads.Load())
	}
}

// dbExecIsMaster 切换测试库里的节点角色。
func dbExecIsMaster(master bool) error {
	value := 0
	if master {
		value = 1
	}
	_, err := db.DB.Exec(`UPDATE global_config SET is_master=? WHERE id=1`, value)
	return err
}

// 规则包选择载荷的形状校验：必须是数组；每项恰为授权能力的选择结构（未知键
// 拒绝，防止把规则正文之类的字段塞进策略列）；pack_id 只接受安全字符。
func TestParseRulePackSelections_shapes(t *testing.T) {
	valid := map[string]int{ // 载荷 → 项数
		`[]`:                                  0,
		`[{"pack_id":"cve-virtual-patches"}]`: 1,
		`[{"pack_id":"cve-virtual-patches","excluded_rules":[{"rule_id":"r-global"}]}]`: 1,
		`[{"pack_id":"cve-virtual-patches","version":"2026.12.14","selected_groups":["group-a"],"selected_rules":["r1"],
		  "excluded_rules":[{"rule_id":"r2","path_prefix":"/api","client_ip":"10.0.0.0/8"}],"detection_only":true}]`: 1,
		`[{"pack_id":"cve-virtual-patches","excluded_rules":[{"rule_id":"r2","listRefs":[3,4]}]}]`:                                            1,
		`[{"pack_id":"cve-virtual-patches","excluded_rules":[{"rule_id":"r2","path_prefix":"/api","listRefs":[3]}]}]`:                         1,
		`[{"pack_id":"cve-virtual-patches","excluded_rules":[{"rule_id":"r2","path_prefix":"/api","client_ip":"192.0.2.1, 2001:db8::/32"}]}]`: 1,
	}
	for raw, want := range valid {
		selections, err := ParseRulePackSelections(raw)
		if err != nil || len(selections) != want {
			t.Errorf("ParseRulePackSelections(%s) = %d 项, %v；应为 %d 项", raw, len(selections), err, want)
		}
	}
	invalid := map[string]string{
		"不是 JSON": `{oops`,
		"空白载荷（清空必须显式传 []）": ``,
		"是对象不是数组":          `{"pack_id":"x"}`,
		"缺 pack_id":        `[{"version":"1"}]`,
		"pack_id 含路径分隔符":   `[{"pack_id":"../etc"}]`,
		"pack_id 为空":       `[{"pack_id":""}]`,
		"未知键":              `[{"pack_id":"a","rules":["SecRule ..."]}]`,
		"排除项缺 rule_id":     `[{"pack_id":"a","excluded_rules":[{"path_prefix":"/x"}]}]`,
		"排除项路径不以 / 开头":     `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","path_prefix":"api"}]}]`,
		"排除项来源 IP 不是地址":    `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","client_ip":"not-an-ip"}]}]`,
		"第二个来源 IP 不是地址":    `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","client_ip":"192.0.2.1,not-an-ip"}]}]`,
		"来源 IP 列表含空项":      `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","client_ip":"192.0.2.1,,2001:db8::1"}]}]`,
		"显式空来源不得变全局排除":     `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","client_ip":""}]}]`,
		"显式空路径不得变全局排除":     `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","path_prefix":""}]}]`,
		"显式空名单不得变全局排除":     `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","listRefs":[]}]}]`,
		"组合路径空来源不得丢路径":     `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","path_prefix":"/api","client_ip":""}]}]`,
		"组合路径空名单不得丢路径":     `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","path_prefix":"/api","listRefs":[]}]}]`,
		"名单引用含零":           `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","listRefs":[0]}]}]`,
		"名单引用含负数":          `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","listRefs":[-1]}]}]`,
		"名单引用重复":           `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","listRefs":[3,3]}]}]`,
		"来源 IP 与名单引用互斥":    `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","client_ip":"192.0.2.1","listRefs":[3]}]}]`,
		"客户端不得提交解析后地址":     `[{"pack_id":"a","excluded_rules":[{"rule_id":"r1","listRefs":[3],"resolved_ips":["192.0.2.1"]}]}]`,
		"同一规则包重复出现":        `[{"pack_id":"a"},{"pack_id":"a"}]`,
		"版本号含非法字符":         `[{"pack_id":"a","version":"1;rm -rf"}]`,
	}
	for name, raw := range invalid {
		if _, err := ParseRulePackSelections(raw); err == nil {
			t.Errorf("%s: 应拒绝 %s", name, raw)
		}
	}
}

func TestPolicyRulePackIncludeLines_resolvesCurrentCustomIPListEntries(t *testing.T) {
	_, database := newClusterTestService(t)
	first, err := database.Exec(`INSERT INTO security_ip_lists (name,entries) VALUES ('managed-a',?)`,
		`[{"value":"198.51.100.9","remark":""},{"value":"192.0.2.1","remark":""}]`)
	if err != nil {
		t.Fatal(err)
	}
	firstID, _ := first.LastInsertId()
	second, err := database.Exec(`INSERT INTO security_ip_lists (name,entries) VALUES ('managed-b',?)`,
		`[{"value":"203.0.113.0/24","remark":""},{"value":"198.51.100.9","remark":""}]`)
	if err != nil {
		t.Fatal(err)
	}
	secondID, _ := second.LastInsertId()
	raw := fmt.Sprintf(`[{"pack_id":"pack-a","excluded_rules":[{"rule_id":"98101","path_prefix":"/api","listRefs":[%d,%d]}]}]`, firstID, secondID)
	result, err := database.Exec(`INSERT INTO security_policies (name,mode,enabled,rule_pack_refs) VALUES ('managed-list','blocking',1,?)`, raw)
	if err != nil {
		t.Fatal(err)
	}
	policyID, _ := result.LastInsertId()
	provider := &lazysoftFakeProvider{token: "tok-1", includes: func(selection entitlement.RulePackSelection) ([]string, error) {
		return []string{"Include /lbpro/" + selection.PackID + "/rules.conf"}, nil
	}}
	useLazySoftOnlineNode(t, provider)

	lines, err := policyRulePackIncludeLines(int(policyID), "managed-list", database)
	if err != nil || len(lines) != 1 {
		t.Fatalf("render list-backed selection: lines=%v err=%v", lines, err)
	}
	if len(provider.includesSeen) != 1 {
		t.Fatalf("provider calls=%d, want 1", len(provider.includesSeen))
	}
	exclusion := provider.includesSeen[0].ExcludedRules[0]
	if got := strings.Join(exclusion.ResolvedIPs, ","); got != "198.51.100.9,192.0.2.1,203.0.113.0/24" {
		t.Fatalf("resolved addresses=%q, want current entries deduplicated in reference order", got)
	}
	if len(exclusion.ListRefs) != 2 || exclusion.ListRefs[0] != firstID || exclusion.ListRefs[1] != secondID {
		t.Fatalf("stable list IDs must survive rendering: %+v", exclusion.ListRefs)
	}
	var stored string
	if err := database.QueryRow(`SELECT rule_pack_refs FROM security_policies WHERE id=?`, policyID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != raw || strings.Contains(stored, "resolved") {
		t.Fatalf("render must never persist resolved addresses: %q", stored)
	}

	// A later render observes changed list contents instead of reusing resolved values.
	if _, err := database.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`,
		`[{"value":"203.0.113.99","remark":""}]`, firstID); err != nil {
		t.Fatal(err)
	}
	if _, err := policyRulePackIncludeLines(int(policyID), "managed-list", database); err != nil {
		t.Fatal(err)
	}
	exclusion = provider.includesSeen[len(provider.includesSeen)-1].ExcludedRules[0]
	if got := strings.Join(exclusion.ResolvedIPs, ","); got != "203.0.113.99,203.0.113.0/24,198.51.100.9" {
		t.Fatalf("updated resolved addresses=%q", got)
	}

	// Out-of-band dangling references fail rendering rather than silently dropping a scope.
	if _, err := database.Exec(`DELETE FROM security_ip_lists WHERE id=?`, secondID); err != nil {
		t.Fatal(err)
	}
	if _, err := policyRulePackIncludeLines(int(policyID), "managed-list", database); err == nil {
		t.Fatal("dangling managed exclusion list reference must fail rendering")
	}
}

// 渲染钩子：策略的规则包选择交给授权能力，返回的指令行原样发射——规则明文只
// 存在于授权能力内部，渲染产物里只有它给出的行。授权能力不出行、报错、给出
// 多行文本，以及社区版四种形态各有确定结果。
func TestBuildCorazaDirectives_rulePackSelectionsComeOnlyFromProvider(t *testing.T) {
	_, database := newClusterTestService(t)
	result, err := database.Exec(`INSERT INTO security_policies (name,mode,anomaly_threshold,crs_rule_groups,enabled,rule_pack_refs)
		VALUES ('pack-policy','blocking',5,'[]',1,'[{"pack_id":"pack-a","detection_only":true}]')`)
	if err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	policyID, _ := result.LastInsertId()
	if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_pack',?)`, policyID); err != nil {
		t.Fatal(err)
	}
	policy := GetSecurityPolicyForRule("lb_pack")
	if policy == nil {
		t.Fatal("expected bound policy to load")
	}

	render := func(t *testing.T) string {
		t.Helper()
		return mustDirectives(BuildCorazaDirectives(policy, nil, "", false, 0, "lb_test"))
	}

	t.Run("授权能力给出的行原样发射在 CRS 段落之后、结束标记之前", func(t *testing.T) {
		provider := &lazysoftFakeProvider{token: "tok-1", includes: func(selection entitlement.RulePackSelection) ([]string, error) {
			return []string{"Include /lbpro/" + selection.PackID + "@2026.12.14/rules.conf"}, nil
		}}
		useLazySoftOnlineNode(t, provider)
		directives := render(t)
		line := "Include /lbpro/pack-a@2026.12.14/rules.conf"
		at := strings.Index(directives, line)
		marker := strings.Index(directives, "SecMarker SECURITY_RULES_END")
		if at < 0 || marker < 0 || at > marker {
			t.Fatalf("规则包指令行应出现在结束标记之前:\n%s", directives)
		}
		if strings.Count(directives, line) != 1 {
			t.Fatalf("规则包指令行应恰好出现一次:\n%s", directives)
		}
		provider.mu.Lock()
		seen := append([]entitlement.RulePackSelection(nil), provider.includesSeen...)
		provider.mu.Unlock()
		if len(seen) != 1 || seen[0].PackID != "pack-a" || !seen[0].DetectionOnly {
			t.Fatalf("授权能力应收到策略上的完整选择: %+v", seen)
		}
	})

	t.Run("授权能力不出行（包未安装等）则零发射", func(t *testing.T) {
		useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1"})
		if strings.Contains(render(t), "/lbpro/") {
			t.Fatal("授权能力未给行时不得凭空发射规则包指令")
		}
	})

	t.Run("授权能力报错即渲染失败（fail-visible，不静默少规则）", func(t *testing.T) {
		useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1", includes: func(entitlement.RulePackSelection) ([]string, error) {
			return nil, errors.New("rule pack not installed")
		}})
		if _, err := BuildCorazaDirectives(policy, nil, "", false, 0, "lb_test"); err == nil || !strings.Contains(err.Error(), "pack-policy") {
			t.Fatalf("应报出策略名的渲染错误，实际 %v", err)
		}
	})

	t.Run("授权能力给出多行文本即拒绝（一行一条指令，防注入）", func(t *testing.T) {
		useLazySoftOnlineNode(t, &lazysoftFakeProvider{token: "tok-1", includes: func(entitlement.RulePackSelection) ([]string, error) {
			return []string{"Include a.conf\nSecAction \"id:1,deny\""}, nil
		}})
		if _, err := BuildCorazaDirectives(policy, nil, "", false, 0, "lb_test"); err == nil {
			t.Fatal("含换行的指令行必须拒绝")
		}
	})

	t.Run("社区版零查询零发射：授权能力不会被调用", func(t *testing.T) {
		// 真实的社区版授权能力：一切 Pro 特性关闭。
		entitlement.SetProvider(nil)
		t.Cleanup(func() { entitlement.SetProvider(nil) })
		if strings.Contains(render(t), "/lbpro/") {
			t.Fatal("社区版不得发射规则包指令")
		}
	})
}

// 规则包选择是策略的同步列：快照携带、从端落库后逐值存活；旧主端快照缺列时
// 从端按空选择落库（不滞留 NULL）。
func TestClusterSnapshot_rulePackRefsRoundTrip(t *testing.T) {
	cluster, database := newClusterTestService(t)
	refs := `[{"pack_id":"pack-a","detection_only":true}]`
	if _, err := database.Exec(`INSERT INTO security_policies (id,name,mode,policy_type,human_verify_mode,enabled,rule_pack_refs) VALUES
		(7,'sync-pack','blocking','stage3','off',1,?)`, refs); err != nil {
		t.Fatal(err)
	}

	snapshot, _, err := cluster.Snapshot(context.Background(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var policies []map[string]any
	if err := json.Unmarshal(snapshot.SecurityPolicies, &policies); err != nil {
		t.Fatal(err)
	}
	if len(policies) != 1 || policies[0]["rule_pack_refs"] != refs {
		t.Fatalf("快照应携带 rule_pack_refs: %v", policies)
	}

	if _, err := database.Exec("DELETE FROM security_policies"); err != nil {
		t.Fatal(err)
	}
	if err := replaceSnapshotDB(context.Background(), database, snapshot); err != nil {
		t.Fatalf("apply snapshot: %v", err)
	}
	var got string
	if err := database.QueryRow(`SELECT rule_pack_refs FROM security_policies WHERE id=7`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != refs {
		t.Fatalf("从端落库的 rule_pack_refs=%q, want %q", got, refs)
	}

	// 旧主端快照（缺列）
	for _, column := range []string{"rule_pack_refs"} {
		delete(policies[0], column)
	}
	raw, _ := json.Marshal(policies)
	snapshot.SecurityPolicies = raw
	if _, err := database.Exec("DELETE FROM security_policies"); err != nil {
		t.Fatal(err)
	}
	if err := replaceSnapshotDB(context.Background(), database, snapshot); err != nil {
		t.Fatalf("apply legacy snapshot: %v", err)
	}
	if err := database.QueryRow(`SELECT rule_pack_refs FROM security_policies WHERE id=7`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "[]" {
		t.Fatalf("旧快照缺列时应落空选择 []，实际 %q", got)
	}
}

// waf handler 的附加字段只在专业版叠加层打开「内置规则根」时出现：社区版
// 产出的处理器对象必须与现在逐字节一致（两键），专业版多一个 load_owasp_crs，
// coraza-caddy 据此挂载规则根文件系统（商业规则以内存盘被 Include 读取）。
func TestWAFHandlerFields_embeddedRuleRootOnlyWhenEnabled(t *testing.T) {
	handler := wafHandlerFields("SecRuleEng On\n")
	if len(handler) != 2 || handler["handler"] != "waf" || handler["directives"] != "SecRuleEng On\n" {
		t.Fatalf("默认形态应恰为 handler+directives 两键: %#v", handler)
	}
	EnableEmbeddedRuleRootFS()
	t.Cleanup(func() { corazaEmbeddedRuleRoot.Store(false) })
	handler = wafHandlerFields("SecRuleEng On\n")
	if len(handler) != 3 || handler["load_owasp_crs"] != true {
		t.Fatalf("专业版形态应多一个 load_owasp_crs=true: %#v", handler)
	}
}

// custom_only 策略带规则库选择时也消费规则库（2026-12-27 用户裁定「扩展渲染」）：
// 规则库规则是 deny 直接拦截、不依赖内置规则库的评分链，所以「只跑规则库、不跑
// 内置规则库」在引擎层面成立。custom_only 的原语义（不加载 CRS、不发 DetectionOnly）
// 不变——扩展的只是「消费规则库」。off 保持不消费（四态约定不动）。
func TestBuildCorazaDirectives_customOnlyConsumesRulePacks(t *testing.T) {
	packLine := "Include /lbpro/pack-a@2026.12.27/rules.conf"
	provider := &lazysoftFakeProvider{token: "tok-1", includes: func(selection entitlement.RulePackSelection) ([]string, error) {
		return []string{packLine}, nil
	}}
	_, database := newClusterTestService(t)
	useLazySoftOnlineNode(t, provider)

	seed := func(t *testing.T, mode, refs string) string {
		t.Helper()
		result, err := database.Exec(`INSERT INTO security_policies (name,mode,anomaly_threshold,crs_rule_groups,enabled,rule_pack_refs) VALUES (?,?,5,'[]',1,?)`, "pack-"+mode, mode, refs)
		if err != nil {
			t.Fatalf("seed policy: %v", err)
		}
		policyID, _ := result.LastInsertId()
		if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_pack',?)`, policyID); err != nil {
			t.Fatal(err)
		}
		policy := GetSecurityPolicyForRule("lb_pack")
		if policy == nil {
			t.Fatal("expected bound policy to load")
		}
		return mustDirectives(BuildCorazaDirectives(policy, nil, "", false, 0, "lb_test"))
	}
	withPacks := `[{"pack_id":"pack-a"}]`

	t.Run("custom_only 带规则库选择：发射规则库行，恰好一次，在结束标记之前", func(t *testing.T) {
		directives := seed(t, "custom_only", withPacks)
		at := strings.Index(directives, packLine)
		marker := strings.Index(directives, "SecMarker SECURITY_RULES_END")
		if at < 0 {
			t.Fatalf("custom_only 必须消费规则库选择，规则库行缺失:\n%s", directives)
		}
		if marker < 0 || at > marker {
			t.Fatalf("规则库行必须在结束标记之前:\n%s", directives)
		}
		if strings.Count(directives, packLine) != 1 {
			t.Fatalf("规则库行应恰好出现一次:\n%s", directives)
		}
	})

	t.Run("custom_only 带规则库选择：仍不加载内置规则库、不发只检测切换", func(t *testing.T) {
		directives := seed(t, "custom_only", withPacks)
		for _, banned := range []string{"Include @crs", "ctl:ruleEngine=DetectionOnly", "@owasp_crs"} {
			if strings.Contains(directives, banned) {
				t.Fatalf("custom_only 不得出现 %q:\n%s", banned, directives)
			}
		}
	})

	t.Run("custom_only 无规则库选择：指令里没有规则库行（与扩展前一致）", func(t *testing.T) {
		directives := seed(t, "custom_only", "[]")
		if strings.Contains(directives, "/lbpro/") {
			t.Fatalf("无选择时不得发射规则库行:\n%s", directives)
		}
	})

	t.Run("off 带规则库选择：仍不消费", func(t *testing.T) {
		directives := seed(t, "off", withPacks)
		if strings.Contains(directives, packLine) {
			t.Fatalf("off 模式不消费规则库:\n%s", directives)
		}
	})

	t.Run("blocking 带规则库选择：行为不变", func(t *testing.T) {
		directives := seed(t, "blocking", withPacks)
		if strings.Count(directives, packLine) != 1 {
			t.Fatalf("blocking 应恰好发射一次规则库行:\n%s", directives)
		}
	})
}

// custom_only 带规则库选择、授权能力报错时 fail-visible：整条策略渲染失败，
// 不留下半份指令（与 blocking/detection 同口径）。
func TestBuildCorazaDirectives_customOnlyRulePackErrorFailsRendering(t *testing.T) {
	provider := &lazysoftFakeProvider{token: "tok-1", includes: func(selection entitlement.RulePackSelection) ([]string, error) {
		return nil, errors.New("pack unavailable")
	}}
	_, database := newClusterTestService(t)
	useLazySoftOnlineNode(t, provider)
	result, err := database.Exec(`INSERT INTO security_policies (name,mode,anomaly_threshold,crs_rule_groups,enabled,rule_pack_refs) VALUES ('pack-broken','custom_only',5,'[]',1,'[{"pack_id":"pack-a"}]')`)
	if err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	policyID, _ := result.LastInsertId()
	if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_pack',?)`, policyID); err != nil {
		t.Fatal(err)
	}
	policy := GetSecurityPolicyForRule("lb_pack")
	if policy == nil {
		t.Fatal("expected bound policy to load")
	}
	if directives, err := BuildCorazaDirectives(policy, nil, "", false, 0, "lb_test"); err == nil {
		t.Fatalf("custom_only 的规则库错误必须让渲染失败，却得到了指令:\n%s", mustDirectives(directives, err))
	}
}

// 引擎编译门禁：custom_only + 规则库的渲染产物（SecRuleEngine On + 规则库行 +
// 终点标记，中间没有 CRS Include）必须被与镜像同版的真实 Coraza 接受。
// 授权能力返回一条自包含的 SecRule（不依赖外部文件），等价于规则库里 deny 直接拦截的形态。
func TestEngineGate_customOnlyWithRulePacksCompiles(t *testing.T) {
	provider := &lazysoftFakeProvider{token: "tok-1", includes: func(selection entitlement.RulePackSelection) ([]string, error) {
		return []string{`SecRule REQUEST_URI "@contains /vp-gate-probe" "id:98099,phase:2,deny,status:403,log,msg:'engine gate probe'"`}, nil
	}}
	_, database := newClusterTestService(t)
	useLazySoftOnlineNode(t, provider)
	result, err := database.Exec(`INSERT INTO security_policies (name,mode,anomaly_threshold,crs_rule_groups,enabled,rule_pack_refs) VALUES ('pack-gate','custom_only',5,'[]',1,'[{"pack_id":"pack-a"}]')`)
	if err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	policyID, _ := result.LastInsertId()
	if _, err := database.Exec(`INSERT INTO security_policy_bindings (rule_caddy_id,policy_id) VALUES ('lb_pack',?)`, policyID); err != nil {
		t.Fatal(err)
	}
	policy := GetSecurityPolicyForRule("lb_pack")
	if policy == nil {
		t.Fatal("expected bound policy to load")
	}
	compileForEngineGate(t, mustDirectives(BuildCorazaDirectives(policy, nil, "", false, 0, "lb_test")))
}
