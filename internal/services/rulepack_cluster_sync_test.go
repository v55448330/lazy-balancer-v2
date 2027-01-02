package services

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/models"
)

// 测试包格式：模拟 .lbpack 的「加密载荷 + 签名信封」字节容器（正文 base64 编码、
// 附 HMAC-SHA256 签名）。测试替身 InstallRulePack 与生产 Pro provider 同口径：
// 先验签，验签不过拒绝安装；通过后写入 <packID>-<version>.lbpack 并更新目录。
type signedTestPackEnvelope struct {
	PackID  string `json:"pack_id"`
	Version string `json:"version"`
	Cipher  string `json:"cipher"`
	Sig     string `json:"sig"`
}

var rulePackTestSignKey = []byte("rulepack-cluster-test-signing-key-32b")

func buildSignedTestRulePack(t *testing.T, packID, version, plaintext string) []byte {
	t.Helper()
	cipher := base64.StdEncoding.EncodeToString([]byte(plaintext))
	payload := packID + "\n" + version + "\n" + cipher
	mac := hmac.New(sha256.New, rulePackTestSignKey)
	_, _ = mac.Write([]byte(payload))
	raw, err := json.Marshal(signedTestPackEnvelope{
		PackID: packID, Version: version, Cipher: cipher,
		Sig: hex.EncodeToString(mac.Sum(nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type packDistProvider struct {
	mu           sync.Mutex
	packsDir     string
	feature      bool
	packs        map[string]entitlement.RulePackInfo
	installCalls int
	failInstall  bool
	onEvent      func(string)
}

func newPackDistProvider(packsDir string, feature bool) *packDistProvider {
	return &packDistProvider{
		packsDir: packsDir, feature: feature,
		packs: map[string]entitlement.RulePackInfo{},
	}
}

func (p *packDistProvider) Status() entitlement.Status {
	return entitlement.Status{Edition: "pro", Active: true, ActivationSupported: true, Features: entitlement.AllFeatures}
}
func (p *packDistProvider) FeatureEnabled(feature string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.feature
}
func (p *packDistProvider) SlaveNodeLimit() int { return 0 }
func (p *packDistProvider) Fingerprint() string { return "fp-pack-dist-test" }
func (p *packDistProvider) Activate(raw json.RawMessage) (entitlement.Status, error) {
	return p.Status(), nil
}
func (p *packDistProvider) ImportOffline(json.RawMessage) (entitlement.OfflineSummary, error) {
	return entitlement.OfflineSummary{}, nil
}
func (p *packDistProvider) Deactivate() error  { return nil }
func (p *packDistProvider) AgentToken() string { return "tok-pack-dist" }

func (p *packDistProvider) InstallRulePack(raw []byte) (entitlement.RulePackInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.installCalls++
	if p.failInstall {
		return entitlement.RulePackInfo{}, errors.New("规则包签名无效（测试注入拒装）")
	}
	var env signedTestPackEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.PackID == "" || env.Version == "" {
		return entitlement.RulePackInfo{}, errors.New("非法规则包信封")
	}
	mac := hmac.New(sha256.New, rulePackTestSignKey)
	_, _ = mac.Write([]byte(env.PackID + "\n" + env.Version + "\n" + env.Cipher))
	if !hmac.Equal(mac.Sum(nil), mustHex(env.Sig)) {
		return entitlement.RulePackInfo{}, errors.New("规则包签名无效")
	}
	if err := os.MkdirAll(p.packsDir, 0o700); err != nil {
		return entitlement.RulePackInfo{}, err
	}
	if err := os.WriteFile(filepath.Join(p.packsDir, env.PackID+"-"+env.Version+".lbpack"), raw, 0o600); err != nil {
		return entitlement.RulePackInfo{}, err
	}
	info := entitlement.RulePackInfo{PackID: env.PackID, Version: env.Version}
	p.packs[env.PackID] = info
	if p.onEvent != nil {
		p.onEvent("install:" + env.PackID)
	}
	return info, nil
}

func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func (p *packDistProvider) RulePackCatalog() []entitlement.RulePackInfo {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]entitlement.RulePackInfo, 0, len(p.packs))
	for _, info := range p.packs {
		out = append(out, info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PackID < out[j].PackID })
	return out
}

func (p *packDistProvider) RulePackIncludes(sel entitlement.RulePackSelection) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	info, ok := p.packs[sel.PackID]
	if !ok {
		return nil, fmt.Errorf("规则包 %s 未安装", sel.PackID)
	}
	if sel.Version != "" && sel.Version != info.Version {
		return nil, fmt.Errorf("规则包 %s 的版本 %s 未安装（当前 %s）", sel.PackID, sel.Version, info.Version)
	}
	return []string{"Include /lbpro/" + info.PackID + "@" + info.Version + ".conf"}, nil
}

func (p *packDistProvider) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.installCalls
}

type orderedEventLog struct {
	mu    sync.Mutex
	items []string
}

func (l *orderedEventLog) add(item string) {
	l.mu.Lock()
	l.items = append(l.items, item)
	l.mu.Unlock()
}

func (l *orderedEventLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.items...)
}

func setTestRulePackDataDir(t *testing.T, dir string) string {
	t.Helper()
	t.Setenv("LBPRO_DATA_DIR", dir)
	return filepath.Join(dir, "license", "rulepacks")
}

// 主端构建快照携带被引用已安装包的引用清单，从端 applySnapshot 在 Caddy 重载前
// 把包物化安装到本地存储；同版本同 SHA 幂等不重复安装；策略渲染能加载到包。
func TestClusterRulePackSnapshot_syncsReferencedPacksBeforeReload(t *testing.T) {
	var masterRefs []models.ClusterRulePackRef
	var masterPolicies json.RawMessage
	var bundleBody []byte
	var masterRaws = map[string][]byte{}

	t.Run("master builds snapshot rule pack refs", func(t *testing.T) {
		packsDir := setTestRulePackDataDir(t, t.TempDir())
		database := setupIsolatedDB(t)
		provider := newPackDistProvider(packsDir, true)
		entitlement.SetProvider(provider)
		t.Cleanup(func() { entitlement.SetProvider(nil) })

		rawCVE := buildSignedTestRulePack(t, "pack-cve", "1.2.0", "SecRule ARGS:CVE_ID")
		rawBot := buildSignedTestRulePack(t, "pack-bot", "2.0.0", "SecRule BOT_CAT")
		rawUnused := buildSignedTestRulePack(t, "pack-unreferenced", "3.0.0", "SecRule UNUSED")
		for _, raw := range [][]byte{rawCVE, rawBot, rawUnused} {
			if _, err := entitlement.InstallRulePack(raw); err != nil {
				t.Fatalf("install master pack: %v", err)
			}
		}
		masterRaws["pack-cve"] = rawCVE
		masterRaws["pack-bot"] = rawBot

		refsJSON := `[{"pack_id":"pack-cve","version":"1.2.0"},{"pack_id":"pack-bot"}]`
		if _, err := database.Exec(`INSERT INTO security_policies (name,mode,enabled,rule_pack_refs) VALUES ('rp-policy','blocking',1,?)`, refsJSON); err != nil {
			t.Fatal(err)
		}
		cs := NewClusterService(database, "")
		snap, err := cs.clusterSnapshotBypassingCache(context.Background())
		if err != nil {
			t.Fatalf("build master snapshot: %v", err)
		}
		masterRefs = snap.RulePacks
		masterPolicies = snap.SecurityPolicies
		bundleBody = BuildClusterRulePackBundleResponse()
		if bundleBody == nil {
			t.Fatal("master rule pack bundle response must not be nil")
		}
	})

	if len(masterRefs) != 2 {
		t.Fatalf("snapshot RulePacks refs=%+v, want 2 referenced packs (unreferenced pack excluded)", masterRefs)
	}
	if masterRefs[0].PackID != "pack-bot" || masterRefs[0].Version != "2.0.0" ||
		masterRefs[1].PackID != "pack-cve" || masterRefs[1].Version != "1.2.0" {
		t.Fatalf("refs must be sorted with empty selection version resolved: %+v", masterRefs)
	}
	for _, ref := range masterRefs {
		sum := sha256.Sum256(masterRaws[ref.PackID])
		if ref.Sha256 != hex.EncodeToString(sum[:]) || ref.Size != int64(len(masterRaws[ref.PackID])) {
			t.Fatalf("ref sha/size mismatch: %+v", ref)
		}
	}

	t.Run("slave installs before reload and converges", func(t *testing.T) {
		slaveDataDir := t.TempDir()
		packsDir := setTestRulePackDataDir(t, slaveDataDir)
		database := setupIsolatedDB(t)
		// 预先放两个非托管本地文件，同步后不得被误删。
		if err := os.MkdirAll(packsDir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"local-notes.keep", "pack-localonly-9.9.9.lbpack"} {
			if err := os.WriteFile(filepath.Join(packsDir, name), []byte("keep-me"), 0o600); err != nil {
				t.Fatal(err)
			}
		}

		master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/cluster/sync/waf-files" && r.URL.Query().Get("kind") == "rulepacks" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(bundleBody)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer master.Close()
		if _, err := database.Exec(`UPDATE global_config SET is_master=0, master_url=?, cluster_token='rp-token' WHERE id=1`, master.URL); err != nil {
			t.Fatal(err)
		}

		order := &orderedEventLog{}
		provider := newPackDistProvider(packsDir, true)
		provider.onEvent = order.add
		entitlement.SetProvider(provider)
		t.Cleanup(func() { entitlement.SetProvider(nil) })

		caddyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/load" {
				order.add("caddy-load")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer caddyServer.Close()

		cs := NewClusterService(database, "")
		base, err := cs.clusterSnapshotBypassingCache(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		base.Version = 55
		base.SecurityPolicies = masterPolicies
		base.RulePacks = masterRefs
		base.SectionHashes = ComputeSnapshotSectionHashes(&base)

		syncService := NewSyncService(database, &config.Config{DataDir: slaveDataDir, CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))
		if err := syncService.applySnapshot(context.Background(), base); err != nil {
			t.Fatalf("applySnapshot: %v", err)
		}

		events := order.snapshot()
		firstLoad := -1
		lastInstall := -1
		for i, ev := range events {
			if ev == "caddy-load" && firstLoad == -1 {
				firstLoad = i
			}
			if strings.HasPrefix(ev, "install:") {
				lastInstall = i
			}
		}
		if firstLoad == -1 || lastInstall == -1 || lastInstall > firstLoad {
			t.Fatalf("rule pack install must happen before Caddy /load: events=%v", events)
		}
		for _, ref := range masterRefs {
			onDisk, err := os.ReadFile(filepath.Join(packsDir, ref.PackID+"-"+ref.Version+".lbpack"))
			if err != nil {
				t.Fatalf("installed pack file missing for %s: %v", ref.PackID, err)
			}
			sum := sha256.Sum256(onDisk)
			if hex.EncodeToString(sum[:]) != ref.Sha256 {
				t.Fatalf("installed pack sha mismatch for %s", ref.PackID)
			}
		}
		for _, name := range []string{"local-notes.keep", "pack-localonly-9.9.9.lbpack"} {
			if _, err := os.Stat(filepath.Join(packsDir, name)); err != nil {
				t.Fatalf("unmanaged local file %s must not be deleted: %v", name, err)
			}
		}
		// 幂等：同版本同 SHA 已就绪时再次同步零安装调用。
		callsBefore := provider.calls()
		changed, err := syncService.syncRulePacksForSnapshot(context.Background(), masterRefs)
		if err != nil || changed {
			t.Fatalf("idempotent second sync: changed=%v err=%v", changed, err)
		}
		if provider.calls() != callsBefore {
			t.Fatalf("idempotent sync must not call InstallRulePack again: before=%d after=%d", callsBefore, provider.calls())
		}

		// 从端策略渲染可正常加载已落包（RulePackIncludes 有真实包）。
		var policyID int
		if err := database.QueryRow(`SELECT id FROM security_policies WHERE name='rp-policy'`).Scan(&policyID); err != nil {
			t.Fatalf("synced policy row missing: %v", err)
		}
		lines, err := policyRulePackIncludeLines(policyID, "rp-policy", database)
		if err != nil || len(lines) != 2 {
			t.Fatalf("slave policy rule pack render: lines=%v err=%v", lines, err)
		}
	})
}

// 包体哈希与快照引用不符、包版本不符、包本身签名无效时均拒绝安装并报错，
// 已有本地文件不被坏数据覆盖。
func TestClusterRulePackSync_rejectsMismatchedOrInvalidPacks(t *testing.T) {
	goodRaw := buildSignedTestRulePack(t, "pack-cve", "1.2.0", "SecRule GOOD")
	goodSum := sha256.Sum256(goodRaw)
	ref := models.ClusterRulePackRef{
		PackID: "pack-cve", Version: "1.2.0",
		Sha256: hex.EncodeToString(goodSum[:]), Size: int64(len(goodRaw)),
	}

	cases := []struct {
		name       string
		bundleData func() ClusterRulePackBundle
	}{
		{
			name: "content sha differs from snapshot ref",
			bundleData: func() ClusterRulePackBundle {
				return ClusterRulePackBundle{Packs: []ClusterRulePackFile{{
					PackID: "pack-cve", Version: "1.2.0", Content: []byte("forged-different-bytes"),
				}}}
			},
		},
		{
			name: "entry version differs from ref",
			bundleData: func() ClusterRulePackBundle {
				other := buildSignedTestRulePack(t, "pack-cve", "1.2.1", "SecRule OTHER")
				sum := sha256.Sum256(other)
				return ClusterRulePackBundle{Packs: []ClusterRulePackFile{{
					PackID: "pack-cve", Version: "1.2.1", Sha256: hex.EncodeToString(sum[:]), Content: other,
				}}}
			},
		},
		{
			name: "sha matches ref but pack signature invalid",
			bundleData: func() ClusterRulePackBundle {
				// 构造一条声明了坏包摘要的 ref 场景：由调用方覆盖 ref。
				var env signedTestPackEnvelope
				_ = json.Unmarshal(goodRaw, &env)
				env.Sig = strings.Repeat("0", 64)
				badRaw, _ := json.Marshal(env)
				sum := sha256.Sum256(badRaw)
				return ClusterRulePackBundle{Packs: []ClusterRulePackFile{{
					PackID: "pack-cve", Version: "1.2.0", Sha256: hex.EncodeToString(sum[:]), Content: badRaw,
				}}}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			packsDir := setTestRulePackDataDir(t, t.TempDir())
			database := setupIsolatedDB(t)
			provider := newPackDistProvider(packsDir, true)
			entitlement.SetProvider(provider)
			t.Cleanup(func() { entitlement.SetProvider(nil) })

			bundle := tc.bundleData()
			useRef := ref
			if strings.Contains(tc.name, "signature invalid") {
				sum := sha256.Sum256(bundle.Packs[0].Content)
				useRef.Sha256 = hex.EncodeToString(sum[:])
				useRef.Size = int64(len(bundle.Packs[0].Content))
			}

			master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(models.APIResponse{Code: 0, Data: bundle})
			}))
			defer master.Close()
			if _, err := database.Exec(`UPDATE global_config SET is_master=0, master_url=?, cluster_token='tok' WHERE id=1`, master.URL); err != nil {
				t.Fatal(err)
			}
			syncService := NewSyncService(database, &config.Config{DataDir: filepath.Dir(filepath.Dir(packsDir))}, nil)
			changed, err := syncService.syncRulePacksForSnapshot(context.Background(), []models.ClusterRulePackRef{useRef})
			if err == nil || changed {
				t.Fatalf("expected rejection, got changed=%v err=%v", changed, err)
			}
			if _, statErr := os.Stat(filepath.Join(packsDir, "pack-cve-1.2.0.lbpack")); !os.IsNotExist(statErr) {
				t.Fatalf("invalid pack must not be written to pack storage: statErr=%v", statErr)
			}
			if len(entitlement.RulePackCatalog()) != 0 {
				t.Fatalf("rejected pack must not appear in installed catalog: %+v", entitlement.RulePackCatalog())
			}
		})
	}
}

// 从端渲染兜底：本地缺包时跳过该缺失 selection 并保留其余规则包；主端不静默跳过。
func TestPolicyRulePackIncludeLines_slaveMissingPackSkippedMasterStaysStrict(t *testing.T) {
	packsDir := setTestRulePackDataDir(t, t.TempDir())
	database := setupIsolatedDB(t)
	provider := newPackDistProvider(packsDir, true)
	entitlement.SetProvider(provider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	if _, err := entitlement.InstallRulePack(buildSignedTestRulePack(t, "pack-present", "1.0.0", "SecRule A")); err != nil {
		t.Fatal(err)
	}
	refs := `[{"pack_id":"pack-absent","version":"1.0.0"},{"pack_id":"pack-present","version":"1.0.0"}]`
	res, err := database.Exec(`INSERT INTO security_policies (name,mode,enabled,rule_pack_refs) VALUES ('p-fallback','blocking',1,?)`, refs)
	if err != nil {
		t.Fatal(err)
	}
	id64, _ := res.LastInsertId()

	if _, err := database.Exec(`UPDATE global_config SET is_master=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	lines, err := policyRulePackIncludeLines(int(id64), "p-fallback", database)
	if err != nil || len(lines) != 1 || !strings.Contains(lines[0], "pack-present") {
		t.Fatalf("slave should skip only missing pack and keep present pack: lines=%v err=%v", lines, err)
	}

	if _, err := database.Exec(`UPDATE global_config SET is_master=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := policyRulePackIncludeLines(int(id64), "p-fallback", database); err == nil {
		t.Fatal("master must not silently skip missing rule pack configuration errors")
	}
}

// applySnapshot 先落包后提交策略：包安装失败时事务回滚（applied_version 与
// rule_pack_refs 均不推进），经 Pull 返回错误并写入 last_sync_error。
func TestPull_rulePackInstallFailureRollsBackPolicyAndRecordsSyncError(t *testing.T) {
	packsDir := setTestRulePackDataDir(t, t.TempDir())
	database := setupIsolatedDB(t)
	provider := newPackDistProvider(packsDir, true)
	entitlement.SetProvider(provider)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	raw := buildSignedTestRulePack(t, "pack-cve", "1.2.0", "SecRule X")
	sum := sha256.Sum256(raw)
	ref := models.ClusterRulePackRef{
		PackID: "pack-cve", Version: "1.2.0", Sha256: hex.EncodeToString(sum[:]), Size: int64(len(raw)),
	}
	policies := json.RawMessage(`[{"id":1,"name":"rp-incoming","mode":"blocking","enabled":1,"rule_pack_refs":"[{\"pack_id\":\"pack-cve\",\"version\":\"1.2.0\"}]"}]`)

	// 主节点在另一个临时库构建 DB 一致的完整快照，再切回本从节点库。
	var incoming models.ClusterSnapshot
	t.Run("build master snapshot", func(t *testing.T) {
		masterDB := setupIsolatedDB(t)
		cs := NewClusterService(masterDB, "")
		base, err := cs.clusterSnapshotBypassingCache(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		base.Version = 77
		base.SecurityPolicies = policies
		base.RulePacks = []models.ClusterRulePackRef{ref}
		base.SectionHashes = ComputeSnapshotSectionHashes(&base)
		incoming = signTestSnapshot(base, "rp-token")
	})
	// 篡改主端返回的包体字节：引用声明的是 goodRaw 的 sha，包体不是它。
	tamperedBundle := ClusterRulePackBundle{Packs: []ClusterRulePackFile{{
		PackID: "pack-cve", Version: "1.2.0", Content: []byte("corrupted-pack-payload"),
	}}}
	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/cluster/sync/waf-files" {
			_ = json.NewEncoder(w).Encode(models.APIResponse{Code: 0, Data: tamperedBundle})
			return
		}
		_ = json.NewEncoder(w).Encode(models.APIResponse{Code: 0, Data: incoming})
	}))
	defer master.Close()
	if _, err := database.Exec(`UPDATE global_config SET is_master=0, master_url=?, cluster_token='rp-token', applied_version=10 WHERE id=1`, master.URL); err != nil {
		t.Fatal(err)
	}
	caddyServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer caddyServer.Close()
	syncService := NewSyncService(database, &config.Config{DataDir: filepath.Dir(filepath.Dir(packsDir)), CaddyAdminURL: caddyServer.URL}, NewCaddyService(caddyServer.URL))

	_, err := syncService.Pull(context.Background())
	if err == nil {
		t.Fatal("Pull must fail when referenced rule pack bundle does not match ref sha")
	}
	var appliedVersion int
	var lastSyncErr string
	if err := database.QueryRow(`SELECT COALESCE(applied_version,0), COALESCE(last_sync_error,'') FROM global_config WHERE id=1`).Scan(&appliedVersion, &lastSyncErr); err != nil {
		t.Fatal(err)
	}
	if appliedVersion != 10 {
		t.Fatalf("applied_version advanced on failed rule pack install: got %d, want 10", appliedVersion)
	}
	var policyCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM security_policies WHERE name='rp-incoming'`).Scan(&policyCount); err != nil || policyCount != 0 {
		t.Fatalf("policy rows must not be committed when rule pack install fails: count=%d err=%v", policyCount, err)
	}
	msg, code := decodeSyncError(lastSyncErr)
	if lastSyncErr == "" || msg == "" || code != models.SyncErrorCodeApplyFailed {
		t.Fatalf("last_sync_error must record apply failure: stored=%q msg=%q code=%q", lastSyncErr, msg, code)
	}
}
