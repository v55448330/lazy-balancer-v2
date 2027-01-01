package services

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"lazy-balancer-v2/internal/config"
	"lazy-balancer-v2/internal/models"
)

// Given 主从同步中规则与安全防护同步均开启，从节点本地已有规则与策略 5 的绑定。
// When 主节点关闭「负载均衡规则」同步（保留安全防护同步），在主端解绑该规则并把策略 5
// 改为与从节点保留绑定冲突的响应头策略形态，随后继续下发新用户与新设置。
// Then 从节点必须提交快照事务并镜像开关与无关节（用户、设置、applied_version），
// 保留本地绑定只做降级告警，不得整库回滚并在后续每轮拉取反复失败。

func rulesGatePullScenario(t *testing.T, ruleProto, policyTypeV1, policyTypeV2 string, hstsV2 bool) {
	t.Helper()
	_, database := newClusterTestService(t)
	oldCrawler := crawlerIPListFile
	crawlerIPListFile = t.TempDir() + "/crawler.json"
	t.Cleanup(func() { crawlerIPListFile = oldCrawler })
	oldIPDir := IPListDataDir
	IPListDataDir = t.TempDir()
	t.Cleanup(func() { IPListDataDir = oldIPDir })

	const token = "rules-gate-cluster-token"
	const ruleID = "lb_plain"
	var masterVersion atomic.Int32
	masterVersion.Store(1)

	snapFor := func(ver int) models.ClusterSnapshot {
		rulesOn := ver == 1
		bindings := json.RawMessage(`[{"rule_caddy_id":"` + ruleID + `","policy_id":5,"rank":0}]`)
		polType := policyTypeV1
		hsts := 0
		users := []models.ClusterUser{{ID: 1, Username: "admin", PasswordHash: "hash-v1", Role: "admin", IsEnabled: true}}
		if ver >= 2 {
			bindings = json.RawMessage(`[]`)
			polType = policyTypeV2
			if hstsV2 {
				hsts = 1
			}
			for u := 2; u <= ver; u++ {
				users = append(users, models.ClusterUser{
					ID: u, Username: "extra_admin_" + strconv.Itoa(u),
					PasswordHash: "hash-x", Role: "admin", IsEnabled: true,
				})
			}
		}
		interval := 30 + ver*5
		snap := v3SnapshotWithACMESection(models.ClusterSnapshot{
			Version:          ver,
			MinReaderVersion: CurrentSnapshotSchema,
			MasterSyncSwitches: &models.ClusterSyncSwitchesPayload{
				Users: true, Rules: rulesOn, Security: true,
			},
			BasicSettings: models.ClusterBasicSettings{SyncInterval: &interval},
			Users:         users,
			Rules: []models.LbRule{{
				CaddyID: ruleID, Name: "plain", Protocol: ruleProto, Domain: "plain.example.com",
				ListenPort: 80, EnableTLS: false, TLSSource: "none", Enabled: true,
			}},
			SecurityPolicies: json.RawMessage(`[{"id":5,"name":"p5","mode":"blocking","policy_type":"` + polType + `","response_headers_hsts_enabled":` + strconv.Itoa(hsts) + `,"enabled":true}]`),
			SecurityBindings: bindings,
		})
		snap.SectionHashes = ComputeSnapshotSectionHashes(&snap)
		return signTestSnapshot(snap, token)
	}

	master := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/cluster/sync/snapshot":
			sv, _ := strconv.ParseInt(r.URL.Query().Get("since_version"), 10, 64)
			ver := int(masterVersion.Load())
			snap := snapFor(ver)
			if int64(ver) <= sv && r.URL.Query().Get("fingerprint") == snap.Fingerprint {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": snap})
		case "/api/v1/branding":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{}}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(master.Close)

	caddySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(caddySrv.Close)

	if _, err := database.Exec("UPDATE global_config SET is_master=0, master_url=?, cluster_token=?, sync_rules=1, sync_security=1 WHERE id=1", master.URL, token); err != nil {
		t.Fatal(err)
	}
	svc := NewSyncService(database, &config.Config{CaddyAdminURL: caddySrv.URL, DataDir: t.TempDir()}, NewCaddyService(caddySrv.URL))
	t.Cleanup(svc.Stop)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	// Given：开启规则同步时建立本地规则、策略与绑定并收敛。
	if _, err := svc.Pull(ctx); err != nil {
		t.Fatalf("baseline pull v1 failed: %v", err)
	}
	var bindingCount int
	if err := database.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=5`, ruleID).Scan(&bindingCount); err != nil || bindingCount != 1 {
		t.Fatalf("baseline local binding missing: count=%d err=%v", bindingCount, err)
	}

	// When：主端关闭规则同步、解绑并改成冲突的响应头策略，再连续下发 v2/v3/v4 新用户与设置。
	for ver := 2; ver <= 4; ver++ {
		masterVersion.Store(int32(ver))
		// Then：快照应用提交成功，用户、开关镜像与版本号全部收敛，不回滚。
		if _, err := svc.Pull(ctx); err != nil {
			t.Fatalf("Pull v%d returned error (preserved binding conflict must not roll back whole snapshot): %v", ver, err)
		}
		var syncRules, appliedVer, syncInterval int
		if qerr := database.QueryRow("SELECT COALESCE(sync_rules,1), COALESCE(applied_version,0), COALESCE(sync_interval,0) FROM global_config WHERE id=1").Scan(&syncRules, &appliedVer, &syncInterval); qerr != nil {
			t.Fatal(qerr)
		}
		var extraUsers int
		if qerr := database.QueryRow(`SELECT COUNT(*) FROM users WHERE username=?`, "extra_admin_"+strconv.Itoa(ver)).Scan(&extraUsers); qerr != nil {
			t.Fatal(qerr)
		}
		bindingCount = 0
		if qerr := database.QueryRow(`SELECT COUNT(*) FROM security_policy_bindings WHERE rule_caddy_id=? AND policy_id=5`, ruleID).Scan(&bindingCount); qerr != nil {
			t.Fatal(qerr)
		}
		if syncRules != 0 || appliedVer != ver || syncInterval != 30+ver*5 || extraUsers != 1 || bindingCount != 1 {
			t.Fatalf("v%d convergence mismatch: sync_rules=%d (want 0) applied_version=%d (want %d) sync_interval=%d (want %d) new_user=%d (want 1) local_binding=%d (want 1 preserved)",
				ver, syncRules, appliedVer, ver, syncInterval, 30+ver*5, extraUsers, bindingCount)
		}
	}

	// 稳态后再拉一次：快照应用正常完成且 applied_version 保持最新（不反复回滚停在旧版本）。
	masterVersion.Store(4)
	if _, err := svc.Pull(ctx); err != nil {
		t.Fatalf("steady-state Pull v4 failed: %v", err)
	}
	var finalVer int
	if qerr := database.QueryRow("SELECT COALESCE(applied_version,0) FROM global_config WHERE id=1").Scan(&finalVer); qerr != nil || finalVer != 4 {
		t.Fatalf("after steady-state Pull applied_version=%d (want 4) err=%v", finalVer, qerr)
	}
}

func TestRulesSyncDisabled_UnconflictedPreservedBindingConverges(t *testing.T) {
	// Given 无冲突对照：策略 5 保持 response_headers 但不启用 HSTS（在非 TLS HTTP 规则上合法）。
	// When/Then 关闭规则同步后快照照常收敛。
	rulesGatePullScenario(t, "http", "response_headers", "response_headers", false)
}

func TestRulesSyncDisabled_HSTSPreservedBindingDoesNotRollbackSnapshot(t *testing.T) {
	// Given/When/Then 保留本地绑定 (非 TLS HTTP 规则, 策略5)，主端策略 5 开启 HSTS 后快照仍收敛。
	rulesGatePullScenario(t, "http", "response_headers", "response_headers", true)
}

func TestRulesSyncDisabled_NonHTTPPreservedBindingDoesNotRollbackSnapshot(t *testing.T) {
	// Given/When/Then 保留本地绑定 (TCP 规则, 策略5)，主端策略 5 变为 response_headers 后快照仍收敛。
	rulesGatePullScenario(t, "tcp", "stage1", "response_headers", false)
}
