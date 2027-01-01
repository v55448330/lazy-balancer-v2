package services

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/models"
)

type tpSyncApplyResult struct {
	slaveDB   *sql.DB
	refsAfter string
	tpContent string
	degraded  string
	sk1       *sectionSkips
	sk2       *sectionSkips
}

func tpSyncMasterSnapshot(t *testing.T, securityOn bool) models.ClusterSnapshot {
	t.Helper()
	ctx := context.Background()
	_, masterDB := newClusterTestService(t)
	masterSvc := NewClusterService(masterDB, t.TempDir())

	if _, err := masterDB.Exec(`INSERT INTO security_ip_lists (id,name,description,category,entries,created_by,created_at,updated_by,updated_at,system,scenario_key) VALUES (77,'master-cdn','','custom','[{"value":"203.0.113.0/24"}]',0,'2026-01-01 00:00:00',0,'2026-01-01 00:00:00',0,'')`); err != nil {
		t.Fatalf("insert master list: %v", err)
	}
	secFlag := 0
	if securityOn {
		secFlag = 1
	}
	if _, err := masterDB.Exec(`UPDATE global_config SET is_master=1, sync_security=?, sync_rules=1, trusted_proxy_enabled=1, trusted_proxy_ranges='[]', trusted_proxy_range_refs='[77]', trusted_proxy_headers='["X-Forwarded-For"]', trusted_proxy_strict=1 WHERE id=1`, secFlag); err != nil {
		t.Fatalf("update master global_config: %v", err)
	}
	rtx, err := masterDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := masterSvc.buildFullSnapshot(ctx, rtx)
	_ = rtx.Rollback()
	if err != nil {
		t.Fatalf("master buildFullSnapshot: %v", err)
	}
	return snap
}

func tpSyncApplySlave(t *testing.T, snap models.ClusterSnapshot, localRefs string) tpSyncApplyResult {
	t.Helper()
	oldDir := IPListDataDir
	IPListDataDir = t.TempDir()
	t.Cleanup(func() { IPListDataDir = oldDir })

	ctx := context.Background()
	_, slaveDB := newClusterTestService(t)
	if _, err := slaveDB.Exec(`UPDATE global_config SET is_master=0, master_url='https://master.example:8000', cluster_token='tok', sync_users=1, sync_rules=1, sync_security=1, trusted_proxy_enabled=1, trusted_proxy_ranges='[]', trusted_proxy_range_refs=? WHERE id=1`, localRefs); err != nil {
		t.Fatalf("slave role setup: %v", err)
	}
	if _, err := slaveDB.Exec(`INSERT INTO security_ip_lists (id,name,description,category,entries,created_by,created_at,updated_by,updated_at,system,scenario_key) VALUES
		(77,'slave-local-unrelated','','custom','[{"value":"10.99.0.0/16"}]',0,'2026-01-01 00:00:00',0,'2026-01-01 00:00:00',0,''),
		(88,'slave-local-own','','custom','[{"value":"192.0.2.0/24"}]',0,'2026-01-01 00:00:00',0,'2026-01-01 00:00:00',0,'')`); err != nil {
		t.Fatalf("insert slave local lists: %v", err)
	}

	switches := SyncSwitches{Users: true, Rules: snap.MasterSyncSwitches.Rules, Security: snap.MasterSyncSwitches.Security}
	sk1 := computeSectionSkips(ctx, slaveDB, snap, switches, nil)
	stx, err := slaveDB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stx.Rollback()
	if _, err := stx.ExecContext(ctx, `UPDATE global_config SET sync_users=1, sync_rules=?, sync_security=? WHERE id=1`, snap.MasterSyncSwitches.Rules, snap.MasterSyncSwitches.Security); err != nil {
		t.Fatal(err)
	}
	if err := replaceSnapshotTx(ctx, stx, snap, sk1); err != nil {
		t.Fatalf("replaceSnapshotTx on slave: %v", err)
	}
	if err := stx.Commit(); err != nil {
		t.Fatalf("commit slave apply: %v", err)
	}
	if err := recordAppliedSectionHashes(ctx, slaveDB, snap, sk1, switches, nil); err != nil {
		t.Fatalf("recordAppliedSectionHashes: %v", err)
	}

	localCluster := NewClusterService(slaveDB, t.TempDir())
	t.Cleanup(func() { unregisterClusterService(localCluster) })
	localHashes, err := localCluster.driftGuardSectionHashes(ctx)
	if err != nil {
		t.Fatalf("local driftGuardSectionHashes: %v", err)
	}
	sk2 := computeSectionSkips(ctx, slaveDB, snap, switches, localHashes)

	var refsAfter string
	if err := slaveDB.QueryRow(`SELECT COALESCE(trusted_proxy_range_refs,'') FROM global_config WHERE id=1`).Scan(&refsAfter); err != nil {
		t.Fatal(err)
	}
	fields, degraded := trustedProxyServerFields(slaveDB)
	tpContent := ""
	if fields != nil {
		if tpMap, ok := fields["trusted_proxies"].(map[string]interface{}); ok {
			if p, ok := tpMap["path"].(string); ok {
				data, rerr := os.ReadFile(p)
				if rerr != nil {
					t.Fatalf("read rendered tp projection: %v", rerr)
				}
				tpContent = string(data)
			}
		}
	} else if degraded == "" {
		t.Fatal("trustedProxyServerFields returned nil fields without degraded message")
	}
	return tpSyncApplyResult{slaveDB: slaveDB, refsAfter: refsAfter, tpContent: tpContent, degraded: degraded, sk1: sk1, sk2: sk2}
}

func tpSyncHasLine(text, want string) bool {
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}

func TestTrustedProxyRangeRefs_SecuritySyncOffDoesNotTrustUnrelatedLocalList(t *testing.T) {
	// Given 主端关闭安全防护同步、受信代理引用名单 [77]（内容 203.0.113.0/24）；
	// 从端本地存在同 id=77 但内容完全不同（10.99.0.0/16）的无关本地名单，且本地引用原本为空。
	snap := tpSyncMasterSnapshot(t, false)
	if snap.MasterSyncSwitches == nil || snap.MasterSyncSwitches.Security {
		t.Fatal("fixture expected master security switch off")
	}

	// When 从端应用该快照。
	res := tpSyncApplySlave(t, snap, `[]`)
	if !res.sk1.disabled["security"] {
		t.Fatal("expected security section disabled on slave")
	}
	t.Logf("security-off apply: slave refs=%s tp.txt=%q degraded=%q usersUnchanged=%v drifted=%v",
		res.refsAfter, res.tpContent, res.degraded, res.sk2.unchanged["users"], res.sk2.drifted)

	// Then 下发与引擎配置不得把主端引用 ID 展开成从端无关本地名单网段 10.99.0.0/16。
	if tpSyncHasLine(res.tpContent, "10.99.0.0/16") {
		t.Errorf("rendered trusted proxies contain unrelated local CIDR 10.99.0.0/16 from master ref [77]: refs=%s tp.txt=%q",
			res.refsAfter, res.tpContent)
	}
	// 且节哈希口径一致：稳态 users 节命中 unchanged 且不判漂移（不乒乓、不每轮全量重放）。
	if !res.sk2.unchanged["users"] || len(res.sk2.drifted) != 0 {
		t.Errorf("steady-state users section hash not converged: unchanged=%v drifted=%v refs=%s",
			res.sk2.unchanged["users"], res.sk2.drifted, res.refsAfter)
	}
}

func TestTrustedProxyRangeRefs_SecuritySyncOffPreservesOwnLocalRefList(t *testing.T) {
	// Given 从端本地原本引用自己的名单 [88]（192.0.2.0/24），同机另有同 77 号无关名单 10.99.0.0/16。
	snap := tpSyncMasterSnapshot(t, false)
	// When 主端安全防护同步关闭却下发引用 [77]。
	res := tpSyncApplySlave(t, snap, `[88]`)
	t.Logf("preserved local refs case: slave refs=%s tp.txt=%q degraded=%q usersUnchanged=%v",
		res.refsAfter, res.tpContent, res.degraded, res.sk2.unchanged["users"])

	// Then 渲染配置不引入无关的 10.99.0.0/16；若保留本地引用则本地 192.0.2.0/24 仍生效。
	if tpSyncHasLine(res.tpContent, "10.99.0.0/16") {
		t.Errorf("rendered trusted proxies overwrote local refs with unrelated 10.99.0.0/16: refs=%s tp.txt=%q",
			res.refsAfter, res.tpContent)
	}
	if strings.Contains(res.refsAfter, "88") && !tpSyncHasLine(res.tpContent, "192.0.2.0/24") {
		t.Errorf("preserved local ref [88] should render local CIDR 192.0.2.0/24, got refs=%s tp.txt=%q", res.refsAfter, res.tpContent)
	}
	if !res.sk2.unchanged["users"] || len(res.sk2.drifted) != 0 {
		t.Errorf("steady-state users section hash not converged: unchanged=%v drifted=%v", res.sk2.unchanged["users"], res.sk2.drifted)
	}
}

func TestTrustedProxyRangeRefs_SecuritySyncOnAppliesMasterRefsAndLists(t *testing.T) {
	// Given 安全防护同步开启：主端名单 [77] 与引用 [77] 一起同步到从端（正向对照）。
	snap := tpSyncMasterSnapshot(t, true)
	// When 从端应用快照。
	res := tpSyncApplySlave(t, snap, `[]`)
	// Then 引用与名单本体同源，渲染的是主端 CDN 网段而非从端旧同名 id 网段。
	if res.refsAfter != `[77]` {
		t.Errorf("security-on refs=%s, want [77]", res.refsAfter)
	}
	if !tpSyncHasLine(res.tpContent, "203.0.113.0/24") || tpSyncHasLine(res.tpContent, "10.99.0.0/16") {
		t.Errorf("security-on rendered tp.txt=%q, want 203.0.113.0/24 only", res.tpContent)
	}
}
