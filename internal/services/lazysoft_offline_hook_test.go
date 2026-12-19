package services

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

// 云端代理上报的节点身份只有一个来源：宿主快照里的节点名与有效版本（品牌化之后的那个，
// 不是 APP_VERSION 环境变量）、本机库里的集群角色。叠加层经此取值，不再各自解析环境变量。
func TestCloudAgentIdentity_comesFromTheHostSnapshot(t *testing.T) {
	setupIsolatedDB(t)
	database := db.GetDB()
	if database == nil {
		t.Fatal("isolated DB must be initialised")
	}
	isMaster, err := RoleOf(context.Background(), database)
	if err != nil {
		t.Fatalf("RoleOf: %v", err)
	}
	wantRole := "slave"
	if isMaster {
		wantRole = "master"
	}

	useFakeCloudHost(t, &fakeCloudCommandHost{snapshot: CloudHostSnapshot{Version: "v2.4.6", NodeName: "edge-1"}})
	id := CurrentCloudAgentIdentity()
	if id.NodeName != "edge-1" || id.LBVersion != "v2.4.6" || id.ClusterRole != wantRole {
		t.Fatalf("identity = %+v, want edge-1 / v2.4.6 / %s", id, wantRole)
	}

	// 宿主尚未装配：节点名与版本回落出厂值，角色仍取自本机库。
	SetCloudCommandHost(nil)
	id = CurrentCloudAgentIdentity()
	if id.NodeName != "node-1" || id.LBVersion != "unknown" || id.ClusterRole != wantRole {
		t.Fatalf("identity without host = %+v, want node-1 / unknown / %s", id, wantRole)
	}
}

// 离线授权的节点已激活但没有云端凭据（断网部署的常态）：在线同步必须给出如实的原因
// 「离线授权无法在线同步」，不得说成「节点未激活专业版授权」；社区版仍是「未激活」。
func TestLazySoftNodeClient_offlineLicensedNodeReportsItsRealState(t *testing.T) {
	ConfigureLazySoftCloud("http://127.0.0.1:8190", "")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	entitlement.SetProvider(fixedEntitlement{limit: 0}) // Pro 已激活、无 agent token = 离线授权
	t.Cleanup(func() { entitlement.SetProvider(nil) })
	_, err := lazySoftNodeClient()
	if !errors.Is(err, ErrLazySoftOfflineLicensed) {
		t.Fatalf("离线授权节点应返回 ErrLazySoftOfflineLicensed，got %v", err)
	}
	if errors.Is(err, ErrLazySoftNotActivated) {
		t.Fatal("不得把离线授权节点报成未激活")
	}

	entitlement.SetProvider(nil) // 社区版构建：未激活、无凭据
	if _, err := lazySoftNodeClient(); !errors.Is(err, ErrLazySoftNotActivated) {
		t.Fatalf("社区版应返回 ErrLazySoftNotActivated，got %v", err)
	}
}

// 云端源只有一个读取口：叠加层（专业版模块）与节点自身必须拿到同一个归一后的地址，
// 各自解析环境变量会出现两套语义。
func TestLazySoftCloudURL_returnsTheConfiguredOrigin(t *testing.T) {
	previous := lazySoftCloud.Load()
	t.Cleanup(func() { lazySoftCloud.Store(previous) })

	ConfigureLazySoftCloud(" http://127.0.0.1:8190/ ", "")
	if got := LazySoftCloudURL(); got != "http://127.0.0.1:8190" {
		t.Fatalf("LazySoftCloudURL=%q, want 配置的云端源（去掉尾部斜杠）", got)
	}
	lazySoftCloud.Store(nil)
	if got := LazySoftCloudURL(); got != "" {
		t.Fatalf("未配置时必须返回空串，got %q", got)
	}
}

// 离线授权包里的商业 IP 情报库快照必须真正落成节点名单（断网节点拿不到在线同步）：
// 与在线同步走同一落盘路径；任何一个网段解析不了都整体拒绝，不出半份名单，也不改动
// 上一次落盘的内容。
func TestApplyOfflineIPFeed_writesSystemListsAndRejectsMalformedCIDR(t *testing.T) {
	setupIsolatedDB(t)
	restore := OverrideThreatWafDirForTest(t.TempDir())
	defer restore()
	useLazySoftContentKeyForTest(t)
	contentKey := lazySoftTestContentKey()

	snapshot := LazySoftIPFeedSnapshot{
		Version:    "2026.12.15.offline",
		UpdatedAt:  "2026-12-15T00:00:00Z",
		Tier1CIDRs: []string{"192.0.2.0/25", "192.0.2.64/26", "203.0.113.0/24"},
		Tier2CIDRs: []string{"198.51.100.0/24"},
	}
	applied, err := ApplyOfflineIPFeed(snapshot, contentKey)
	if err != nil {
		t.Fatalf("apply offline feed: %v", err)
	}
	if !applied.Tier1Changed || !applied.Tier2Changed || applied.Tier1Count != 2 || applied.Tier2Count != 1 {
		t.Fatalf("离线快照首次落盘两个分级都应变化（重叠网段归一）: %+v", applied)
	}
	// 磁盘上只有密文；归一结果（192.0.2.64/26 落在 192.0.2.0/25 内被吸收）经内存读取核对。
	if _, err := os.Stat(filepath.Join(wafDir, "threat-lazysoft_tier1.iplist")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("名单明文文本文件不得落盘: %v", err)
	}
	assertNoPlaintextUnder(t, wafDir, "192.0.2.0/25", "203.0.113.0/24")
	for _, sl := range db.CommercialSystemLists() {
		var system int
		if err := db.DB.QueryRow(`SELECT system FROM security_ip_lists WHERE name=?`, sl.Name).Scan(&system); err != nil || system != 1 {
			t.Fatalf("内置名单 %q 未创建为系统名单: system=%d err=%v", sl.Name, system, err)
		}
	}
	state := readIPFeedStateForTest(t)
	if state.Version != snapshot.Version || state.Tier1Count != 2 || state.Tier2Count != 1 || state.SyncedAt == "" {
		t.Fatalf("离线快照的同步状态未落库: %+v", state)
	}
	entries, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name)
	if err != nil || !slices.Equal(entries, []string{"192.0.2.0/25", "203.0.113.0/24"}) {
		t.Fatalf("渲染层应能按名单名读到离线快照落盘的商业名单（重叠网段已归一）: %v %v", entries, err)
	}

	// 畸形网段：整体拒绝，上一次落盘的名单保持不变。
	broken := snapshot
	broken.Version = "broken"
	broken.Tier1CIDRs = []string{"not-a-cidr"}
	if _, err := ApplyOfflineIPFeed(broken, contentKey); err == nil {
		t.Fatal("含无法解析网段的离线快照必须被拒绝")
	}
	if entries, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil || !slices.Equal(entries, []string{"192.0.2.0/25", "203.0.113.0/24"}) {
		t.Fatalf("被拒绝的快照不得改动已落盘的名单: %v %v", entries, err)
	}
	if state := readIPFeedStateForTest(t); state.Version != snapshot.Version {
		t.Fatalf("被拒绝的快照不得改写同步状态: %+v", state)
	}

	// 相同内容重复应用：零写入。
	again, err := ApplyOfflineIPFeed(snapshot, contentKey)
	if err != nil {
		t.Fatalf("re-apply offline feed: %v", err)
	}
	if again.Tier1Changed || again.Tier2Changed {
		t.Fatalf("内容未变时重复应用必须是零写入: %+v", again)
	}

	// 空分级清掉名单文件（离线包合法地携带空集时不得留下过期名单）。
	empty := snapshot
	empty.Version = "2026.12.15.empty"
	empty.Tier1CIDRs, empty.Tier2CIDRs = nil, nil
	cleared, err := ApplyOfflineIPFeed(empty, contentKey)
	if err != nil {
		t.Fatalf("apply empty offline feed: %v", err)
	}
	if !cleared.Tier1Changed || !cleared.Tier2Changed || cleared.Tier1Count != 0 || cleared.Tier2Count != 0 {
		t.Fatalf("空分级应清掉两个名单: %+v", cleared)
	}
	if entries, err := readThreatIplistEntries(db.CommercialSystemLists()[0].Name); err != nil || len(entries) != 0 {
		t.Fatalf("清空后渲染层应读到空名单: %v %v", entries, err)
	}
}
