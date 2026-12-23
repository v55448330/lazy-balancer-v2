package services

import (
	"context"
	"errors"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/entitlement"
)

func TestCloudOptIn_requiresLicenseAndControlsConnectionProjection(t *testing.T) {
	setupIsolatedDB(t)
	entitlement.SetProvider(nil)
	t.Cleanup(func() { entitlement.SetProvider(nil) })

	// Given：社区版默认关闭。When：未经受权尝试开启。Then：明确拒绝且不落库。
	if CloudOptIn() {
		t.Fatal("cloud opt-in must default to false")
	}
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err == nil {
		t.Fatal("community edition must not enable cloud reporting")
	}
	if got := CloudConnection(); got.State != "disabled" || got.Connected {
		t.Fatalf("community/opt-out connection = %+v, want disabled", got)
	}

	// 有效 Pro 可逐节点开启；代理回调提供真实连接与心跳状态。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("enable cloud opt-in: %v", err)
	}
	if !CloudOptIn() {
		t.Fatal("cloud opt-in must persist")
	}
	heartbeat := time.Date(2026, 12, 16, 1, 2, 3, 0, time.UTC)
	SetCloudAgentConnectionState("online", true, heartbeat, "")
	got := CloudConnection()
	if got.State != "online" || !got.Connected || got.LastHeartbeatAt != heartbeat.Format(time.RFC3339) || got.LastErrorKey != "" {
		t.Fatalf("reported cloud connection = %+v", got)
	}

	// 关闭优先于陈旧的 online 回调，禁止 UI 显示仍在线。
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
	got = CloudConnection()
	if got.State != "disabled" || got.Connected {
		t.Fatalf("opt-out must override stale agent state: %+v", got)
	}
}

// 离线授权节点（已激活、无任何云端凭据）不能把云服务开关保存为开启：出站门
// 恒关，开了只会得到「已开启/未配置」的自相矛盾状态。两种在线形态（代理令牌，
// 或集群注册身份）继续可用；开启失败不得写开关或确认记录。
func TestConsentCloudOptIn_offlineLicensedNodeCannotEnableTheSwitch(t *testing.T) {
	setupIsolatedDB(t)
	// 离线授权夹具：默认专业版已激活、token 为空、无集群身份。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{})

	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); !errors.Is(err, ErrCloudOptInUnavailable) {
		t.Fatalf("离线授权节点开启云服务必须被拒: %v", err)
	}
	var optIn int
	var consentVersion string
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0), COALESCE(cloud_consent_version,'') FROM lazysoft_crowd_state WHERE id=1`).Scan(&optIn, &consentVersion); err != nil {
		t.Fatal(err)
	}
	if optIn != 0 || consentVersion != "" {
		t.Fatalf("被拒的开启不得写开关或确认记录: opt_in=%d consent=%q", optIn, consentVersion)
	}
	if got := CloudConnection(); got.State != "disabled" || got.Connected {
		t.Fatalf("离线节点连接投影应为 disabled: %+v", got)
	}

	// 对照一：持有代理令牌的在线节点照常开启。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("在线节点开启: %v", err)
	}
	if !CloudOptIn() {
		t.Fatal("在线节点开启必须落库")
	}
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}

	// 对照二：集群注册身份（无代理令牌）同样算在线形态。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "", clusterID: "cluster-test", enrollmentToken: "enroll-test"})
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatalf("集群注册身份开启: %v", err)
	}
	if !CloudOptIn() {
		t.Fatal("集群注册身份开启必须落库")
	}
}

// 离线授权节点上残留的云服务开启值（旧版本允许保存）必须被收敛为关闭并级联
// 收拢依赖项：否则升版后 consent_stale=true 而 ConsentCloudOptIn 又被新门拒绝，
// 界面恒「待重新确认」且无法恢复。收敛与「关闭云服务」同一路径（事务内级联），
// 历史确认记录保留供展示与审计；幂等——条件不满足或本就关闭时零操作。
func TestNormalizeUnusableCloudOptIn_offlineResidualConvergedToOff(t *testing.T) {
	setupIsolatedDB(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{})

	// 残留形态：开启 + 同意记录落后当前文本版本 + 云备份依赖开着。
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version='v0', opt_in=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET cloud_backup_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}

	NormalizeUnusableCloudOptIn()

	// cloud_opt_in/opt_in 在 lazysoft_crowd_state；云备份开关在 global_config——
	// 两张表都走正式 schema（setupIsolatedDB），不引用任何迁移期/带外列。
	var cloudOptIn, crowdOptIn int
	var consent string
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0), COALESCE(opt_in,0), COALESCE(cloud_consent_version,'') FROM lazysoft_crowd_state WHERE id=1`).Scan(&cloudOptIn, &crowdOptIn, &consent); err != nil {
		t.Fatal(err)
	}
	if cloudOptIn != 0 {
		t.Fatalf("残留 cloud_opt_in=%d, want 0（必须收敛为关闭）", cloudOptIn)
	}
	if crowdOptIn != 0 {
		t.Fatalf("级联收拢：crowd opt_in=%d, want 0", crowdOptIn)
	}
	var backupEnabled int
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_backup_enabled,0) FROM global_config WHERE id=1`).Scan(&backupEnabled); err != nil {
		t.Fatal(err)
	}
	if backupEnabled != 0 {
		t.Fatalf("云备份依赖未级联关闭: %d", backupEnabled)
	}
	if consent != "v0" {
		t.Fatalf("历史确认记录必须保留供展示与审计: %q", consent)
	}
	if CloudOutboundAllowed() {
		t.Fatal("收敛后出站门必须仍关")
	}

	// 在线节点不受影响：持有凭据时收敛为零操作。
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if _, err := db.DB.Exec(`UPDATE lazysoft_crowd_state SET cloud_opt_in=1, cloud_consent_version='v0' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	NormalizeUnusableCloudOptIn()
	var after int
	if err := db.DB.QueryRow(`SELECT COALESCE(cloud_opt_in,0) FROM lazysoft_crowd_state WHERE id=1`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != 1 {
		t.Fatalf("在线节点（有凭据）的开启值不得被收敛: %d", after)
	}
	if err := WithdrawCloudOptIn(); err != nil {
		t.Fatal(err)
	}
}

func TestCloudAgentEligible_requiresOptInAndSupportsEnrollmentCredentials(t *testing.T) {
	setupIsolatedDB(t)
	SetCloudAgentRun(func(ctx context.Context) error { return nil })
	t.Cleanup(func() { SetCloudAgentRun(nil) })
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	if cloudAgentEligible() {
		t.Fatal("activation alone must never silently enable cloud reporting")
	}
	if err := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN"); err != nil {
		t.Fatal(err)
	}
	if !cloudAgentEligible() {
		t.Fatal("licensed, opted-in node with agent token must be eligible")
	}
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "", clusterID: "cluster-test", enrollmentToken: "enroll-test"})
	if !cloudAgentEligible() {
		t.Fatal("cluster enrollment identity must allow the first enroll before an agent token exists")
	}
}
