package services

// 授权到期口径（2026-12-21 用户裁定）的 2×2 真值表：
//
//	专业版授权有效 + 更新服务未到期  → 规则库可下载，云服务等专业版服务可用
//	专业版授权有效 + 更新服务已到期  → 规则库不可下载，云服务等专业版服务仍可用
//	专业版授权到期 + 更新服务未到期  → 规则库不可下载，云服务等专业版服务不可用
//	专业版授权到期 + 更新服务已到期  → 同上（授权到期压倒一切）
//
// 「到期」对云服务的含义由 cloudOutboundAllowed 的调用方按 Status().Active 判定；
// 本表直接钉住每个格子的三个消费面：任务准入、内容启用、出站许可。

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

// expiredButFeatureFlaggingProvider 隔离「授权已到期」这一道门本身：
// Status().Active=false（到期），但 FeatureEnabled 仍回答 true——即特性开关还没来得及
// 收敛的那一瞬间。授权到期的判定不得依赖特性开关是否已收敛，Status().Active 必须独自
// 足以让授权驱动的任务失去资格、云服务不可用。
type expiredButFeatureFlaggingProvider struct{ lazysoftFakeProvider }

func (p *expiredButFeatureFlaggingProvider) Status() entitlement.Status {
	st := p.lazysoftFakeProvider.Status()
	st.Active = false
	st.InGrace = false
	return st
}

func (p *expiredButFeatureFlaggingProvider) FeatureEnabled(string) bool { return true }

// TestLicenseExpiredGate_standsOnItsOwn 授权到期的门必须独立于特性开关收敛：
// 即使 FeatureEnabled 仍返回 true，Status().Active=false 也必须让云服务开关打不开、
// 授权驱动任务失去资格。否则「特性开关尚未收敛」的窗口里，到期的授权仍能使用专业版服务。
func TestLicenseExpiredGate_standsOnItsOwn(t *testing.T) {
	setupIsolatedDB(t)
	provider := &expiredButFeatureFlaggingProvider{lazysoftFakeProvider{token: "tok-1"}}
	entitlement.SetProvider(provider)
	resetCommercialTierCacheForTest()
	t.Cleanup(func() {
		entitlement.SetProvider(nil)
		resetCommercialTierCacheForTest()
	})

	if provider.Status().Active {
		t.Fatal("fixture must report an inactive (expired) license")
	}
	for _, driver := range entitlementTaskDrivers {
		if licenseCoversDriver(provider, driver) {
			t.Fatalf("an expired license must not cover task %q even while feature flags still answer true", driver.id)
		}
	}
	if err := CheckTaskScheduleEntitlement(CloudBackupTaskID); !errors.Is(err, ErrTaskNotEntitled) {
		t.Fatalf("schedule admission for an expired license = %v, want ErrTaskNotEntitled", err)
	}
	if err := CheckTaskEntitlement(CloudBackupTaskID); !errors.Is(err, ErrTaskNotEntitled) {
		t.Fatalf("execution admission for an expired license = %v, want ErrTaskNotEntitled", err)
	}
}

func TestEntitlementExpiryMatrix(t *testing.T) {
	cases := []struct {
		name          string
		provider      *lazysoftFakeProvider
		wantRulePack  bool  // 规则库可下载
		wantCloud     bool  // 云服务等专业版服务可用
		wantAdmission error // CheckTaskEntitlement(RulePackUpdateTaskID) 的预期
	}{
		{
			name: "授权有效、更新服务未到期", provider: &lazysoftFakeProvider{token: "tok-1"},
			wantRulePack: true, wantCloud: true, wantAdmission: nil,
		},
		{
			name: "授权有效、更新服务已到期：只禁规则库，云服务照常", provider: &lazysoftFakeProvider{token: "tok-1", frozen: true},
			wantRulePack: false, wantCloud: true, wantAdmission: ErrLazySoftContentFrozen,
		},
		{
			name: "授权到期、更新服务未到期：全部专业版服务不可用", provider: &lazysoftFakeProvider{token: "tok-1", inactive: true},
			wantRulePack: false, wantCloud: false, wantAdmission: ErrTaskNotEntitled,
		},
		{
			name: "授权到期、更新服务已到期：授权到期压倒一切", provider: &lazysoftFakeProvider{token: "tok-1", inactive: true, frozen: true},
			wantRulePack: false, wantCloud: false, wantAdmission: ErrTaskNotEntitled,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			setupIsolatedDB(t)
			useLazySoftFakeProvider(t, tc.provider)
			// 云服务开关本身是授权到期后的第一道门：社区态下连开关都打不开。
			// 授权有效的格子照常开启；到期的格子必须被拒，且之后所有云服务面保持不可用。
			optInErr := ConsentCloudOptIn(CloudConsentTextVersion, "zh-CN")
			if tc.wantCloud && optInErr != nil {
				t.Fatalf("enabling cloud services with an active license: %v", optInErr)
			}
			if !tc.wantCloud && !errors.Is(optInErr, ErrCloudOptInUnavailable) {
				t.Fatalf("cloud services must refuse to switch on once the license has expired, got %v", optInErr)
			}
			var requests atomic.Int32
			cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				http.Error(w, "unexpected cloud request", http.StatusInternalServerError)
			}))
			defer cloud.Close()
			ConfigureLazySoftCloud(cloud.URL, "key")
			t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

			// 规则库下载面：内容任务能否启用 + 准入结果。
			if got := lazySoftContentEnabled(entitlement.FeatureCommercialWAF); got != tc.wantRulePack {
				t.Fatalf("lazySoftContentEnabled = %v, want %v", got, tc.wantRulePack)
			}
			err := CheckTaskEntitlement(RulePackUpdateTaskID)
			if !errors.Is(err, tc.wantAdmission) || (err == nil) != (tc.wantAdmission == nil) {
				t.Fatalf("CheckTaskEntitlement = %v, want %v", err, tc.wantAdmission)
			}
			// 云服务面：持有云端凭据且授权有效时才允许出站；社区态（授权到期）不得出站。
			// cloudOutboundAllowed 只看凭据与开关，授权由其调用方的 Status().Active 门承担——
			// 这里直接钉调用方的门：cloudDependent 任务的准入在授权到期时必须被拒。
			cloudErr := CheckTaskEntitlement(CloudBackupTaskID)
			if tc.wantCloud && cloudErr != nil {
				t.Fatalf("cloud-dependent task must be admitted when the license is active, got %v", cloudErr)
			}
			if !tc.wantCloud && cloudErr == nil {
				t.Fatal("cloud-dependent task must be refused once the license has expired")
			}
			if got := requests.Load(); got != 0 {
				t.Fatalf("admission checks must not touch the cloud, made %d requests", got)
			}
		})
	}
}
