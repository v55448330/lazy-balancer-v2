package services

// 内容冻结与版本检查口径：永久授权的更新服务到期后功能保留、内容冻结——规则包
// 与情报库同步任务不再运行、版本检查不再提示更新也不请求云端。云端「通道暂无
// 版本」与「暂时不可达」是检查结果而不是任务失败；只有签名无效才算失败。

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"lazy-balancer-v2/internal/entitlement"
	"lazy-balancer-v2/internal/taskengine"
)

func TestLazySoftContentEnabled_frozenWhenUpdateServiceExpired(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)

	// Given: 授权有效、更新服务未到期
	if !lazySoftContentEnabled(entitlement.FeatureCommercialWAF) || !lazySoftContentEnabled(entitlement.FeatureCommercialIP) {
		t.Fatal("更新服务未到期时内容任务应可运行")
	}

	// When: 更新服务到期
	provider.frozen = true
	if lazySoftContentEnabled(entitlement.FeatureCommercialWAF) || lazySoftContentEnabled(entitlement.FeatureCommercialIP) {
		t.Fatal("更新服务到期后内容任务不应运行")
	}
}

func TestRunReleaseCheckTask_frozenLicenseSkipsCloudAndClearsUpdateHint(t *testing.T) {
	resetReleaseInfoForTest(t)
	setupIsolatedDBWithMetrics(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftFakeProvider(t, provider)
	private, public := lazySoftSigningKeyForTest(t)
	cloud := &releaseCloud{body: signedReleaseBodyForTest(t, private, LazySoftRelease{Channel: "stable", Version: "9.9.9", Tag: "v9.9.9", ImageRef: "img", ImageDigest: "sha256:aa"})}
	useReleaseCloud(t, cloud, public)
	useFakeCloudHost(t, &fakeCloudCommandHost{snapshot: CloudHostSnapshot{Version: "2.4.6"}})

	// Given: 上一次检查确认过有新版本
	if err := runReleaseCheckTask(taskengine.RunContext{Ctx: context.Background()}); err != nil {
		t.Fatalf("首次检查: %v", err)
	}
	if !LatestReleaseInfo().UpdateAvailable {
		t.Fatal("前置：应提示有新版本")
	}
	before := cloud.requests()

	// When: 更新服务到期后再检查
	provider.frozen = true
	if err := runReleaseCheckTask(taskengine.RunContext{Ctx: context.Background()}); err != nil {
		t.Fatalf("冻结后的检查不是任务失败: %v", err)
	}
	if got := cloud.requests(); got != before {
		t.Fatalf("冻结后不得请求云端，实际多了 %d 次", got-before)
	}
	if info := LatestReleaseInfo(); info.UpdateAvailable {
		t.Fatalf("冻结后不得再提示更新: %+v", info)
	}
}

func TestRunReleaseCheckTask_outcomesThatAreNotFailures(t *testing.T) {
	resetReleaseInfoForTest(t)
	setupIsolatedDBWithMetrics(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{token: "tok-1"})
	private, public := lazySoftSigningKeyForTest(t)
	cloud := &releaseCloud{}
	useReleaseCloud(t, cloud, public)
	run := func() error { return runReleaseCheckTask(taskengine.RunContext{Ctx: context.Background()}) }

	// 通道暂无版本：记结果，不算失败
	cloud.status = http.StatusNotFound
	if err := run(); err != nil {
		t.Fatalf("通道暂无版本不算任务失败: %v", err)
	}
	if key := LatestReleaseInfo().CheckErrorKey; key != ReleaseCheckErrorNoRelease {
		t.Fatalf("应记录 no_release，实际 %q", key)
	}

	// 云端不可达：记结果，不算失败
	cloud.status = http.StatusServiceUnavailable
	if err := run(); err != nil {
		t.Fatalf("云端不可达不算任务失败: %v", err)
	}
	if key := LatestReleaseInfo().CheckErrorKey; key != ReleaseCheckErrorUnavailable {
		t.Fatalf("应记录 unavailable，实际 %q", key)
	}

	// 签名无效：必须失败
	cloud.status = 0
	cloud.body = withReleaseField(t, signedReleaseBodyForTest(t, private, LazySoftRelease{Channel: "stable", Version: "9.9.9", Tag: "v9.9.9", ImageRef: "img", ImageDigest: "sha256:aa"}), "version", "9.9.10")
	err := run()
	if err == nil || !errors.Is(err, ErrLazySoftReleaseSignatureInvalid) {
		t.Fatalf("签名无效必须是任务失败并带签名错误，实际 %v", err)
	}
}
