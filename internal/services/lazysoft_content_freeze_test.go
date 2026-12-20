package services

// 内容冻结口径：永久授权的更新服务到期后功能保留、内容冻结——规则包与情报库
// 同步任务不再运行。应用版本的检查与升级不受更新服务到期约束（2026-12-21
// 用户裁定：到期限制只针对 Lazy 规则库的更新）。

import (
	"testing"

	"lazy-balancer-v2/internal/entitlement"
)

func TestLazySoftContentEnabled_frozenWhenUpdateServiceExpired(t *testing.T) {
	setupIsolatedDBWithMetrics(t)
	provider := &lazysoftFakeProvider{token: "tok-1"}
	useLazySoftOnlineNode(t, provider)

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
