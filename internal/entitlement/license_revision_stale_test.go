package entitlement

// 授权修订号回退冲突（license_revision 低于在位记录）的类型化识别：
// Pro 叠加层的哨兵是本包类型值，主仓无法 import Pro 包——按 errors.As 类型
// 识别，禁止按错误文案子串分类。

import (
	"errors"
	"fmt"
	"testing"
)

func TestIsLicenseRevisionStale_matchesTypeAndWrapChain(t *testing.T) {
	// Given：nil 与无关错误。
	if IsLicenseRevisionStale(nil) {
		t.Fatal("nil 不是修订回退冲突")
	}
	if IsLicenseRevisionStale(errors.New("invalid signature")) {
		t.Fatal("普通错误不得误判为修订回退冲突")
	}
	// Then：哨兵类型本身与包装链上的同型错误都识别。
	var stale error = &LicenseRevisionStaleError{}
	if !IsLicenseRevisionStale(stale) {
		t.Fatal("哨兵类型必须识别")
	}
	if !IsLicenseRevisionStale(fmt.Errorf("应用集群签名授权: %w", stale)) {
		t.Fatal("包装链上的修订回退冲突必须识别")
	}
	// Then：类型只承载冲突事实，错误文案与既有哨兵逐字一致（升级零文案漂移）。
	if got := (&LicenseRevisionStaleError{}).Error(); got != "授权修订号低于当前记录：拒绝旧授权降级" {
		t.Fatalf("LicenseRevisionStaleError 文案=%q", got)
	}
}
