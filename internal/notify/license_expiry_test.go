package notify

// 授权到期提醒：去重窗内同一事件只发一条；到期时刻变化（续期）后可再次提醒。

import (
	"testing"
	"time"
)

func captureLicenseNotices(t *testing.T) *[]Event {
	t.Helper()
	// 去重窗是进程级状态：同一进程里的上一次运行（-count>1）留下的「已发送」会让
	// 本用例的第一条提醒就被去重。每次捕获都从空窗开始。
	licenseNoticeMu.Lock()
	licenseNoticeSeen = map[string]time.Time{}
	licenseNoticeMu.Unlock()
	var got []Event
	previous := licenseNoticePublisher
	licenseNoticePublisher = func(e Event) { got = append(got, e) }
	t.Cleanup(func() { licenseNoticePublisher = previous })
	return &got
}

func TestPublishLicenseExpiringSoon_oncePerWindowAndAgainAfterRenewal(t *testing.T) {
	got := captureLicenseNotices(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	expires := now.Add(10 * 24 * time.Hour)

	PublishLicenseExpiringSoon(expires, now)
	PublishLicenseExpiringSoon(expires, now.Add(time.Hour))
	if len(*got) != 1 {
		t.Fatalf("去重窗内只应发一条，实际 %d", len(*got))
	}
	event := (*got)[0]
	if event.Type != EvtLicenseExpiringSoon || event.Fields["1"] != "2026-12-25" || event.Fields["2"] != "10" {
		t.Fatalf("事件形态不符: %+v", event)
	}

	// 下一窗外再提醒一次；续期后到期时刻变化，立即视为新授权
	PublishLicenseExpiringSoon(expires, now.Add(25*time.Hour))
	PublishLicenseExpiringSoon(expires.Add(30*24*time.Hour), now.Add(26*time.Hour))
	if len(*got) != 3 {
		t.Fatalf("窗外与续期后应各再发一条，实际 %d", len(*got))
	}

	// 零值到期时刻不发
	PublishLicenseExpiringSoon(time.Time{}, now.Add(50*time.Hour))
	if len(*got) != 3 {
		t.Fatal("零值到期时刻不得发布")
	}
}

func TestPublishLicenseUpdateServiceExpired_oncePerWindow(t *testing.T) {
	got := captureLicenseNotices(t)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	// 取当天正午前后的时刻：无论展示时区在 UTC 两侧，日期都落在 2026-12-14
	until := time.Date(2026, 12, 14, 4, 0, 0, 0, time.UTC)

	PublishLicenseUpdateServiceExpired(until, now)
	PublishLicenseUpdateServiceExpired(until, now.Add(time.Hour))
	if len(*got) != 1 || (*got)[0].Type != EvtLicenseUpdateServiceExpired || (*got)[0].Fields["1"] != "2026-12-14" {
		t.Fatalf("去重窗内只应发一条: %+v", *got)
	}
	PublishLicenseUpdateServiceExpired(until, now.Add(25*time.Hour))
	if len(*got) != 2 {
		t.Fatalf("窗外应再发一条，实际 %d", len(*got))
	}
}
