package notify

// 授权到期提醒：license.expiringSoon（按年授权到期前 30 天，每日最多一条）与
// license.updateServiceExpired（永久授权的更新服务到期，每日最多一条）。发布点在
// 面板的授权到期检查任务；续期或清除授权后到期时刻变化，视为新授权可再次提醒。

import (
	"strconv"
	"sync"
	"time"
)

// licenseNoticePublisher 发布缝（测试捕获；生产= Publish）。
var licenseNoticePublisher = Publish

// licenseNoticeWindow 去重窗（到期检查每天一轮 → 每个事件每日最多一条）。
var licenseNoticeWindow = 24 * time.Hour

var (
	licenseNoticeMu   sync.Mutex
	licenseNoticeSeen = map[string]time.Time{} // 键=事件 ID|到期时刻 → 上次发布时间
)

func licenseNoticeDue(key string, now time.Time) bool {
	licenseNoticeMu.Lock()
	defer licenseNoticeMu.Unlock()
	if last, seen := licenseNoticeSeen[key]; seen && now.Sub(last) < licenseNoticeWindow {
		return false
	}
	for k, last := range licenseNoticeSeen {
		if now.Sub(last) >= licenseNoticeWindow {
			delete(licenseNoticeSeen, k)
		}
	}
	licenseNoticeSeen[key] = now
	return true
}

// PublishLicenseExpiringSoon 按年授权临期提醒（参数序契约：1=到期日 2=剩余天数）。
func PublishLicenseExpiringSoon(expiresAt time.Time, now time.Time) {
	if expiresAt.IsZero() {
		return
	}
	if !licenseNoticeDue(EvtLicenseExpiringSoon+"|"+strconv.FormatInt(expiresAt.Unix(), 10), now) {
		return
	}
	days := int(expiresAt.Sub(now).Hours() / 24)
	if days < 0 {
		days = 0
	}
	licenseNoticePublisher(Event{
		Type: EvtLicenseExpiringSoon, Level: LevelWarn,
		Fields: map[string]string{
			"1": expiresAt.In(dailyLocation()).Format("2006-01-02"),
			"2": strconv.Itoa(days),
		},
	})
}

// PublishLicenseUpdateServiceExpired 永久授权的更新服务到期提醒（参数序契约：1=服务截止日）。
func PublishLicenseUpdateServiceExpired(until time.Time, now time.Time) {
	if !licenseNoticeDue(EvtLicenseUpdateServiceExpired+"|"+strconv.FormatInt(until.Unix(), 10), now) {
		return
	}
	day := ""
	if !until.IsZero() {
		day = until.In(dailyLocation()).Format("2006-01-02")
	}
	licenseNoticePublisher(Event{
		Type: EvtLicenseUpdateServiceExpired, Level: LevelWarn,
		Fields: map[string]string{"1": day},
	})
}
