package notify

import (
	"encoding/json"
	"fmt"
	"testing"
)

// 过期全局 bot 的清理依据必须是 worker 写入的结构化标记，而不是 lastErr 文案
// 的字面子串（写读两侧曾以「登录态过期」四字耦合，任一侧改词清理即静默失效）。
func TestWxLinkSessionExpired_flagNotText(t *testing.T) {
	key := "sess-expired-flag"
	link := wxLinks.register(key)
	defer wxLinks.unregister(key)

	// Given 过期原因文案已写入 link 态，但未经 worker 标记
	link.set(false, fmt.Sprintf("bot=%s 登录态过期，需重新扫码", key))
	// Then 仅凭文案不得判定过期
	if WxLinkSessionExpired(key) {
		t.Fatal("仅凭 lastErr 文案不得判定登录态过期")
	}

	// When worker 按 errWxSessionExpired 标记
	link.markSessionExpired()
	// Then 标记可读
	if !WxLinkSessionExpired(key) {
		t.Fatal("markSessionExpired 后应读到过期标记")
	}

	// When 任意后续状态迁移（重新上线/其它错误）
	link.set(true, "")
	// Then 标记清除
	if WxLinkSessionExpired(key) {
		t.Fatal("重新上线后过期标记应清除")
	}
}

func TestPruneStaleGlobalWx_requiresSessionExpiredFlag(t *testing.T) {
	newNotifyConnectorDB(t)
	cred := wxBotCred{Token: "tok-expire", UserID: "u1"}
	seedWxCred(t, cred)
	raw, _ := json.Marshal(cred)
	key := wxCredKey(cred)
	link := wxLinks.register(key)
	defer wxLinks.unregister(key)

	// Given 仅文案含「登录态过期」、无标记
	link.set(false, fmt.Sprintf("bot=%s 登录态过期，需重新扫码", key))
	pruneStaleGlobalWx()
	if got := GetSetting(KeyWxBotCred); got != string(raw) {
		t.Fatalf("无标记时不得清理全局凭据, got %q", got)
	}

	// When worker 标记过期
	link.markSessionExpired()
	pruneStaleGlobalWx()
	if got := GetSetting(KeyWxBotCred); got != "" {
		t.Fatalf("标记过期且无通道引用时应清理全局凭据, got %q", got)
	}
}
