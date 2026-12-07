package notify

// 微信扫码绑定的归属（用户实测「未扫码跳 wxid + 保存后发送失败」的按用户版）：
// 重新扫码清掉的是自己的旧待钉凭据；扫码进行中不回填任何入站接收者（旧 bot 的
// 入站消息不得在本轮扫码确认前泄漏为接收者）；确认后接收者=本次扫码者 wxid，与
// 钉进通道的凭据一致。

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestWxBindScope_NoLeakBeforeScan(t *testing.T) {
	newNotifyConnectorDB(t)
	fake := newWxFakeILink(t)
	ctx := context.Background()

	// Given 用户 7 已有一个在线机器人（通道里钉着 B7）和它的旧入站接收者
	seedWxChannel(t, 7, `{"receiver":"r7","token":"T7","account_id":"B7","baseurl":"http://b7"}`)
	noteWxInboundCapture("B7", "OLD_INBOUND")
	// And 残留上一次扫码的旧待钉凭据
	wxScanAndConfirm(t, fake, 7, false, "B_OLD", "OLD_SCANNER")

	// When 用户 7 重新发起扫码
	img, err := WxQRLoginStart(ctx, 7, false)
	if err != nil {
		t.Fatalf("产码失败: %v", err)
	}
	if !WxQRLoginActiveFor(7) {
		t.Fatal("新扫码会话应 active")
	}
	// Then 旧待钉凭据被清，未扫码不回填旧扫码者
	if got := WxDefaultReceiver(7); got != "" {
		t.Errorf("未扫码不应回填旧扫码者, got %q", got)
	}
	// And 扫码进行中不回填任何入站接收者（旧 bot 的入站消息不得泄漏旧 wxid）
	if got := WxTakePendingReceiver(7, 3*time.Minute); got != "" {
		t.Errorf("扫码进行中不应回填入站接收者, got %q", got)
	}

	// When 扫码期间旧 bot 又收到入站消息，而本次扫码尚未被确认
	noteWxInboundCapture("B7", "OLD_INBOUND")
	if _, conf, err := WxQRLoginPoll(ctx, 7, ""); err != nil || conf {
		t.Fatalf("未扫码应 wait, conf=%v err=%v", conf, err)
	}
	// Then 仍不回填；bind-state 以「本人扫码进行中」为据屏蔽入站捕获
	if got := WxTakePendingReceiver(7, 3*time.Minute); got != "" {
		t.Errorf("扫码期间旧入站消息不得泄漏为 receiver, got %q", got)
	}
	if !WxQRLoginActiveFor(7) {
		t.Fatal("未确认前应仍 active（屏蔽入站回填）")
	}

	// When 本次扫码确认
	fake.confirm(strings.TrimPrefix(img, "img-"), "B_NEW", "U_NEW")
	if _, conf, err := WxQRLoginPoll(ctx, 7, ""); err != nil || !conf {
		t.Fatalf("本次扫码应确认, conf=%v err=%v", conf, err)
	}
	// Then 接收者=本次扫码者 wxid（与钉住凭据一致）
	if got := WxDefaultReceiver(7); got != "U_NEW" {
		t.Errorf("确认后 receiver 应=本次扫码者 U_NEW, got %q", got)
	}
	// And 钉住 target 的凭据/接收者一致
	pinned := WxPinChannelTarget(7, `{"receiver":"U_NEW"}`)
	if !strings.Contains(pinned, `"token":"T_B_NEW"`) || !strings.Contains(pinned, `"user_id":"U_NEW"`) {
		t.Errorf("钉住 target 应含本次凭据, got %s", pinned)
	}
	// And 通道保存成功后才消费待钉凭据（下一个新通道弹框不再回填这次扫码者）
	WxConsumeScan(7)
	if got := WxDefaultReceiver(7); got != "" {
		t.Errorf("保存成功后应消费待钉凭据, got %q", got)
	}
}
