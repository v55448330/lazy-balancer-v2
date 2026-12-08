package notify

// 飞书入站错误码回执与会话写的并发回归（audit167 A167-LINKNOTIFY-P3-08、
// A167-W02-P2-01）。
//
// P3-08：hintFeishuBindInvalid 在 feishuPairMu 解锁之后经 sessionSecretOf 无锁遍历
// feishuPairSessions，而发起/领取/取消/作废/过期清理都在锁内写同一张表——并发时
// Go 运行时 fatal error: concurrent map iteration and map write（recover 接不住，进程
// 退出）。本用例在 -race 下必须零竞争报告。
//
// P2-01：绑定指令同时接受「绑定」与 Bind——英文界面给出的口令是 Bind <码>，后端此前
// 只认中文，英文界面的飞书通道建不出来。

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// 回执发送缝换成计数：不外呼、不起 goroutine，只保留「读会话表」这一步。
func isolateFeishuHintSink(t *testing.T) {
	t.Helper()
	old := feishuBindHintSink
	feishuBindHintSink = func(_, _, _, _ string) {}
	t.Cleanup(func() { feishuBindHintSink = old })
}

func resetFeishuHintTable() {
	feishuHintMu.Lock()
	feishuHintLast = map[string]time.Time{}
	feishuHintMu.Unlock()
}

func TestFeishuInbound_hintReadDoesNotRaceWithSessionWrites(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	isolateFeishuHintSink(t)
	resetFeishuHintTable()
	t.Cleanup(resetFeishuHintTable)
	// 一个常驻会话保证迭代开始时表非空（运行时对空表不建迭代器）。
	startPair(t, 900001, "cli_resident", "sec_resident")

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var reads, writes atomic.Int64
	// 读者：错误码回执路径（每条换一个接收者，绕开同 app+接收者 60s 限频）。
	for r := range 4 {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				HandleFeishuInbound("cli_resident", "p2p", "oc_x", fmt.Sprintf("ou_%d_%d", r, i), "绑定 000000")
				reads.Add(1)
				if i%128 == 127 {
					resetFeishuHintTable()
				}
			}
		}(r)
	}
	// 写者：发起 + 取消 + 轮询领取 + 空删，全部在锁内写 feishuPairSessions。
	for w := range 3 {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				uid := int64(1000 + w*10 + i%3)
				StartFeishuPair(uid, fmt.Sprintf("cli_w%d", w), "sec")
				PollFeishuPair(uid)
				ClearFeishuPair(uid)
				ClearFeishuPair(int64(500000 + i))
				writes.Add(1)
			}
		}(w)
	}
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
	if reads.Load() < 100 || writes.Load() < 100 {
		t.Fatalf("并发量不足（reads=%d writes=%d），用例没有真正交错", reads.Load(), writes.Load())
	}
	// 常驻会话没被写者动过（不同 uid）。
	if hasTask, _, _ := PollFeishuPair(900001); hasTask {
		t.Fatal("常驻会话不应被绑定")
	}
}

func TestFeishuPair_acceptsEnglishBindKeyword(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	// Given 一个在用会话
	code := startPair(t, 7, "cli_a", "sec_a")
	if !HandleFeishuInbound("cli_a", "p2p", "oc_chat", "ou_sender", "Bind "+code) {
		t.Fatalf("英文口令 Bind %s 未被匹配", code)
	}
	hasTask, _, r := PollFeishuPair(7)
	if !hasTask || !r.Bound || r.ReceiveIDType != "open_id" || r.ReceiveID != "ou_sender" {
		t.Fatalf("poll = (%v,%+v), want bound open_id/ou_sender", hasTask, r)
	}
	// 回归形状：中文口令仍匹配；大小写不敏感；中间无空白与群消息 @ 占位符都成立。
	for _, text := range []string{"绑定 ", "BIND", "bind"} {
		clearFeishuPairs()
		code = startPair(t, 7, "cli_a", "sec_a")
		if !HandleFeishuInbound("cli_a", "group", "oc_g", "ou_z", "@_user_1 "+text+code) {
			t.Errorf("口令 %q 未被匹配", text)
		}
	}
	// 畸形形状：仍不匹配（不放宽成任意英文单词）
	clearFeishuPairs()
	code = startPair(t, 7, "cli_a", "sec_a")
	for _, text := range []string{"Bound " + code, "Binding " + code, "Bind " + code + " now", "绑定测试 " + code} {
		if HandleFeishuInbound("cli_a", "p2p", "oc_c", "ou_y", text) {
			t.Errorf("畸形指令 %q 不应匹配", text)
		}
	}
}

// 英文口令的错码同样计入防撞码：中英混发凑满 20 条，会话照样作废。
func TestFeishuPair_bruteForceGuardCountsEnglishKeyword(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	startPair(t, 7, "cli_a", "sec_a")
	for i := range 20 {
		text := "绑定 000000"
		if i%2 == 1 {
			text = "Bind 000000"
		}
		if HandleFeishuInbound("cli_a", "p2p", "oc_chat", "ou_attacker", text) {
			t.Fatalf("第 %d 条错码不应匹配", i+1)
		}
	}
	if hasTask, _, _ := PollFeishuPair(7); hasTask {
		t.Fatal("中英混发 20 条错码后会话应被作废")
	}
}
