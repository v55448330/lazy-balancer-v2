package notify

import (
	"context"
	"sync"
	"testing"
	"time"
)

// 正常对照：同事件类型、同节点、同级别、同标题正文在同一 5 分钟桶内仍去重为同一键。
func TestP3w3_08CloudDedupeIdenticalPayloadSameBucket(t *testing.T) {
	var mu sync.Mutex
	var sent []CloudNotifyPayload
	SetCloudNotifyUploader(func(_ context.Context, p CloudNotifyPayload) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, p)
		return nil
	})
	t.Cleanup(func() { SetCloudNotifyUploader(nil) })

	s := cloudSender{}
	base := Message{
		EventType: "sec.cc_triggered", Level: string(LevelWarn), Title: "CC 防护触发", Body: "203.0.113.9 触发人机验证",
		Node: "node-a", Time: time.Date(2027, 1, 1, 10, 2, 0, 0, time.UTC),
	}
	if err := s.Send(context.TODO(), "", base); err != nil {
		t.Fatal(err)
	}
	second := base
	second.Time = base.Time.Add(time.Minute)
	if err := s.Send(context.TODO(), "", second); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 2 || sent[0].DedupeKey == "" || sent[0].DedupeKey != sent[1].DedupeKey {
		t.Fatalf("同桶同内容通知 DedupeKey 应相同且非空：%+v", sent)
	}
}

// 目标：DedupeKey 必须纳入节点与级别，并消除 Title/Body 无分隔拼接的边界歧义。
func TestP3w3_08CloudDedupeSeparatesNodeLevelAndFieldBoundaries(t *testing.T) {
	var mu sync.Mutex
	var sent []CloudNotifyPayload
	SetCloudNotifyUploader(func(_ context.Context, p CloudNotifyPayload) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, p)
		return nil
	})
	t.Cleanup(func() { SetCloudNotifyUploader(nil) })

	s := cloudSender{}
	ts := time.Date(2027, 1, 1, 10, 2, 0, 0, time.UTC)
	msgs := []Message{
		{EventType: "sec.cc_triggered", Level: string(LevelInfo), Title: "同名事件", Body: "相同正文", Node: "node-a", Time: ts},
		{EventType: "sec.cc_triggered", Level: string(LevelInfo), Title: "同名事件", Body: "相同正文", Node: "node-b", Time: ts.Add(time.Second)},
		{EventType: "sec.cc_triggered", Level: string(LevelCritical), Title: "同名事件", Body: "相同正文", Node: "node-a", Time: ts.Add(2 * time.Second)},
		{EventType: "cfg.rule_updated", Level: string(LevelInfo), Title: "ab", Body: "c", Node: "node-a", Time: ts},
		{EventType: "cfg.rule_updated", Level: string(LevelInfo), Title: "a", Body: "bc", Node: "node-a", Time: ts.Add(time.Second)},
	}
	for i, m := range msgs {
		if err := s.Send(context.TODO(), "", m); err != nil {
			t.Fatalf("第 %d 条 Send: %v", i, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != len(msgs) {
		t.Fatalf("上传次数=%d, want %d", len(sent), len(msgs))
	}
	if sent[0].DedupeKey == sent[1].DedupeKey {
		t.Errorf("不同节点（%q vs %q）同标题正文事件 DedupeKey 相同（%s），云控 UPSERT 会覆盖节点归属",
			sent[0].NodeLabel, sent[1].NodeLabel, sent[0].DedupeKey)
	}
	if sent[0].DedupeKey == sent[2].DedupeKey {
		t.Errorf("不同级别（%q vs %q）同内容事件 DedupeKey 相同（%s）", sent[0].Level, sent[2].Level, sent[0].DedupeKey)
	}
	if sent[3].DedupeKey == sent[4].DedupeKey {
		t.Errorf("Title/Body 边界错开（%q+%q vs %q+%q）DedupeKey 相同（%s），存在无分隔拼接碰撞",
			msgs[3].Title, msgs[3].Body, msgs[4].Title, msgs[4].Body, sent[3].DedupeKey)
	}
}
