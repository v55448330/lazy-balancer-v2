package notify

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestCloudSenderSendPayloadMappingAndDedupe(t *testing.T) {
	var mu sync.Mutex
	var sent []CloudNotifyPayload
	SetCloudNotifyUploader(func(_ context.Context, p CloudNotifyPayload) error {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, p)
		return nil
	})
	t.Cleanup(func() { SetCloudNotifyUploader(nil) })

	s, err := senderFor(ChannelTypeCloud)
	if err != nil {
		t.Fatalf("cloud sender must be registered via init(): %v", err)
	}
	ts := time.Date(2026, 12, 30, 10, 2, 0, 0, time.UTC)
	fields := map[string]string{"1": "example.com", "2": "403"}
	msg := Message{
		EventType: "security.blocked", Level: levelLabelZh("warn"), Title: "Blocked surge", Body: "42 requests",
		Node: "node-a", Time: ts, Fields: fields, ContentFormat: "html",
	}
	if err := s.Send(context.Background(), `{"scope":"tenant"}`, msg); err != nil {
		t.Fatalf("Send: %v", err)
	}
	// 5 分钟桶内同标题正文：dedupe_key 相同；跨桶不同。
	ts2 := ts.Add(2 * time.Minute)
	m2 := msg
	m2.Time = ts2
	if err := s.Send(context.Background(), `{"scope":"tenant"}`, m2); err != nil {
		t.Fatal(err)
	}
	m3 := msg
	m3.Time = ts.Add(5 * time.Minute)
	if err := s.Send(context.Background(), `{"scope":"tenant"}`, m3); err != nil {
		t.Fatal(err)
	}
	m4 := msg
	m4.Level = "CRITICAL"
	m4.Title = "Another"
	if err := s.Send(context.Background(), `{"scope":"tenant"}`, m4); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	snapshot := append([]CloudNotifyPayload(nil), sent...)
	mu.Unlock()
	if len(snapshot) != 4 {
		t.Fatalf("uploader called %d times, want 4", len(snapshot))
	}
	p := snapshot[0]
	if p.EventType != "security.blocked" || p.Level != "warn" || p.Title != "Blocked surge" || p.Body != "42 requests" ||
		p.NodeLabel != "node-a" || p.TemplateStyle != "cloud_v1" || p.OccurredAt != ts.Format(time.RFC3339) {
		t.Fatalf("payload mapping mismatch: %+v", p)
	}
	if p.DedupeKey == "" || p.DedupeKey != snapshot[1].DedupeKey || p.DedupeKey == snapshot[2].DedupeKey || snapshot[3].DedupeKey == p.DedupeKey {
		t.Fatalf("dedupe_key 5m bucket aggregation wrong: %q %q %q %q", p.DedupeKey, snapshot[1].DedupeKey, snapshot[2].DedupeKey, snapshot[3].DedupeKey)
	}
	if p.Fields["1"] != "example.com" || p.Fields["format"] != "html_text" {
		t.Fatalf("fields passthrough/html_text marker missing: %v", p.Fields)
	}
	if _, mutated := fields["format"]; mutated {
		t.Fatal("Send must not mutate caller's msg.Fields map")
	}
	if snapshot[3].Level != "critical" {
		t.Fatalf("CRITICAL must normalize to critical, got %q", snapshot[3].Level)
	}

	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	_ = json.Unmarshal(raw, &keys)
	for _, k := range []string{"event_type", "level", "title", "body", "node_label", "occurred_at", "dedupe_key", "template_style", "fields"} {
		if _, ok := keys[k]; !ok {
			t.Fatalf("payload JSON missing key %q: %s", k, raw)
		}
	}

	// 空 EventType / 未知 level / 默认时间兜底
	if err := s.Send(context.Background(), `{"scope":"tenant"}`, Message{Level: "notice", Title: "t"}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	last := sent[len(sent)-1]
	mu.Unlock()
	if last.EventType != "node.event" || last.Level != "info" || last.OccurredAt == "" {
		t.Fatalf("defaults mismatch: %+v", last)
	}
}

func TestCloudSenderLevelNormalization(t *testing.T) {
	for in, want := range map[string]string{
		"info": "info", "warn": "warn", "warning": "warn", "CRITICAL": "critical",
		levelLabelZh("info"): "info", levelLabelZh("warn"): "warn", levelLabelZh("critical"): "critical",
		"紧急": "critical", "": "info", "unknown": "info",
	} {
		if got := normalizeCloudNotifyLevel(in); got != want {
			t.Errorf("normalizeCloudNotifyLevel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCloudSenderNotReadyKeyAndTestMessage(t *testing.T) {
	SetCloudNotifyUploader(nil)
	s, err := senderFor(ChannelTypeCloud)
	if err != nil {
		t.Fatal(err)
	}
	err = s.Send(context.Background(), `{"scope":"tenant"}`, Message{Title: "x", Body: "y"})
	if err == nil {
		t.Fatal("Send without uploader must fail")
	}
	if !errors.Is(err, ErrCloudChannelNotReady) {
		t.Fatalf("error must wrap ErrCloudChannelNotReady, got %v", err)
	}
	if key := SendFailureKey(err); key != "notify.cloudChannelNotConnected" {
		t.Fatalf("SendFailureKey = %q, want notify.cloudChannelNotConnected", key)
	}

	var captured CloudNotifyPayload
	SetCloudNotifyUploader(func(_ context.Context, p CloudNotifyPayload) error {
		captured = p
		return nil
	})
	t.Cleanup(func() { SetCloudNotifyUploader(nil) })
	if err := s.Test(context.Background(), `{"scope":"tenant"}`); err != nil {
		t.Fatalf("Test: %v", err)
	}
	if captured.EventType != "cloud.channel_test" || captured.Level != "info" || strings.TrimSpace(captured.Title) == "" || strings.TrimSpace(captured.Body) == "" {
		t.Fatalf("test message payload wrong: %+v", captured)
	}
	if tpl := defaultEventTemplate(ChannelTypeCloud); tpl == "" || !strings.Contains(tpl, "{{title}}") || !strings.Contains(tpl, "{{body}}") {
		t.Fatalf("defaultEventTemplate(cloud) must be a non-empty title/body text template, got %q", tpl)
	}
}
