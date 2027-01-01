package notify

// 云端通知通道：把本地通知事件经回调注入的上传器投递到 LazyBalancer 云控
// `POST /api/v1/edge/notifications`，由云控写入租户站内通知（闭环，不走邮件）。
// notify 包不能反向 import services，因此实际上传函数由 services 侧注入。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// ChannelTypeCloud 云端通知通道类型标识（handlers 白名单直接引用本常量避免漂移）。
const ChannelTypeCloud = "cloud"

const cloudChannelNotConnectedKey = "notify.cloudChannelNotConnected"

// ErrCloudChannelNotReady 云端通道未就绪（云服务未开启、无节点凭据或上传器未装配）。
var ErrCloudChannelNotReady = errors.New(cloudChannelNotConnectedKey)

// CloudNotifyPayload 发往云控 `POST /api/v1/edge/notifications` 的请求体。
type CloudNotifyPayload struct {
	EventType     string            `json:"event_type"`
	Level         string            `json:"level"`
	Title         string            `json:"title"`
	Body          string            `json:"body"`
	NodeLabel     string            `json:"node_label"`
	OccurredAt    string            `json:"occurred_at"`
	DedupeKey     string            `json:"dedupe_key"`
	TemplateStyle string            `json:"template_style"`
	Fields        map[string]string `json:"fields"`
}

var cloudNotifyUploaderBox struct {
	mu sync.RWMutex
	fn func(ctx context.Context, payload CloudNotifyPayload) error
}

// SetCloudNotifyUploader 注入实际上传实现（services 初始化时调用；nil 清除）。
func SetCloudNotifyUploader(fn func(ctx context.Context, payload CloudNotifyPayload) error) {
	cloudNotifyUploaderBox.mu.Lock()
	defer cloudNotifyUploaderBox.mu.Unlock()
	cloudNotifyUploaderBox.fn = fn
}

func currentCloudNotifyUploader() func(ctx context.Context, payload CloudNotifyPayload) error {
	cloudNotifyUploaderBox.mu.RLock()
	defer cloudNotifyUploaderBox.mu.RUnlock()
	return cloudNotifyUploaderBox.fn
}

type cloudSender struct{}

func (cloudSender) Send(ctx context.Context, targetJSON string, msg Message) error {
	upload := currentCloudNotifyUploader()
	if upload == nil {
		return cloudChannelNotReadyFailure()
	}
	if strings.TrimSpace(targetJSON) != "" {
		var target struct {
			Scope string `json:"scope"`
		}
		if err := json.Unmarshal([]byte(targetJSON), &target); err != nil {
			return fmt.Errorf("cloud notify target must be a JSON object: %w", err)
		}
		if target.Scope != "" && target.Scope != "tenant" {
			return errors.New("cloud notify target scope must be tenant")
		}
	}
	eventType := strings.TrimSpace(msg.EventType)
	if eventType == "" {
		eventType = "node.event"
	}
	ts := msg.Time
	if ts.IsZero() {
		ts = time.Now()
	}
	ts = ts.UTC()
	fields := make(map[string]string, len(msg.Fields)+1)
	for k, v := range msg.Fields {
		fields[k] = v
	}
	if msg.ContentFormat == "html" {
		fields["format"] = "html_text"
	}
	level := normalizeCloudNotifyLevel(msg.Level)
	// 长度前缀编码消除字段切分歧义，并纳入节点与归一级别避免跨节点/跨级覆盖。
	sum := sha256.Sum256(fmt.Appendf(nil, "%d:%s%d:%s%d:%s%d:%s%d:%s",
		len(eventType), eventType, len(level), level, len(msg.Node), msg.Node, len(msg.Title), msg.Title, len(msg.Body), msg.Body))
	payload := CloudNotifyPayload{
		EventType:     eventType,
		Level:         level,
		Title:         msg.Title,
		Body:          msg.Body,
		NodeLabel:     msg.Node,
		OccurredAt:    ts.Format(time.RFC3339),
		DedupeKey:     fmt.Sprintf("%s:%d:%s", eventType, ts.Unix()/300, hex.EncodeToString(sum[:16])),
		TemplateStyle: "cloud_v1",
		Fields:        fields,
	}
	return upload(ctx, payload)
}

func (s cloudSender) Test(ctx context.Context, targetJSON string) error {
	msg := testNotificationMessageFor("Cloud")
	msg.EventType = "cloud.channel_test"
	return s.Send(ctx, targetJSON, msg)
}

func cloudChannelNotReadyFailure() error {
	return fmt.Errorf("%w: %w", ErrCloudChannelNotReady, keyedSendError{key: cloudChannelNotConnectedKey})
}

// CloudChannelNotReadyError 返回带稳定失败键且可用 errors.Is 判定的通道未就绪错误（供注入的上传器复用）。
func CloudChannelNotReadyError() error { return cloudChannelNotReadyFailure() }

func normalizeCloudNotifyLevel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "warn", "warning", strings.ToLower(levelLabelZh("warn")):
		return "warn"
	case "critical", "error", "fatal", strings.ToLower(levelLabelZh("critical")), "紧急":
		return "critical"
	default:
		return "info"
	}
}

func init() { RegisterSender(ChannelTypeCloud, cloudSender{}) }
