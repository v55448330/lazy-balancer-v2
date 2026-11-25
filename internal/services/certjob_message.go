package services

import (
	"encoding/json"
	"strings"

	"lazy-balancer-v2/internal/i18n"
)

// CertJobMessage 是 cert_jobs 任务消息的键化形态（2026-11-25 项目所有者裁定：
// 后端只下发稳定键 + 参数，任务列表的展示文案由前端按界面语言渲染）。
//
// 落库三列（与审计明细 detail_key/detail_params 同机制）：
//   - message：中文母本（历史行/未键化阶段细节的回落原文，检索与任务日志口径）；
//   - message_key：语义键（前端按词条渲染；NULL=无键，前端回落 message 原文）；
//   - message_params：JSON 字符串数组，与母本占位符一一对应（可为 NULL）。
//
// 任务日志（certjob-*.log）与审计明细恒用 Text() 中文母本：日志/审计属内容层，
// 不按界面语言翻译。
type CertJobMessage struct {
	key    string
	params []string
	text   string
}

// JobMessage 以词条键 + 槽位参数构造任务消息：母本取 i18n 目录（键未登记时
// fail-visible 地原样返回键名），参数逐个格式化为字符串。
func JobMessage(key string, args ...any) CertJobMessage {
	text, params := i18n.Text(key, args...)
	return CertJobMessage{key: key, params: params, text: text}
}

// RawJobMessage 是「只有原文、没有稳定键」的任务消息：上游错误原文/阶段细节
// （内容层，不翻译不键化）。message_key/message_params 落 NULL，前端回落原文。
func RawJobMessage(text string) CertJobMessage {
	return CertJobMessage{text: text}
}

// Key 返回消息键（空=无稳定键）。
func (m CertJobMessage) Key() string { return m.key }

// Text 返回中文母本（落 message 列 / 任务日志 / 审计明细）。
func (m CertJobMessage) Text() string { return m.text }

// Params 返回槽位参数副本。
func (m CertJobMessage) Params() []string {
	return append([]string(nil), m.params...)
}

// MessageParamsJSON 序列化 message_params 列（无参数返回空串，写侧落 NULL）。
func (m CertJobMessage) MessageParamsJSON() string {
	if len(m.params) == 0 {
		return ""
	}
	encoded, err := json.Marshal(m.params)
	if err != nil {
		return ""
	}
	return string(encoded)
}

// Apply 把消息三列并入既有字段集（transitionJob / deploymentFailed 等写点共用）。
// 无键形态必须把键与参数显式置 NULL——否则成功/未键化写点会残留上一轮旧键，
// 前端按旧键渲染出与当前原文不符的句子。
func (m CertJobMessage) Apply(fields map[string]any) map[string]any {
	fields["message"] = m.text
	if m.key == "" {
		fields["message_key"] = nil
		fields["message_params"] = nil
		return fields
	}
	fields["message_key"] = m.key
	if encoded := m.MessageParamsJSON(); encoded != "" {
		fields["message_params"] = encoded
	} else {
		fields["message_params"] = nil
	}
	return fields
}

// Fields 返回仅含消息三列的字段集（transitionJob 只改消息时使用）。
func (m CertJobMessage) Fields() map[string]any {
	return m.Apply(map[string]any{})
}

// nullableJobMessageKey/Params 供直接拼 SQL 的写点（PushCertJobDeploymentWindow /
// 单行 UPDATE）落 NULL：空键/无参数必须是 SQL NULL，而不是空串——前端按
// 「键存在且非空」判定，空串与 NULL 语义虽等价但会让列内容出现两种空形态。
func nullableJobMessageKey(m CertJobMessage) any {
	if m.key == "" {
		return nil
	}
	return m.key
}

func nullableJobMessageParams(m CertJobMessage) any {
	if encoded := m.MessageParamsJSON(); encoded != "" {
		return encoded
	}
	return nil
}

// NullableJobMessageKey / NullableJobMessageParams 供 handlers 侧直接拼 SQL 的
// 写点复用同一 NULL 口径（空键/无参数落 SQL NULL，而非空串）。
func NullableJobMessageKey(m CertJobMessage) any    { return nullableJobMessageKey(m) }
func NullableJobMessageParams(m CertJobMessage) any { return nullableJobMessageParams(m) }

// ParseJobMessageParams 解码 message_params 列（JSON 字符串数组）为下发形态。
// 空串/NULL/坏 JSON 一律返回 nil（前端按「无参数」处理并回落原文，不让一条
// 坏行把整个列表读失败）。
func ParseJobMessageParams(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var params []string
	if err := json.Unmarshal([]byte(raw), &params); err != nil {
		return nil
	}
	return params
}
