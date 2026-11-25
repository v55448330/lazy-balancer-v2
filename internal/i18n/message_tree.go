package i18n

import (
	"encoding/json"
	"strings"
)

// Node 是「结构化文案」的节点：后端下发给前端的文案单元，前端按当前界面语言
// 逐层渲染（2026-11-25 裁定：后端只给稳定键 + 结构化参数，文案只归前端）。
//
// 三种形态（互斥，按字段非空判定）：
//   - 词条节点 Key：套用词条模板，Params 依次填槽；参数本身可以是数据文本
//     （规则名/域名/错误原文）或嵌套的词条节点——嵌套节点让「规则 %s（%s）：%s」
//     里的证书质量说明也按键渲染，英文界面不夹一段中文母本；
//   - 拼接节点 Parts：子节点按 Sep 连接（Sep 为空=直接相接）。用于把多条词条
//     组成一句话（自动封禁收敛说明：分句「；」、列举「、」）；
//   - 文本节点 Text：数据参数，原样展示，不做词条查表。
//
// 同一节点两种消费同源：Render 出中文母本（响应 warnings 兼容字段、操作审计、
// 日志），编组进响应 JSON 由前端按键渲染。中文母本不是事实的第二份拷贝——
// 键与参数是唯一事实，母本与英文都由它派生。
type Node struct {
	Key    string
	Params []Node
	Parts  []Node
	Sep    string
	Text   string
}

// TextNode 数据文本参数（原样展示）。
func TextNode(text string) Node { return Node{Text: text} }

// MessageNode 词条节点：键 + 槽位参数。
func MessageNode(key string, params ...Node) Node { return Node{Key: key, Params: params} }

// JoinNode 拼接节点：parts 按 sep 连接（sep 空=直接相接）。拼接符号属渲染层：
// 前端在英文界面把全角「；」「、」换成 ASCII 形态，中文母本逐字不变。
func JoinNode(sep string, parts ...Node) Node { return Node{Parts: parts, Sep: sep} }

// IsZero 报告节点是否为空（没有文案）。
func (node Node) IsZero() bool {
	return node.Key == "" && node.Parts == nil && node.Text == ""
}

// Render 渲染中文母本（与 Tf 同槽位规则：%s/%d/%v/%q 各消费一个参数，%% 输出 %，
// 槽以外的写法原样保留，参数用完后占位符原样留下）。
func (node Node) Render() string {
	switch {
	case node.Key != "":
		return RenderTemplate(T(node.Key), node.renderParams())
	case node.Parts != nil:
		parts := make([]string, len(node.Parts))
		for index, part := range node.Parts {
			parts[index] = part.Render()
		}
		return strings.Join(parts, node.Sep)
	default:
		return node.Text
	}
}

func (node Node) renderParams() []string {
	if len(node.Params) == 0 {
		return nil
	}
	params := make([]string, len(node.Params))
	for index, param := range node.Params {
		params[index] = param.Render()
	}
	return params
}

// MarshalJSON 按形态输出：词条节点 {"key","params"}、拼接节点 {"parts","sep"}、
// 文本节点直接是字符串。前端据此逐层渲染，不做任何正文解析。
func (node Node) MarshalJSON() ([]byte, error) {
	switch {
	case node.Key != "":
		return json.Marshal(struct {
			Key    string `json:"key"`
			Params []Node `json:"params,omitempty"`
		}{node.Key, node.Params})
	case node.Parts != nil:
		return json.Marshal(struct {
			Parts []Node `json:"parts"`
			Sep   string `json:"sep,omitempty"`
		}{node.Parts, node.Sep})
	default:
		return json.Marshal(node.Text)
	}
}

// RenderTemplate 按模板与参数渲染（槽位规则见 Node.Render）。
//
// 后端所有「模板 + 参数」的渲染都走这里：词条节点与 apimsg.Tf 共用同一份槽位
// 规则，中文母本与前端英文词条因此按同一套槽位装配，不会一边填槽一边留占位符。
func RenderTemplate(template string, params []string) string {
	if len(params) == 0 {
		return template
	}
	var out strings.Builder
	next := 0
	for index := 0; index < len(template); index++ {
		char := template[index]
		if char != '%' || index+1 >= len(template) {
			out.WriteByte(char)
			continue
		}
		verb := template[index+1]
		if verb == '%' {
			out.WriteByte('%')
			index++
			continue
		}
		if verb != 's' && verb != 'd' && verb != 'v' && verb != 'q' {
			out.WriteByte(char)
			continue
		}
		if next >= len(params) {
			// 参数用完：占位符原样留下（与 Tf 同口径，宁可露出 %s 也不吞字）。
			out.WriteByte(char)
			out.WriteByte(verb)
			index++
			continue
		}
		if verb == 'q' {
			out.WriteByte('"')
			out.WriteString(params[next])
			out.WriteByte('"')
		} else {
			out.WriteString(params[next])
		}
		next++
		index++
	}
	return out.String()
}
