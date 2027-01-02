package caddygeoip

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

type foldingNilMessage struct{ plugintypes.AuditLogMessage }

func TestSnapshotFolding_groupsByRuleAndPrecomputesScore(t *testing.T) {
	sample := strings.Repeat("s", 600)
	raw := []plugintypes.AuditLogMessage{
		estimateTestMessage{
			Message_:   "SQL Injection",
			Actionset_: "tags-heavy",
			Data_: &estimateTestMessageData{
				ID_: 942100, Data_: sample, Msg_: "SQL Injection",
				Raw_:  `SecRule ARGS "@rx x" "id:942100,setvar:tx.inbound_anomaly_score_pl1=+5"`,
				Tags_: []string{"attack-sqli", "crs"},
			},
		},
		estimateTestMessage{
			Message_: "XSS Attack",
			Data_:    &estimateTestMessageData{ID_: 941100, Data_: "xss-sample", Raw_: `SecRule ARGS "@rx y" "id:941100"`},
		},
		estimateTestMessage{
			Message_: "SQL Injection second",
			Data_: &estimateTestMessageData{
				ID_: 942100, Data_: "second-sample",
				Raw_: `SecRule ARGS "@rx z" "id:942100,setvar:tx.inbound_anomaly_score_pl2=+3"`,
			},
		},
		estimateTestMessage{
			Message_: "Inbound Anomaly Score Exceeded (Total Score: 12)",
			Data_:    &estimateTestMessageData{ID_: 949110, Raw_: ""},
		},
		(*foldingNilMessage)(nil),
		estimateTestMessage{Message_: "typed nil data ok", Data_: (*estimateTestMessageData)(nil)},
	}
	snap := snapshotAuditLog(messageOnlyAuditLog{msgs: raw})
	if snap.ScoreTotal_ == nil || *snap.ScoreTotal_ != 12 {
		t.Fatalf("ScoreTotal_ = %v, want 12（Total Score 最大值与 setvar 求和 8 取 max，截断折叠前计算）", snap.ScoreTotal_)
	}
	if snap.MessagesDropped_ != 0 {
		t.Fatalf("MessagesDropped_ = %d, want 0（正常高折叠集合不丢规则种类）", snap.MessagesDropped_)
	}
	byID := map[int]int{}
	for _, m := range snap.Messages_ {
		byID[m.Data().ID()]++
	}
	for _, id := range []int{942100, 941100, 949110} {
		if byID[id] != 1 {
			t.Fatalf("规则 %d 在折叠结果中出现 %d 次, want 1", id, byID[id])
		}
	}

	serialized, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var wire struct {
		ScoreTotal *int `json:"score_total"`
		Messages   []struct {
			Message  string `json:"message"`
			HitCount int    `json:"hit_count"`
			Data     struct {
				ID   int    `json:"id"`
				Data string `json:"data"`
				Raw  string `json:"raw"`
			} `json:"data"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(serialized, &wire); err != nil {
		t.Fatalf("unmarshal snapshot JSON: %v", err)
	}
	if wire.ScoreTotal == nil || *wire.ScoreTotal != 12 {
		t.Fatalf("wire score_total = %d, want 12", wire.ScoreTotal)
	}
	if len(wire.Messages) == 0 || wire.Messages[0].Data.ID != 942100 || wire.Messages[0].HitCount != 2 {
		t.Fatalf("首条折叠项 = %+v, want id=942100 hit_count=2（首见顺序）", wire.Messages)
	}
	if len(wire.Messages[0].Data.Data) != 256 {
		t.Fatalf("折叠样本 data.data 长度 = %d, want 256", len(wire.Messages[0].Data.Data))
	}
	if wire.Messages[0].Data.Raw == "" {
		t.Fatal("首条折叠消息缺少 data.raw（customRuleScoreFallback 依赖）")
	}
	var rawEntries []map[string]any
	if err := json.Unmarshal(mustMarshalMessages(t, snap), &rawEntries); err != nil {
		t.Fatal(err)
	}
	for i, e := range rawEntries {
		if _, ok := e["actionset"]; ok {
			t.Fatalf("第 %d 条仍输出 actionset 大字段", i)
		}
		dm := e["data"].(map[string]any)
		if _, ok := dm["tags"]; ok {
			t.Fatalf("第 %d 条 data 仍含 tags", i)
		}
		if i == 0 {
			if _, ok := dm["raw"]; !ok {
				t.Fatal("首条 data 缺 raw 键")
			}
		} else if _, ok := dm["raw"]; ok {
			t.Fatalf("第 %d 条非首条不应重复携带 raw 键", i)
		}
	}
}

func mustMarshalMessages(t *testing.T, snap *auditSnapshot) []byte {
	t.Helper()
	b, err := json.Marshal(snap.Messages_)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSnapshotFolding_exceedsLegacy256KindsWithoutDropping(t *testing.T) {
	raw := make([]plugintypes.AuditLogMessage, 0, 400)
	for i := range 400 {
		id := 900000 + i
		raw = append(raw, estimateTestMessage{
			Message_: "rule hit " + strings.Repeat("x", 40),
			Data_: &estimateTestMessageData{
				ID_: id, Data_: strings.Repeat("v", 80), Tags_: []string{"t1", "t2"},
			},
		})
	}
	snap := snapshotAuditLog(messageOnlyAuditLog{msgs: raw})
	if len(snap.Messages_) != 400 || snap.MessagesDropped_ != 0 {
		t.Fatalf("400 种规则折叠后 kept=%d dropped=%d, want 400/0（去掉 256 条专属顶）",
			len(snap.Messages_), snap.MessagesDropped_)
	}
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) >= 256*1024 || int64(len(b)) > auditItemMaxBytes {
		t.Fatalf("轻量 400 规则序列化大小 = %d, 应远小于旧 256 条体积且 <1MiB", len(b))
	}
}

func TestSnapshotFolding_ruleKindCapAndScoreUnderExtremeBudget(t *testing.T) {
	raw := make([]plugintypes.AuditLogMessage, 0, 1105)
	for i := range 1100 {
		raw = append(raw, estimateTestMessage{
			Message_: strings.Repeat("m", 800),
			Data_:    &estimateTestMessageData{ID_: 100000 + i},
		})
	}
	raw = append(raw, estimateTestMessage{
		Message_: "Inbound Anomaly Score Exceeded (Total Score: 77)",
		Data_:    &estimateTestMessageData{ID_: 949110},
	})
	snap := snapshotAuditLog(messageOnlyAuditLog{msgs: raw})
	if len(snap.Messages_) > 1024 {
		t.Fatalf("折叠种类 %d 超过 1024 极端护栏", len(snap.Messages_))
	}
	if snap.ScoreTotal_ == nil || *snap.ScoreTotal_ != 77 {
		t.Fatalf("超出预算/护栏时 ScoreTotal_ = %v, want 77（尾部评估消息总分不得因截断丢失）", snap.ScoreTotal_)
	}
	b, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(b)) > auditItemMaxBytes {
		t.Fatalf("序列化行 %d > 1MiB 整行上限", len(b))
	}
	if snap.MessagesDropped_ > 0 {
		if !strings.Contains(string(b), `"messages_dropped":`) {
			t.Fatal("截断发生但 messages_dropped 未输出")
		}
	}
}
