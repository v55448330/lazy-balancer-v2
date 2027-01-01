package services

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os/exec"
	"path/filepath"
	"testing"
)

type p3w3_17ZeroScoreEntry struct {
	Fallback string `json:"fallback"`
	Scored   string `json:"scored"`
}

// 用真实后端入库解析器求每个 rule ID 的 0 分补分，再调用前端 zeroScoreSeverity 与
// anomalySeverity 对照档位，确保两侧不是各写字面量区间。
func p3w3_17ZeroScoreCrossStack(t *testing.T, ids []string) map[string]p3w3_17ZeroScoreEntry {
	t.Helper()
	scores := make(map[string]int, len(ids))
	for _, id := range ids {
		raw := []byte(fmt.Sprintf(`{"transaction":{"unix_timestamp":1786447017841320426,"id":"tx-%s","client_ip":"45.33.32.1","request":{"method":"GET","uri":"/"},"is_interrupted":true},"messages":[{"message":"m","data":{"id":%s,"raw":"id:%s,phase:1,deny,log"}}]}`, id, id, id))
		rec, err := securityEventsParseTransaction(raw)
		if err != nil {
			t.Fatalf("parse transaction id=%s: %v", id, err)
		}
		scores[id] = rec.AnomalyScore
	}
	idsJSON, err := json.Marshal(ids)
	if err != nil {
		t.Fatal(err)
	}
	scoresJSON, err := json.Marshal(scores)
	if err != nil {
		t.Fatal(err)
	}
	modAbs, err := filepath.Abs(filepath.Join("..", "..", "web", "src", "utils", "severityScale.ts"))
	if err != nil {
		t.Fatal(err)
	}
	moduleURL := (&url.URL{Scheme: "file", Path: modAbs}).String()
	script := fmt.Sprintf(`
import { zeroScoreSeverity, anomalySeverity } from %q;
const ids = JSON.parse(process.argv[1]);
const scores = JSON.parse(process.argv[2]);
const out = {};
for (const id of ids) out[id] = { fallback: zeroScoreSeverity(id, 'blocked'), scored: anomalySeverity(scores[id]) };
process.stdout.write(JSON.stringify(out));
`, moduleURL)
	out, err := exec.Command("node", "--input-type=module", "-e", script, string(idsJSON), string(scoresJSON)).CombinedOutput()
	if err != nil {
		t.Fatalf("运行前端 zeroScoreSeverity 失败: %v\n%s", err, out)
	}
	var result map[string]p3w3_17ZeroScoreEntry
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatalf("解析前端输出失败: %v\n%s", err, out)
	}
	return result
}

// 段内不可唯一解码的 18 个边界 ID：0 分回退定级必须与后端真实入库补分定级一致。
func TestP3w3_17ZeroScoreSeverityMatchesBackendBoundaryIDs(t *testing.T) {
	ids := []string{"800000", "850000"}
	for n := 810000; n <= 810015; n++ {
		ids = append(ids, fmt.Sprint(n))
	}
	got := p3w3_17ZeroScoreCrossStack(t, ids)
	mismatches := 0
	for _, id := range ids {
		entry := got[id]
		if entry.Fallback != entry.Scored {
			mismatches++
			t.Errorf("rule_triggered=%s：前端 0 分回退=%s，后端入库补分定级=%s（同一 rule 两侧定级必须一致）", id, entry.Fallback, entry.Scored)
		}
	}
	if mismatches > 0 {
		t.Fatalf("共 %d 个边界 ID 的前后端严重度回退不一致", mismatches)
	}
}

// 正常对照：可合法解码的代表性 ID 上前后端定级一致且符合各自家族档位。
func TestP3w3_17ZeroScoreSeverityControlIDs(t *testing.T) {
	want := map[string]string{
		"800001": "mid",
		"809999": "mid",
		"810016": "low",
		"850001": "high",
		"2":      "high",
	}
	ids := []string{"800001", "809999", "810016", "850001", "2"}
	got := p3w3_17ZeroScoreCrossStack(t, ids)
	for _, id := range ids {
		entry := got[id]
		if entry.Fallback != entry.Scored || entry.Fallback != want[id] {
			t.Errorf("对照 ID=%s：前端回退=%s、后端补分定级=%s，期望两者均为 %s", id, entry.Fallback, entry.Scored, want[id])
		}
	}
}
