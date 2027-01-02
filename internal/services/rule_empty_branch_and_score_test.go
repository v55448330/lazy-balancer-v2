package services

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3"

	"lazy-balancer-v2/internal/models"
)

// 多条件自定义规则在真实 Coraza 引擎中执行后，审计 K 段解析出的入库 anomaly_score
// 必须等于规则配置的评分（单条规则触发只计一次规则分，不按 MatchedData 消息数翻倍）。
func TestCustomRuleChainedScoreMatchesCorazaEngineAudit(t *testing.T) {
	cases := []struct {
		name    string
		pats    []string
		logic   string
		action  string
		score   int
		wantHit bool
	}{
		{name: "single_block_5", pats: []string{"/admin"}, logic: "and", action: "block", score: 5, wantHit: true},
		{name: "two_and_block_3", pats: []string{"/admin", "admin"}, logic: "and", action: "block", score: 3, wantHit: true},
		{name: "two_and_block_5", pats: []string{"/admin", "admin"}, logic: "and", action: "block", score: 5, wantHit: true},
		{name: "two_and_block_10", pats: []string{"/admin", "admin"}, logic: "and", action: "block", score: 10, wantHit: true},
		{name: "three_and_block_5", pats: []string{"/admin", "admin", "min"}, logic: "and", action: "block", score: 5, wantHit: true},
		{name: "two_and_pass_5", pats: []string{"/admin", "admin"}, logic: "and", action: "pass", score: 5, wantHit: true},
		{name: "three_and_pass_10", pats: []string{"/admin", "admin", "min"}, logic: "and", action: "pass", score: 10, wantHit: true},
		{name: "two_or_block_5", pats: []string{"/admin", "zzz-not-present"}, logic: "or", action: "block", score: 5, wantHit: true},
		{name: "two_or_pass_5", pats: []string{"/admin", "zzz-not-present"}, logic: "or", action: "pass", score: 5, wantHit: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conds := make([]models.CustomRuleCondition, 0, len(tc.pats))
			for _, p := range tc.pats {
				conds = append(conds, models.CustomRuleCondition{Target: "uri", Operator: "contains", Pattern: p})
			}
			cr := models.CustomRule{
				ID:             4242,
				Name:           "链式计分样例",
				Enabled:        true,
				Conditions:     conds,
				ConditionLogic: tc.logic,
				Action:         tc.action,
				Score:          tc.score,
			}
			auditPath := filepath.Join(t.TempDir(), "audit.json")
			var sb strings.Builder
			sb.WriteString("SecRuleEngine On\nSecAuditEngine On\n")
			sb.WriteString("SecAuditLog " + auditPath + "\nSecAuditLogType Serial\nSecAuditLogFormat JSON\nSecAuditLogParts ABIJDEFHKZ\n")
			emitCustomRules(&sb, []models.CustomRule{cr}, 0, 1)
			sb.WriteString("SecMarker SECURITY_RULES_END\n")

			waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(sb.String()))
			if err != nil {
				t.Fatalf("Coraza NewWAF 拒绝自定义规则发射产物: %v\n%s", err, sb.String())
			}
			tx := waf.NewTransaction()
			tx.ProcessConnection("198.51.100.50", 45678, "127.0.0.1", 80)
			tx.ProcessURI("/admin", "GET", "HTTP/1.1")
			tx.AddRequestHeader("Host", "example.test")
			it := tx.ProcessRequestHeaders()
			if tc.action == "block" && it != nil {
				// block 规则期望中断；引擎实际分取自下方审计解析
			}
			_ = tx.ProcessResponseHeaders(200, "HTTP/1.1")
			tx.ProcessLogging()
			_ = tx.Close()

			data, err := os.ReadFile(auditPath)
			if err != nil {
				t.Fatalf("读取真实 Coraza 审计文件失败: %v", err)
			}
			dec := json.NewDecoder(strings.NewReader(string(data)))
			var found bool
			for {
				var raw json.RawMessage
				derr := dec.Decode(&raw)
				if errors.Is(derr, io.EOF) {
					break
				}
				if derr != nil {
					t.Fatalf("解码审计 JSON 失败: %v", derr)
				}
				rec, perr := securityEventsParseTransaction(raw)
				if perr != nil {
					continue
				}
				if tc.logic == "and" && rec.RuleTriggered != strconv.Itoa(cr.ID+10000) {
					continue
				}
				found = true
				if rec.AnomalyScore != tc.score {
					t.Errorf("%s/%s score=%d 多条件审计入库分 = %d, 期望引擎单规则分 %d (records=%d, raw=%s)",
						tc.logic, tc.action, tc.score, rec.AnomalyScore, tc.score, len(conds), string(raw))
				}
				break
			}
			if !found {
				t.Fatalf("审计文件中未找到自定义规则记录: %s", string(data))
			}
		})
	}
}

// 空分支拒绝矩阵回归（覆盖首尾单竖线、组内相邻竖线及合法字面量对照）。
func TestCustomRuleEmptyBranchMatrixAndSafeLiterals(t *testing.T) {
	invalid := []string{
		`(^/admin$|)`, `|^/admin$`, `^/admin$|`, `(|/a)`, `(/a|)`, `a||b`,
		`foo(|)bar`, `(foo|)`, `(|foo)`, `(?i:abc|)`,
	}
	for _, pat := range invalid {
		if err := validateCustomRulePattern("regex", pat); err == nil {
			t.Errorf("空分支正则 %q 未被 validateCustomRulePattern 拒绝", pat)
		}
	}
	valid := []string{`\|`, `[|]`, `(foo|bar)`, `\Q||\E`, `(?:)`, `^/admin$|/login$`}
	for _, pat := range valid {
		if err := validateCustomRulePattern("regex", pat); err != nil {
			t.Errorf("合法正则 %q 被误拒: %v", pat, err)
		}
		directives := "SecRuleEngine On\nSecRule REQUEST_URI \"@rx " + escapeCorazaPattern(pat) + "\" \"id:990002,phase:1,pass,nolog\"\n"
		if _, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(directives)); err != nil {
			t.Errorf("合法样例 %q 未被真实 Coraza 接受: %v", pat, err)
		}
	}
}
