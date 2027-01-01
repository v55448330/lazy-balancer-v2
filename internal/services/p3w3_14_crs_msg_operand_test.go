package services

import "testing"

// CRS 规则说明只能来自动作串里的 msg 动作；操作数正则里出现的 msg: 字样不得抢占或掩盖真实 msg。
func TestCRSRuleMsgOnlyFromActionParam(t *testing.T) {
	cases := []struct {
		name string
		rule string
		want string
	}{
		{
			name: "control_standard_msg_in_actions",
			rule: `SecRule ARGS "@rx <script" "id:941100,phase:2,block,msg:'XSS Attack Detected via libinjection'"` + "\n",
			want: "XSS Attack Detected via libinjection",
		},
		{
			name: "control_msg_before_id_in_actions",
			rule: `SecRule REQUEST_URI "@rx foo" "msg:'Early Action Msg',id:942400,phase:2,pass"` + "\n",
			want: "Early Action Msg",
		},
		{
			name: "target_operand_quoted_msg_steals_action_msg",
			rule: `SecRule ARGS "@rx msg:'foo'" "id:942100,phase:2,block,msg:'Real SQLi Attack'"` + "\n",
			want: "Real SQLi Attack",
		},
		{
			name: "target_operand_bare_msg_masks_action_msg",
			rule: `SecRule ARGS "@rx msg:123" "id:942101,phase:2,block,msg:'Real RCE Attack'"` + "\n",
			want: "Real RCE Attack",
		},
		{
			name: "target_operand_double_quoted_msg_steals_action_msg",
			rule: `SecRule ARGS '@rx msg:"regex-msg"' "id:942102,phase:2,block,msg:'Real Action Msg'"` + "\n",
			want: "Real Action Msg",
		},
		{
			name: "target_operand_msg_without_action_msg_stays_empty",
			rule: `SecRule ARGS "@rx msg:'operand-only'" "id:942103,phase:2,pass"` + "\n",
			want: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := parseCRSRuleFileContent(tc.rule)
			if len(entries) != 1 {
				t.Fatalf("entries=%d, want 1", len(entries))
			}
			t.Logf("parsed ID=%q Msg=%q want Msg=%q", entries[0].ID, entries[0].Msg, tc.want)
			if entries[0].Msg != tc.want {
				t.Fatalf("规则说明解析错误：Msg=%q，期望仅取动作串 msg 得 %q（操作数里的 msg: 不得参与说明定位）", entries[0].Msg, tc.want)
			}
		})
	}
}
