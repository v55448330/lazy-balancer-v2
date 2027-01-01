package notify

import (
	"fmt"
	"testing"
)

// p3w3WrongPairTexts 返回 n 条格式合法（绑定 + 6 位数字）但绝不等于该应用任何
// 活跃会话配对码的文本，消除随机生成码恰好为 000000 的偶发干扰。
func p3w3WrongPairTexts(appID string, n int) []string {
	feishuPairMu.Lock()
	used := map[string]bool{}
	for _, s := range feishuPairSessions {
		if s.AppID == appID {
			used[s.Code] = true
		}
	}
	feishuPairMu.Unlock()

	out := make([]string, 0, n)
	for i := 0; len(out) < n; i++ {
		code := fmt.Sprintf("%06d", i%1000000)
		if !used[code] {
			out = append(out, "绑定 "+code)
		}
	}
	return out
}

func p3w3PairStillActive(uid int64) bool {
	hasTask, expired, r := PollFeishuPair(uid)
	return hasTask && !expired && !r.Bound
}

func TestP3W3_02_FeishuBruteSharedAppBucket(t *testing.T) {
	newNotifyConnectorDB(t)
	clearFeishuPairs()
	t.Cleanup(clearFeishuPairs)
	oldHint := feishuBindHintSink
	feishuBindHintSink = func(_, _, _, _ string) {}
	t.Cleanup(func() { feishuBindHintSink = oldHint })

	sendWrong := func(appID string, texts []string) {
		for _, text := range texts {
			if HandleFeishuInbound(appID, "p2p", "", "ou_attacker", text) {
				t.Fatalf("错码指令 %q 不应绑定成功", text)
			}
		}
	}

	t.Run("正常对照_单Secret二十错码作废且不影响其它应用", func(t *testing.T) {
		clearFeishuPairs()
		startPair(t, 901, "cli_solo", "sec_solo")
		startPair(t, 902, "cli_bystander", "sec_bystander")
		texts := p3w3WrongPairTexts("cli_solo", 20)

		sendWrong("cli_solo", texts[:19])
		if !p3w3PairStillActive(901) {
			t.Fatal("第 19 条错码后不应提前作废单 Secret 会话")
		}
		sendWrong("cli_solo", texts[19:])
		if p3w3PairStillActive(901) {
			t.Fatal("第 20 条错码后应作废该应用全部配对会话")
		}
		if !p3w3PairStillActive(902) {
			t.Fatal("其它 AppID 的会话不得被连坐作废")
		}
	})

	t.Run("目标_同AppID双Secret会话共享计数桶二十错码全作废", func(t *testing.T) {
		const trials = 12
		voidedTrials := 0
		earlyVoidTrials := 0
		residualPoisonTrials := 0
		bystanderHarmTrials := 0
		texts := p3w3WrongPairTexts("cli_dual", 20)

		for range trials {
			clearFeishuPairs()
			startPair(t, 911, "cli_dual", "secret_old")
			startPair(t, 912, "cli_dual", "secret_new")
			startPair(t, 913, "cli_bystander", "sec_bystander")

			sendWrong("cli_dual", texts[:19])
			if !p3w3PairStillActive(911) || !p3w3PairStillActive(912) {
				earlyVoidTrials++
			}
			sendWrong("cli_dual", texts[19:])

			bothVoided := !p3w3PairStillActive(911) && !p3w3PairStillActive(912)
			if bothVoided {
				voidedTrials++
				// 作废后清零必须干净：用其中一个旧 Secret 重新发起会话，
				// 再发 5 条错码不得因残留桶计数被提前连坐。
				startPair(t, 914, "cli_dual", "secret_new")
				sendWrong("cli_dual", texts[:5])
				if !p3w3PairStillActive(914) {
					residualPoisonTrials++
				}
			}
			if !p3w3PairStillActive(913) {
				bystanderHarmTrials++
			}
		}

		if voidedTrials != trials || earlyVoidTrials != 0 || residualPoisonTrials != 0 || bystanderHarmTrials != 0 {
			t.Fatalf("防撞码按应用统计契约未兑现：同 AppID 两个不同 Secret 会话下，%d 轮里仅 %d 轮在第 20 条错码作废全部会话（要求 %d/%d）；提前作废轮数=%d、作废后残余计数连坐新会话轮数=%d、误伤其它应用轮数=%d。根因是计数键混入了 sessionSecretOf 随机返回的 Secret 后缀，导致计数拆桶且只清零单一桶。",
				trials, voidedTrials, trials, trials, earlyVoidTrials, residualPoisonTrials, bystanderHarmTrials)
		}
	})
}
