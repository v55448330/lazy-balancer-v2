package lbhuman

import (
	"fmt"
	"sort"
	"testing"
	"time"
)

// p3w306IsolateTables 隔离三张包级全局表并在用例结束后恢复原表，避免污染其它用例。
func p3w306IsolateTables(t *testing.T) {
	t.Helper()
	challengeSessionsMu.Lock()
	savedSessions := challengeSessions
	challengeSessions = map[string]*challengeSession{}
	challengeSessionsMu.Unlock()

	challengeTokensMu.Lock()
	savedTokens := challengeTokens
	challengeTokens = map[string]challengeToken{}
	challengeTokensMu.Unlock()

	sliderPuzzlesMu.Lock()
	savedPuzzles := sliderPuzzles
	sliderPuzzles = map[string]*sliderPuzzle{}
	sliderPuzzlesMu.Unlock()

	t.Cleanup(func() {
		challengeSessionsMu.Lock()
		challengeSessions = savedSessions
		challengeSessionsMu.Unlock()
		challengeTokensMu.Lock()
		challengeTokens = savedTokens
		challengeTokensMu.Unlock()
		sliderPuzzlesMu.Lock()
		sliderPuzzles = savedPuzzles
		sliderPuzzlesMu.Unlock()
	})
}

func p3w306MedianBatchUs(batches, batchSize int, fn func(idx int)) float64 {
	avgs := make([]float64, 0, batches)
	seq := 0
	for b := 0; b < batches; b++ {
		start := time.Now()
		for i := 0; i < batchSize; i++ {
			fn(seq)
			seq++
		}
		elapsed := time.Since(start)
		avgs = append(avgs, float64(elapsed.Nanoseconds())/float64(batchSize)/1000.0)
	}
	sort.Float64s(avgs)
	return avgs[len(avgs)/2]
}

// TestP3W306ChallengeTablesHardCapControl 对照：2000 硬上限保留、超帽淘汰最旧生效，
// 且小表登记路径正常（微秒级以下）。
func TestP3W306ChallengeTablesHardCapControl(t *testing.T) {
	p3w306IsolateTables(t)

	if challengeSessionCap != 2000 || challengeMaterialCap != 2000 {
		t.Fatalf("硬上限数值漂移：sessionCap=%d materialCap=%d, 期望均为 2000", challengeSessionCap, challengeMaterialCap)
	}

	for i := 0; i < challengeSessionCap+100; i++ {
		id := fmt.Sprintf("p306-ctrl-%08d", i)
		registerChallengeSession(id, "js", "rule-a", "203.0.113.10", "GET", "/", "ua", challengeTokenTTL, 1)
	}
	challengeSessionsMu.Lock()
	sessionLen := len(challengeSessions)
	_, oldestSessionAlive := challengeSessions["p306-ctrl-00000000"]
	challengeSessionsMu.Unlock()
	if sessionLen != challengeSessionCap || oldestSessionAlive {
		t.Fatalf("会话表上限/最旧淘汰失效，len=%d oldestAlive=%v", sessionLen, oldestSessionAlive)
	}

	// 重置为空表后再测小表基线（上一步刚把表填满到 cap）。
	challengeSessionsMu.Lock()
	challengeSessions = map[string]*challengeSession{}
	challengeSessionsMu.Unlock()
	smallUs := p3w306MedianBatchUs(5, 40, func(i int) {
		registerChallengeSession(fmt.Sprintf("p306-small-%06d", i), "js", "rule-a", "203.0.113.10", "GET", "/", "ua", challengeTokenTTL, 1)
	})

	for i := 0; i < challengeMaterialCap+100; i++ {
		issueChallengeToken()
	}
	challengeTokensMu.Lock()
	tokenLen := len(challengeTokens)
	challengeTokensMu.Unlock()
	if tokenLen != challengeMaterialCap {
		t.Fatalf("token 表硬上限失效：len=%d, 期望 %d", tokenLen, challengeMaterialCap)
	}

	for i := 0; i < challengeMaterialCap+100; i++ {
		newSliderPuzzle()
	}
	sliderPuzzlesMu.Lock()
	puzzleLen := len(sliderPuzzles)
	sliderPuzzlesMu.Unlock()
	if puzzleLen != challengeMaterialCap {
		t.Fatalf("拼图材料表硬上限失效：len=%d, 期望 %d", puzzleLen, challengeMaterialCap)
	}

	if smallUs >= 20.0 {
		t.Fatalf("未满帽小表登记耗时异常：%.2f µs/op, 期望 < 20 µs/op", smallUs)
	}
}

// TestP3W306ChallengeTablesSaturatedInsertCost 目标：三张表满 2000 活条目时，
// 新签发的摊销耗时应为 O(1)（无锁内全表扫描 + 全键排序），中位批次均值 < 20µs/op。
func TestP3W306ChallengeTablesSaturatedInsertCost(t *testing.T) {
	p3w306IsolateTables(t)

	// 会话表填满到 cap（全部未过期活会话）
	for i := 0; i < challengeSessionCap; i++ {
		registerChallengeSession(fmt.Sprintf("p306-warm-s-%08d", i), "js", "rule-sat", "203.0.113.20", "GET", "/sat", "ua", challengeTokenTTL, 1)
	}
	sessionUs := p3w306MedianBatchUs(5, 50, func(i int) {
		registerChallengeSession(fmt.Sprintf("p306-sat-s-%08d", i), "js", "rule-sat", "203.0.113.20", "GET", "/sat", "ua", challengeTokenTTL, 1)
	})

	// token 表填满到 cap
	for i := 0; i < challengeMaterialCap; i++ {
		issueChallengeToken()
	}
	tokenUs := p3w306MedianBatchUs(5, 50, func(i int) {
		issueChallengeToken()
	})

	// 拼图材料表填满到 cap
	for i := 0; i < challengeMaterialCap; i++ {
		newSliderPuzzle()
	}
	puzzleUs := p3w306MedianBatchUs(5, 50, func(i int) {
		newSliderPuzzle()
	})

	const budgetUs = 20.0
	if sessionUs >= budgetUs {
		t.Errorf("challengeSessions 满帽（%d）签发单次耗时中位 = %.2f µs/op, 期望摊销 O(1) < %.0f µs/op（满帽不应每次全表扫描+全键排序）", challengeSessionCap, sessionUs, budgetUs)
	}
	if tokenUs >= budgetUs {
		t.Errorf("challengeTokens 满帽（%d）签发单次耗时中位 = %.2f µs/op, 期望摊销 O(1) < %.0f µs/op（满帽不应每次全表扫描+全键排序）", challengeMaterialCap, tokenUs, budgetUs)
	}
	if puzzleUs >= budgetUs {
		t.Errorf("sliderPuzzles 满帽（%d）签发单次耗时中位 = %.2f µs/op, 期望摊销 O(1) < %.0f µs/op（满帽不应每次全表扫描+全键排序）", challengeMaterialCap, puzzleUs, budgetUs)
	}
}
