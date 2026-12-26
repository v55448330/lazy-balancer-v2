package lbhuman

// 等待室热路径微基准：队列 5000 条 + 会话表满额时单次 roomDecide 的平均耗时
// （目标量级微秒级、不随队列长度线性增长——成员查找 O(1)、回收按时间摊销）。
// 被测对象是队尾等待客户端的重复判定路径（轮询风暴形态：成员命中+触活+
// 名额判断+取位），这是排队期间最高频的服务端工作。

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func BenchmarkRoomDecide_queue5000(b *testing.B) {
	h := &HumanHandler{HumanConfig{Mode: "auto", Secret: "bench-secret", RuleID: "bench",
		QueueConfig: HumanQueueConfig{MaxActive: 10, Capacity: 5000, TTLMinutes: 30}}}
	rm := roomFor("bench", h.QueueConfig)
	now := timeNow()
	rm.mu.Lock()
	rm.lastPrune = now // 预置摊销基准：计时段内不做全量回收（回收成本单列评估）
	for i := range 10 {
		rm.sessions[fmt.Sprintf("10.0.0.%d|ua", i)] = now.Add(time.Hour)
	}
	target := ""
	for i := range 5000 {
		ip := fmt.Sprintf("10.1.%d.%d", i/256, i%256)
		rm.queue = append(rm.queue, queueEntry{ip: ip, entered: now.Unix(), lastPoll: now.Unix()})
		rm.queueIndex[ip] = i
		target = ip
	}
	rm.mu.Unlock()

	req := httptest.NewRequest(http.MethodGet, "/p", nil)
	req.Header.Set("User-Agent", "bench-agent")
	h.roomDecide(rm, req, target) // 预热：消耗首拍摊销回收
	b.ResetTimer()
	for range b.N {
		h.roomDecide(rm, req, target)
	}
}
