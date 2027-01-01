package caddygeoip

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAuditSpool_periodicSmallFailuresReplayWithinBoundedTime 复现主路径间歇抖动：
// 每隔远小于静默窗口的时间落一小批兜底事件（批间 IPC 成功），总量始终远低于字节轮转阈值。
// 补采端只消费 sealed-* 文件——即使 active 一直在被写入，已落盘的早期失败批次也必须在
// 有界时间内轮换封存并被补采端读到，而不是无限期等「静默」或「满 8MiB」。
func TestAuditSpool_periodicSmallFailuresReplayWithinBoundedTime(t *testing.T) {
	dir := t.TempDir()
	spool, err := openAuditSpool(dir, 64<<20, 10000)
	if err != nil {
		t.Fatalf("open spool: %v", err)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			_ = spool.close()
		}
	})

	const batches = 24
	const interval = 60 * time.Millisecond
	const idle = 250 * time.Millisecond

	// readSealedOnly 模拟补采端语义：只读 sealed-*.jsonl，入库后删除该文件。
	readSealedOnly := func() []string {
		var out []string
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("readdir: %v", err)
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), "sealed-") || !strings.HasSuffix(e.Name(), ".jsonl") {
				continue
			}
			p := filepath.Join(dir, e.Name())
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read sealed %s: %v", e.Name(), err)
			}
			for _, line := range bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n")) {
				if len(line) > 0 {
					out = append(out, string(line))
				}
			}
			if err := os.Remove(p); err != nil {
				t.Fatalf("remove consumed sealed %s: %v", e.Name(), err)
			}
		}
		return out
	}

	expected := make([]string, batches)
	replayed := make([]string, 0, batches)
	var firstSpoolAt time.Time
	line0ReplayedAt := time.Time{}

	for i := range batches {
		line := fmt.Sprintf(`{"transaction":{"id":"spool-tx-%03d"}}`, i)
		expected[i] = line
		if i == 0 {
			firstSpoolAt = time.Now()
		}
		n, err := spool.appendLines([][]byte{[]byte(line)})
		if err != nil || n != 1 {
			t.Fatalf("batch %d append = %d, %v; want 1, nil", i, n, err)
		}
		// 写侧周期任务按同一间隔调用（间隔始终 < 静默窗口，行从未静默满 idle）。
		if err := spool.sealIfIdle(time.Now(), idle); err != nil {
			t.Fatalf("batch %d seal check: %v", i, err)
		}
		for _, l := range readSealedOnly() {
			replayed = append(replayed, l)
			if l == expected[0] && line0ReplayedAt.IsZero() {
				line0ReplayedAt = time.Now()
			}
		}
		if i < batches-1 {
			time.Sleep(interval)
		}
	}

	elapsed := time.Since(firstSpoolAt)
	if line0ReplayedAt.IsZero() {
		t.Fatalf("周期性间歇失败持续 %v（间隔 %v < 静默窗口 %v，累计字节远小于 8MiB 轮转阈值）后，首批落兜底事件仍未进入 sealed 补采面：sealed-only 收到 %d/%d 行（事件滞留 active 可被拖数小时）",
			elapsed.Round(time.Millisecond), interval, idle, len(replayed), batches)
	}

	// 已重放流必须是写入序列的前缀（不丢、不重、不乱序），且补采延迟有界。
	if len(replayed) > len(expected) {
		t.Fatalf("重放行数 %d 超过写入数 %d（重复重放）", len(replayed), len(expected))
	}
	for j, l := range replayed {
		if l != expected[j] {
			t.Fatalf("重放第 %d 行=%q, want %q（顺序或内容失真）", j, l, expected[j])
		}
	}
	if maxLag := 2 * time.Second; line0ReplayedAt.Sub(firstSpoolAt) > maxLag {
		t.Fatalf("首批兜底事件补采延迟=%v, 超出有界窗口 %v", line0ReplayedAt.Sub(firstSpoolAt), maxLag)
	}

	// 收尾封存后，剩余未重放行也必须全部补齐且总计恰好一次。
	if err := spool.close(); err != nil {
		t.Fatalf("close spool: %v", err)
	}
	closed = true
	for _, l := range readSealedOnly() {
		replayed = append(replayed, l)
	}
	if len(replayed) != batches {
		t.Fatalf("收尾后累计重放=%d 行, want %d（存在丢失或重复）", len(replayed), batches)
	}
	for j, l := range replayed {
		if l != expected[j] {
			t.Fatalf("收尾后重放第 %d 行=%q, want %q", j, l, expected[j])
		}
	}
}
