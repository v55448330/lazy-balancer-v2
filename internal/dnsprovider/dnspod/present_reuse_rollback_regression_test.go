package dnspod

import (
	"os"
	"path/filepath"
	"testing"
)

// ownership.Add 本地失败时：复用既有同名同值 TXT 不得回滚删除（仍被并发
// 在途签发共享），也不得写进内存兜底表；本次新建的 TXT 仍按原路径回滚删除。
func TestPresent_OwnershipAddFailureRollsBackOnlyCreatedRecord(t *testing.T) {
	newBlockedProvider := func(t *testing.T, transport *drainAwareTransport) *Provider {
		t.Helper()
		dataDir := t.TempDir()
		provider, err := NewPersistent("id,token", dataDir)
		if err != nil {
			t.Fatalf("NewPersistent: %v", err)
		}
		provider.client.Transport = transport
		if err := os.Mkdir(filepath.Join(dataDir, "acme_dns_ownership.json"), 0o755); err != nil {
			t.Fatalf("block ownership path: %v", err)
		}
		return provider
	}

	t.Run("reused record is kept without delete or fallback", func(t *testing.T) {
		transport := &drainAwareTransport{
			dnsPodRecordTransport: dnsPodRecordTransport{records: map[string]string{"777": "v-shared"}},
			names:                 map[string]string{"777": "_acme-challenge"},
		}
		provider := newBlockedProvider(t, transport)

		if err := provider.Present(t.Context(), "example.com", "_acme-challenge.example.com.", "v-shared", 600); err == nil {
			t.Fatal("ownership.Add 失败必须返回错误")
		}
		transport.mu.Lock()
		alive := transport.records["777"]
		removes := len(transport.removes)
		transport.mu.Unlock()
		if alive != "v-shared" || removes != 0 {
			t.Fatalf("复用的既有 TXT 被动过：alive=%q Record.Remove=%d, want 保留且 0 次", alive, removes)
		}
		provider.mu.Lock()
		fallback := append([]ownedRecord(nil), provider.owned["1|_acme-challenge"]...)
		provider.mu.Unlock()
		if len(fallback) != 0 {
			t.Fatalf("复用记录不得写入内存兜底表：%+v", fallback)
		}
	})

	t.Run("newly created record is rolled back", func(t *testing.T) {
		transport := &drainAwareTransport{
			dnsPodRecordTransport: dnsPodRecordTransport{records: map[string]string{}},
			names:                 map[string]string{},
		}
		provider := newBlockedProvider(t, transport)

		if err := provider.Present(t.Context(), "example.com", "_acme-challenge.example.com.", "v-new", 600); err == nil {
			t.Fatal("ownership.Add 失败必须返回错误")
		}
		transport.mu.Lock()
		remaining := len(transport.records)
		removes := len(transport.removes)
		transport.mu.Unlock()
		if removes != 1 || remaining != 0 {
			t.Fatalf("新建记录回滚：Record.Remove=%d 剩余记录=%d, want 1 与 0", removes, remaining)
		}
		provider.mu.Lock()
		fallback := append([]ownedRecord(nil), provider.owned["1|_acme-challenge"]...)
		provider.mu.Unlock()
		if len(fallback) != 0 {
			t.Fatalf("回滚成功后兜底表应为空，got %+v", fallback)
		}
	})
}
