package aliyun

import (
	"os"
	"path/filepath"
	"testing"
)

// ownership.Add 本地失败时：复用既有同名同值 TXT 不得回滚删除（它仍被并发
// 在途签发共享），也不得写进内存兜底表；本次新建的 TXT 仍按原路径回滚删除。
func TestPresent_OwnershipAddFailureRollsBackOnlyCreatedRecord(t *testing.T) {
	newBlockedProvider := func(t *testing.T, fake *fakeAlidns) *Provider {
		t.Helper()
		dataDir := t.TempDir()
		server := newFakeServer(t, fake)
		provider, err := NewPersistent("test-access-key-id", "test-access-key-secret", dataDir)
		if err != nil {
			t.Fatalf("NewPersistent: %v", err)
		}
		provider.endpoint = server.URL
		if err := os.Mkdir(filepath.Join(dataDir, "acme_dns_ownership.json"), 0o755); err != nil {
			t.Fatalf("block ownership path: %v", err)
		}
		return provider
	}

	t.Run("reused record is kept without delete or fallback", func(t *testing.T) {
		fake := newFakeAlidns()
		fake.records[777] = fakeRecord{rr: accountMatch, value: testValue}
		provider := newBlockedProvider(t, fake)

		if err := provider.Present(t.Context(), testZone, testFQDN, testValue, 600); err == nil {
			t.Fatal("ownership.Add 失败必须返回错误")
		}
		if !fake.alive(777) || fake.attempts("DeleteDomainRecord") != 0 {
			t.Fatalf("复用的既有 TXT 被误删：alive=%v DeleteDomainRecord=%d", fake.alive(777), fake.attempts("DeleteDomainRecord"))
		}
		provider.mu.Lock()
		fallback := append([]ownedRecord(nil), provider.owned[testZone+"|"+accountMatch]...)
		provider.mu.Unlock()
		if len(fallback) != 0 {
			t.Fatalf("复用记录不得写入内存兜底表（后续 cleanUp 会删远端共享 TXT）：%+v", fallback)
		}
	})

	t.Run("newly created record is rolled back", func(t *testing.T) {
		fake := newFakeAlidns()
		provider := newBlockedProvider(t, fake)

		if err := provider.Present(t.Context(), testZone, testFQDN, testValue, 600); err == nil {
			t.Fatal("ownership.Add 失败必须返回错误")
		}
		if fake.attempts("DeleteDomainRecord") != 1 {
			t.Fatalf("本次新建记录回滚 DeleteDomainRecord 次数=%d, want 1", fake.attempts("DeleteDomainRecord"))
		}
		for id := range fake.records {
			if fake.alive(id) {
				t.Fatalf("新建记录 %d 回滚后仍残留", id)
			}
		}
		provider.mu.Lock()
		fallback := append([]ownedRecord(nil), provider.owned[testZone+"|"+accountMatch]...)
		provider.mu.Unlock()
		if len(fallback) != 0 {
			t.Fatalf("回滚成功后兜底表应为空，got %+v", fallback)
		}
	})
}
