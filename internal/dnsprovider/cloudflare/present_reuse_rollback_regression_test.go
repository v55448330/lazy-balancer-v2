package cloudflare

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// ownership.Add 本地失败时：复用既有同名同值 TXT 不得回滚删除（仍被并发
// 在途签发共享），也不得写进内存兜底表；本次新建的 TXT 仍按原路径回滚删除。
func TestPresent_OwnershipAddFailureRollsBackOnlyCreatedRecord(t *testing.T) {
	newBlockedProvider := func(t *testing.T, s *cfServer) *Provider {
		t.Helper()
		resetCloudflareCaches(t)
		dataDir := t.TempDir()
		provider, err := NewPersistent("cf-token", dataDir)
		if err != nil {
			t.Fatalf("NewPersistent: %v", err)
		}
		provider.endpoint = s.srv.URL + "/client/v4"
		if err := os.Mkdir(filepath.Join(dataDir, "acme_dns_ownership.json"), 0o755); err != nil {
			t.Fatalf("block ownership path: %v", err)
		}
		return provider
	}

	t.Run("reused record is kept without delete or fallback", func(t *testing.T) {
		s := newCloudflareTestServer(t)
		s.zones["example.com"] = "z1"
		s.seedRecord("z1", "rec-shared", "_acme-challenge.example.com", "v-shared")
		provider := newBlockedProvider(t, s)

		if err := provider.Present(t.Context(), "example.com", "_acme-challenge.example.com.", "v-shared", 600); err == nil {
			t.Fatal("ownership.Add 失败必须返回错误")
		}
		if del := s.countRequests(http.MethodDelete, "/zones/z1/dns_records"); del != 0 {
			t.Fatalf("复用的既有 TXT 触发了 %d 次 DELETE, want 0", del)
		}
		if len(s.remoteRecords("z1")) != 1 {
			t.Fatalf("远端记录数=%d, want 1（复用记录保留）", len(s.remoteRecords("z1")))
		}
		provider.mu.Lock()
		fallback := append([]ownedRecord(nil), provider.owned["z1|_acme-challenge"]...)
		provider.mu.Unlock()
		if len(fallback) != 0 {
			t.Fatalf("复用记录不得写入内存兜底表：%+v", fallback)
		}
	})

	t.Run("newly created record is rolled back", func(t *testing.T) {
		s := newCloudflareTestServer(t)
		s.zones["example.com"] = "z1"
		provider := newBlockedProvider(t, s)

		if err := provider.Present(t.Context(), "example.com", "_acme-challenge.example.com.", "v-new", 600); err == nil {
			t.Fatal("ownership.Add 失败必须返回错误")
		}
		if del := s.countRequests(http.MethodDelete, "/zones/z1/dns_records"); del != 1 {
			t.Fatalf("本次新建记录回滚 DELETE 次数=%d, want 1", del)
		}
		if len(s.remoteRecords("z1")) != 0 {
			t.Fatalf("新建记录回滚后远端仍有 %d 条记录", len(s.remoteRecords("z1")))
		}
		provider.mu.Lock()
		fallback := append([]ownedRecord(nil), provider.owned["z1|_acme-challenge"]...)
		provider.mu.Unlock()
		if len(fallback) != 0 {
			t.Fatalf("回滚成功后兜底表应为空，got %+v", fallback)
		}
	})
}
