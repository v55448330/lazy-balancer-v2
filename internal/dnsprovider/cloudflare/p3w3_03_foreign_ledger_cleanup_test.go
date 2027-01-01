package cloudflare

import (
	"net/http"
	"testing"
	"time"

	"lazy-balancer-v2/internal/dnsprovider/internal/retry"
	"lazy-balancer-v2/internal/dnsprovider/ownership"
)

func seedP3ForeignRecord(t *testing.T, dataDir string, account string) {
	t.Helper()
	if account == "" {
		account = "ffffffffffffffff"
	}
	store, err := ownership.New(dataDir)
	if err != nil {
		t.Fatalf("ownership.New: %v", err)
	}
	rec := ownership.Record{
		Provider: "cloudflare", Zone: "example.com", FQDN: "_acme-challenge.example.com",
		Value: "v-old", RecordID: "recForeignOld", Account: account, CreatedAt: time.Now().Add(-2 * time.Hour),
	}
	if rec.Account == "current-account-placeholder" {
		t.Fatal("unexpected placeholder account")
	}
	if err := store.Add(rec); err != nil {
		t.Fatalf("seed foreign record: %v", err)
	}
}

func countP3RemoteDeletes(s *cfServer) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, req := range s.requests {
		if req.method == "DELETE" {
			n++
		}
	}
	return n
}

// zone 因新 Token 权限不足不可见时，仅丢弃本地条目的他账户账本行仍应收敛，且绝不发远端 DELETE。
func TestP3ForeignDropLedgerClearedWhenZoneLookupFails(t *testing.T) {
	for _, mode := range []string{"byValue", "byName"} {
		t.Run(mode, func(t *testing.T) {
			s := newCloudflareTestServer(t)
			s.overrides["GET /zones"] = cfResponse{status: 403, body: `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}],"result":null}`}
			dataDir := t.TempDir()
			seedP3ForeignRecord(t, dataDir, "")

			p, err := NewPersistent("new-cf-token-without-zone-read", dataDir)
			if err != nil {
				t.Fatalf("NewPersistent: %v", err)
			}
			p.endpoint = s.srv.URL + "/client/v4"
			p.client.Transport = &retry.Transport{Base: http.DefaultTransport, InitialBackoff: time.Millisecond, MaxBackoff: 5 * time.Millisecond}
			resetCloudflareCaches(t)

			rec := ownership.Record{Account: "ffffffffffffffff"}
			if ownership.DecideRemoval(rec, p.account, time.Now()) != ownership.DispositionDrop {
				t.Fatalf("precondition: foreign record disposition != DispositionDrop (account=%q)", p.account)
			}

			if mode == "byValue" {
				err = p.CleanUpValue(t.Context(), "example.com", "_acme-challenge.example.com.", "v-old")
			} else {
				err = p.CleanUp(t.Context(), "example.com", "_acme-challenge.example.com.")
			}
			left, mErr := p.ownership.Matching("cloudflare", "example.com", "_acme-challenge.example.com")
			if mErr != nil {
				t.Fatalf("read ledger: %v", mErr)
			}
			deletes := countP3RemoteDeletes(s)
			t.Logf("zone lookup failed: CleanUp err=%v, ledger rows left=%d, remote DELETEs=%d", err, len(left), deletes)
			if len(left) != 0 {
				t.Errorf("foreign DispositionDrop ledger rows left=%d after CleanUp while zone lookup fails (err=%v); want 0 local rows regardless of zone visibility", len(left), err)
			}
			if deletes != 0 {
				t.Errorf("remote DELETE requests=%d for foreign records; want 0", deletes)
			}
		})
	}
}

// 对照：zone 可见时他账户条目仅本地丢弃、不删远端（既有行为保持有效）。
func TestP3ForeignDropLedgerClearedWhenZoneVisibleControl(t *testing.T) {
	s := newCloudflareTestServer(t)
	s.zones["example.com"] = "z1"
	dataDir := t.TempDir()
	seedP3ForeignRecord(t, dataDir, "")

	p, err := NewPersistent("new-cf-token-visible-zone", dataDir)
	if err != nil {
		t.Fatalf("NewPersistent: %v", err)
	}
	p.endpoint = s.srv.URL + "/client/v4"
	p.client.Transport = &retry.Transport{Base: http.DefaultTransport, InitialBackoff: time.Millisecond, MaxBackoff: 5 * time.Millisecond}
	resetCloudflareCaches(t)

	if err := p.CleanUpValue(t.Context(), "example.com", "_acme-challenge.example.com.", "v-old"); err != nil {
		t.Fatalf("CleanUpValue with visible zone: %v", err)
	}
	left, err := p.ownership.Matching("cloudflare", "example.com", "_acme-challenge.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 || countP3RemoteDeletes(s) != 0 {
		t.Fatalf("visible-zone control: left=%d deletes=%d, want 0 and 0", len(left), countP3RemoteDeletes(s))
	}
}
