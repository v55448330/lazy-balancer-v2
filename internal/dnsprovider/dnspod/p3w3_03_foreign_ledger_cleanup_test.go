package dnspod

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"lazy-balancer-v2/internal/dnsprovider/ownership"
)

type p3DNSPodLedgerTransport struct {
	mu            sync.Mutex
	domainVisible bool
	removes       []string
}

func (tr *p3DNSPodLedgerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	payload := string(body)
	tr.mu.Lock()
	defer tr.mu.Unlock()
	respBody := `{"status":{"code":"1","message":"ok"}}`
	switch {
	case strings.HasSuffix(req.URL.Path, "Domain.List"):
		if tr.domainVisible {
			respBody = `{"status":{"code":"1","message":"ok"},"domains":[{"id":"1","name":"example.com"}],"info":{"domain_total":1}}`
		} else {
			respBody = `{"status":{"code":"1","message":"ok"},"domains":[],"info":{"domain_total":0}}`
		}
	case strings.HasSuffix(req.URL.Path, "Record.List"):
		respBody = `{"status":{"code":"1","message":"ok"},"records":[],"info":{"record_total":0}}`
	case strings.HasSuffix(req.URL.Path, "Record.Remove"):
		tr.removes = append(tr.removes, payload)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(respBody)),
		Request:    req,
	}, nil
}

func (tr *p3DNSPodLedgerTransport) removeCount() int {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	return len(tr.removes)
}

func newP3DNSPodForeignProvider(t *testing.T, domainVisible bool) (*Provider, *p3DNSPodLedgerTransport) {
	t.Helper()
	dataDir := t.TempDir()
	store, err := ownership.New(dataDir)
	if err != nil {
		t.Fatalf("ownership.New: %v", err)
	}
	if err := store.Add(ownership.Record{
		Provider: "dnspod", Zone: "example.com", FQDN: "_acme-challenge.example.com",
		Value: "v-old", RecordID: "500", Account: "ffffffffffffffff", CreatedAt: time.Now().Add(-2 * time.Hour),
	}); err != nil {
		t.Fatalf("seed ownership: %v", err)
	}
	p, err := NewPersistent("id,token", dataDir)
	if err != nil {
		t.Fatalf("NewPersistent: %v", err)
	}
	if p.account == "ffffffffffffffff" {
		t.Fatal("test credential account hash collides with foreign account fixture")
	}
	resetDomainIDCacheForTest(t)
	tr := &p3DNSPodLedgerTransport{domainVisible: domainVisible}
	p.client.Transport = tr
	return p, tr
}

// 域名移出当前 Token 所属账户导致 getDomainID 失败时，DispositionDrop 他账户条目仍应在本地账本丢弃。
func TestP3DNSPodForeignDropLedgerClearedWhenDomainLookupFails(t *testing.T) {
	p, tr := newP3DNSPodForeignProvider(t, false)
	err := p.CleanUpValue(t.Context(), "example.com", "_acme-challenge.example.com.", "v-old")
	left, mErr := p.ownership.Matching("dnspod", "example.com", "_acme-challenge.example.com")
	if mErr != nil {
		t.Fatalf("read ownership ledger: %v", mErr)
	}
	removes := tr.removeCount()
	t.Logf("domain lookup failed: CleanUpValue err=%v, ledger rows left=%d, Record.Remove calls=%d", err, len(left), removes)
	if len(left) != 0 {
		t.Errorf("foreign DispositionDrop ledger rows left=%d after CleanUpValue while Domain.List cannot resolve domain (err=%v); want 0", len(left), err)
	}
	if removes != 0 {
		t.Errorf("Record.Remove calls=%d for foreign ledger entry, want 0", removes)
	}
}

// 对照：域名在当前账户可见时，他账户条目同样只本地丢弃、不调 Record.Remove。
func TestP3DNSPodForeignDropLedgerClearedWhenDomainVisibleControl(t *testing.T) {
	p, tr := newP3DNSPodForeignProvider(t, true)
	if err := p.CleanUpValue(t.Context(), "example.com", "_acme-challenge.example.com.", "v-old"); err != nil {
		t.Fatalf("CleanUpValue with visible domain: %v", err)
	}
	left, err := p.ownership.Matching("dnspod", "example.com", "_acme-challenge.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 || tr.removeCount() != 0 {
		t.Fatalf("visible-domain control: left=%d removes=%d, want 0 and 0", len(left), tr.removeCount())
	}
}
