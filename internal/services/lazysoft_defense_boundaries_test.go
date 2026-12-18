package services

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSyncLazySoftContent_frozenUpdateServiceMakesNoCloudRequests(t *testing.T) {
	setupIsolatedDB(t)
	provider := &lazysoftFakeProvider{token: "tok-1", frozen: true}
	useLazySoftFakeProvider(t, provider)
	var requests atomic.Int32
	cloud := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "frozen license must not reach this server", http.StatusInternalServerError)
	}))
	defer cloud.Close()
	ConfigureLazySoftCloud(cloud.URL, "key")
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })

	if _, err := SyncLazySoftContent(context.Background()); !errors.Is(err, ErrLazySoftContentFrozen) {
		t.Fatalf("frozen sync error = %v, want ErrLazySoftContentFrozen", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("frozen update service made %d cloud requests", got)
	}
	if err := CheckTaskEntitlement(RulePackUpdateTaskID); !errors.Is(err, ErrLazySoftContentFrozen) {
		t.Fatalf("frozen scheduled-task admission = %v, want ErrLazySoftContentFrozen", err)
	}
}
