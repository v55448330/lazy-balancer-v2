package services

// 假云端：记录收到的请求并按预设应答，供需要「节点配置了云端」的用例使用
//（请求计数、故障应答）。节点不再向云端取版本清单后，这里只剩通用夹具。

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// requestCountingCloud 记录请求并按预设应答的假云端。
type requestCountingCloud struct {
	mu       sync.Mutex
	authSeen []string
	status   int
	body     []byte
}

func (cloud *requestCountingCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cloud.mu.Lock()
	cloud.authSeen = append(cloud.authSeen, r.Header.Get("Authorization"))
	body, status := cloud.body, cloud.status
	cloud.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"fake cloud answers with a failure"}}`))
		return
	}
	_, _ = w.Write(body)
}

func (cloud *requestCountingCloud) requests() int {
	cloud.mu.Lock()
	defer cloud.mu.Unlock()
	return len(cloud.authSeen)
}

// useRequestCountingCloud 把节点配置成使用这个假云端，用例结束复原。
func useRequestCountingCloud(t *testing.T, cloud http.Handler, publicKey string) {
	t.Helper()
	server := httptest.NewServer(cloud)
	t.Cleanup(server.Close)
	ConfigureLazySoftCloud(server.URL, publicKey)
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
}
