package services

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestP3RealTestCurlIncludesListenPortAndProto(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	t.Run("http_non_default_port_and_proto_header", func(t *testing.T) {
		res, curl, err := SendSiteRealTest("site.test", port, false, CustomRuleSampleRequest{Method: "GET", URI: "/login"}, "203.0.113.9")
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("send failed: res=%+v err=%v", res, err)
		}
		wantURL := fmt.Sprintf("http://site.test:%d/login", port)
		if !strings.Contains(curl, "'"+wantURL+"'") || !strings.Contains(curl, "'X-Forwarded-Proto: http'") {
			t.Errorf("curl is not equivalent to the request actually sent (port %d, X-Forwarded-Proto: http): got %s, want URL %s and -H 'X-Forwarded-Proto: http'",
				port, curl, wantURL)
		}
	})

	t.Run("user_xfp_override_kept_once_and_port_present", func(t *testing.T) {
		req := CustomRuleSampleRequest{
			Method:  "GET",
			URI:     "/login",
			Headers: []CustomRuleSampleHeader{{Name: "X-Forwarded-Proto", Value: "https"}},
		}
		res, curl, err := SendSiteRealTest("site.test", port, false, req, "203.0.113.9")
		if err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("send failed: res=%+v err=%v", res, err)
		}
		wantURL := fmt.Sprintf("http://site.test:%d/login", port)
		if !strings.Contains(curl, "'"+wantURL+"'") || !strings.Contains(curl, "X-Forwarded-Proto: https") || strings.Count(curl, "X-Forwarded-Proto") != 1 {
			t.Errorf("curl with user X-Forwarded-Proto override must carry listen port and exactly one X-Forwarded-Proto header: got %s",
				curl)
		}
	})
}

func TestP3RealTestCurlBasicContractControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	req := CustomRuleSampleRequest{
		Method: "GET",
		URI:    "/login",
		Headers: []CustomRuleSampleHeader{
			{Name: "Host", Value: "evil.test"},
			{Name: "X-Custom-Trace", Value: "trace-1"},
		},
	}
	res, curl, err := SendSiteRealTest("site.test", port, false, req, "203.0.113.9")
	if err != nil || res.StatusCode != http.StatusCreated {
		t.Fatalf("send failed: res=%+v err=%v", res, err)
	}
	for _, want := range []string{"curl -i -X 'GET'", "X-Forwarded-For: 203.0.113.9", "X-Custom-Trace: trace-1"} {
		if !strings.Contains(curl, want) {
			t.Fatalf("curl missing %q: %s", want, curl)
		}
	}
	if strings.Contains(curl, "evil.test") {
		t.Fatalf("dropped Host header must not appear in curl: %s", curl)
	}
}
