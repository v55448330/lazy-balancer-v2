package services

// 版本检查：按当前版本的通道向云端取最新版本清单，验签通过后才对外暴露
// 「有更新」；验不过签、通道不符、取不到清单都不得留下任何未经验证的更新提示。

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"lazy-balancer-v2/internal/lazysoftsig"
)

func TestReleaseChannelForVersion(t *testing.T) {
	cases := map[string]string{
		"v2.4.6-beta":  "beta",
		"v2.4.6":       "stable",
		"v2.5.10":      "stable",
		"unknown":      "stable",
		"":             "stable",
		" V2.4.6-BETA": "beta",
	}
	for version, want := range cases {
		if got := ReleaseChannelForVersion(version); got != want {
			t.Errorf("ReleaseChannelForVersion(%q)=%q, want %q", version, got, want)
		}
	}
}

func TestIsNewerVersion(t *testing.T) {
	cases := []struct {
		current, candidate string
		want               bool
	}{
		{"v2.4.6", "v2.4.7", true},
		{"v2.4.6", "v2.5.0", true},
		{"v2.4.6", "v10.0.0", true},
		{"v2.4.6", "v2.4.6", false},
		{"v2.4.6", "v2.4.5", false},
		// 同版本号：测试版 → 正式版是升级；正式版不提示「升级」到测试版。
		{"v2.4.6-beta", "v2.4.6", true},
		{"v2.4.6", "v2.4.6-beta", false},
		{"v2.4.6-beta", "v2.4.7-beta", true},
		{"v2.4.6-beta", "v2.4.6-beta", false},
		// 版本未注入的构建不提示更新。
		{"unknown", "v9.0.0", false},
		{"", "v9.0.0", false},
		{"v2.4.6", "garbage", false},
		{"v2.4.6", "", false},
		{"2.4.6", "v2.4.7", true},
	}
	for _, tc := range cases {
		if got := IsNewerVersion(tc.current, tc.candidate); got != tc.want {
			t.Errorf("IsNewerVersion(%q, %q)=%v, want %v", tc.current, tc.candidate, got, tc.want)
		}
	}
}

// releaseCloud 记录请求并按预设应答的假云端。
type releaseCloud struct {
	mu       sync.Mutex
	body     []byte
	status   int
	authSeen []string
}

func (cloud *releaseCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cloud.mu.Lock()
	cloud.authSeen = append(cloud.authSeen, r.Header.Get("Authorization"))
	body, status := cloud.body, cloud.status
	cloud.mu.Unlock()
	if r.URL.Path != "/api/v1/edge/releases/latest" || r.URL.Query().Get("channel") == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"error":{"code":"no_release","message":"no release published for channel yet"}}`))
		return
	}
	_, _ = w.Write(body)
}

func (cloud *releaseCloud) requests() int {
	cloud.mu.Lock()
	defer cloud.mu.Unlock()
	return len(cloud.authSeen)
}

func signedReleaseBodyForTest(t *testing.T, private ed25519.PrivateKey, release LazySoftRelease) []byte {
	t.Helper()
	digest := lazysoftsig.ReleaseDigest(release.Channel, release.Version, release.Tag, release.ImageRef, release.ImageDigest)
	release.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	raw, err := json.Marshal(map[string]any{"release": release, "public_key_b64": ""})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// withReleaseField 改写应答里 release 的一个字段（不重签）。
func withReleaseField(t *testing.T, body []byte, key string, value any) []byte {
	t.Helper()
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatal(err)
	}
	var release map[string]any
	if err := json.Unmarshal(envelope["release"], &release); err != nil {
		t.Fatal(err)
	}
	release[key] = value
	changed, err := json.Marshal(release)
	if err != nil {
		t.Fatal(err)
	}
	envelope["release"] = changed
	out, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func useReleaseCloud(t *testing.T, cloud http.Handler, publicKey string) {
	t.Helper()
	server := httptest.NewServer(cloud)
	t.Cleanup(server.Close)
	ConfigureLazySoftCloud(server.URL, publicKey)
	t.Cleanup(func() { ConfigureLazySoftCloud("", "") })
}

// resetReleaseInfoForTest 隔离包级「最近一次检查结果」：用例之间不互相继承。
func resetReleaseInfoForTest(t *testing.T) {
	t.Helper()
	latestReleaseInfo.Store(nil)
	t.Cleanup(func() { latestReleaseInfo.Store(nil) })
}

func TestCheckLatestRelease_verifiesSignatureAndExposesOnlyVerifiedUpdates(t *testing.T) {
	resetReleaseInfoForTest(t)
	private, public := lazySoftSigningKeyForTest(t)
	release := LazySoftRelease{Channel: "beta", Version: "v2.4.7-beta", Tag: "v2.4.7-beta", ImageRef: "lazysoft/lazy-balancer-v2",
		ImageDigest: "sha256:abc", ReleaseNotesEN: "notes en", ReleaseNotesZH: "更新说明", PublishedAt: "2026-12-15T00:00:00Z"}
	cloud := &releaseCloud{body: signedReleaseBodyForTest(t, private, release)}
	useReleaseCloud(t, cloud, public)

	info, err := checkLatestRelease(context.Background(), "v2.4.6-beta")
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !info.SignatureVerified || !info.UpdateAvailable || info.LatestVersion != "v2.4.7-beta" || info.Channel != "beta" {
		t.Fatalf("检查结果不符: %+v", info)
	}
	if info.ReleaseNotesZH != "更新说明" || info.ReleaseNotesEN != "notes en" || info.ImageDigest != "sha256:abc" || info.CheckedAt == "" {
		t.Fatalf("清单字段未完整暴露: %+v", info)
	}
	if got := LatestReleaseInfo(); got.LatestVersion != "v2.4.7-beta" {
		t.Fatalf("状态应可经 LatestReleaseInfo 读取: %+v", got)
	}
	cloud.mu.Lock()
	auth := cloud.authSeen
	cloud.mu.Unlock()
	if len(auth) != 1 || auth[0] != "" {
		t.Fatalf("版本清单是公开端点，不带节点凭据，实际 %v", auth)
	}

	// 已是最新：不提示更新。
	info, err = checkLatestRelease(context.Background(), "v2.4.7-beta")
	if err != nil {
		t.Fatal(err)
	}
	if info.UpdateAvailable {
		t.Fatalf("同版本不得提示更新: %+v", info)
	}
}

func TestCheckLatestRelease_rejectsUntrustedAnswers(t *testing.T) {
	resetReleaseInfoForTest(t)
	private, public := lazySoftSigningKeyForTest(t)
	good := LazySoftRelease{Channel: "stable", Version: "v2.4.7", Tag: "v2.4.7", ImageRef: "ref", ImageDigest: "sha256:a", PublishedAt: "2026-12-15T00:00:00Z"}
	signedGood := signedReleaseBodyForTest(t, private, good)
	otherPublic, _, _ := ed25519.GenerateKey(rand.Reader)
	betaRelease := good
	betaRelease.Channel = "beta"

	cases := map[string]struct {
		body      []byte
		publicKey string
		status    int
		wantErr   error
	}{
		"清单被篡改":        {body: withReleaseField(t, signedGood, "image_digest", "sha256:evil"), publicKey: public, wantErr: ErrLazySoftReleaseSignatureInvalid},
		"签名被抹掉":        {body: withReleaseField(t, signedGood, "signature_b64", ""), publicKey: public, wantErr: ErrLazySoftReleaseSignatureInvalid},
		"换一把公钥":        {body: signedGood, publicKey: base64.StdEncoding.EncodeToString(otherPublic), wantErr: ErrLazySoftReleaseSignatureInvalid},
		"云端答非所问（通道不符）": {body: signedReleaseBodyForTest(t, private, betaRelease), publicKey: public, wantErr: ErrLazySoftReleaseSignatureInvalid},
		"该通道尚无发布":      {publicKey: public, status: http.StatusNotFound, wantErr: ErrLazySoftNoRelease},
		"云端不可用":        {publicKey: public, status: http.StatusBadGateway, wantErr: nil},
		"应答不是 JSON":    {body: []byte("<html>"), publicKey: public, wantErr: nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cloud := &releaseCloud{body: tc.body, status: tc.status}
			useReleaseCloud(t, cloud, tc.publicKey)

			info, err := checkLatestRelease(context.Background(), "v2.4.6")
			if err == nil {
				t.Fatalf("应报错，实际 %+v", info)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("错误应为 %v，实际 %v", tc.wantErr, err)
			}
			if info.UpdateAvailable || info.LatestVersion != "" {
				t.Fatalf("不可信的应答不得留下更新提示: %+v", info)
			}
		})
	}
}

// 一次失败的检查不得清掉上一次已验证的结果（离线窗口里仍能看到已验证的版本信息）。
func TestCheckLatestRelease_failedCheckKeepsLastVerifiedResult(t *testing.T) {
	resetReleaseInfoForTest(t)
	private, public := lazySoftSigningKeyForTest(t)
	release := LazySoftRelease{Channel: "stable", Version: "v2.4.7", Tag: "v2.4.7", ImageRef: "ref", ImageDigest: "sha256:a"}
	cloud := &releaseCloud{body: signedReleaseBodyForTest(t, private, release)}
	useReleaseCloud(t, cloud, public)
	if _, err := checkLatestRelease(context.Background(), "v2.4.6"); err != nil {
		t.Fatal(err)
	}

	cloud.mu.Lock()
	cloud.status = http.StatusBadGateway
	cloud.mu.Unlock()
	if _, err := checkLatestRelease(context.Background(), "v2.4.6"); err == nil {
		t.Fatal("云端 5xx 应报错")
	}
	info := LatestReleaseInfo()
	if !info.UpdateAvailable || info.LatestVersion != "v2.4.7" {
		t.Fatalf("失败的检查不得清掉已验证结果: %+v", info)
	}
	if info.CheckErrorKey == "" {
		t.Fatalf("应记下本次检查失败的稳定键: %+v", info)
	}
}

// 未配置签名公钥：不联网、不提示。
func TestCheckLatestRelease_requiresManifestKey(t *testing.T) {
	cloud := &releaseCloud{}
	useReleaseCloud(t, cloud, "")
	if _, err := checkLatestRelease(context.Background(), "v2.4.6"); !errors.Is(err, ErrLazySoftManifestKeyMissing) {
		t.Fatalf("未配置签名公钥应报 ErrLazySoftManifestKeyMissing，实际 %v", err)
	}
	if cloud.requests() != 0 {
		t.Fatal("验不了签的清单不该请求")
	}
}
