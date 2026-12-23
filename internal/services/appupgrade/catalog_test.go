package appupgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/lazysoftsig"
)

// 「检查升级」的唯一来源是官网版本目录（versions.json）：节点自己取目录，列出比
// 当前版本新的最新正式版与 beta 版（各有则各一条），用内置公钥验签并给出各自的
// 在线升级结论。不再有定时任务，不依赖云服务，不区分节点当前所在通道
// （2026-12-21 用户裁定）。目录条目的 tag / image_ref / image_digest /
// signature_b64 由发版时写入；签名范围与云端清单同一格式。

func signedCatalogEntry(t *testing.T, private ed25519.PrivateKey, channel, version string) map[string]any {
	t.Helper()
	digest := lazysoftsig.ReleaseDigest(channel, version, version, catalogImageRefForTest(version), "sha256:"+strings.Repeat("a", 64))
	return map[string]any{
		"channel": channel, "channel_label": "测试版", "date": "2026-12-20", "theme": "主题甲、主题乙。", "version": version, "tag": version,
		"notes":     []string{"新增：页面·功能甲", "修复：页面·功能乙"},
		"image_ref": catalogImageRefForTest(version), "image_digest": "sha256:" + strings.Repeat("a", 64),
		"signature_b64": base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest)),
	}
}

func catalogImageRefForTest(version string) string {
	return "registry.example.test/lazysoft/lazy-balancer:" + version
}

// serveCatalog 起一个官网目录假服务；handler 为空时按 entries 原样应答。
func serveCatalog(t *testing.T, entries []map[string]any, handler http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler != nil {
			handler(w, r)
			return
		}
		if r.URL.Path != "/versions.json" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"source": "lazy-balancer-site", "updated_at": "2026-12-20T00:00:00Z", "versions": entries})
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/versions.json"
}

func newCatalogServiceForTest(t *testing.T, public ed25519.PublicKey, currentVersion, catalogURL string, compose bool) *Service {
	t.Helper()
	service, err := NewService(Config{
		DataDir: t.TempDir(), CurrentVersion: currentVersion, ContainerName: DefaultContainerName,
		PublicKeyB64: base64.StdEncoding.EncodeToString(public), CatalogURL: catalogURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if compose {
		path := GuardianHeartbeatPath(service.root)
		if err := os.WriteFile(path, []byte(time.Now().UTC().Format(time.RFC3339Nano)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return service
}

func optionByChannel(result CheckResult, channel string) *ReleaseOption {
	for i := range result.Options {
		if result.Options[i].Channel == channel {
			return &result.Options[i]
		}
	}
	return nil
}

func TestFetchOfficialCatalog_parsesEntriesAndIgnoresUnknownFields(t *testing.T) {
	// Given a catalog shaped like the official versions.json, with fields the node does not consume.
	url := serveCatalog(t, []map[string]any{
		{"channel": "beta", "version": "v2.5.1-beta", "tag": "v2.5.1-beta", "image_ref": "r/lb:v2.5.1-beta",
			"image_digest": "sha256:" + strings.Repeat("a", 64), "signature_b64": "c2ln", "theme": "主题。", "notes": []string{"条目一"},
			"date": "2026-12-20", "channel_label": "测试版", "some_future_field": 42},
		{"channel": "stable", "version": "v2.4.6"},
	}, nil)

	// When the node fetches it.
	catalog, err := fetchOfficialCatalog(context.Background(), url)

	// Then only the declared fields are read and every entry is kept.
	if err != nil {
		t.Fatalf("抓取目录: %v", err)
	}
	if len(catalog.Versions) != 2 {
		t.Fatalf("条目数=%d, want 2", len(catalog.Versions))
	}
	first := catalog.Versions[0]
	if first.Channel != "beta" || first.Version != "v2.5.1-beta" || first.Tag != "v2.5.1-beta" || first.ImageRef != "r/lb:v2.5.1-beta" ||
		first.ImageDigest != "sha256:"+strings.Repeat("a", 64) || first.SignatureB64 != "c2ln" || first.Theme != "主题。" ||
		len(first.Notes) != 1 || first.PublishedAt != "2026-12-20" {
		t.Fatalf("首条解析不符: %+v", first)
	}
	if catalog.Versions[1].ImageDigest != "" || catalog.Versions[1].SignatureB64 != "" {
		t.Fatalf("未签名的旧条目应保持空镜像字段: %+v", catalog.Versions[1])
	}
}

// 目录地址是 https 时不跟随把请求降到明文的跳转：清单本身有签名，但目录里的版本号与更新
// 说明不在签名内，明文一跳就能被换掉（独立安全复审提出）。起始就是 http 的地址（测试、本机
// 部署）与同为 https 的跳转不受影响。
func TestFetchOfficialCatalog_refusesRedirectThatLeavesHTTPS(t *testing.T) {
	plainHits := make(chan struct{}, 4)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		plainHits <- struct{}{}
		_, _ = w.Write([]byte(`{"versions":[]}`))
	}))
	t.Cleanup(plain.Close)
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+"/versions.json", http.StatusFound)
	}))
	t.Cleanup(secure.Close)
	trustTestCertificate(t, secure)

	_, err := fetchOfficialCatalog(context.Background(), secure.URL+"/versions.json")
	var uerr *Error
	if !errors.As(err, &uerr) || uerr.Key != ErrorCatalogUnavailable {
		t.Fatalf("离开 https 的跳转必须以 %s 失败，got %v", ErrorCatalogUnavailable, err)
	}
	select {
	case <-plainHits:
		t.Fatal("明文那一跳不得被请求")
	default:
	}
}

func TestFetchOfficialCatalog_followsRedirectsThatKeepTheScheme(t *testing.T) {
	entries := []map[string]any{{"channel": "stable", "version": "v9.9.9"}}
	final := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"versions": entries})
	}))
	t.Cleanup(final.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, final.URL+"/versions.json", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	// http → http（测试与本机部署的形态）照常跟随。
	catalog, err := fetchOfficialCatalog(context.Background(), redirector.URL+"/versions.json")
	if err != nil || len(catalog.Versions) != 1 || catalog.Versions[0].Version != "v9.9.9" {
		t.Fatalf("同协议跳转必须照常跟随，got %+v, err %v", catalog, err)
	}

	// https → https 照常跟随。
	secureFinal := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"versions": entries})
	}))
	t.Cleanup(secureFinal.Close)
	secureRedirector := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secureFinal.URL+"/versions.json", http.StatusFound)
	}))
	t.Cleanup(secureRedirector.Close)
	trustTestCertificate(t, secureRedirector)
	catalog, err = fetchOfficialCatalog(context.Background(), secureRedirector.URL+"/versions.json")
	if err != nil || len(catalog.Versions) != 1 || catalog.Versions[0].Version != "v9.9.9" {
		t.Fatalf("https → https 跳转必须照常跟随，got %+v, err %v", catalog, err)
	}
}

// trustTestCertificate 让目录客户端信任测试用 TLS 服务；两个测试服务共用同一套测试证书。
func trustTestCertificate(t *testing.T, srv *httptest.Server) {
	t.Helper()
	previous := catalogHTTPClient.Transport
	catalogHTTPClient.Transport = srv.Client().Transport
	t.Cleanup(func() { catalogHTTPClient.Transport = previous })
}

func TestFetchOfficialCatalog_failuresAreCatalogUnavailable(t *testing.T) {
	closed := httptest.NewServer(http.NotFoundHandler())
	closedURL := closed.URL + "/versions.json"
	closed.Close()
	cases := []struct {
		name    string
		url     string
		handler http.HandlerFunc
	}{
		{"连接不上", closedURL, nil},
		{"HTTP 500", "", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", http.StatusInternalServerError) }},
		{"不是 JSON", "", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>blocked</html>")) }},
		{"超过大小上限", "", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"versions":[` + strings.Repeat(" ", maxCatalogBytes) + `]}`))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := tc.url
			if url == "" {
				url = serveCatalog(t, nil, tc.handler)
			}
			start := time.Now()
			_, err := fetchOfficialCatalog(context.Background(), url)
			var uerr *Error
			if !errors.As(err, &uerr) || uerr.Key != ErrorCatalogUnavailable {
				t.Fatalf("目录取不到必须以 %s 失败，got %v", ErrorCatalogUnavailable, err)
			}
			if uerr.Cause == nil {
				t.Fatal("原因要留给运维日志（不外露给界面）")
			}
			if time.Since(start) > 4*time.Second {
				t.Fatalf("失败必须快速返回（5s 超时以内），耗时 %v", time.Since(start))
			}
		})
	}
}

func TestOfficialCatalog_newestPicksOnlyTheChannel(t *testing.T) {
	entry := func(channel, version string) catalogEntry { return catalogEntry{Channel: channel, Version: version} }
	catalog := officialCatalog{Versions: []catalogEntry{
		entry("stable", "v2.4.6"), entry("beta", "v2.5.0-beta"), entry("retired", "v9.9.9"), entry("beta", "v2.4.5-beta"), entry("beta", "v2.5.1-beta"),
		entry("stable", "v2.4.5"),
	}}
	cases := []struct{ channel, want string }{{"beta", "v2.5.1-beta"}, {"stable", "v2.4.6"}}
	for _, tc := range cases {
		got, ok := catalog.newest(tc.channel)
		if !ok || got.Version != tc.want {
			t.Fatalf("通道 %s 的最新一条=%q（found=%v），want %q（按版本比较，不按数组顺序；retired 不参与）", tc.channel, got.Version, ok, tc.want)
		}
	}
	if _, ok := catalog.newest("nightly"); ok {
		t.Fatal("目录里没有的通道不得凭空选出一个条目")
	}
}

// 版本目录的版本文法门：不可解析的版本条目在目录进入消费面前被剔除并逐条留痕。
// 否则同通道第一条畸形版本会占据 newest——检查升级与替从节点列版本都以「已是
// 最新」结束，ManifestFor 对合法版本报选项不存在，该通道全部合法更新被隐藏。
func TestOfficialCatalog_unparseableEntriesNeverOccupyNewest(t *testing.T) {
	// Given 同通道第一条版本字段不可解析（发布脚本缺陷或目录被篡改），其后是合法的新版本。
	var warnings []string
	previous := catalogWarnLog
	catalogWarnLog = func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }
	t.Cleanup(func() { catalogWarnLog = previous })
	url := serveCatalog(t, []map[string]any{
		{"channel": "stable", "version": "garbage"},
		{"channel": "stable", "version": "v2.5.0", "tag": "v2.5.0"},
	}, nil)

	// When the node fetches the catalog.
	catalog, err := fetchOfficialCatalog(context.Background(), url)
	if err != nil {
		t.Fatalf("抓取目录: %v", err)
	}

	// Then the malformed entry is skipped with a trace and the valid version wins.
	entry, ok := catalog.newest(ChannelStable)
	if !ok || entry.Version != "v2.5.0" {
		t.Fatalf("不可解析条目占据了最新位: got %q (found=%v), want v2.5.0", entry.Version, ok)
	}
	if len(catalog.Versions) != 1 {
		t.Fatalf("不可解析条目应被剔除: %d 条", len(catalog.Versions))
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "garbage") {
		t.Fatalf("跳过畸形条目必须留痕: %q", warnings)
	}
}

// Given 同通道畸形条目在前、合法新版本在后（版本文法门把畸形条目挡在消费面外）。
// When 检查升级、替从节点列可选版本、替从节点取选定清单。
// Then 三条链都只认合法新版本：不再「已是最新」，合法清单取得到。
func TestServiceCheckAndManifestFor_skipsUnparseableEntriesAndReachValidUpdate(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	garbage := signedCatalogEntry(t, private, "stable", "garbage")
	url := serveCatalog(t, []map[string]any{garbage, signedCatalogEntry(t, private, "stable", "v2.5.0")}, nil)
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", url, true)

	result, err := service.Check(context.Background())
	if err != nil {
		t.Fatalf("检查升级: %v", err)
	}
	if len(result.Options) != 1 || result.Options[0].Version != "v2.5.0" {
		t.Fatalf("畸形条目不得把合法更新挡成「已是最新」: %+v", result.Options)
	}

	options, err := service.OptionsFor(context.Background(), "v2.4.6", "")
	if err != nil {
		t.Fatalf("替从节点列版本: %v", err)
	}
	if len(options.Options) != 1 || options.Options[0].Version != "v2.5.0" {
		t.Fatalf("替从节点列版本应列出合法新版本: %+v", options.Options)
	}

	manifest, err := service.ManifestFor(context.Background(), "v2.4.6", ChannelStable, "v2.5.0")
	if err != nil {
		t.Fatalf("合法版本必须取得到清单: %v", err)
	}
	if manifest.Version != "v2.5.0" {
		t.Fatalf("清单版本=%q, want v2.5.0", manifest.Version)
	}
}

func TestServiceCheck_listsNewerStableAndBetaWithBoundTokens(t *testing.T) {
	// Given a compose-shaped node on v2.4.5 and a catalog whose newest stable and newest beta are both newer and signed.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	url := serveCatalog(t, []map[string]any{
		signedCatalogEntry(t, private, "beta", "v2.5.0-beta"),
		signedCatalogEntry(t, private, "stable", "v2.4.5"),
		signedCatalogEntry(t, private, "stable", "v2.4.6"),
		signedCatalogEntry(t, private, "beta", "v2.4.6-beta"),
	}, nil)
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.5", url, true)

	// When the user triggers the check.
	result, err := service.Check(context.Background())

	// Then exactly one option per channel is offered, stable first, each ready with its own notes and token.
	if err != nil {
		t.Fatalf("检查失败: %v", err)
	}
	if result.CurrentVersion != "v2.4.5" || len(result.Options) != 2 {
		t.Fatalf("应得到当前版本与两个可选项: %+v", result)
	}
	stable, beta := result.Options[0], result.Options[1]
	if stable.Channel != "stable" || stable.Version != "v2.4.6" || beta.Channel != "beta" || beta.Version != "v2.5.0-beta" {
		t.Fatalf("选项顺序与内容不符（正式版在前）: %+v", result.Options)
	}
	for _, option := range result.Options {
		if option.Theme != "主题甲、主题乙。" || len(option.Notes) != 2 || option.PublishedAt != "2026-12-20" {
			t.Fatalf("更新主题/说明/日期应随选项返回（界面展示用）: %+v", option)
		}
		if !option.Preflight.Ready || len(option.Preflight.PreflightToken) != 64 || option.Preflight.TargetVersion != option.Version {
			t.Fatalf("已签名的新版本应得到 Ready 的结论与令牌: %+v", option.Preflight)
		}
		for _, check := range option.Preflight.Checks {
			if check.Status != "passed" {
				t.Fatalf("全部检查项应通过: %+v", option.Preflight.Checks)
			}
		}
	}
	if stable.Preflight.PreflightToken == beta.Preflight.PreflightToken {
		t.Fatal("两个选项的令牌必须不同：令牌绑定到各自的清单")
	}
	// Each token starts exactly the version it reviewed.
	if manifest, err := service.Candidate(stable.Preflight.PreflightToken); err != nil || manifest.Version != "v2.4.6" || manifest.Channel != "stable" {
		t.Fatalf("正式版令牌应绑定正式版清单: %v %+v", err, manifest)
	}
	if manifest, err := service.Candidate(beta.Preflight.PreflightToken); err != nil || manifest.Version != "v2.5.0-beta" || manifest.Channel != "beta" {
		t.Fatalf("beta 令牌应绑定 beta 清单: %v %+v", err, manifest)
	}
}

func TestServiceCheck_crossChannelVersionsAreUpgradeable(t *testing.T) {
	// 检查更新不区分通道（2026-12-21 用户裁定）：稳定版节点可以看到并升级到更新的 beta，
	// beta 节点可以看到并升级到更新的正式版（转正）。
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public().(ed25519.PublicKey)
	t.Run("稳定版节点升级到更新的 beta", func(t *testing.T) {
		url := serveCatalog(t, []map[string]any{signedCatalogEntry(t, private, "beta", "v2.5.0-beta")}, nil)
		service := newCatalogServiceForTest(t, public, "v2.4.6", url, true)
		result, err := service.Check(context.Background())
		if err != nil || len(result.Options) != 1 || result.Options[0].Channel != "beta" || !result.Options[0].Preflight.Ready {
			t.Fatalf("稳定版节点应得到可升级的 beta 选项: %v %+v", err, result)
		}
	})
	t.Run("beta 节点转正到更新的正式版", func(t *testing.T) {
		url := serveCatalog(t, []map[string]any{signedCatalogEntry(t, private, "stable", "v2.5.0")}, nil)
		service := newCatalogServiceForTest(t, public, "v2.5.0-beta", url, true)
		result, err := service.Check(context.Background())
		if err != nil || len(result.Options) != 1 || result.Options[0].Channel != "stable" || !result.Options[0].Preflight.Ready {
			t.Fatalf("beta 节点应得到可升级的正式版选项（v2.5.0 高于 v2.5.0-beta）: %v %+v", err, result)
		}
	})
}

func TestServiceCheck_onlyNewerEntriesBecomeOptions(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := private.Public().(ed25519.PublicKey)
	cases := []struct {
		name, current string
		entries       []map[string]any
		wantChannels  []string
	}{
		{"同版本与更旧的版本不算更新", "v2.5.0", []map[string]any{signedCatalogEntry(t, private, "stable", "v2.5.0"), signedCatalogEntry(t, private, "beta", "v2.5.1-beta")}, []string{"beta"}},
		{"只列出更新的那个通道", "v2.4.6", []map[string]any{signedCatalogEntry(t, private, "stable", "v2.4.5"), signedCatalogEntry(t, private, "beta", "v2.5.0-beta")}, []string{"beta"}},
		{"目录里的条目都不比当前新", "v2.5.1-beta", []map[string]any{signedCatalogEntry(t, private, "stable", "v2.5.0"), signedCatalogEntry(t, private, "beta", "v2.5.1-beta")}, nil},
		{"目录里没有正式版条目", "v2.4.6", []map[string]any{signedCatalogEntry(t, private, "beta", "v2.5.0-beta")}, []string{"beta"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := serveCatalog(t, tc.entries, nil)
			service := newCatalogServiceForTest(t, public, tc.current, url, true)
			result, err := service.Check(context.Background())
			if len(tc.wantChannels) == 0 {
				var uerr *Error
				if !errors.As(err, &uerr) || uerr.Key != ErrorNoNewerVersion {
					t.Fatalf("没有比当前新的版本时应返回 %s，got %v", ErrorNoNewerVersion, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("检查失败: %v", err)
			}
			var got []string
			for _, option := range result.Options {
				got = append(got, option.Channel)
			}
			if strings.Join(got, ",") != strings.Join(tc.wantChannels, ",") {
				t.Fatalf("选项通道=%v, want %v", got, tc.wantChannels)
			}
		})
	}
}

func TestServiceCheck_untrustedNewerEntryIsANotReadyOption(t *testing.T) {
	// Given the newest entry of a channel is newer but its manifest cannot be trusted.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := signedCatalogEntry(t, private, "stable", "v2.5.0")
	for _, key := range []string{"image_ref", "image_digest", "signature_b64", "tag"} {
		delete(unsigned, key)
	}
	tampered := signedCatalogEntry(t, private, "stable", "v2.5.0")
	tampered["image_digest"] = "sha256:" + strings.Repeat("b", 64) // 签名后摘要被换掉
	foreignKey := signedCatalogEntry(t, private, "stable", "v2.5.0")
	digest := lazysoftsig.ReleaseDigest("stable", "v2.5.0", "v2.5.0", catalogImageRefForTest("v2.5.0"), "sha256:"+strings.Repeat("a", 64))
	foreignKey["signature_b64"] = base64.StdEncoding.EncodeToString(ed25519.Sign(other, digest))
	cases := map[string]map[string]any{
		"目录条目还没签名": unsigned,
		"签名后被改":    tampered,
		"不是官方密钥签的": foreignKey,
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			url := serveCatalog(t, []map[string]any{entry}, nil)
			service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", url, true)

			result, err := service.Check(context.Background())

			// Then the user still learns a newer version exists (manual upgrade stays possible),
			// but nothing is offered to start: no token, and the manifest check is the failed one.
			if err != nil {
				t.Fatalf("不可信清单是「不可在线升级」的选项，不是服务端故障: %v", err)
			}
			option := optionByChannel(result, "stable")
			if option == nil || option.Version != "v2.5.0" || len(option.Notes) != 2 {
				t.Fatalf("仍要告诉用户有新版本与更新说明: %+v", result)
			}
			report := option.Preflight
			if report.Ready || report.PreflightToken != "" {
				t.Fatalf("不得 Ready、不得签发令牌: %+v", report)
			}
			var signed Check
			for _, check := range report.Checks {
				if check.Key == "upgrade.checkSignedManifest" {
					signed = check
				}
			}
			if signed.Key == "" || signed.Status != "failed" {
				t.Fatalf("签名检查项应存在且为 failed: %+v", report.Checks)
			}
		})
	}
}

func TestServiceCheck_catalogUnreachable(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", "http://127.0.0.1:1/versions.json", true)
	result, err := service.Check(context.Background())
	var uerr *Error
	if !errors.As(err, &uerr) || uerr.Key != ErrorCatalogUnavailable {
		t.Fatalf("目录取不到应以 %s 失败（界面走顶部提示），got %v", ErrorCatalogUnavailable, err)
	}
	if len(result.Options) != 0 {
		t.Fatal("目录都取不到时不得给出任何可选项")
	}
}

func TestServiceCheck_singleContainerKeepsOptionsNotReadyWithNotes(t *testing.T) {
	// Given a node started with docker run (no guardian heartbeat) and a newer signed entry.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	url := serveCatalog(t, []map[string]any{signedCatalogEntry(t, private, "stable", "v2.5.0")}, nil)
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", url, false)

	result, err := service.Check(context.Background())

	// Then the newer version and its notes are shown, with the shape check explaining why it cannot start.
	if err != nil {
		t.Fatalf("单容器形态是「不可在线升级」的选项: %v", err)
	}
	option := optionByChannel(result, "stable")
	if option == nil || option.Preflight.Ready || option.Preflight.PreflightToken != "" || option.Preflight.RuntimeShape != ShapeNonCompose {
		t.Fatalf("单容器不得 Ready: %+v", result)
	}
	if option.Version != "v2.5.0" || len(option.Notes) != 2 {
		t.Fatalf("仍要显示新版本与更新说明（手工升级入口）: %+v", option)
	}
}

func TestServicePreflight_rejectsUnknownReleaseChannel(t *testing.T) {
	// 通道不再必须等于节点所在通道，但只认正式版与 beta 两个已知通道。
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := newCatalogServiceForTest(t, private.Public().(ed25519.PublicKey), "v2.4.6", "", true)
	manifest := Manifest{Channel: "nightly", Version: "v9.9.9", Tag: "v9.9.9", ImageRef: "r/lb:v9.9.9", ImageDigest: "sha256:" + strings.Repeat("a", 64)}
	digest := lazysoftsig.ReleaseDigest(manifest.Channel, manifest.Version, manifest.Tag, manifest.ImageRef, manifest.ImageDigest)
	manifest.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	report, err := service.Preflight(manifest)
	var uerr *Error
	if !errors.As(err, &uerr) || uerr.Key != ErrorManifestInvalid || report.PreflightToken != "" {
		t.Fatalf("未知通道的清单必须按 upgrade.manifestInvalid 拒绝: %v %+v", err, report)
	}
	if _, err := service.CreatePlan(manifest, []byte("backup")); !errors.As(err, &uerr) || uerr.Key != ErrorManifestInvalid {
		t.Fatalf("未知通道的清单不得落盘: %v", err)
	}
}

// Given 官网目录里有比「另一个节点」更新的正式版与测试版。
// When 主节点替那个节点列可选版本（OptionsFor）。
// Then 只按那个节点的版本筛选（不看主节点自己的版本），清单逐个验签，结论只含主节点能判定
// 的事实——运行形态取该节点上报的值，不签发令牌：真正的预检由目标节点收到清单后自己做。
func TestOptionsFor_listsNewerVersionsForAnotherNode(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	catalog := serveCatalog(t, []map[string]any{signedCatalogEntry(t, private, "stable", "v2.5.0"), signedCatalogEntry(t, private, "beta", "v2.5.1-beta")}, nil)
	// 主节点自己已是 v9.9.9：不得因此把从节点的可选版本筛掉。
	service, err := NewService(Config{DataDir: t.TempDir(), CurrentVersion: "v9.9.9", ContainerName: "lazy-balancer",
		PublicKeyB64: base64.StdEncoding.EncodeToString(public), CatalogURL: catalog})
	if err != nil {
		t.Fatal(err)
	}

	// 从节点 v2.4.6、compose 形态：正式版与测试版各一条，都 Ready，且不签发令牌。
	result, err := service.OptionsFor(context.Background(), "v2.4.6", ShapeCompose)
	if err != nil {
		t.Fatalf("OptionsFor: %v", err)
	}
	if result.CurrentVersion != "v2.4.6" || len(result.Options) != 2 {
		t.Fatalf("result = %+v", result)
	}
	stable, beta := result.Options[0], result.Options[1]
	if stable.Channel != "stable" || stable.Version != "v2.5.0" || !stable.Preflight.Ready || stable.Preflight.PreflightToken != "" || stable.Preflight.RuntimeShape != ShapeCompose {
		t.Fatalf("stable option = %+v", stable)
	}
	if beta.Channel != "beta" || beta.Version != "v2.5.1-beta" || !beta.Preflight.Ready {
		t.Fatalf("beta option = %+v", beta)
	}
	if stable.Preflight.TargetVersion != "v2.5.0" || stable.Preflight.ImageDigest != "sha256:"+strings.Repeat("a", 64) {
		t.Fatalf("option must carry the signed image facts for display: %+v", stable.Preflight)
	}

	// 单容器形态的从节点：仍列出，但运行形态检查项 failed、不 Ready。
	result, err = service.OptionsFor(context.Background(), "v2.4.6", ShapeNonCompose)
	if err != nil || len(result.Options) != 2 || result.Options[0].Preflight.Ready || !preflightHasCheck(result.Options[0].Preflight, "upgrade.checkRuntimeShape", "failed") {
		t.Fatalf("non-compose node must not be ready: %+v err=%v", result, err)
	}

	// 目标节点已是最新：没有可选版本，以 noNewerVersion 报告，而不是空列表的成功。
	var upgradeErr *Error
	if _, err := service.OptionsFor(context.Background(), "v9.9.9", ShapeCompose); !errors.As(err, &upgradeErr) || upgradeErr == nil || upgradeErr.Key != ErrorNoNewerVersion {
		t.Fatalf("up-to-date node must report %s, got %v", ErrorNoNewerVersion, err)
	}
}

// Given 目录里该通道最新的条目没有写入签名。
// When 替另一个节点列可选版本。
// Then 仍列出（手工升级入口），结论不可在线升级，签名检查项 failed。
func TestOptionsFor_unsignedNewestEntryIsListedAsNotReady(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(rand.Reader)
	unsigned := map[string]any{"channel": "stable", "version": "v2.6.0", "tag": "v2.6.0",
		"image_ref": "registry.example.test/lazysoft/lazy-balancer:v2.6.0", "image_digest": "sha256:" + strings.Repeat("b", 64)}
	catalog := serveCatalog(t, []map[string]any{signedCatalogEntry(t, private, "stable", "v2.5.0"), unsigned}, nil)
	service, err := NewService(Config{DataDir: t.TempDir(), CurrentVersion: "v1.0.0", ContainerName: "lazy-balancer",
		PublicKeyB64: base64.StdEncoding.EncodeToString(public), CatalogURL: catalog})
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.OptionsFor(context.Background(), "v2.4.6", ShapeCompose)
	if err != nil || len(result.Options) != 1 {
		t.Fatalf("result = %+v err=%v", result, err)
	}
	option := result.Options[0]
	if option.Version != "v2.6.0" || option.Preflight.Ready || !preflightHasCheck(option.Preflight, "upgrade.checkSignedManifest", "failed") {
		t.Fatalf("unsigned newest entry must be listed as not ready: %+v", option)
	}
}

func preflightHasCheck(report Preflight, key, status string) bool {
	for _, check := range report.Checks {
		if check.Key == key && check.Status == status {
			return true
		}
	}
	return false
}
