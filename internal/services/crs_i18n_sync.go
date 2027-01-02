package services

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"lazy-balancer-v2/internal/atomicfile"
	"lazy-balancer-v2/internal/db"
)

// CRS 规则标题中文翻译在线同步（只读公开静态 JSON，不带任何凭据与节点数据）：
// 拉取运营站按规则库版本发布的翻译快照落本地缓存；接口只读缓存秒回，内置表作离线兜底。

type crsI18nSnapshot struct {
	CRSVersion string            `json:"crs_version"`
	Messages   map[string]string `json:"messages"`
}

var (
	crsI18nMu        sync.RWMutex
	crsI18nMem       map[string]string
	crsI18nMemVer    string
	crsI18nLoaded    bool
	crsI18nPath      string
	crsI18nLastFetch time.Time
)

func crsI18nCacheFilePath() string {
	return crsI18nCachePathUnlocked()
}

// crsI18nCachePathUnlocked 调用方须已持有 crsI18nMu（读或写锁均可），禁止内部再加锁防同 goroutine 重入死锁。
func crsI18nCachePathUnlocked() string {
	p := crsI18nPath
	if p != "" {
		return p
	}
	dir := db.DataDir()
	if dir == "" {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "crs-i18n-zh.json")
}

func validCRSTranslationPair(k, v string) bool {
	if strings.TrimSpace(k) == "" || k != cleanCRSSyncSpace(k) {
		return false
	}
	if strings.TrimSpace(v) == "" || v != strings.TrimSpace(v) || len([]rune(v)) > 200 {
		return false
	}
	if strings.ContainsAny(v, "\r\n\t「」") {
		return false
	}
	for _, r := range v {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func cleanCRSSyncSpace(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, "\u00a0", " ")), " ")
}

func readDiskCRSI18nLocked(path string) (map[string]string, string) {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) == 0 {
		return nil, ""
	}
	var snap crsI18nSnapshot
	if json.Unmarshal(raw, &snap) != nil || len(snap.Messages) == 0 {
		return nil, ""
	}
	out := make(map[string]string, len(snap.Messages))
	for k, v := range snap.Messages {
		if validCRSTranslationPair(k, v) {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil, ""
	}
	return out, snap.CRSVersion
}

// CachedCRSI18nZh 返回当前本地缓存的远程翻译表副本（永不返回 nil，无缓存时空 map）。
func CachedCRSI18nZh() map[string]string {
	crsI18nMu.Lock()
	defer crsI18nMu.Unlock()
	if !crsI18nLoaded {
		crsI18nMem, crsI18nMemVer = readDiskCRSI18nLocked(crsI18nCachePathUnlocked())
		crsI18nLoaded = true
	}
	out := make(map[string]string, len(crsI18nMem))
	for k, v := range crsI18nMem {
		out[k] = v
	}
	return out
}

func CachedCRSI18nVersion() string {
	crsI18nMu.Lock()
	defer crsI18nMu.Unlock()
	if !crsI18nLoaded {
		crsI18nMem, crsI18nMemVer = readDiskCRSI18nLocked(crsI18nCachePathUnlocked())
		crsI18nLoaded = true
	}
	return crsI18nMemVer
}

// FetchAndCacheCRSI18nZh 从指定云端源拉取指定规则库版本的公开中文标题快照并原子写缓存。
// 安全门：只接受 https 或回环 http；不带 Authorization/节点参数；拒绝非中文译文与禁用字符；
// 收缩保护：云端返回空表时不覆盖本地已有非空缓存。
func FetchAndCacheCRSI18nZh(ctx context.Context, cloudBaseURL, crsVersion string) (int, error) {
	base := strings.TrimRight(strings.TrimSpace(cloudBaseURL), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackHostForSync(u.Hostname()))) {
		return 0, fmt.Errorf("invalid cloud base url for crs i18n sync")
	}
	fetchURL := base + "/api/v1/crs-i18n/zh?version=" + url.QueryEscape(crsVersion)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fetchURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("crs i18n sync http status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return 0, err
	}
	var snap crsI18nSnapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return 0, fmt.Errorf("decode crs i18n snapshot: %w", err)
	}
	cleaned := make(map[string]string, len(snap.Messages))
	for k, v := range snap.Messages {
		if !validCRSTranslationPair(k, v) {
			return 0, errors.New("crs i18n snapshot contains invalid translation entry")
		}
		cleaned[k] = v
	}
	existing := CachedCRSI18nZh()
	if len(cleaned) == 0 {
		if len(existing) > 0 {
			return 0, errors.New("empty remote crs i18n snapshot rejected by shrink guard")
		}
		return 0, nil
	}
	ver := snap.CRSVersion
	if ver == "" {
		ver = crsVersion
	}
	data, err := json.Marshal(crsI18nSnapshot{CRSVersion: ver, Messages: cleaned})
	if err != nil {
		return 0, err
	}
	path := crsI18nCacheFilePath()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return 0, err
	}
	if err := atomicfile.WriteAtomic(path, data, 0o644); err != nil {
		return 0, err
	}
	crsI18nMu.Lock()
	crsI18nMem = cleaned
	crsI18nMemVer = ver
	crsI18nLoaded = true
	crsI18nMu.Unlock()
	Logf("info", "CRS 中文标题翻译缓存已更新：version=%s entries=%d", ver, len(cleaned))
	return len(cleaned), nil
}

func isLoopbackHostForSync(h string) bool {
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// MaybeRefreshCRSI18nZhAsync 后台节流刷新（30 分钟一次；仅在云端出站允许（持有云端凭据且云服务有效开启）时拉取；
// 无云端凭据的离线节点或云服务关闭节点跳过且绝不推进节流时间戳，保持零出站）。
func MaybeRefreshCRSI18nZhAsync(crsVersion string) {
	if !cloudOutboundAllowed() {
		return
	}
	crsI18nMu.Lock()
	if time.Since(crsI18nLastFetch) < 30*time.Minute {
		crsI18nMu.Unlock()
		return
	}
	crsI18nLastFetch = time.Now()
	crsI18nMu.Unlock()
	base := LazySoftCloudURL()
	if strings.TrimSpace(base) == "" {
		return
	}
	go func() {
		if !cloudOutboundAllowed() {
			return
		}
		ver := crsVersion
		if strings.TrimSpace(ver) == "" {
			if db.DB == nil {
				return
			}
			installed, err := readCurrentCRSVersion()
			if err != nil {
				Logf("debug", "CRS 中文标题刷新读取已安装版本失败: %v", err)
				return
			}
			ver = installed
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if _, err := FetchAndCacheCRSI18nZh(ctx, base, ver); err != nil {
			Logf("debug", "CRS 中文标题远程快照拉取跳过（保留本地缓存/内置表）: %v", err)
		}
	}()
}
