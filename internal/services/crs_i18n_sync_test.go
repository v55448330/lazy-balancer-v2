package services

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCRSI18nSyncFetchValidateAndCache(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CRSI18N_CACHE_DIR_OVERRIDE", dir)
	// 用显式缓存路径缝避免触碰真实数据目录
	SetCRSI18nCachePathForTest(filepath.Join(dir, "crs-i18n-zh.json"))
	defer SetCRSI18nCachePathForTest("")
	ResetCRSI18nCacheForTest()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/crs-i18n/zh" || r.Header.Get("Authorization") != "" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"crs_version": "v4.28.1",
			"count":       2,
			"messages": map[string]string{
				"Brand New Rule Title": "新规则中文标题",
				"SQL Injection":        "SQL 注入攻击",
			},
		})
	}))
	defer srv.Close()

	n, err := FetchAndCacheCRSI18nZh(context.Background(), srv.URL, "v4.28.1")
	if err != nil || n != 2 {
		t.Fatalf("fetch n=%d err=%v", n, err)
	}
	got := CachedCRSI18nZh()
	if got["Brand New Rule Title"] != "新规则中文标题" {
		t.Fatalf("cached map missing fetched translation: %v", got)
	}
	// 空结果收缩保护：云端返回 0 条时不得把非空缓存清空。
	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"crs_version": "v4.28.2", "count": 0, "messages": map[string]string{}})
	}))
	defer emptySrv.Close()
	if _, err := FetchAndCacheCRSI18nZh(context.Background(), emptySrv.URL, "v4.28.2"); err == nil {
		t.Fatal("empty messages response must not overwrite non-empty cache")
	}
	if CachedCRSI18nZh()["Brand New Rule Title"] != "新规则中文标题" {
		t.Fatal("non-empty cache was wiped by empty response")
	}

	// 非法内容拒绝（英文译文冒充中文/含禁用字符）且不污染缓存。
	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"crs_version": "v4.28.3", "count": 1, "messages": map[string]string{"Foo": "English only"}})
	}))
	defer badSrv.Close()
	if _, err := FetchAndCacheCRSI18nZh(context.Background(), badSrv.URL, "v4.28.3"); err == nil {
		t.Fatal("non-Han translation must be rejected")
	}
	// 进程内缓存重置后仍能从磁盘持久缓存读回。
	ResetCRSI18nCacheForTest()
	if CachedCRSI18nZh()["Brand New Rule Title"] != "新规则中文标题" {
		t.Fatal("persisted cache file not reloaded from disk")
	}
	if _, err := os.Stat(filepath.Join(dir, "crs-i18n-zh.json")); err != nil {
		t.Fatalf("cache file missing on disk: %v", err)
	}
}

func SetCRSI18nCachePathForTest(p string) {
	crsI18nMu.Lock()
	crsI18nPath = p
	crsI18nMu.Unlock()
}

func ResetCRSI18nCacheForTest() {
	crsI18nMu.Lock()
	crsI18nMem = nil
	crsI18nMemVer = ""
	crsI18nLoaded = false
	crsI18nLastFetch = time.Time{}
	crsI18nMu.Unlock()
}
