package handlers

import (
	"io"
	"sync/atomic"

	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/taskengine"
)

// 备份导入提交后，面板 IP2Region searcher 必须与已提交的库状态一致（v4 与 v6 同一
// 套判据）。导入对 Caddy 是无条件强制重载，但面板 searcher 此前没有任何入口重建：
// 导入只改了 v6 开关行（文件未变）时，面板 IPv6 查询停在旧形态，等 30s 节拍才收敛。
func TestConfigImport_commitConvergesIP2RegionPanelSearcher(t *testing.T) {
	for _, tt := range []struct {
		name       string
		stale      bool
		wantCalled int
	}{
		{name: "来源形态已过期：提交后重建", stale: true, wantCalled: 1},
		{name: "来源形态未变：不重建", stale: false, wantCalled: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			withIsolatedGlobal(t)
			h := newBackupTestHandlers(t) // 默认 caddy stub 接受 /load → commit 成功
			g := newBackupSectionRouter(h)
			crsDir, _ := overrideTestWafPaths(t)
			t.Cleanup(services.ResetIP2RegionSearcherForTest)
			if _, err := db.DB.Exec(`INSERT INTO users (id,username,password_hash,role,is_enabled) VALUES (6,'local-admin-ip2r','hash','admin',1)`); err != nil {
				t.Fatalf("seed local admin: %v", err)
			}
			if err := os.MkdirAll(filepath.Join(crsDir, "rules"), 0o755); err != nil {
				t.Fatal(err)
			}
			for path, payload := range map[string]string{
				filepath.Join(crsDir, "VERSION"):                   "v4.29.0\n",
				filepath.Join(crsDir, "rules", "REQUEST-901.conf"): "SecRule a\n",
			} {
				if err := os.WriteFile(path, []byte(payload), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			taskengine.SetLogDir(t.TempDir())
			t.Cleanup(func() { taskengine.SetLogDir("") })

			called := 0
			oldStale, oldConverge := importIP2RegionStale, importIP2RegionConverge
			importIP2RegionStale = func() bool { return tt.stale }
			importIP2RegionConverge = func() error { called++; return nil }
			t.Cleanup(func() { importIP2RegionStale, importIP2RegionConverge = oldStale, oldConverge })

			rec := httptest.NewRecorder()
			g.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/config/export?sections=rules,waf_files", nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("export status=%d body=%s", rec.Code, rec.Body.String())
			}
			// When 导入提交成功
			importRec := postLbbakImport(g, t, rec.Body.Bytes(), "?sections=rules,waf_files")
			if importRec.Code != http.StatusOK {
				t.Fatalf("import status=%d body=%s, want 200", importRec.Code, importRec.Body.String())
			}
			// Then 面板 searcher 在提交这一刻按已提交状态收敛（不等节拍对账）
			if called != tt.wantCalled {
				t.Fatalf("导入提交后面板 searcher 重建次数=%d, want %d", called, tt.wantCalled)
			}
		})
	}
}

// 导入对 Caddy 的「强制重载」发生在提交之前、按事务视图渲染，但 xdb_v6_path 的发射
// 判据（IsIP2RegionV6Enabled）读的是已提交视图——备份里的 v6 开关与当前不同时，提交
// 后 Caddy 停在导入前的开关。提交后开关有变化就必须再按已提交视图重载一次。
func TestConfigImport_reloadsCaddyWhenV6FlagFlips(t *testing.T) {
	for _, tt := range []struct {
		name         string
		backupFlag   int
		wantExtraHit int
	}{
		{name: "备份开关与当前相同：不额外重载", backupFlag: 0, wantExtraHit: 0},
		{name: "备份打开开关：提交后按已提交视图再重载一次", backupFlag: 1, wantExtraHit: 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			withIsolatedGlobal(t)
			h := newBackupTestHandlers(t)
			seedAdminShared(t)
			g := newBackupSectionRouter(h)
			crsDir, xdbPath := overrideTestWafPaths(t)
			t.Cleanup(services.ResetIP2RegionSearcherForTest)
			var loads atomic.Int32
			var lastBody atomic.Value // 最后一次 /load 的正文
			counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path == "/load" {
					loads.Add(1)
					body, _ := io.ReadAll(r.Body)
					lastBody.Store(body)
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
			}))
			t.Cleanup(counting.Close)
			h.caddyService = services.NewCaddyService(counting.URL)
			lkgPath := filepath.Join(t.TempDir(), "last-good.json")
			h.caddyService.SetLastGoodPath(lkgPath)

			if err := os.MkdirAll(filepath.Join(crsDir, "rules"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(crsDir, "VERSION"), []byte("v4.29.0\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(crsDir, "rules", "REQUEST-901.conf"), []byte("SecRule a\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(xdbPath, validXdbBytes(t), 0o644); err != nil {
				t.Fatal(err)
			}
			bundle := services.BuildWafFileBundle()
			if bundle == nil || len(bundle.CRSTarGz) == 0 || len(bundle.Xdb) == 0 {
				t.Fatal("fixture must contain CRS and XDB payloads")
			}
			if _, err := db.DB.Exec(`UPDATE security_ip2region_version SET v6_enabled=0 WHERE id=1`); err != nil {
				t.Fatal(err)
			}
			backup := buildBackup(t, backupFixtureOptions{Sections: []string{"security"}, Tables: map[string][]map[string]any{
				"security_ip2region_version": {{"id": 1, "version": "v3.17.0", "auto_update": 0, "v6_enabled": tt.backupFlag}},
			}, Config: nil})
			payload, err := buildLbbakPayload([]byte(backup), bundle)
			if err != nil {
				t.Fatal(err)
			}
			loads.Store(0)
			response := postLbbakImport(g, t, payload, "")
			if response.Code != http.StatusOK {
				t.Fatalf("import status=%d body=%s, want 200", response.Code, response.Body.String())
			}
			var stored int
			if err := db.DB.QueryRow(`SELECT COALESCE(v6_enabled,0) FROM security_ip2region_version WHERE id=1`).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if stored != tt.backupFlag {
				t.Fatalf("前置不成立：导入后开关=%d, want %d", stored, tt.backupFlag)
			}
			// 事务视图内的一次 /load 是既有行为；开关翻转时提交后必须再按已提交视图重载一次
			if got := int(loads.Load()); got != 1+tt.wantExtraHit {
				t.Fatalf("/load 次数=%d, want %d（提交后 xdb_v6_path 仍按导入前的开关渲染）", got, 1+tt.wantExtraHit)
			}
			// LKG 恒为已提交视图：等于最后一次被 Caddy 接受的正文，不被提交前的旧字节覆盖
			lkg, err := os.ReadFile(lkgPath)
			if err != nil {
				t.Fatalf("read last-known-good: %v", err)
			}
			if applied := lastBody.Load().([]byte); string(lkg) != string(applied) {
				t.Fatalf("last-known-good 不等于最后一次 /load 正文（提交后重载的字节被提交前字节覆盖）")
			}
		})
	}
}
