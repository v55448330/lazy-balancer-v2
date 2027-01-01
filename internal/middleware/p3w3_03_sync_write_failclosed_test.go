package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
)

func runP3DegradedMasterWrite(t *testing.T, method, path, updateSQL string) (status int, verBefore, verAfter int) {
	t.Helper()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("db.Initialize: %v", err)
	}
	defer func() {
		_ = db.Close()
		restoreTestDBHandles(oldDB, oldMetricsDB, oldAuditDB)
	}()
	database := db.DB
	if _, err := database.Exec(`UPDATE global_config SET is_master=1, cluster_version=7 WHERE id=1`); err != nil {
		t.Fatalf("set master role: %v", err)
	}
	if _, err := database.Exec(`DROP TABLE users`); err != nil {
		t.Fatalf("drop users to force trigger install failure: %v", err)
	}

	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(clusterVersionMiddleware(database))
	r.Handle(method, path, func(c *gin.Context) {
		if updateSQL != "" {
			if _, err := database.Exec(updateSQL); err != nil {
				c.Status(http.StatusInternalServerError)
				return
			}
		}
		c.Status(http.StatusNoContent)
	})

	readVer := func() int {
		var v int
		if err := database.QueryRow(`SELECT COALESCE(cluster_version,0) FROM global_config WHERE id=1`).Scan(&v); err != nil {
			t.Fatalf("read cluster_version: %v", err)
		}
		return v
	}
	verBefore = readVer()
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
	verAfter = readVer()
	return rec.Code, verBefore, verAfter
}

// 写 global_config 同步 OF 列的四个设置路由在触发器降级的主节点必须 fail-closed 返回 500 且不写库。
func TestP3GlobalConfigWriteRoutesFailClosedOnDegradedMaster(t *testing.T) {
	cases := []struct {
		path string
		sql  string
	}{
		{"/api/v1/settings/cloud-backup", `UPDATE global_config SET cloud_backup_keep=COALESCE(cloud_backup_keep,14)+1 WHERE id=1`},
		{"/api/v1/license/managed-defense/auto-update", `UPDATE global_config SET lazysoft_rule_packs_auto_update=CASE WHEN COALESCE(lazysoft_rule_packs_auto_update,1)=1 THEN 0 ELSE 1 END WHERE id=1`},
		{"/api/v1/license/managed-defense/schedule", `UPDATE global_config SET lazysoft_schedule_days='2,4,6' WHERE id=1 AND COALESCE(lazysoft_schedule_days,'')<>'2,4,6'`},
		{"/api/v1/license/cloud-opt-in", `UPDATE global_config SET cloud_backup_enabled=CASE WHEN COALESCE(cloud_backup_enabled,1)=1 THEN 0 ELSE 1 END WHERE id=1`},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			if !isSynchronizedWrite(http.MethodPut, tc.path) {
				t.Errorf("isSynchronizedWrite(PUT, %s)=false, want true (writes global_config synced columns)", tc.path)
			}
			status, v0, v1 := runP3DegradedMasterWrite(t, http.MethodPut, tc.path, tc.sql)
			if status != http.StatusInternalServerError {
				t.Errorf("degraded master PUT %s returned status=%d (cluster_version %d->%d), want fail-closed 500 without executing write SQL", tc.path, status, v0, v1)
			}
		})
	}
}

// 对照：既有同步写路由在降级主节点仍返回 500；非写方法与未登记本地路径不被误判为同步写。
func TestP3SynchronizedWriteKnownRouteControl(t *testing.T) {
	if !isSynchronizedWrite(http.MethodPut, "/api/v1/settings/auto-backup") {
		t.Fatal("control: PUT /api/v1/settings/auto-backup should already be classified as synchronized write")
	}
	if isSynchronizedWrite(http.MethodGet, "/api/v1/settings/cloud-backup") {
		t.Fatal("GET /api/v1/settings/cloud-backup must not be classified as synchronized write")
	}
	if isSynchronizedWrite(http.MethodPost, "/api/v1/security/overview/threat-screen/lease") {
		t.Fatal("threat-screen lease proxy POST must not be classified as synchronized write")
	}
	status, v0, v1 := runP3DegradedMasterWrite(t, http.MethodPut, "/api/v1/settings/auto-backup", `UPDATE global_config SET auto_backup_keep=COALESCE(auto_backup_keep,7)+1 WHERE id=1`)
	if status != http.StatusInternalServerError || v0 != v1 {
		t.Fatalf("control degraded master PUT /api/v1/settings/auto-backup: status=%d cluster_version %d->%d, want 500 and unchanged version", status, v0, v1)
	}
}
