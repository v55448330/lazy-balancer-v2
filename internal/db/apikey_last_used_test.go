package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestCleanupExpiredRegistrationSecretsClearsDeliveredSecretAfterWindow(t *testing.T) {
	// Given
	database := openMigrationTestDB(t)
	if _, err := database.Exec(`CREATE TABLE nodes (id INTEGER PRIMARY KEY, registration_secret TEXT, registration_secret_expires_at DATETIME);
		INSERT INTO nodes VALUES (1,'expired',datetime('now','-1 second'));
		INSERT INTO nodes VALUES (2,'active',datetime('now','+1 hour'));
		CREATE TABLE global_config (id INTEGER PRIMARY KEY, is_master INTEGER);
		INSERT INTO global_config VALUES (1,1);`); err != nil {
		t.Fatal(err)
	}

	// When
	err := cleanupExpiredRegistrationSecrets(context.Background(), database)

	// Then
	if err != nil {
		t.Fatal(err)
	}
	var expired, active sql.NullString
	if err := database.QueryRow("SELECT registration_secret FROM nodes WHERE id=1").Scan(&expired); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRow("SELECT registration_secret FROM nodes WHERE id=2").Scan(&active); err != nil {
		t.Fatal(err)
	}
	if expired.Valid || !active.Valid || active.String != "active" {
		t.Fatalf("expired=%#v active=%#v", expired, active)
	}
}

// Close 关闭三句柄后必须清空包级句柄与 currentDB——
// 残留的已关闭 *sql.DB 会让后续 GetDB() 返回不可用句柄且在测试间泄漏；
// 重复 Close 必须幂等（nil 句柄跳过）。
func TestClose_clearsHandlesAndIsIdempotent(t *testing.T) {
	// Given
	dir := t.TempDir()
	oldDB, oldMetricsDB, oldAuditDB := DB, MetricsDB, AuditDB
	oldCurrent := GetDB()
	t.Cleanup(func() {
		DB, MetricsDB, AuditDB = oldDB, oldMetricsDB, oldAuditDB
		SetDB(oldCurrent)
	})
	if err := Initialize(dir); err != nil {
		t.Fatal(err)
	}

	// When
	if err := Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Then：句柄全部清空，重复 Close 幂等
	if DB != nil || MetricsDB != nil || AuditDB != nil {
		t.Fatalf("handles after Close: DB=%v MetricsDB=%v AuditDB=%v, want all nil", DB, MetricsDB, AuditDB)
	}
	if got := GetDB(); got != nil {
		t.Fatalf("GetDB() after Close=%v, want nil", got)
	}
	if err := Close(); err != nil {
		t.Fatalf("second Close must be idempotent: %v", err)
	}
}

func TestFlushAPIKeyLastUsedBatchesDirtyKeys(t *testing.T) {
	// Given
	database := openMigrationTestDB(t)
	if _, err := database.Exec(`CREATE TABLE api_keys (id INTEGER PRIMARY KEY, last_used DATETIME);
		INSERT INTO api_keys (id) VALUES (1),(2);`); err != nil {
		t.Fatal(err)
	}
	// currentDB 是包级全局，必须在注入本用例句柄之前保存；
	// 测试结束复位，避免后续 GetDB()/flush 落到已关闭临时库。
	oldCurrent := GetDB()
	SetDB(database)
	t.Cleanup(func() { SetDB(oldCurrent) })
	MarkAPIKeyUsed(1)
	MarkAPIKeyUsed(1)
	MarkAPIKeyUsed(2)

	// When
	if err := FlushAPIKeyLastUsed(); err != nil {
		t.Fatal(err)
	}

	// Then
	for _, id := range []int{1, 2} {
		var lastUsed sql.NullTime
		if err := database.QueryRow("SELECT last_used FROM api_keys WHERE id=?", id).Scan(&lastUsed); err != nil {
			t.Fatal(err)
		}
		if !lastUsed.Valid {
			t.Fatalf("api key %d last_used is NULL", id)
		}
	}
}

func TestCloseFlushesDirtyAPIKeyUsage(t *testing.T) {
	// Given
	dir := t.TempDir()
	oldDB, oldMetricsDB, oldAuditDB := DB, MetricsDB, AuditDB
	oldCurrent := GetDB()
	t.Cleanup(func() {
		DB, MetricsDB, AuditDB = oldDB, oldMetricsDB, oldAuditDB
		SetDB(oldCurrent)
	})
	if err := Initialize(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := DB.Exec("INSERT INTO users (id,username,password_hash) VALUES (1,'close-user','hash')"); err != nil {
		t.Fatal(err)
	}
	if _, err := DB.Exec("INSERT INTO api_keys (id,name,key_hash,key_prefix,created_by) VALUES (9,'close-key','hash','prefix',1)"); err != nil {
		t.Fatal(err)
	}
	MarkAPIKeyUsed(9)

	// When
	if err := Close(); err != nil {
		t.Fatal(err)
	}

	// Then
	database, err := sql.Open("sqlite", filepath.Join(dir, "lazy-balancer.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	var lastUsed sql.NullTime
	if err := database.QueryRow("SELECT last_used FROM api_keys WHERE id=9").Scan(&lastUsed); err != nil {
		t.Fatal(err)
	}
	if !lastUsed.Valid {
		t.Fatal("last_used is NULL after Close")
	}
}

// nodes 是集群拓扑簿记表：过期注册密钥清理必须带主节点角色条件——flusher
// 主/从两角色都跑，从端不得经此旁路写拓扑数据（「从端零写」不变量）。
func TestCleanupExpiredRegistrationSecrets_slaveRoleSkipsTopologyWrite(t *testing.T) {
	// Given：从节点角色 + 一枚已过期的注册密钥。
	database := openMigrationTestDB(t)
	if _, err := database.Exec(`CREATE TABLE nodes (id INTEGER PRIMARY KEY, registration_secret TEXT, registration_secret_expires_at DATETIME);
		INSERT INTO nodes VALUES (1,'expired',datetime('now','-1 second'));
		CREATE TABLE global_config (id INTEGER PRIMARY KEY, is_master INTEGER);
		INSERT INTO global_config VALUES (1,0);`); err != nil {
		t.Fatal(err)
	}

	// When
	if err := cleanupExpiredRegistrationSecrets(context.Background(), database); err != nil {
		t.Fatal(err)
	}

	// Then：从端零写——过期密钥保持原样（主端补清由主端 flusher 负责）。
	var secret sql.NullString
	if err := database.QueryRow("SELECT registration_secret FROM nodes WHERE id=1").Scan(&secret); err != nil {
		t.Fatal(err)
	}
	if !secret.Valid || secret.String != "expired" {
		t.Fatalf("slave cleanup secret=%#v, want 保留（从端不得写拓扑簿记）", secret)
	}
}

// flush 失败必须把脏键还原回脏集等下一次重试：丢失会让该键的 last_used
// 永不落库（进程退出窗口内彻底丢失）。失败机制用真实 SQL——落库时目标表
// 不存在（DROP），不得 mock Exec 返回值。
func TestFlushAPIKeyLastUsed_failureRestoresDirtyKeysForRetry(t *testing.T) {
	// Given
	database := openMigrationTestDB(t)
	if _, err := database.Exec(`CREATE TABLE api_keys (id INTEGER PRIMARY KEY, last_used DATETIME);
		INSERT INTO api_keys (id) VALUES (7),(8);`); err != nil {
		t.Fatal(err)
	}
	// currentDB 是包级全局，必须在注入本用例句柄之前保存；
	// 测试结束复位，避免后续 GetDB()/flush 落到已关闭临时库。
	oldCurrent := GetDB()
	SetDB(database)
	t.Cleanup(func() { SetDB(oldCurrent) })
	MarkAPIKeyUsed(7)
	MarkAPIKeyUsed(8)

	// When：真实失败——落库目标表不存在。
	if _, err := database.Exec("DROP TABLE api_keys"); err != nil {
		t.Fatal(err)
	}
	if err := FlushAPIKeyLastUsed(); err == nil {
		t.Fatal("目标表缺失时 flush 必须报错")
	}

	// Then：脏键已还原——修复表后重试必须把两枚键都落库。
	if _, err := database.Exec(`CREATE TABLE api_keys (id INTEGER PRIMARY KEY, last_used DATETIME);
		INSERT INTO api_keys (id) VALUES (7),(8);`); err != nil {
		t.Fatal(err)
	}
	if err := FlushAPIKeyLastUsed(); err != nil {
		t.Fatalf("retry flush: %v", err)
	}
	for _, id := range []int{7, 8} {
		var lastUsed sql.NullTime
		if err := database.QueryRow("SELECT last_used FROM api_keys WHERE id=?", id).Scan(&lastUsed); err != nil {
			t.Fatal(err)
		}
		if !lastUsed.Valid {
			t.Fatalf("api key %d last_used is NULL——flush 失败后脏键未还原，重试丢失", id)
		}
	}
}
