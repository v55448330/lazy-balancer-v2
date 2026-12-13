package handlers

// 备份全局配置区 admin_tls_* 键走「缺省列合并 live」的 PATCH 语义：初检在
// 锁外读 live 行放行，初检到导入锁之间的窗口内并发改写 admin_tls_*（禁用/
// 清空 mode）会让初检的合并结论失效——「备份仅携带 admin_tls_enabled=true、
// 窗口内 live 的 mode 被清空」落库后，合并视图=启用态空证书来源，下次启动
// ResolveCertificate 失败即进程退出（崩溃循环）。导入锁内、任何写入前必须
// 按事务视图重跑同一合并校验（与规则引用/受信代理/自动备份排程的重验族同位）。

import (
	"context"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func seedAdminTLSLiveRow(t *testing.T, enabled int, mode string) {
	t.Helper()
	var rows int
	if err := db.DB.QueryRow(`SELECT COUNT(*) FROM global_config WHERE id=1`).Scan(&rows); err != nil {
		t.Fatalf("probe global_config row: %v", err)
	}
	if rows == 0 {
		if _, err := db.DB.Exec(`INSERT INTO global_config (id, caddy_config, admin_tls_enabled, admin_tls_mode) VALUES (1, '{}', ?, ?)`, enabled, mode); err != nil {
			t.Fatalf("seed global_config row: %v", err)
		}
		return
	}
	if _, err := db.DB.Exec(`UPDATE global_config SET admin_tls_enabled=?, admin_tls_mode=? WHERE id=1`, enabled, mode); err != nil {
		t.Fatalf("seed live admin tls: %v", err)
	}
}

// 窗口内并发清空 live mode 后，锁内复核必须拒绝「备份启用开关 + 空 mode」
// 的合并视图（初检的放行结论已失效）。
func TestRevalidateImportLiveDependencies_revalidatesMergedAdminTLSAgainstTx(t *testing.T) {
	newBackupTestHandlers(t)
	seedAdminTLSLiveRow(t, 1, "selfsigned")
	backup := &configBackup{
		Config: map[string]any{"admin_tls_enabled": true},
		Tables: map[string][]map[string]any{},
	}
	if err := validateV2BackupAdminTLS(backup.Config); err != nil {
		t.Fatalf("初检按 live 自签名基线必须放行: %v", err)
	}

	tx, err := db.DB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer tx.Rollback()
	// 锁内窗口并发改写：禁用并清空 mode——备份只带启用开关，缺省列保留
	// 清空值，合并视图=「启用 + 空 mode」=启动崩溃配置。
	if _, err := tx.Exec(`UPDATE global_config SET admin_tls_enabled=0, admin_tls_mode='' WHERE id=1`); err != nil {
		t.Fatalf("inject concurrent admin tls modification: %v", err)
	}

	err = revalidateImportLiveDependencies(context.Background(), tx, backup, map[string]bool{})
	if err == nil {
		t.Fatal("锁内必须按事务视图重验合并后的管理面板 HTTPS 配置（启用态空 mode 不得落库）")
	}
	if !strings.Contains(err.Error(), "证书来源") {
		t.Fatalf("err=%v, want 点名启用态缺少证书来源（与初检同口径）", err)
	}
}

// 正控：live 自签名有效、备份仅携带启用开关时，锁内合并视图合法，不得误拒。
func TestRevalidateImportLiveDependencies_acceptsMergedAdminTLSWithLiveSelfsigned(t *testing.T) {
	newBackupTestHandlers(t)
	seedAdminTLSLiveRow(t, 1, "selfsigned")
	backup := &configBackup{
		Config: map[string]any{"admin_tls_enabled": true},
		Tables: map[string][]map[string]any{},
	}
	tx, err := db.DB.BeginTx(context.Background(), nil)
	if err != nil {
		t.Fatalf("begin tx: %v", err)
	}
	defer tx.Rollback()
	if err := revalidateImportLiveDependencies(context.Background(), tx, backup, map[string]bool{}); err != nil {
		t.Fatalf("live 自签名 + 备份仅启用开关的合并视图必须放行: %v", err)
	}
}
