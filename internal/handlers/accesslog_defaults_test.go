package handlers

import (
	"context"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// 未配置与历史 NULL 都表示使用 Caddy 原生 JSON；只有显式开启才消费自定义格式。
func TestAccessLogJSON_defaultsOffUnlessExplicitlyEnabled(t *testing.T) {
	_ = newBackupTestHandlers(t)

	// Given 新库单行配置：DDL 默认必须是关闭。
	var rawDefault int
	if err := db.DB.QueryRow(`SELECT access_log_json FROM global_config WHERE id=1`).Scan(&rawDefault); err != nil {
		t.Fatalf("read DDL default: %v", err)
	}
	if rawDefault != 0 {
		t.Fatalf("DDL access_log_json default=%d, want 0", rawDefault)
	}

	// When 老库留下 NULL：读取快照不得把 NULL 当成显式开启。
	if _, err := db.DB.Exec(`UPDATE global_config SET access_log_json=NULL WHERE id=1`); err != nil {
		t.Fatalf("seed NULL toggle: %v", err)
	}
	snapshot, err := loadConfigSnapshot(context.Background())
	if err != nil {
		t.Fatalf("load NULL snapshot: %v", err)
	}
	if snapshot.AccessLogJSON {
		t.Fatal("NULL access_log_json must read as native JSON (false)")
	}

	// Then 显式开启的存量配置不受新默认值影响。
	if _, err := db.DB.Exec(`UPDATE global_config SET access_log_json=1 WHERE id=1`); err != nil {
		t.Fatalf("seed explicit opt-in: %v", err)
	}
	snapshot, err = loadConfigSnapshot(context.Background())
	if err != nil {
		t.Fatalf("load explicit snapshot: %v", err)
	}
	if !snapshot.AccessLogJSON {
		t.Fatal("explicit access_log_json=true must remain enabled")
	}
}
