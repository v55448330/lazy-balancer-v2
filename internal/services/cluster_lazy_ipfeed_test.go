package services

import (
	"context"
	"database/sql"
	"testing"

	"lazy-balancer-v2/internal/models"
)

func TestClusterSnapshot_lazyIPFeedEnableRoundTrip(t *testing.T) {
	service, database := newClusterTestService(t)
	ctx := context.Background()
	if _, err := database.ExecContext(ctx, `UPDATE global_config SET lazy_ip_feed_enabled=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	tx, err := database.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := service.buildSnapshot(ctx, tx)
	if err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if snapshot.BasicSettings.LazyIPFeedEnabled == nil || !*snapshot.BasicSettings.LazyIPFeedEnabled {
		t.Fatalf("snapshot must carry explicit enablement: %#v", snapshot.BasicSettings.LazyIPFeedEnabled)
	}
	if _, err := database.ExecContext(ctx, `UPDATE global_config SET lazy_ip_feed_enabled=0 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	applyTx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := updateSnapshotSettings(ctx, applyTx, snapshot); err != nil {
		applyTx.Rollback()
		t.Fatal(err)
	}
	if err := applyTx.Commit(); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err := database.QueryRowContext(ctx, `SELECT lazy_ip_feed_enabled FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("slave must apply the master's enabled state")
	}
	legacyTx, err := database.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer legacyTx.Rollback()
	if err := updateSnapshotSettings(ctx, legacyTx, models.ClusterSnapshot{BasicSettings: models.ClusterBasicSettings{}}); err != nil {
		t.Fatal(err)
	}
	if err := database.QueryRowContext(ctx, `SELECT lazy_ip_feed_enabled FROM global_config WHERE id=1`).Scan(&enabled); err != nil {
		t.Fatal(err)
	}
	if !enabled {
		t.Fatal("an old snapshot without the field must preserve the slave's current state")
	}
}
