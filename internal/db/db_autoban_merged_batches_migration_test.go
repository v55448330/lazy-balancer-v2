package db

// 自动封禁合并簿记持久化迁移钉：节点本地表 autoban_merged_batches（批次幂等
// 登记）与 global_config.autoban_merge_floor_version（合并代际地板）。两者均为
// 节点本地运行态——不进集群快照、不进配置备份，仅服务主端合并去重/代际门
// 重启恢复。启动迁移必须幂等（重复运行零副作用、既有登记行不丢）。

import (
	"testing"
)

func TestInitialize_createsAutobanMergedBatchesIdempotently(t *testing.T) {
	dir := t.TempDir()
	preserveDatabaseHandles(t)

	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	// Then fresh DDL 既有表与地板列
	var exists int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='autoban_merged_batches'`).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists != 1 {
		t.Fatal("autoban_merged_batches 表缺失（启动迁移未建表）")
	}
	var floor int
	if err := DB.QueryRow(`SELECT autoban_merge_floor_version FROM global_config WHERE id=1`).Scan(&floor); err != nil {
		t.Fatalf("read autoban_merge_floor_version: %v", err)
	}
	if floor != 0 {
		t.Fatalf("地板列初值=%d, want 0", floor)
	}
	// Given 预置一条登记行
	if _, err := DB.Exec(`INSERT INTO autoban_merged_batches (node_id, batch_id, merged_at) VALUES (1, 'bseed', '2026-12-20T12:00:00.000000000Z')`); err != nil {
		t.Fatalf("seed row: %v", err)
	}

	// When 迁移重复运行（幂等）
	for range 2 {
		if err := runMigrations(); err != nil {
			t.Fatalf("run migrations: %v", err)
		}
	}

	// Then 表结构与既有登记行原样保留
	var rows int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM autoban_merged_batches WHERE node_id=1 AND batch_id='bseed'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("重复迁移后登记行数=%d, want 1（幂等建表不得清表）", rows)
	}
	var floorAfter int
	if err := DB.QueryRow(`SELECT autoban_merge_floor_version FROM global_config WHERE id=1`).Scan(&floorAfter); err != nil {
		t.Fatal(err)
	}
	if floorAfter != 0 {
		t.Fatalf("重复迁移后地板=%d, want 0", floorAfter)
	}
}

func TestInitialize_restartPreservesAutobanMergedBatches(t *testing.T) {
	dir := t.TempDir()
	preserveDatabaseHandles(t)

	if err := Initialize(dir); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if _, err := DB.Exec(`UPDATE global_config SET autoban_merge_floor_version=5 WHERE id=1`); err != nil {
		t.Fatalf("stamp floor: %v", err)
	}
	if _, err := DB.Exec(`INSERT INTO autoban_merged_batches (node_id, batch_id, merged_at) VALUES (2, 'brestart', '2026-12-20T13:00:00.000000000Z')`); err != nil {
		t.Fatalf("seed row: %v", err)
	}
	if err := Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// 重启（同一数据目录重新 Initialize）。
	if err := Initialize(dir); err != nil {
		t.Fatalf("re-initialize: %v", err)
	}
	var floor int
	if err := DB.QueryRow(`SELECT autoban_merge_floor_version FROM global_config WHERE id=1`).Scan(&floor); err != nil {
		t.Fatal(err)
	}
	if floor != 5 {
		t.Fatalf("重启后地板=%d, want 5（节点本地运行态必须跨重启保留）", floor)
	}
	var rows int
	if err := DB.QueryRow(`SELECT COUNT(*) FROM autoban_merged_batches WHERE node_id=2 AND batch_id='brestart'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("重启后登记行数=%d, want 1", rows)
	}
}
