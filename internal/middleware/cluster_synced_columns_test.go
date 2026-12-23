package middleware

// 「触发器列清单 ↔ schema」漂移对账：集群同步表的每一列必须要么进快照触发
// 列清单，要么携理由进 clusterSyncedColumnExclusions（运行态/簿记/节点本地
// 状态/本地去重哈希）。漏登记列时，仅写该列的 UPDATE 不 bump
// cluster_version——从节点经 304 门永久滞留旧值，只能靠无关变更或重启收敛。

import (
	"sort"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

// clusterSyncedColumnExclusions 有意不同步的列（逐表登记，每项携理由）。
// 只允许「不同步也无害」的列在此：任何参与跨节点语义的列漏登记都是缺陷。
var clusterSyncedColumnExclusions = map[string]map[string]string{
	"lb_rules": {
		"id": "主键迁移（id→caddy_id）前的历史列，新行恒 NULL，零业务消费",
	},
	"path_rules": {
		"created_at": "时间簿记：业务语义列已全量登记",
		"updated_at": "时间簿记：业务语义列已全量登记",
	},
	"users": {
		"created_at":            "时间簿记：开户时间随首次 INSERT 落库",
		"last_login":            "登录活动运行态：每节点独立记账",
		"login_failed_attempts": "节点本地失败计数：普通失败不得引发版本抖动",
		"mfa_last_timestep":     "MFA 时间步记账：随哈希清零不参与漂移判定",
		"mfa_pending_fails":     "step-up 待定计数：单次会话内状态，不跨节点",
		"mfa_pending_secret":    "step-up 待定密钥：单次会话内状态，不跨节点",
		"is_setup_admin":        "跨节点派生标记：由用户集在启动/导入/快照应用后归一重建，不参与版本漂移判定",
	},
	"api_keys": {
		"created_at": "时间簿记：创建即随 INSERT 落库",
		"last_used":  "密钥使用运行态：每节点独立记账",
	},
	"cert_jobs": {
		"id":                         "节点本地行标识：跨节点以 (rule_id,domain) 关联",
		"message":                    "运行态消息：随 status 流转重写，非业务配置",
		"message_key":                "运行态消息的语义键：与 message 同族，随 status 流转重写，非业务配置",
		"message_params":             "运行态消息的槽位参数：与 message 同族，随 status 流转重写",
		"deployment_attempts":        "部署重试运行态簿记：节点本地推进",
		"deployment_available_after": "部署重试冷却窗口：节点本地运行态",
	},
	"security_crs_version": {
		"consecutive_failures": "连续失败计数：节点本地运行态",
	},
	"security_ip2region_version": {
		"consecutive_failures": "连续失败计数：节点本地运行态",
	},
	"security_threat_sources": {
		"created_at":   "时间簿记：源行播种时间",
		"updated_at":   "时间簿记：源行更新时间",
		"content_hash": "内容指纹：本地去重/缓存判据",
		"raw_hash":     "原始载荷哈希：本地去重判据",
	},
	"security_crawler_sources": {
		"created_at": "时间簿记：源行播种时间",
		"updated_at": "时间簿记：源行更新时间",
	},
	// global_config 经专用 UPDATE 触发器同步（OF 清单单源=globalConfigSyncedColumns，
	// 见 cluster_version.go），同用本白名单登记「不随版本 bump」的列。
	"global_config": {
		"id":                                     "单行表主键：本地行标识",
		"is_master":                              "节点角色运行态：各节点角色独立，快照所有权判据，角色翻转各自重算",
		"master_url":                             "节点本地集群拓扑：各节点持有自己的上报地址",
		"caddy_apply_error":                      "节点本地应用失败运行态：导入/同步不得跨节点搬运（防复活陈旧横幅）",
		"github_token":                           "凭据：仅本节点持有，不入快照载荷",
		"last_sync":                              "同步运行态簿记：每次同步重写，入列会引发每轮快照重放",
		"last_sync_error":                        "同步运行态簿记：错误原文随每次同步重写",
		"applied_version":                        "节点已应用快照代：本节点推进的读口径，非配置",
		"cluster_version":                        "集群版本计数器本体：触发器自写列，入 OF 会让触发器递归",
		"cluster_token":                          "凭据：从节点持有主端下发令牌，不参与漂移判定",
		"registration_id":                        "注册凭据：节点本地身份",
		"registration_secret":                    "注册凭据：节点本地身份",
		"sync_fingerprint":                       "同步指纹缓存：随 (版本, 所有权) 本地重建",
		"auto_backup_sections_version":           "节点本地一次性迁移标记：启动迁移写入",
		"auto_backup_last_run":                   "自动备份调度基准：每轮推进，入列会引发每轮快照重放",
		"server_map_lat":                         "站点地图坐标：随快照 site 节值传播（从端 apply 直写），设置写入口与同语句 bump 列共存",
		"server_map_lon":                         "站点地图坐标：随快照 site 节值传播（从端 apply 直写），设置写入口与同语句 bump 列共存",
		"updated_at":                             "时间簿记：设置保存随写",
		"applied_waf_ref_hash":                   "节点本地文件态记账：WAF 文件哈希，随本地文件态重写",
		"applied_waf_ref_version":                "节点本地文件态记账：WAF 版本标签，随本地文件态重写",
		"autoban_scope_multiselect_v1":           "节点本地一次性迁移标记：启动迁移写入",
		"ca_providers_seeded":                    "节点本地一次性播种标记：启动迁移写入",
		"legacy_custom_rule_sanitize_fp":         "本地去重指纹：一次性清理的跳过判据",
		"oidc_dup_identity_fp":                   "本地去重指纹：身份唯一索引迁移判据",
		"policy_stage_merge_v1":                  "节点本地一次性迁移标记：启动迁移写入",
		"policy_stage_merge_v2":                  "节点本地一次性迁移标记：启动迁移写入",
		"registration_confirm_failures":          "节点本地注册确认失败计数：运行态重试簿记",
		"security_events_retention_migrated":     "节点本地一次性迁移标记：启动迁移写入",
		"sync_switches_migrated":                 "节点本地一次性迁移标记：启动迁移写入",
		"threat_list_takeover_skip_fp":           "本地去重指纹：威胁名单接管跳过判据",
		"threat_traffic_sample_unified_migrated": "节点本地一次性迁移标记：启动迁移写入",
		"waf_mode4_migrated":                     "节点本地一次性迁移标记：启动迁移写入",
		"autoban_merge_floor_version":            "节点本地合并代际地板：主端合并门的重启恢复值；随快照同步会让从节点照抄主端代际视界，且每次计数代际重置写它不得 bump（否则每轮重置引发全集群快照重放）",
	},
}

func syncedSchemaTestDB(t *testing.T) func() {
	t.Helper()
	oldDB, oldMetricsDB, oldAuditDB := db.DB, db.MetricsDB, db.AuditDB
	if err := db.Initialize(t.TempDir()); err != nil {
		t.Fatalf("initialize database: %v", err)
	}
	return func() {
		_ = db.Close()
		restoreTestDBHandles(oldDB, oldMetricsDB, oldAuditDB)
	}
}

// pragmaTableColumns 读取真实 schema 列序（迁移后的最终形态）。
func pragmaTableColumns(t *testing.T, table string) []string {
	t.Helper()
	rows, err := db.DB.Query(`SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
	if err != nil {
		t.Fatalf("pragma_table_info(%s): %v", table, err)
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan pragma column of %s: %v", table, err)
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate pragma columns of %s: %v", table, err)
	}
	if len(columns) == 0 {
		t.Fatalf("%s 在 schema 中不存在（同步表清单指向已删除/改名的表）", table)
	}
	return columns
}

func syncedColumnSet(snapshotColumns string) map[string]bool {
	set := map[string]bool{}
	for _, column := range strings.Split(snapshotColumns, ",") {
		if column = strings.TrimSpace(column); column != "" {
			set[column] = true
		}
	}
	return set
}

// 三向对账：schema 列 → 必须登记（或在携理由的白名单）／清单列 → 必须存在
// 于 schema／白名单 → 不得与清单重叠且键必须是已知同步表。
func TestClusterVersionTriggers_syncedColumnsMatchSchema(t *testing.T) {
	cleanup := syncedSchemaTestDB(t)
	defer cleanup()

	// checkTable 单表三向对账体：clusterSyncedTables（快照读投影=触发列清单）
	// 与 global_config（专用 UPDATE 触发器，OF 清单单源=globalConfigSyncedColumns）
	// 共用同一判据。
	checkTable := func(t *testing.T, name string, listed map[string]bool, exclusions map[string]string) {
		var unregistered []string
		for _, column := range pragmaTableColumns(t, name) {
			if listed[column] {
				continue
			}
			if _, ok := exclusions[column]; ok {
				continue
			}
			unregistered = append(unregistered, column)
		}
		sort.Strings(unregistered)
		if len(unregistered) > 0 {
			t.Fatalf("schema 列未登记：%s —— 既不进快照也不 bump cluster_version（漏同步）",
				strings.Join(unregistered, ","))
		}
		var stale []string
		known := map[string]bool{}
		for _, column := range pragmaTableColumns(t, name) {
			known[column] = true
		}
		for column := range listed {
			if !known[column] {
				stale = append(stale, column)
			}
		}
		sort.Strings(stale)
		if len(stale) > 0 {
			t.Fatalf("清单列在 %s 中不存在：%s（陈旧列会让触发器 CREATE 失败）",
				name, strings.Join(stale, ","))
		}
		for column, reason := range exclusions {
			if listed[column] {
				t.Fatalf("%s.%s 同时出现在清单与白名单（自相矛盾）", name, column)
			}
			if strings.TrimSpace(reason) == "" {
				t.Fatalf("%s.%s 白名单项缺少理由", name, column)
			}
		}
	}

	for _, table := range clusterSyncedTables {
		t.Run(table.name, func(t *testing.T) {
			checkTable(t, table.name, syncedColumnSet(table.snapshotColumns), clusterSyncedColumnExclusions[table.name])
		})
	}

	// global_config 单行表不在 clusterSyncedTables（经专用 UPDATE 触发器 bump，
	// 见 cluster_version.go），其 schema 列以同一判据对账：OF 清单或携理由白名单。
	t.Run("global_config", func(t *testing.T) {
		checkTable(t, "global_config",
			syncedColumnSet(strings.Join(globalConfigSyncedColumns, ",")),
			clusterSyncedColumnExclusions["global_config"])
	})

	knownTables := map[string]bool{}
	for _, table := range clusterSyncedTables {
		knownTables[table.name] = true
	}
	// global_config 的同步形态是专用 UPDATE 触发器（OF 清单单源
	// globalConfigSyncedColumns），同为对账覆盖的合法键。
	knownTables["global_config"] = true
	for table := range clusterSyncedColumnExclusions {
		if !knownTables[table] {
			t.Fatalf("白名单指向未知同步表：%s", table)
		}
	}
}
