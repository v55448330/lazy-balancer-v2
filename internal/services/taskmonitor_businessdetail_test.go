package services

// 专业版任务族业务状态回归钉（任务监控域）：
//  1. StatusFn 只承载执行态词表（running/idle/failed）——业务事实（版本摘要/
//     最近上报/最近备份/授权状态/最近统计）不得借状态镜像直通：消费端按执行态
//     词表归一，业务串只会被丢弃并记「不在词表」的装配告警（活跃专业版节点
//     每个轮询周期一条虚假告警）。
//  2. 业务事实改走独立的结构化业务摘要（稳定键 + 参数；文案在前端词条），
//     展示通道=任务详情弹框业务摘要项——不进状态列（状态列词表=执行三态）。

import (
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/taskengine"
)

// newBusinessDetailWireEngine 业务摘要域夹具引擎：主库 + 指标库 + 真实装配
// （含专业版任务族注册）。与 newWireTestEngine 同形，额外初始化指标库
// （规则命中统计业务摘要的数据源）。
func newBusinessDetailWireEngine(t *testing.T) *taskengine.Engine {
	t.Helper()
	setupIsolatedDBWithMetrics(t)
	SetConfigLoadRerun(func(operator string) error { return nil })
	t.Cleanup(func() { SetConfigLoadRerun(nil) })
	t.Cleanup(func() { StopTaskEngine() })
	return InitTaskEngine("", t.TempDir()+"/app.log")
}

// seedBusinessDetailProStates 五族业务状态种子齐备：情报库版本、众包最近上报、
// 云备份最近运行、规则命中统计各一行（专业版授权形态由用例自选）。
func seedBusinessDetailProStates(t *testing.T) {
	t.Helper()
	if _, err := db.DB.Exec(`UPDATE lazysoft_ip_feed SET version='ip-20261221' WHERE id=1`); err != nil {
		t.Fatalf("seed ip feed version: %v", err)
	}
	if _, err := db.DB.Exec(`INSERT INTO lazysoft_crowd_state (id, last_report_at, last_accepted) VALUES (1,'2026-12-21 08:30:00',7)
		ON CONFLICT(id) DO UPDATE SET last_report_at=excluded.last_report_at, last_accepted=excluded.last_accepted`); err != nil {
		t.Fatalf("seed crowd state: %v", err)
	}
	if _, err := db.DB.Exec(`UPDATE lazysoft_cloud_backup_state SET last_run_at='2026-12-20 03:00:00', last_result='success' WHERE id=1`); err != nil {
		t.Fatalf("seed cloud backup state: %v", err)
	}
	if _, err := db.MetricsDB.Exec(`INSERT INTO lazysoft_rule_hit_stats (day, rule_id, hits, false_positives) VALUES ('2026-12-20','911100',5,0)`); err != nil {
		t.Fatalf("seed rule hit stats: %v", err)
	}
}

// proBusinessDetailTaskIDs 四个带业务摘要的任务族（业务摘要的消费对象）。规则命中统计
// （2026-12-23）与众包情报上报（2026-12-24）随原任务并入 cloud-agent（任务聚合）：
// ruleStatsLatest 摘要挂宿主行为主摘要，crowdTelemetryLastReport 为次要摘要。
// 授权到期检查（2026-12-25）随「到期检查」取消注册归位到运行态巡检：授权域摘要
// 挂 runtime-config-refresh 宿主行。
var proBusinessDetailTaskIDs = []string{
	RulePackUpdateTaskID, CloudBackupTaskID,
	RuntimeConfigRefreshTaskID, CloudAgentTaskID,
}

// Given 专业版已激活（离线形态即可）且五族业务状态均非空。
// When 引擎真实装配并按任务读取状态镜像。
// Then 五族状态镜像全部为空串（无业务文本 StatusFn 挂接）——业务事实不得进状态镜像，
// 否则消费端词表归一丢弃 + 虚假装配告警。
func TestWireFamilies_proBusinessStatesStayOutOfStatusMirror(t *testing.T) {
	te := newBusinessDetailWireEngine(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{})
	seedBusinessDetailProStates(t)
	te.SetRole(true)
	vocab := map[string]bool{
		"": true, string(TaskStatusRunning): true, string(TaskStatusIdle): true, string(TaskStatusFailed): true,
	}
	for _, id := range proBusinessDetailTaskIDs {
		m, ok := te.Lookup(id)
		if !ok {
			t.Fatalf("专业版任务 %s 未注册", id)
		}
		if !vocab[m.StatusMirror] {
			t.Fatalf("任务 %s 状态镜像产出业务文本 %q（执行态词表只认 running/idle/failed；业务摘要须走独立结构化字段）", id, m.StatusMirror)
		}
	}
}

// businessDetailOf 聚合行按任务 ID 取业务摘要。
func businessDetailOf(rows []TaskInfo, id string) *TaskBusinessDetail {
	for _, ti := range rows {
		if ti.ID == id {
			return ti.BusinessDetail
		}
	}
	return nil
}

// Given 专业版已激活且五族业务状态种子齐备。
// When 聚合任务监控视图。
// Then 五族业务摘要按稳定键+参数下发（数据源与退役的业务文本状态镜像相同）。
func TestProTasks_businessDetailStableKeysAndArgs(t *testing.T) {
	te := newBusinessDetailWireEngine(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{})
	seedBusinessDetailProStates(t)
	te.SetRole(true)
	rows := collectEngineFamilies(te)

	if d := businessDetailOf(rows, RulePackUpdateTaskID); d == nil || d.Key != "business.rulePackVersion" || d.Args["version"] == "" {
		t.Fatalf("rule-pack-update 业务摘要 = %+v, want business.rulePackVersion + version 参数", d)
	}
	if d := businessDetailOf(rows, CloudBackupTaskID); d == nil || d.Key != "business.cloudBackupLastRun" ||
		d.Args["time"] != "2026-12-20 03:00:00" || d.Args["result"] != "success" {
		t.Fatalf("cloud-backup 业务摘要 = %+v, want business.cloudBackupLastRun + time/result 参数", d)
	}
	if d := businessDetailOf(rows, RuntimeConfigRefreshTaskID); d == nil || d.Key != "business.licensePerpetual" {
		t.Fatalf("运行态巡检（授权到期检查子步骤）业务摘要 = %+v, want business.licensePerpetual", d)
	}
	// cloud-agent 宿主行：最近统计为主摘要；并入的众包上报「上次上报」为次要摘要（Extra）。
	d := businessDetailOf(rows, CloudAgentTaskID)
	if d == nil || d.Key != "business.ruleStatsLatest" || d.Args["day"] != "2026-12-20" || d.Args["rules"] != "1" {
		t.Fatalf("cloud-agent 业务摘要 = %+v, want business.ruleStatsLatest + day/rules 参数（并入的规则命中统计随宿主行下发）", d)
	}
	if len(d.Extra) != 1 || d.Extra[0].Key != "business.crowdTelemetryLastReport" ||
		d.Extra[0].Args["time"] != "2026-12-21 08:30:00" || d.Extra[0].Args["accepted"] != "7" {
		t.Fatalf("cloud-agent 次要摘要 = %+v, want business.crowdTelemetryLastReport + time/accepted 参数（并入的众包上报随宿主行下发）", d.Extra)
	}

	// 没有规则命中统计时，众包「上次上报」升为主摘要（不占空位、不下发空壳）。
	if _, err := db.MetricsDB.Exec(`DELETE FROM lazysoft_rule_hit_stats`); err != nil {
		t.Fatal(err)
	}
	if d := businessDetailOf(collectEngineFamilies(te), CloudAgentTaskID); d == nil ||
		d.Key != "business.crowdTelemetryLastReport" || len(d.Extra) != 0 {
		t.Fatalf("无规则命中统计时 cloud-agent 业务摘要 = %+v, want 主摘要 business.crowdTelemetryLastReport 且无次要摘要", d)
	}
}

// Given 社区版（未激活）且业务状态全空。
// When 聚合任务监控视图。
// Then 五族业务摘要全部为空（nil=无业务事实可展示，不得下发空壳摘要）。
func TestProTasks_businessDetailEmptyWithoutBusinessState(t *testing.T) {
	te := newBusinessDetailWireEngine(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{inactive: true})
	te.SetRole(true)
	for _, ti := range collectEngineFamilies(te) {
		for _, id := range proBusinessDetailTaskIDs {
			if ti.ID == id && ti.BusinessDetail != nil {
				t.Fatalf("社区版空库任务 %s 不应有业务摘要: %+v", ti.ID, ti.BusinessDetail)
			}
		}
	}
}

// Given 永久授权但更新服务已到期（内容冻结）。
// When 聚合任务监控视图。
// Then 运行态巡检（授权到期检查子步骤）业务摘要=更新服务已到期（与内容冻结语义一致）。
func TestProTasks_businessDetailFrozenLicense(t *testing.T) {
	te := newBusinessDetailWireEngine(t)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{frozen: true})
	te.SetRole(true)
	if d := businessDetailOf(collectEngineFamilies(te), RuntimeConfigRefreshTaskID); d == nil || d.Key != "business.licenseUpdateExpired" {
		t.Fatalf("frozen license 业务摘要 = %+v, want business.licenseUpdateExpired", d)
	}
}

// Given 按年授权（带到期时刻）。
// When 聚合任务监控视图。
// Then 运行态巡检（授权到期检查子步骤）业务摘要=有效期至 + 到期日（UTC 日期）参数。
func TestProTasks_businessDetailAnnualLicense(t *testing.T) {
	te := newBusinessDetailWireEngine(t)
	exp := time.Date(2027, 3, 4, 5, 6, 7, 0, time.UTC)
	useLazySoftFakeProvider(t, &lazysoftFakeProvider{expiresAt: &exp})
	te.SetRole(true)
	d := businessDetailOf(collectEngineFamilies(te), RuntimeConfigRefreshTaskID)
	if d == nil || d.Key != "business.licenseExpiresAt" || d.Args["date"] != "2027-03-04" {
		t.Fatalf("annual license 业务摘要 = %+v, want business.licenseExpiresAt + date=2027-03-04", d)
	}
}
