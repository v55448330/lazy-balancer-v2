package services

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/models"
)

// 内部保留路由 @id（:80 上「已是 HTTPS 不再跳转」诊断路由）不得被规则 ID 占用：
// 只要任一规则启用 HTTP→HTTPS 跳转，诊断路由就会以该 @id 发射，占用它的规则
// 主路由会在真实引擎运行期加载（caddy run → indexConfigObjects）以 duplicate ID
// 被整份拒绝——caddy validate 对 duplicate @id 是盲的，预检必须在字段层点名。
// 门判据 = 精确等于（与引擎 ID 索引的字符串精确比较同语义）：
//   - 大小写变体不冲突（引擎按精确串比较；大写形态另被 ID 字母表门拒绝）；
//   - 前后缀相似、生成式子路由形态均不冲突（诊断路由不生成子路由）。
func TestReservedRouteIDConflict_reservedDiagnosticRouteIDShapes(t *testing.T) {
	cases := []struct {
		name   string
		ruleID string
		want   bool
	}{
		{name: "exact reserved id", ruleID: "lb_https_redirect_loop_diagnostic", want: true},
		{name: "case variant is distinct for engine", ruleID: "LB_HTTPS_REDIRECT_LOOP_DIAGNOSTIC", want: false},
		{name: "prefix glued variant", ruleID: "xlb_https_redirect_loop_diagnostic", want: false},
		{name: "suffix similar variant", ruleID: "lb_https_redirect_loop_diagnostics", want: false},
		{name: "generated subroute shape", ruleID: "lb_https_redirect_loop_diagnostic_path_0", want: false},
		{name: "suffix attached variant", ruleID: "lb_https_redirect_loop_diagnostic_extra", want: false},
		{name: "empty id", ruleID: "", want: false},
		{name: "panel generated id shape", ruleID: "lb_0a1b2c3d4e", want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ReservedRouteIDConflict(tc.ruleID); got != tc.want {
				t.Fatalf("ReservedRouteIDConflict(%q)=%v, want %v", tc.ruleID, got, tc.want)
			}
		})
	}
}

// 与渲染侧发射的 @id 同源（防漂移）：诊断路由实际发射的 @id 必须被本门认领。
func TestReservedRouteIDConflict_matchesEmittedDiagnosticRouteID(t *testing.T) {
	generated := seedHTTPSRedirectRuleOnDefaultPort(t, "lb_diag_gate", "diag-gate.example.test")
	diagnostic := findRouteByID(t, httpRoutesFromServer(t, generated, "http_80"), httpsRedirectLoopDiagnosticRouteID)
	if diagnostic == nil {
		t.Fatal("诊断路由未发射（夹具失效）")
	}
	if !ReservedRouteIDConflict(httpsRedirectLoopDiagnosticRouteID) {
		t.Fatalf("门未认领渲染侧实际发射的保留 @id %q（单源漂移）", httpsRedirectLoopDiagnosticRouteID)
	}
}

// 面板创建/复制的写门结构性闭合：规则 ID 由 GenerateCaddyID 生成（lb_ + 10 位
// [a-z0-9]），长度与字母表都不可能落到保留 @id 上。生成器输出形态一旦变化
// （改长度/字母表/改为接受外部 ID），本钉测红即提示补写门。
func TestGenerateCaddyID_neverProducesReservedDiagnosticRouteID(t *testing.T) {
	for range 64 {
		id, err := GenerateCaddyID()
		if err != nil {
			t.Fatalf("GenerateCaddyID: %v", err)
		}
		if ReservedRouteIDConflict(id) {
			t.Fatalf("GenerateCaddyID 产出保留 @id %q：面板写门不再结构性闭合，须补保留 ID 门", id)
		}
	}
}

// 集群快照落库侧同门：主端快照带入占用保留 @id 的规则时，从端渲染同样会被
// Caddy 以 duplicate ID 整份拒绝（任一规则开跳转即触发），落库前点名。
func TestInsertSnapshotRules_rejectsReservedDiagnosticRouteID(t *testing.T) {
	_, database := newClusterTestService(t)
	ctx := context.Background()
	newRule := func(id string) models.LbRule {
		return models.LbRule{CaddyID: id, Name: id, Protocol: "http", ListenPort: 8000, Strategy: "weighted_round_robin", Enabled: true}
	}

	run := func(rules []models.LbRule) error {
		tx, err := database.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		return insertSnapshotRules(ctx, tx, rules)
	}

	// 正向对照：前后缀相似的近邻 ID 是合法规则，不得过度拒绝。
	if err := run([]models.LbRule{
		newRule("lb_https_redirect_loop_diagnosticx"),
		newRule("xlb_https_redirect_loop_diagnostic"),
	}); err != nil {
		t.Fatalf("相似形态规则被过度拒绝: %v", err)
	}

	err := run([]models.LbRule{newRule(httpsRedirectLoopDiagnosticRouteID)})
	if err == nil {
		t.Fatal("快照规则占用保留 @id 必须被拒绝")
	}
	if !strings.Contains(err.Error(), httpsRedirectLoopDiagnosticRouteID) {
		t.Fatalf("err=%v, want 点名保留 @id %s", err, httpsRedirectLoopDiagnosticRouteID)
	}
}

// 加载级复现（真实引擎；PATH 无 caddy 时按既有引擎验收约定 skip）：规则主路由
// 占用内部保留 @id 且任一规则启用 HTTP→HTTPS 跳转时，整份配置 caddy validate
// 通过——引擎对 duplicate @id 的索引只在运行期加载路径构建（validate 对此盲），
// caddy run 则以 duplicate ID 整份拒绝。导入/集群预检的保留 ID 门必须在字段层
// 拦住该形态；本用例钉住「validate 不可替代加载级判定」的门存在依据。
func TestReservedRouteIDCollision_realEngineLoadRejection(t *testing.T) {
	binary := caddyBinaryForAcceptance(t)
	useTemporaryCertDir(t)
	_, database := newClusterTestService(t)

	// 跳转规则（:443 + tls_http_redirect=1）：诊断路由的发射条件。
	certPEM, keyPEM := matchingCertificatePair(t, "reserved-redirect.example.test")
	seedGenerationRule(t, database, "lb_reserved_redirect", false)
	if _, err := database.Exec(`UPDATE lb_rules SET domain=?, listen_port=443,
		enable_tls=1, tls_source='manual', tls_cert=?, tls_key=?, tls_http_redirect=1
		WHERE caddy_id='lb_reserved_redirect'`, "reserved-redirect.example.test", certPEM, keyPEM); err != nil {
		t.Fatalf("seed redirect rule: %v", err)
	}
	// 占用保留 @id 的规则：直连 DB 播种（刻意绕过写/导入/集群预检门——门要拦
	// 的正是这个形态）。
	seedGenerationRule(t, database, httpsRedirectLoopDiagnosticRouteID, false)
	if _, err := database.Exec(`UPDATE lb_rules SET domain='reserved-occupy.example.test', listen_port=18080
		WHERE caddy_id=?`, httpsRedirectLoopDiagnosticRouteID); err != nil {
		t.Fatalf("seed occupying rule: %v", err)
	}

	generated := generateCaddyConfigFromStore(database)
	if message, failed := generated[caddyConfigGenerationErrorKey].(string); failed {
		t.Fatalf("GenerateCaddyConfig failed: %s", message)
	}
	// 与既有引擎验收同法只取 http app 的 servers：完整配置的日志 writer 指向
	// 容器内 /app 路径，非容器环境无法装载；duplicate @id 的引擎索引在 http
	// app 路由上，作用域收窄不影响复现保真度。
	apps := mustMap(t, generated["apps"], "apps")
	httpApp := mustMap(t, apps["http"], "http app")
	rendered, err := json.Marshal(map[string]interface{}{
		"admin": map[string]interface{}{"disabled": true},
		"apps":  map[string]interface{}{"http": map[string]interface{}{"servers": httpApp["servers"]}},
	})
	if err != nil {
		t.Fatalf("marshal http servers JSON: %v", err)
	}
	if occurrences := bytes.Count(rendered, []byte(`"@id":"`+httpsRedirectLoopDiagnosticRouteID+`"`)); occurrences != 2 {
		t.Fatalf("渲染产物中保留 @id 出现 %d 次, want 2（规则主路由 + 诊断路由）", occurrences)
	}

	// validate 必须通过：duplicate @id 在 validate 路径不可见（盲区钉测）。
	validateCaddyJSONForAcceptance(t, binary, rendered)

	// 运行期加载必须整份拒绝并点名 duplicate ID。
	path := filepath.Join(t.TempDir(), "reserved-collision.json")
	if err := os.WriteFile(path, rendered, 0o600); err != nil {
		t.Fatalf("write generated Caddy JSON: %v", err)
	}
	runCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	run := exec.CommandContext(runCtx, binary, "run", "--config", path)
	output, runErr := run.CombinedOutput()
	// 运行输出入测试日志（-v 可见）：加载级复现证据链的引擎侧报文。
	t.Logf("caddy run --config %s\n%s", path, output)
	if runErr == nil {
		t.Fatalf("运行期加载本应以 duplicate ID 失败，引擎却接受了配置\n%s", output)
	}
	if !bytes.Contains(output, []byte("duplicate ID")) || !bytes.Contains(output, []byte(httpsRedirectLoopDiagnosticRouteID)) {
		t.Fatalf("加载失败原因未点名 duplicate ID %s\n%s", httpsRedirectLoopDiagnosticRouteID, output)
	}
}
