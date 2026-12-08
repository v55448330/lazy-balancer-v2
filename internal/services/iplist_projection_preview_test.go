package services

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// 只读预检渲染不得把「已存在且内容不同」的名单投影改写回旧内容（audit167
// A167-S02-P3-02）。写路径以事务视图渲染、把新投影写盘之后到提交之前，另一会话的
// 只读预检（POST /config/preview → validateEnabledStoredRuleConfigs →
// GenerateSingleRuleCaddyConfig，只取渲染串行锁、不持 CaddyOpLock、读已提交视图）
// 会用旧库值把刚写的新投影原子回写，并保持到提交之后：库是新值、运行配置引用的
// 投影文件是旧值，保存回 200、看门狗只比对路由 @id 看不出来。
//
// Given 名单已按已提交视图渲染（203.0.113.5）
// When  写路径事务内追加 192.0.2.44 并以事务视图渲染（投影已含新条目），
//
//	提交前插入一次只读预检渲染，随后提交
//
// Then  提交后投影文件仍等于已提交库值（含新条目）
//
// 回归形状：投影文件不存在时预检仍会生成（CLI 校验要读到文件）；预检之后由已提交
// 视图渲染的写路径照常改写文件。
func TestGenerateSingleRuleCaddyConfig_readOnlyPreviewDoesNotOverwriteProjection(t *testing.T) {
	stubSecurityLibsAvailable(t)
	newClusterTestService(t)
	admin := newHotPathTestAdmin(t)
	s := NewCaddyService(admin.srv.URL)

	listID := seedHotPathList(t, `[{"value":"203.0.113.5","remark":""}]`)
	policyID := seedHotPathPolicy(t, listID)
	if err := s.GenerateAndApplyConfig(); err != nil {
		t.Fatalf("首次应用: %v", err)
	}
	previewRule := SingleRuleConfig{
		CaddyID: "lb-hot", Protocol: "http", Domain: "hot.example.test", ListenPort: 8080, GlobalRequestBodyMaxSizeMB: 128,
		HealthCheckInterval: 10, HealthCheckTimeout: 5, HealthCheckUnhealthyThreshold: 3, HealthCheckHealthyThreshold: 2,
		Upstreams: []UpstreamConfig{{Host: "10.0.0.1", Port: 80, Weight: 1, Enabled: true}},
	}
	renderPreview := func() {
		t.Helper()
		config := GenerateSingleRuleCaddyConfig(previewRule)
		if err, failed := config["error"]; failed {
			t.Fatalf("只读预检渲染失败: %v", err)
		}
	}

	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`,
		`[{"value":"203.0.113.5","remark":""},{"value":"192.0.2.44","remark":""}]`, listID); err != nil {
		t.Fatal(err)
	}
	if hot, err := s.RefreshIPListProjectionsFromTxInLock(tx); err != nil || hot != ProjectionConverged {
		t.Fatalf("热路径刷新: hot=%v err=%v", hot, err)
	}
	if content := mustReadProjection(t, policyID); !strings.Contains(content, "192.0.2.44/32") {
		t.Fatalf("前置不成立：事务视图渲染后投影=%q, want 含 192.0.2.44/32", content)
	}

	// When 提交前的间隙里，另一会话的只读预检渲染（已提交视图=只有旧条目）
	renderPreview()

	// Then（提交前）预检没有把投影改回旧内容
	if content := mustReadProjection(t, policyID); !strings.Contains(content, "192.0.2.44/32") {
		t.Fatalf("只读预检把写路径刚写的新投影回写成了旧内容: %q", content)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if content := mustReadProjection(t, policyID); !strings.Contains(content, "192.0.2.44/32") {
		t.Fatalf("提交后投影与库分叉: %q, want 含 192.0.2.44/32", content)
	}

	// 回归形状：文件缺失时预检照常生成（内容=已提交视图）
	if err := os.Remove(filepath.Join(IPListDataDir, "p"+strconv.FormatInt(policyID, 10)+"-acl.txt")); err != nil {
		t.Fatal(err)
	}
	renderPreview()
	if content := mustReadProjection(t, policyID); !strings.Contains(content, "203.0.113.5/32") {
		t.Fatalf("投影缺失时只读预检未生成投影: %q", content)
	}
	// 回归形状：已提交视图的正式渲染（非预检）照常改写文件
	if hot, err := s.RefreshIPListProjections(); err != nil || hot != ProjectionConverged {
		t.Fatalf("已提交视图刷新: hot=%v err=%v", hot, err)
	}
	if content := mustReadProjection(t, policyID); !strings.Contains(content, "192.0.2.44/32") {
		t.Fatalf("正式渲染未改写投影: %q", content)
	}
}

// holdPreviewWindow 模拟「另一会话的只读预检正在进行」：持渲染串行锁 + 只读标志，
// held 关闭后窗口持续 d。写路径在这段时间里渲染，不得被只读标志误伤。
func holdPreviewWindow(d time.Duration) (held <-chan struct{}) {
	ch := make(chan struct{})
	go func() {
		ipListProjectionRenderMu.Lock()
		ipListProjectionReadOnly.Store(true)
		close(ch)
		time.Sleep(d)
		ipListProjectionReadOnly.Store(false)
		ipListProjectionRenderMu.Unlock()
	}()
	return ch
}

func seedProjectionFixture(t *testing.T) (*CaddyService, int64, int64) {
	t.Helper()
	stubSecurityLibsAvailable(t)
	newClusterTestService(t)
	admin := newHotPathTestAdmin(t)
	s := NewCaddyService(admin.srv.URL)
	listID := seedHotPathList(t, `[{"value":"203.0.113.5","remark":""}]`)
	policyID := seedHotPathPolicy(t, listID)
	if err := s.GenerateAndApplyConfig(); err != nil {
		t.Fatalf("首次应用: %v", err)
	}
	return s, listID, policyID
}

// 写路径的拒绝回滚（已提交视图渲染，不持渲染串行锁）与预检并发：回滚必须把在役
// 投影写回已提交内容，不能被预检的只读标志跳过——否则被拒的名单留在盘上、
// 被运行配置 ≤1s 热感知。
func TestRollbackIPListProjections_writesWhileReadOnlyPreviewInFlight(t *testing.T) {
	s, listID, policyID := seedProjectionFixture(t)
	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`,
		`[{"value":"203.0.113.5","remark":""},{"value":"192.0.2.44","remark":""}]`, listID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RefreshIPListProjectionsFromTxInLock(tx); err != nil {
		t.Fatalf("热路径刷新: %v", err)
	}
	if content := mustReadProjection(t, policyID); !strings.Contains(content, "192.0.2.44/32") {
		t.Fatalf("前置不成立：事务视图渲染后投影=%q", content)
	}

	held := holdPreviewWindow(300 * time.Millisecond)
	<-held
	// When 请求被拒，写路径按已提交视图回滚投影（此时预检仍在途）
	s.RollbackIPListProjectionsToCommittedInLock()

	// Then 磁盘=已提交库值（不含被拒的新条目）
	if content := mustReadProjection(t, policyID); strings.Contains(content, "192.0.2.44/32") {
		t.Fatalf("拒绝回滚被只读预检的标志跳过，被拒的名单留在盘上: %q", content)
	}
}

// 事务内应用（首次写盘发生在 ApplyConfigFromTx，如 CLI 校验器未装配）与预检并发：
// 提交后投影必须等于刚提交的库值。
func TestApplyConfigFromTx_writesWhileReadOnlyPreviewInFlight(t *testing.T) {
	s, listID, policyID := seedProjectionFixture(t)
	tx, err := db.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE security_ip_lists SET entries=? WHERE id=?`,
		`[{"value":"203.0.113.5","remark":""},{"value":"192.0.2.44","remark":""}]`, listID); err != nil {
		t.Fatal(err)
	}
	held := holdPreviewWindow(300 * time.Millisecond)
	<-held
	// 名单-only 变更发射面不变 → /load 同字节短路（errSameConfig）是正常结果。
	if _, err := s.ApplyConfigFromTx(tx, false); err != nil && !IsSameConfig(err) {
		t.Fatalf("事务内应用: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if content := mustReadProjection(t, policyID); !strings.Contains(content, "192.0.2.44/32") {
		t.Fatalf("事务内应用的投影写盘被只读预检的标志跳过，库新文件旧: %q", content)
	}
}
