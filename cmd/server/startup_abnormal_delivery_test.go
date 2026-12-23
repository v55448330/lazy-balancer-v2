package main

// 启动失败事件必须先于通知总线停止落库（真实进程形态回归）。
//
// Bootstrap 之后的启动失败（如监听端口被占用）曾先执行 notify.Stop() 再在
// runMain 里发布 sys.startup_abnormal——分发循环已停、库随后关闭，事件只进
// 丢弃计数，投递表零落库。契约：失败退出前事件必须以 pending 行落库（下次
// 启动由 pending 重投兜底接力外发）。用真实 helper 进程复现端口占用形态，
// 断言的是磁盘终态（投递表行数），不是函数返回值。

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStartupAbnormalPendingRowLandsWhenListenFails(t *testing.T) {
	// Given：占用面板端口；空数据目录由 helper 首启建库建表。
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	// caddy_admin_url 指向死端口：helper 不得把零规则配置应用到宿主真实 Caddy
	//（与 TestMain_exitsNonZero_whenHTTPListenFails 同一口径）。
	configJSON := fmt.Sprintf(`{"port":%d,"data_dir":%q,"static_dir":%q,"metrics_interval":5,"caddy_admin_url":"http://127.0.0.1:1"}`,
		port, filepath.Join(tempDir, "data"), tempDir)
	if err := os.WriteFile(configPath, []byte(configJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	startHelper := func(stage string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=TestMainHelperProcess")
		command.Env = append(os.Environ(), "LAZY_BALANCER_MAIN_HELPER=1", "LAZY_BALANCER_TEST_CONFIG="+configPath)
		output, err := command.CombinedOutput()
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) || exitError.ExitCode() == 0 {
			t.Fatalf("%s: helper 应以非零退出（监听被占用），err=%v output=%q", stage, err, output)
		}
		if !strings.Contains(string(output), "startup failed") {
			t.Fatalf("%s: output=%q, want startup failed 文案", stage, output)
		}
	}

	startHelper("首次启动（建库）")

	// 种订阅面：启用账号 + 启用通道——默认订阅的 critical 启动异常对该用户可达。
	dbPath := filepath.Join(tempDir, "data", "lazy-balancer.db")
	database, err := sql.Open("sqlite", dbPath+"?_txlock=immediate&_pragma=busy_timeout(30000)")
	if err != nil {
		t.Fatalf("open seeded db: %v", err)
	}
	defer database.Close()
	if _, err := database.Exec(`INSERT INTO users (id, username, password_hash, role, is_enabled) VALUES (1, 'startup-admin', 'not-a-real-hash', 'admin', 1)`); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO notification_channels (user_id, type, name, target, enabled) VALUES (1, 'webhook', 'startup-hook', '{"url":"http://127.0.0.1:1"}', 1)`); err != nil {
		t.Fatalf("seed channel: %v", err)
	}

	// When：端口仍被占用，第二次启动必然在监听处失败。
	startHelper("第二次启动（复现端口占用）")

	// Then：终态断言——投递表里必须有且只有一条启动异常行（runMain 兜底发布
	// 不落库，不会重复计行）。
	var rows int
	if err := database.QueryRow(`SELECT COUNT(*) FROM notification_deliveries WHERE event_type='sys.startup_abnormal'`).Scan(&rows); err != nil {
		t.Fatalf("query deliveries: %v", err)
	}
	if rows != 1 {
		t.Fatalf("sys.startup_abnormal 落库行数=%d, want 1（启动失败事件必须在总线停止前落库）", rows)
	}
}

// TestStartupAbnormalForwardSpooledWhenSlaveListenFails 从节点启动失败形态：
// 失败收尾 defer 晚于 cleanup defer 执行（LIFO）——彼时 notify.Stop() 已排水、
// 转发 worker 已停，从节点分支若只做异步入队，事件既不转发也不落 spool，随
// 进程退出静默丢失。契约：从节点启动失败事件必须同步落 spool 文件，由下次
// 启动的重传循环在主节点可达后转发（主节点本地投递形态由上一用例覆盖）。
func TestStartupAbnormalForwardSpooledWhenSlaveListenFails(t *testing.T) {
	// Given：占用面板端口；空数据目录由 helper 首启建库建表。
	listener, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	configJSON := fmt.Sprintf(`{"port":%d,"data_dir":%q,"static_dir":%q,"metrics_interval":5,"caddy_admin_url":"http://127.0.0.1:1"}`,
		port, filepath.Join(tempDir, "data"), tempDir)
	if err := os.WriteFile(configPath, []byte(configJSON), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	startHelper := func(stage string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=TestMainHelperProcess")
		command.Env = append(os.Environ(), "LAZY_BALANCER_MAIN_HELPER=1", "LAZY_BALANCER_TEST_CONFIG="+configPath)
		output, err := command.CombinedOutput()
		var exitError *exec.ExitError
		if !errors.As(err, &exitError) || exitError.ExitCode() == 0 {
			t.Fatalf("%s: helper 应以非零退出（监听被占用），err=%v output=%q", stage, err, output)
		}
		if !strings.Contains(string(output), "startup failed") {
			t.Fatalf("%s: output=%q, want startup failed 文案", stage, output)
		}
	}

	startHelper("首次启动（建库）")

	// 哑主节点：接受连接但永不响应——转发 worker 的 POST 无整体超时会一直
	// 挂起，helper 随 runMain 返回立即 os.Exit，在途入队事件无法走到「失败落
	// spool」分支。这正是停机路径异步入队的确定性丢失形态（dead-port 会秒级
	// 拒连、worker 抢在进程退出前落 spool，把缺陷掩盖成竞态）。
	silentMaster, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open silent master: %v", err)
	}
	defer silentMaster.Close()
	go func(ln net.Listener) {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn // 接受后不读不写，挂着
		}
	}(silentMaster)

	// 种从节点角色（与转发角色探测同源：global_config.is_master=0 + 上报地址
	// 与令牌非空）。
	dbPath := filepath.Join(tempDir, "data", "lazy-balancer.db")
	database, err := sql.Open("sqlite", dbPath+"?_txlock=immediate&_pragma=busy_timeout(30000)")
	if err != nil {
		t.Fatalf("open seeded db: %v", err)
	}
	defer database.Close()
	if _, err := database.Exec(`UPDATE global_config SET is_master=0, master_url=?, cluster_token='startup-e2e-token' WHERE id=1`, "http://"+silentMaster.Addr().String()); err != nil {
		t.Fatalf("seed slave role: %v", err)
	}

	// When：端口仍被占用，第二次启动必然在监听处失败。
	startHelper("第二次启动（从节点角色复现端口占用）")

	// Then：终态断言——spool 目录必须有包含该事件的文件（下次启动重传）。
	entries, err := os.ReadDir(filepath.Join(tempDir, "data", "notify-forward-spool"))
	if err != nil {
		t.Fatalf("read spool dir: %v", err)
	}
	for _, entry := range entries {
		raw, readErr := os.ReadFile(filepath.Join(tempDir, "data", "notify-forward-spool", entry.Name()))
		if readErr == nil && strings.Contains(string(raw), "sys.startup_abnormal") {
			return
		}
	}
	t.Fatalf("从节点启动失败事件未落 spool（目录条目=%d）——停机路径异步入队随进程退出丢失", len(entries))
}
