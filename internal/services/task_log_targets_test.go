package services

// 任务日志归属守卫：业务摘要行只能写进「当前注册任务」的日志。
//
// 任务聚合后，被并入的子步骤若沿用原任务 ID 写日志，会写进已退役任务的孤儿
// 文件——任务已不在注册表，任务监控的日志弹框只读各注册任务自己的真实文件，
// 这些行用户永远看不到。实测记录：漂移检查的心跳行写在 tasks/config-watchdog.log、
// CA 补扫的结论行写在 tasks/cert-waiting-ca.log，宿主任务「运行态巡检」「证书
// 签发」的日志只剩启停行。本守卫静态扫描非测试源码里以字面量任务 ID 为日志
// 目标的调用，逐个对照引擎注册表；常量形态的目标由编译期保证同源，不在扫描
// 范围。
//
// 例外：四个规则 / 情报库的子步骤仍以并入前的 ID 写更新流水——规则集页的
// 「更新详情」按库读这些文件（任务日志文件即更新日志）。它们登记在
// taskLogHosts，由日志层同时写进宿主任务日志；宿主本身必须是注册任务。

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// taskLogTargetPattern 以字面量任务 ID 为日志目标的调用形态：TaskLogf("id", …)、
// TaskLogfContext(ctx, "id", …) 等带 ctx 的变体、withActiveCertServiceTick("id", …)、
// TeeTaskLog("id", …)。
var taskLogTargetPattern = regexp.MustCompile(`(?:TaskLogf[A-Za-z]*|withActiveCertServiceTick|TeeTaskLog)\(\s*(?:(?:ctx[\w.]*|rc\.Ctx|context\.Background\(\)),\s*)?"([a-z0-9:._-]+)"`)

// 判别自检：模式只认「字面量任务 ID」这一种目标形态；常量 / 限定名目标与
// 非首参的字符串不得被误认成任务 ID。
func TestTaskLogTargetPattern_matchesLiteralTargetsOnly(t *testing.T) {
	cases := map[string]string{
		`TaskLogf("cert-issuance", "recover", "补建 %d 个")`:                                    "cert-issuance",
		"TaskLogfWarnContext(ctx, \"expiry-check\", \"check\", \"x\")":                       "expiry-check",
		`TaskLogfStateCtx(rc.Ctx, "cluster-sync", "sync", "warn", "x")`:                      "cluster-sync",
		`withActiveCertServiceTick("cert-issuance", "rescan", func(s *CertificateService) {`: "cert-issuance",
		`taskengine.TeeTaskLog("crs", ts, lv, st, msg)`:                                      "crs",
		// 以下不是字面量任务 ID：不得匹配。
		`TaskLogf(expiryCheckTaskID, "scan", "扫描完成")`:                                         "",
		`TaskLogfWarnContext(ctx, CloudAgentTaskID, "crowd-report", "x")`:                     "",
		`services.TaskLogfState(services.RuntimeConfigRefreshTaskID, "trigger", "warn", "x")`: "",
		`TaskLogf("crawlerbot-update", "checking", "开始更新")`:                                   "crawlerbot-update",
	}
	for src, want := range cases {
		got := ""
		if m := taskLogTargetPattern.FindStringSubmatch(src); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("pattern(%q) = %q, want %q", src, got, want)
		}
	}
}

func TestTaskLogTargets_areRegisteredTasks(t *testing.T) {
	registered := map[string]bool{}
	for _, m := range newWireTestEngine(t).DescribeAll() {
		registered[m.ID] = true
	}
	for sub, host := range taskLogHosts {
		if !registered[host] {
			t.Errorf("并入子步骤 %s 的日志宿主 %s 不是注册任务", sub, host)
		}
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	skipDirs := map[string]bool{"vendor": true, "testdata": true, "node_modules": true, ".git": true}
	var offending []string
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			// 逐行匹配并跳过注释行：注释里引用旧写法不构成违规。
			for _, line := range strings.Split(string(src), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				for _, m := range taskLogTargetPattern.FindAllStringSubmatch(line, -1) {
					if id := m[1]; !registered[id] && taskLogHosts[id] == "" {
						rel, _ := filepath.Rel(root, path)
						offending = append(offending, rel+": "+id)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	sort.Strings(offending)
	if len(offending) > 0 {
		t.Fatalf("业务行写进了未注册任务的日志（任务监控看不到；并入的子步骤应改写宿主任务 ID）：\n%s", strings.Join(offending, "\n"))
	}
}

// Given 四库子步骤沿用并入前的任务 ID 写更新流水（规则集页的更新详情按库读这些文件，
// 必须保留）。When 子步骤写一行。Then 库自己的文件照旧得到该行，宿主任务「规则与
// 情报库更新」的日志同时得到该行（stage 带库名前缀）——此前宿主日志只有启停行。
func TestWriteUpdateLog_teesMergedLibraryLinesIntoHostTaskLog(t *testing.T) {
	newTaskLogDir(t)

	WriteCRSUpdateLog("INFO", "checking", "查询最新 CRS 版本")
	WriteCrawlerUpdateLog("WARN", "failed", "爬虫地址更新完成：成功 0、失败 2")
	TaskLogf("ip2region", "checking", "查询最新 ip2region 版本")

	if crs := readTaskLog(t, "crs"); !strings.Contains(crs, "[INFO] checking - 查询最新 CRS 版本") {
		t.Fatalf("库自己的更新日志必须保留原行:\n%s", crs)
	}
	host := readTaskLog(t, SecurityLibraryUpdateTaskID)
	for _, want := range []string{
		"[INFO] crs.checking - 查询最新 CRS 版本",
		"[WARN] crawlerbot-update.failed - 爬虫地址更新完成：成功 0、失败 2",
		"[INFO] ip2region.checking - 查询最新 ip2region 版本",
	} {
		if !strings.Contains(host, want) {
			t.Fatalf("宿主任务日志缺 %q:\n%s", want, host)
		}
	}
	// 未登记的普通目标不重复写：宿主日志恰为这三行。
	if got := strings.Count(host, "\n"); got != 3 {
		t.Fatalf("宿主日志应恰有三行，got %d:\n%s", got, host)
	}
}
