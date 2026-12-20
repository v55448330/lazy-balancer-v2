package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestCompose_updaterHealthcheckIsItsOwnProbe 守护容器不提供面板 HTTP 口：它的
// healthcheck 必须显式写成 updater 自带的探针子命令（exec 形式，零 shell），并且
// 探测的目录就是 watch 写心跳的目录。漏写任何一项，compose 都会让守护容器继承
// 镜像 HEALTHCHECK（主应用的 lazy-balancer --healthcheck）而永久 unhealthy——
// 守护进程其实心跳正常，docker ps 却一直红（2026-12-20 覆盖发布后的实证）。
func TestCompose_updaterHealthcheckIsItsOwnProbe(t *testing.T) {
	root := repoRootForVersionTest(t)
	composeRaw, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	dockerfile, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(composeRaw, &doc); err != nil {
		t.Fatalf("解析 docker-compose.yml: %v", err)
	}
	services, _ := doc["services"].(map[string]any)
	updater, _ := services["lazy-balancer-updater"].(map[string]any)
	if updater == nil {
		t.Fatal("compose 必须定义 lazy-balancer-updater 服务（compose 形态自动升级的唯一接手方）")
	}

	// healthcheck 必须显式声明且未被关闭：缺省即继承镜像里主应用的探针。
	hc, _ := updater["healthcheck"].(map[string]any)
	if hc == nil {
		t.Fatal("守护服务必须显式声明 healthcheck：缺省会继承镜像 HEALTHCHECK（主应用的 HTTP 探针），守护容器永久 unhealthy")
	}
	if disabled, _ := hc["disable"].(bool); disabled {
		t.Fatal("守护服务的 healthcheck 不得 disable：心跳停写是「主容器将失去自动升级」的唯一先兆，必须保留为可见信号")
	}
	probe, _ := hc["test"].([]any)
	if len(probe) == 0 || probe[0] != "CMD" {
		t.Fatalf("守护服务的 healthcheck.test 必须是 exec 形式 [\"CMD\", …]（零 shell，与主应用探针同一约定），实际 %v", hc["test"])
	}
	joined := strings.Join(toStrings(probe), " ")
	if strings.Contains(joined, `"--healthcheck"`) || !strings.Contains(joined, "healthcheck") {
		t.Fatalf("守护服务的探针必须是 updater 自己的 healthcheck 子命令，不能是主应用的 lazy-balancer --healthcheck，实际 %v", probe)
	}

	// 探测目录 == watch 写入目录：否则探针查的是另一个目录，恒 missing。
	entrypoint, _ := updater["entrypoint"].([]any)
	probeRoot := flagValue(toStrings(probe), "--root")
	watchRoot := flagValue(toStrings(entrypoint), "--root")
	if probeRoot == "" || watchRoot == "" || probeRoot != watchRoot {
		t.Fatalf("探针与 watch 必须指向同一个升级根目录：healthcheck --root=%q，entrypoint watch --root=%q", probeRoot, watchRoot)
	}

	// 探针二进制必须在镜像里：Dockerfile 得把它拷到探针引用的路径。
	if len(probe) < 2 {
		t.Fatalf("探针缺少可执行文件: %v", probe)
	}
	if !strings.Contains(string(dockerfile), " "+probe[1].(string)) {
		t.Fatalf("Dockerfile 必须把 updater 二进制拷到探针引用的路径 %s", probe[1])
	}
}

func toStrings(seq []any) []string {
	out := make([]string, 0, len(seq))
	for _, item := range seq {
		out = append(out, strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(item.(string), "\n", " "), "\t", " ")))
	}
	return out
}

// flagValue 返回 seq 中 flag 的下一个元素；flag 不存在或没有取值时返回空串。
func flagValue(seq []string, flag string) string {
	for i := 0; i+1 < len(seq); i++ {
		if seq[i] == flag {
			return seq[i+1]
		}
	}
	return ""
}
