package main

// 版本号硬编码点机械对账（单轨契约，2026-12-01 用户裁定）：仓库全部版本位 =
// 当前发布的镜像 tag——发布测试版时是 v2.5.1-beta（带 -beta 后缀），发布正式版
// 时是 v2.5.1（不带）。每次发布（两种通道）同步更新 expectedVersion 与全部锚点；
// 不再有「stable 部署组跟随最近正式版」的双轨：compose 用户拿到的就是当前发布
// 的版本，面板显示的 APP_VERSION 也与镜像 tag 逐字相同。
// 漏改一处就是「镜像 tag 与面板版本不一致」的发布事故（历史上连续两版漏传
// build-arg 且 README 残留旧版本）。

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// expectedVersion 当前发布的镜像 tag（发版时更新；测试版带 -beta，正式版不带）。
const expectedVersion = "v2.5.1-beta"

// versionTagShape 版本位允许的唯一形态：vX.Y.Z 或 vX.Y.Z-beta。
const versionTagShape = `v[0-9]+\.[0-9]+\.[0-9]+(?:-beta)?`

// versionAnchor 一个硬编码版本位置：pattern 捕获第 1 组为完整版本 tag（含可能
// 的 -beta 后缀），必须逐字等于 expectedVersion。
type versionAnchor struct {
	// file 相对仓库根的文件名。
	file string
	// pattern 捕获第 1 组为版本 tag。
	pattern *regexp.Regexp
	// minimumHits 该锚点必须命中的次数（漂移即红，且不会 0 命中静默通过）。
	minimumHits int
	// note 发布面说明（失败信息用）。
	note string
}

var versionAnchors = []versionAnchor{
	{
		file:        "docker-compose.yml",
		pattern:     regexp.MustCompile(`image:\s*v55448330/lazy-balancer-v2:(` + versionTagShape + `)`),
		// 恰好四处：主容器/主节点守护/从节点容器/从节点守护。下限=4——静默
		// 删掉任一服务的 image 行（该服务改拉任意/更旧 tag）即红；值漂移由
		// 逐命中比对另判。
		minimumHits: 4,
		note:        "compose 四处 image tag（主/主守护/从/从守护）",
	},
	{
		file:        "docker-compose.yml",
		pattern:     regexp.MustCompile(`(?m)^\s*VERSION:\s*(` + versionTagShape + `)\s*$`),
		minimumHits: 1,
		note:        "compose build.args.VERSION",
	},
	{
		file:        "Dockerfile",
		pattern:     regexp.MustCompile(`(?m)^ARG VERSION=(` + versionTagShape + `)\s*$`),
		minimumHits: 1,
		note:        "Dockerfile ARG VERSION",
	},
	{
		file:        "README.md",
		pattern:     regexp.MustCompile(`(?m)--build-arg VERSION=(` + versionTagShape + `)(?:\s|$)`),
		minimumHits: 1,
		note:        "README.md 构建示例 build-arg",
	},
	{
		file:        "README.md",
		pattern:     regexp.MustCompile(`-t v55448330/lazy-balancer-v2:(` + versionTagShape + `)`),
		minimumHits: 1,
		note:        "README.md 构建示例镜像 tag",
	},
	{
		file:        "README.en.md",
		pattern:     regexp.MustCompile(`(?m)--build-arg VERSION=(` + versionTagShape + `)(?:\s|$)`),
		minimumHits: 1,
		note:        "README.en.md 构建示例 build-arg",
	},
	{
		file:        "README.en.md",
		pattern:     regexp.MustCompile(`-t v55448330/lazy-balancer-v2:(` + versionTagShape + `)`),
		minimumHits: 1,
		note:        "README.en.md 构建示例镜像 tag",
	},
	{
		file:        "web/src/utils/branding.ts",
		pattern:     regexp.MustCompile(`appVersion\s*=\s*ref\('(` + versionTagShape + `)'\)`),
		minimumHits: 1,
		note:        "前端 appVersion 回退值",
	},
}

func repoRootForVersionTest(t *testing.T) string {
	t.Helper()
	// 本测试在 cmd/server 目录下执行，仓库根为上两级。
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "Dockerfile")); err != nil {
		t.Fatalf("repo root %s does not contain Dockerfile: %v", root, err)
	}
	return root
}

// TestExpectedVersionShape 契约常量自身只允许 vX.Y.Z 或 vX.Y.Z-beta。
func TestExpectedVersionShape(t *testing.T) {
	if !regexp.MustCompile(`^` + versionTagShape + `$`).MatchString(expectedVersion) {
		t.Fatalf("expectedVersion=%q 不是 vX.Y.Z / vX.Y.Z-beta 形态", expectedVersion)
	}
}

// TestVersionHardcodingPointsMatchExpectedVersion 全部版本位逐字等于当前发布 tag。
func TestVersionHardcodingPointsMatchExpectedVersion(t *testing.T) {
	root := repoRootForVersionTest(t)
	for _, anchor := range versionAnchors {
		data, err := os.ReadFile(filepath.Join(root, anchor.file))
		if err != nil {
			t.Fatalf("read %s: %v", anchor.file, err)
		}
		hits := anchor.pattern.FindAllSubmatch(data, -1)
		if len(hits) < anchor.minimumHits {
			t.Fatalf("%s 的“%s”锚点命中 %d 次，want ≥%d（锚点形式漂移会让对账静默失效）",
				anchor.file, anchor.note, len(hits), anchor.minimumHits)
		}
		for _, hit := range hits {
			if got := string(hit[1]); got != expectedVersion {
				t.Errorf("%s 的“%s”= %s，want %s（发布漏改：全部版本位必须等于当前发布 tag）",
					anchor.file, anchor.note, got, expectedVersion)
			}
		}
	}
}

// TestVersionAnchorsCaptureChannelSuffix 锚点必须捕获完整 tag（含 -beta）：若锚点
// 只捕获 vX.Y.Z，README/branding 写 v2.4.5 而 tag 是 v2.4.5-beta 时对账会假绿。
func TestVersionAnchorsCaptureChannelSuffix(t *testing.T) {
	const suffixed = "v2.3.10-beta"
	samples := map[string]string{
		"docker-compose.yml":        "image: v55448330/lazy-balancer-v2:" + suffixed + "\n      VERSION: " + suffixed + "\n",
		"Dockerfile":                "ARG VERSION=" + suffixed + "\n",
		"README.md":                 "docker buildx build --build-arg VERSION=" + suffixed + " -t v55448330/lazy-balancer-v2:" + suffixed + " .",
		"README.en.md":              "docker buildx build --build-arg VERSION=" + suffixed + " -t v55448330/lazy-balancer-v2:" + suffixed + " .",
		"web/src/utils/branding.ts": "export const appVersion = ref('" + suffixed + "')\n",
	}
	for _, anchor := range versionAnchors {
		hit := anchor.pattern.FindStringSubmatch(samples[anchor.file])
		if hit == nil {
			t.Fatalf("%s 的“%s”锚点对带 -beta 的样本不命中", anchor.file, anchor.note)
		}
		if hit[1] != suffixed {
			t.Errorf("%s 的“%s”锚点捕获到 %q，want 完整 tag %q（不得丢通道后缀）", anchor.file, anchor.note, hit[1], suffixed)
		}
	}
}

var dockerfileRuntimeVersionBridge = regexp.MustCompile(`(?m)^ENV APP_VERSION=\$\{VERSION\}\s*$`)

func TestDockerfileRuntimeVersionBridgePresent(t *testing.T) {
	root := repoRootForVersionTest(t)
	dockerfile, err := os.ReadFile(filepath.Join(root, "Dockerfile"))
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	if hits := dockerfileRuntimeVersionBridge.FindAll(dockerfile, -1); len(hits) != 1 {
		t.Fatalf("Dockerfile ENV APP_VERSION=${VERSION} bridge hits=%d, want 1", len(hits))
	}
	if dockerfileRuntimeVersionBridge.Match([]byte("ARG VERSION=v2.3.10\n")) {
		t.Fatal("bridge anchor must reject a Dockerfile with the ENV line removed")
	}
}
