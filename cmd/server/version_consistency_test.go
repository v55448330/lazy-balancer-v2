package main

// 版本号硬编码点机械对账（单轨契约，2026-12-01 用户裁定）：仓库全部版本位 =
// 当前发布的镜像 tag——发布测试版时是 v2.5.2-beta（带 -beta 后缀），发布正式版
// 时是 v2.5.2（不带）。每次发布（两种通道）同步更新 expectedVersion 与全部锚点；
// 不再有「stable 部署组跟随最近正式版」的双轨：compose 用户拿到的就是当前发布
// 的版本，面板显示的 APP_VERSION 也与镜像 tag 逐字相同。
// 漏改一处就是「镜像 tag 与面板版本不一致」的发布事故（历史上连续两版漏传
// build-arg 且 README 残留旧版本）。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// expectedVersion 当前发布的镜像 tag（发版时更新；测试版带 -beta，正式版不带）。
const expectedVersion = "v2.5.2-beta"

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
		file:    "docker-compose.yml",
		pattern: regexp.MustCompile(`image:\s*v55448330/lazy-balancer-v2:(` + versionTagShape + `)`),
		// 生产文件恰好两处：主容器/主节点守护（2026-12-24 用户裁定：生产只部署
		// 单节点 + 升级守护，主从同机是开发形态）。下限=2——静默删掉任一服务的
		// image 行（该服务改拉任意/更旧 tag）即红；值漂移由逐命中比对另判。
		minimumHits: 2,
		note:        "compose 两处 image tag（主/主守护）",
	},
	{
		file:    "docker-compose.dev.yml",
		pattern: regexp.MustCompile(`image:\s*v55448330/lazy-balancer-v2:(` + versionTagShape + `)`),
		// 本地集群文件四处：主节点/主守护/从节点/从守护——它是独立文件（一条命令
		// 起本地集群），四个服务各自带 image 行，随发布同步。
		minimumHits: 4,
		note:        "本地集群文件四处 image tag（主/主守护/从/从守护）",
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
		"docker-compose.dev.yml":    "image: v55448330/lazy-balancer-v2:" + suffixed + "\n",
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

// TestComposeSplitProductionAndLocalClusterFile 生产 compose 只含「单节点 + 升级守护」，
// 不带参数的 docker compose up -d 启动的就是它（2026-12-24 用户裁定：用户每台机器用
// 同一份 compose，在面板里加入集群；主从同机只是开发环境形态）。生产文件里不出现
// 从节点。docker-compose.dev.yml 用于启动本地集群，是独立文件：一条
// docker compose -f docker-compose.dev.yml up -d 即可，不需要再叠加生产文件、不需要
// profile——其中的主节点与守护容器两个服务段必须与生产文件逐字一致，否则本地联调
// 的不是生产形态。
func TestComposeSplitProductionAndLocalClusterFile(t *testing.T) {
	root := repoRootForVersionTest(t)
	production, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.yml: %v", err)
	}
	dev, err := os.ReadFile(filepath.Join(root, "docker-compose.dev.yml"))
	if err != nil {
		t.Fatalf("read docker-compose.dev.yml: %v（本地集群文件缺失——主从同机的形态只允许放在这里）", err)
	}
	slaveService := regexp.MustCompile(`(?m)^\s{2}lazy-balancer-slave(-updater)?:\s*$`)
	slaveVolume := regexp.MustCompile(`(?m)^\s{2}lb-data-slave:\s*$`)
	for name, hits := range map[string][]string{
		"从节点服务":  slaveService.FindAllString(string(production), -1),
		"从节点数据卷": slaveVolume.FindAllString(string(production), -1),
	} {
		if len(hits) != 0 {
			t.Errorf("生产 docker-compose.yml 不得定义%s，发现 %d 处（主从同机是开发形态，放 docker-compose.dev.yml）", name, len(hits))
		}
	}
	if got := len(slaveService.FindAllString(string(dev), -1)); got != 2 {
		t.Errorf("docker-compose.dev.yml 应定义从节点与从节点守护两个服务，发现 %d 个", got)
	}
	if !slaveVolume.MatchString(string(dev)) {
		t.Errorf("docker-compose.dev.yml 缺少从节点数据卷 lb-data-slave")
	}
	// 独立文件：恰好四个服务（主节点、主守护、从节点、从守护），不设 profile
	//（文件本身就是开发范围；带 profile 就又得在命令行上点名）。
	serviceName := regexp.MustCompile(`(?m)^  ([a-z][a-z0-9-]*):\s*$`)
	servicesBlock := func(src string) string {
		start := strings.Index(src, "\nservices:\n")
		end := strings.Index(src, "\nvolumes:\n")
		if start < 0 || end < 0 || end <= start {
			t.Fatalf("compose 文件缺少 services: … volumes: 段")
		}
		return src[start+1 : end+1]
	}
	devServices, prodServices := servicesBlock(string(dev)), servicesBlock(string(production))
	var got []string
	for _, m := range serviceName.FindAllStringSubmatch(devServices, -1) {
		got = append(got, m[1])
	}
	if want := []string{"lazy-balancer", "lazy-balancer-updater", "lazy-balancer-slave", "lazy-balancer-slave-updater"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("docker-compose.dev.yml 的服务应为 %v，发现 %v", want, got)
	}
	if hits := regexp.MustCompile(`(?m)^\s+profiles:`).FindAllString(devServices, -1); len(hits) != 0 {
		t.Errorf("docker-compose.dev.yml 是独立文件，不得声明 profile（发现 %d 处）", len(hits))
	}
	// 主节点与守护容器两个服务段必须与生产文件逐字一致：本地集群里联调的主节点
	// 就是生产形态（卷、网络、资源上限、升级守护的收窄特权面都不得分叉）。
	if !strings.Contains(devServices, prodServices) {
		t.Errorf("docker-compose.dev.yml 的主节点与守护容器两个服务段必须与 docker-compose.yml 的 services 段逐字一致")
	}
	// YAML 锚点不能跨文件引用，开发文件只能自带一份 logging/ulimits/healthcheck
	// 锚点定义——两份必须逐字一致，否则主从容器的日志轮转、fd 上限与健康探针
	// 会悄悄分叉（改一侧忘另一侧）。
	anchorsBlock := func(name, src string) string {
		start := strings.Index(src, "x-common-logging:")
		end := strings.Index(src, "\nservices:")
		if start < 0 || end < 0 || end <= start {
			t.Fatalf("%s 缺少公共锚点段（x-common-logging … services:）", name)
		}
		return src[start:end]
	}
	if productionAnchors, devAnchors := anchorsBlock("docker-compose.yml", string(production)), anchorsBlock("docker-compose.dev.yml", string(dev)); productionAnchors != devAnchors {
		t.Errorf("docker-compose.dev.yml 的公共锚点（logging/ulimits/healthcheck）必须与 docker-compose.yml 逐字一致")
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
