package main

// CRS 内置版本三方对表门：docs/security.zh-CN.md 组件表的「镜像内置 CRS 版本」
// 必须与 Dockerfile 构建期 crs_version= 及 services.CRSBundledVersion 同源，
// 且紧随其后的注记「上表的 vX.Y.Z 是镜像内置版本」与表格版本一致。

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func readP3w13RepoFile(t *testing.T, rel string) string {
	t.Helper()
	root := repoRootForVersionTest(t)
	data, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

func p3w13DockerfileCRSBundled(t *testing.T) string {
	t.Helper()
	dockerfile := readP3w13RepoFile(t, "Dockerfile")
	hits := regexp.MustCompile(`(?m)^\s*(?:RUN\s+)?crs_version=(v\d+\.\d+\.\d+)`).FindAllStringSubmatch(dockerfile, -1)
	if len(hits) == 0 {
		t.Fatal("Dockerfile 未找到 crs_version=vX.Y.Z 赋值行（解析漂移会让对表门空转）")
	}
	version := hits[0][1]
	for _, h := range hits {
		if h[1] != version {
			t.Fatalf("Dockerfile 多处 crs_version 不一致：%s vs %s", version, h[1])
		}
	}
	return version
}

func TestCRSBundledVersionCodeMatchesDockerfile(t *testing.T) {
	dockerVersion := p3w13DockerfileCRSBundled(t)
	crsSrc := readP3w13RepoFile(t, filepath.Join("internal", "services", "crsupdate.go"))
	codeHit := regexp.MustCompile(`CRSBundledVersion\s*=\s*"(v\d+\.\d+\.\d+)"`).FindStringSubmatch(crsSrc)
	if codeHit == nil {
		t.Fatal("internal/services/crsupdate.go 未找到 CRSBundledVersion 常量定义")
	}
	if codeHit[1] != dockerVersion {
		t.Fatalf("代码 CRSBundledVersion=%s 与 Dockerfile crs_version=%s 不一致", codeHit[1], dockerVersion)
	}
}

func TestCRSBundledVersionDocsTableMatchesBuild(t *testing.T) {
	dockerVersion := p3w13DockerfileCRSBundled(t)
	crsSrc := readP3w13RepoFile(t, filepath.Join("internal", "services", "crsupdate.go"))
	codeVersion := regexp.MustCompile(`CRSBundledVersion\s*=\s*"(v\d+\.\d+\.\d+)"`).FindStringSubmatch(crsSrc)
	if codeVersion == nil {
		t.Fatal("internal/services/crsupdate.go 未找到 CRSBundledVersion 常量定义")
	}

	doc := readP3w13RepoFile(t, filepath.Join("docs", "security.zh-CN.md"))
	tableHit := regexp.MustCompile(`(?m)^\|\s*规则集\s*\|\s*OWASP CRS\s+(v\d+\.\d+\.\d+)（镜像内置）`).FindStringSubmatch(doc)
	if tableHit == nil {
		t.Fatal("docs/security.zh-CN.md 组件表未找到「OWASP CRS vX.Y.Z（镜像内置）」行（解析漂移）")
	}
	noteHit := regexp.MustCompile(`上表的\s*(v\d+\.\d+\.\d+)\s*是镜像内置版本`).FindStringSubmatch(doc)
	if noteHit == nil {
		t.Fatal("docs/security.zh-CN.md 未找到「上表的 vX.Y.Z 是镜像内置版本」注记（解析漂移）")
	}

	if tableHit[1] != dockerVersion || tableHit[1] != codeVersion[1] {
		t.Errorf("docs 组件表镜像内置 CRS=%s，但 Dockerfile crs_version=%s、代码 CRSBundledVersion=%s——表格超前/漂移于实际内置版本",
			tableHit[1], dockerVersion, codeVersion[1])
	}
	if noteHit[1] != tableHit[1] {
		t.Errorf("docs 同节自相矛盾：组件表写 %s，下方注记却写「上表的 %s 是镜像内置版本」", tableHit[1], noteHit[1])
	}
}
