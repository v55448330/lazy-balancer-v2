package config

// 部署文档与启动断言的一致性：JWT_SECRET 的强度门槛（长度 + 熵下限）与
// 「弱密钥只告警不阻断」的约定必须同时出现在运维可见的部署文档里——否则
// 按文档设置短密钥能正常启动，而这条 fail-visible 信号只留在启动日志中。

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestDeploymentDocs_documentJWTSecretStrengthThreshold(t *testing.T) {
	source, err := os.ReadFile("../../docs/deployment.zh-CN.md")
	if err != nil {
		t.Fatalf("read docs/deployment.zh-CN.md: %v", err)
	}
	var row string
	for _, line := range strings.Split(string(source), "\n") {
		if strings.Contains(line, "`JWT_SECRET`") {
			row = line
			break
		}
	}
	if row == "" {
		t.Fatal("docs/deployment.zh-CN.md 缺 JWT_SECRET 环境变量行")
	}
	for _, want := range []string{
		fmt.Sprintf("≥%d 字节", minJWTSecretBytes),
		fmt.Sprintf("%d 个不同字节", minJWTSecretDistinctBytes),
		"强度不足",
		"不阻断启动",
	} {
		if !strings.Contains(row, want) {
			t.Errorf("JWT_SECRET 文档行缺少 %q: %s", want, row)
		}
	}
}

// deploymentDocEnvRow 取部署文档环境变量表里该变量所在的行；缺行返回空串。
func deploymentDocEnvRow(t *testing.T, variable string) string {
	t.Helper()
	source, err := os.ReadFile("../../docs/deployment.zh-CN.md")
	if err != nil {
		t.Fatalf("read docs/deployment.zh-CN.md: %v", err)
	}
	for _, line := range strings.Split(string(source), "\n") {
		if strings.HasPrefix(line, "| `"+variable+"` |") {
			return line
		}
	}
	return ""
}

// LazySoft 云端的两个环境变量必须在运维可见的部署文档里有自己的行：
// 云端源决定授权密钥与节点凭据发往何处；公钥默认内置，环境变量只作隔离测试覆盖。
// 文档缺行时，按文档部署的实例不知道默认值与覆盖边界。
func TestDeploymentDocs_documentLazySoftCloudEnvironment(t *testing.T) {
	for _, variable := range []struct {
		name        string
		mustMention []string
	}{
		{name: "LAZYSOFT_CLOUD_URL", mustMention: []string{"https://cloud.lazysoft.io", "https"}},
		{name: "LAZYSOFT_PUBLIC_KEY", mustMention: []string{"Ed25519", "内置官方公钥", "覆盖"}},
		{name: "LAZYSOFT_RELEASE_PUBLIC_KEY", mustMention: []string{"Ed25519", "内置", "专用", "发布清单", "覆盖"}},
	} {
		row := deploymentDocEnvRow(t, variable.name)
		if row == "" {
			t.Errorf("docs/deployment.zh-CN.md 缺 %s 环境变量行", variable.name)
			continue
		}
		for _, want := range variable.mustMention {
			if !strings.Contains(row, want) {
				t.Errorf("%s 文档行缺少 %q: %s", variable.name, want, row)
			}
		}
	}
}

// 官网版本目录地址的环境变量必须在部署文档里有自己的行：内网镜像部署靠它改址，
// 文档必须写明默认地址与「目录内容仍须验签」的边界——否则镜像部署方不知道
// 明文地址为什么不降低完整性。
func TestDeploymentDocs_documentCatalogEnvironment(t *testing.T) {
	row := deploymentDocEnvRow(t, "LAZYSOFT_CATALOG_URL")
	if row == "" {
		t.Fatal("docs/deployment.zh-CN.md 缺 LAZYSOFT_CATALOG_URL 环境变量行")
	}
	for _, want := range []string{"https://www.lazybalancer.org/versions.json", "验签"} {
		if !strings.Contains(row, want) {
			t.Errorf("LAZYSOFT_CATALOG_URL 文档行缺少 %q: %s", want, row)
		}
	}
}
