package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// p3w3_07BuildTestBin 编译（可选带源码 overlay）当前包测试二进制一次，供后续直接执行。
func p3w3_07BuildTestBin(t *testing.T, replace map[string]string) string {
	t.Helper()
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "handlers.test")
	args := []string{"test", "-c", "-vet=off", "-o", bin}
	if len(replace) > 0 {
		absReplace := make(map[string]string, len(replace))
		for k, v := range replace {
			ak, err := filepath.Abs(k)
			if err != nil {
				t.Fatal(err)
			}
			absReplace[ak] = v
		}
		overlayPath := filepath.Join(t.TempDir(), "overlay.json")
		raw, err := json.Marshal(map[string]any{"Replace": absReplace})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(overlayPath, raw, 0644); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-overlay="+overlayPath)
	}
	args = append(args, ".")

	var lastOut string
	for attempt := range 5 {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = cwd
		cmd.Env = append(os.Environ(), "GOMAXPROCS=4")
		b, runErr := cmd.CombinedOutput()
		cancel()
		lastOut = string(b)
		if runErr == nil {
			return bin
		}
		if attempt < 4 {
			time.Sleep(10 * time.Second)
		}
	}
	t.Fatalf("编译 handlers 测试二进制失败:\n%s", lastOut)
	return ""
}

// p3w3_07RunBin 在指定工作目录运行测试二进制内的单个测试。
func p3w3_07RunBin(t *testing.T, bin string, workDir string, testName string) (int, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-test.v", "-test.run=^"+testName+"$", "-test.timeout=120s")
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(), "GOMAXPROCS=4")
	b, runErr := cmd.CombinedOutput()
	out := string(b)
	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			code = ee.ExitCode()
		} else {
			t.Fatalf("运行测试二进制失败: %v\n%s", runErr, out)
		}
	}
	if !strings.Contains(out, "=== RUN   "+testName) {
		t.Fatalf("测试二进制未实际运行目标用例 %s（可能过滤器不匹配）:\n%s", testName, p3w3_07Tail(out, 1500))
	}
	return code, out
}

func p3w3_07Tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func TestP3W3_07_PolicyTypeDetailEcho_Control(t *testing.T) {
	setupSecurityPolicyTestDB(t)
	router := newSecurityRouter(t)
	res, err := db.DB.Exec(`INSERT INTO security_policies (name, mode, policy_type, ip_acl_enabled, ip_acl_mode, ip_acl_list, enabled) VALUES ('legacy-empty-acl','blocking','',1,'deny','["203.0.113.0/24"]',1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}

	rec := getRequest(t, router, fmt.Sprintf("/security/policies/%d", id))
	if rec.Code != 200 {
		t.Fatalf("GET detail status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
	var detail struct {
		Data struct {
			Policy struct {
				PolicyType string `json:"policy_type"`
			} `json:"policy"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	var rawMap struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rawMap); err != nil {
		t.Fatal(err)
	}
	if _, topLevelKey := rawMap.Data["policy_type"]; topLevelKey {
		t.Fatalf("响应 envelope 契约变化：data 直下出现了 policy_type（详情应在 policy 键下）")
	}
	policyType := detail.Data.Policy.PolicyType
	if policyType != "" {
		t.Fatalf("data.policy.policy_type=%q, want 存量空串", policyType)
	}

	rec = putJSON(t, router, fmt.Sprintf("/security/policies/%d", id), map[string]any{"policy_type": policyType})
	if rec.Code != 200 {
		t.Fatalf("GET(data.policy.policy_type) → PUT 原样回写 status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
}

func TestP3W3_07_PolicyTypeDetailEcho_ExistingGuardCatchesDetailDrift(t *testing.T) {
	srcAbs, err := filepath.Abs("security.go")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(srcAbs)
	if err != nil {
		t.Fatal(err)
	}
	oldLine := "\t\tPolicyType:          models.NormalizePolicyType(p.PolicyType),"
	if strings.Count(string(raw), oldLine) != 1 {
		t.Fatalf("定位 newSecurityPolicyDetail 的 PolicyType 赋值行失败：匹配次数 %d", strings.Count(string(raw), oldLine))
	}
	newLine := "\t\tPolicyType:          func() string {\n\t\t\tif p.PolicyType == \"\" {\n\t\t\t\treturn \"stage3\"\n\t\t\t}\n\t\t\treturn models.NormalizePolicyType(p.PolicyType)\n\t\t}(),"
	mutPath := filepath.Join(t.TempDir(), "security.go")
	if err := os.WriteFile(mutPath, []byte(strings.Replace(string(raw), oldLine, newLine, 1)), 0644); err != nil {
		t.Fatal(err)
	}

	bin := p3w3_07BuildTestBin(t, map[string]string{srcAbs: mutPath})
	pkgDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	const target = "TestUpdateSecurityPolicy_emptyPolicyTypeTreatedAsOmitted"
	code, out := p3w3_07RunBin(t, bin, pkgDir, target)
	caught := code != 0 && strings.Contains(out, "--- FAIL: "+target)
	if !caught {
		t.Fatalf("详情回写守卫缺口：把详情对空 policy_type 的输出改为 stage3 后，%s 仍然 PASS（exit=%d，变异未被捕获）。机器客户端 GET 详情取 policy_type 回写带 ACL 特征的空类型行将收到 400「阶段 3 策略不支持IP 访问控制」。期望该用例读 data.policy.policy_type 并用读取值构造 PUT，使此回归直接变红。\n输出尾部：\n%s",
			target, code, p3w3_07Tail(out, 2500))
	}
}
