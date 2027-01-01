package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/db"
)

func p3w3_07SecuritySrcDir(t *testing.T, oldLine string, newLine string) string {
	t.Helper()
	raw, err := os.ReadFile("security.go")
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if oldLine != "" {
		if strings.Count(content, oldLine) != 1 {
			t.Fatalf("定位目标赋值行失败：匹配次数 %d", strings.Count(content, oldLine))
		}
		content = strings.Replace(content, oldLine, newLine, 1)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "security.go"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestP3W3_07_SpecDefaultGuard_Control(t *testing.T) {
	// 1) 行为基线：拆出的非 stage2 子策略 CC 参数落库值等于治理常量。
	setupSecurityPolicyTestDB(t)
	router := newPolicyDefaultsRouter(t)
	mixedID := seedSplitFixture(t)

	req := httptest.NewRequest(http.MethodPost, "/security/policies/"+strconv.Itoa(mixedID)+"/split", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("split status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload splitPayload
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	byType := map[string]int{}
	for _, child := range payload.Data.Created {
		byType[child.PolicyType] = child.ID
	}
	for _, pt := range []string{"stage1", "stage3"} {
		id, ok := byType[pt]
		if !ok {
			t.Fatalf("拆分未生成 %s 子策略: %+v", pt, payload.Data.Created)
		}
		var win, limit, ua int
		if err := db.DB.QueryRow(`SELECT COALESCE(cc_rps_window,0), COALESCE(cc_rps_limit,0), COALESCE(cc_session_ua_threshold,0) FROM security_policies WHERE id=?`, id).Scan(&win, &limit, &ua); err != nil {
			t.Fatal(err)
		}
		if win != db.DefaultCCRPSWindow || limit != db.DefaultCCRPSLimit || ua != db.DefaultCCSessionUAThreshold {
			t.Fatalf("%s 子策略 CC 缺省落库 window=%d limit=%d ua=%d，want %d/%d/%d", pt, win, limit, ua, db.DefaultCCRPSWindow, db.DefaultCCRPSLimit, db.DefaultCCSessionUAThreshold)
		}
	}

	// 2) 守卫基线：未变异源码下现有 AST 守卫通过。
	const guard = "TestSecurityPolicyWriteSideDefaults_bindGovernedConstants"
	bin := p3w3_07BuildTestBin(t, nil)
	pkgDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	code, out := p3w3_07RunBin(t, bin, pkgDir, guard)
	if code != 0 {
		t.Fatalf("基线代码下 AST 守卫未通过: rc=%d\n%s", code, p3w3_07Tail(out, 2000))
	}

	// 3) 阳性对照：整数字面量回流仍能被现有守卫拦截（守卫运行时读取 cwd 下的 security.go）。
	const line = "\t\tspec.ccEnabled, spec.ccRPS, spec.ccWindow, spec.cc4xx, spec.ccSessionAnomaly, spec.ccUASession = false, db.DefaultCCRPSLimit, db.DefaultCCRPSWindow, db.DefaultCC4xxRatio, false, db.DefaultCCSessionUAThreshold"
	litDir := p3w3_07SecuritySrcDir(t, line, strings.Replace(line, "db.DefaultCCRPSWindow", "10", 1))
	code, out = p3w3_07RunBin(t, bin, litDir, guard)
	if code == 0 || !strings.Contains(out, "--- FAIL: "+guard) {
		t.Fatalf("阳性对照失败：整数字面量 10 回流未被现有守卫拦截（rc=%d），说明测试驱动失效\n%s", code, p3w3_07Tail(out, 2000))
	}
}

func TestP3W3_07_SpecDefaultGuard_RejectsWrongSelectorConstant(t *testing.T) {
	const line = "\t\tspec.ccEnabled, spec.ccRPS, spec.ccWindow, spec.cc4xx, spec.ccSessionAnomaly, spec.ccUASession = false, db.DefaultCCRPSLimit, db.DefaultCCRPSWindow, db.DefaultCC4xxRatio, false, db.DefaultCCSessionUAThreshold"
	wrongDir := p3w3_07SecuritySrcDir(t, line, strings.Replace(line, "db.DefaultCCRPSWindow", "db.DefaultHumanVerifyTTL", 1))

	const guard = "TestSecurityPolicyWriteSideDefaults_bindGovernedConstants"
	bin := p3w3_07BuildTestBin(t, nil)
	code, out := p3w3_07RunBin(t, bin, wrongDir, guard)
	caught := code != 0 && strings.Contains(out, "--- FAIL: "+guard)
	if !caught {
		t.Fatalf("AST 守卫常量名核对缺口：把非 stage2 分支 spec.ccWindow 的 db.DefaultCCRPSWindow 错绑成 db.DefaultHumanVerifyTTL（10→15）后，%s 仍然 PASS（rc=%d），守卫只看右值是否裸整数而不比对常量名。期望守卫核对 selectorName == governedSpecFields[lhs] 使本变异变红。\n输出尾部：\n%s",
			guard, code, p3w3_07Tail(out, 2000))
	}
}
