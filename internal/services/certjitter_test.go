package services

import (
	"context"
	"database/sql"
	"strconv"
	"testing"
	"time"
)

// 自动重签时间抖动固定向量表（2026-10-30 约定）：jitter = FNV-1a32(rule_id) % 21600
// （0–6h，确定性）。前端镜像实现在 web/src/utils/certJobExpiry.ts
// certRenewalJitterSeconds，两侧持有同一份字面量向量（certJobExpiry.spec.ts）——
// 任一侧算法/模数漂移即两侧向量表同时红，跨栈口径永不静默分叉。
//
// 扫描入队判定（expires_at − 窗口 − jitter ≤ now）落在 certificates.go 的
// CheckExpiration/scanRenewalCandidates；本文件覆盖纯函数向量/值域与扫描侧
// 抖动闸门（TestCheckExpiration_renewalJitterGatesEnqueue）。
func TestCertRenewalJitterSeconds_vectors(t *testing.T) {
	cases := []struct {
		ruleID string
		want   int64
	}{
		{"", 1861},
		{"lb_tm_queued", 3393},
		{"web-frontend", 13088},
		{"规则-中文", 20819},
		{"rule-1", 7281},
		{"cluster-node-2", 15507},
		{"lb_restore_deploy_backoff", 15367},
	}
	for _, tc := range cases {
		if got := CertRenewalJitterSeconds(tc.ruleID); got != tc.want {
			t.Fatalf("CertRenewalJitterSeconds(%q)=%d, want %d（跨栈固定向量）", tc.ruleID, got, tc.want)
		}
	}
}

// 抖动值域 [0, 6h)：模数漂移（如误用 32 位原值）会在此暴露。
func TestCertRenewalJitterSeconds_bounds(t *testing.T) {
	for i := range 64 {
		ruleID := "rule-" + strconv.Itoa(i)
		got := CertRenewalJitterSeconds(ruleID)
		if got < 0 || got >= certRenewalJitterWindowSeconds {
			t.Fatalf("jitter(%q)=%d 越界 [0,%d)", ruleID, got, certRenewalJitterWindowSeconds)
		}
	}
}

// seedJitterGateJob 播种「有 expires_at、无证书材料」的 issued 行：无材料使
// 逐规则证书选择不命中，行落到 scanRenewalCandidates 的逐行 expires_at 闸门
// （有材料的行由 PEM 分支按实际寿命窗口判定，不入本闸门）。
func seedJitterGateJob(t *testing.T, database interface {
	Exec(string, ...any) (sql.Result, error)
}, ruleID, domain string, expiresAt time.Time) {
	t.Helper()
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source)
		VALUES (?, 'jitter', ?, 'http', 8080, 1, 1, 'acme_dns')`, ruleID, domain); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,expires_at) VALUES (?, ?, 'issued', ?)`,
		ruleID, domain, CanonicalDatetimeValue(expiresAt)); err != nil {
		t.Fatalf("seed job: %v", err)
	}
}

// 扫描侧抖动闸门（2026-10-30 约定）：有可用证书候选的行按 PEM 实际 NotAfter
// 判定，入队判据 = NotAfter − renewalDays − jitter(rule_id) ≤ now，不足则本轮
// 跳过。规则 rule-1 的抖动为 7281s（固定向量，<4h）。同一规则、同为未到期、
// 仅差 2 分钟的两行走向相反结果：早于自身抖动槽 60s 的行已到抖动槽（入队），
// 晚于自身抖动槽 60s 的行未到（本轮跳过，下轮扫描进入）。无可用候选的行不归
// 抖动闸门管——TLS 规则此刻就已无法发布，必须立即进入修复路径（由不可解析/
// 缺失材料的续期逃逸用例钉住）。
func TestCheckExpiration_renewalJitterGatesEnqueue(t *testing.T) {
	const window = 30 * 24 * time.Hour
	const jitter = int64(7281) // rule-1 固定向量

	cases := []struct {
		name      string
		extra     time.Duration // expires_at = now + 窗口 + extra
		wantRenew bool
	}{
		// 既有窗口内：无论抖动多大都照常入队（回归形状——不得破坏原口径）。
		{"legacy window interior", -time.Hour, true},
		{"within jitter offset (past own slot)", time.Duration(jitter-60) * time.Second, true},
		{"within jitter offset (before own slot)", time.Duration(jitter+60) * time.Second, false},
		// 抖动上界之外：照常跳过（抖动闸门按 NotAfter 收敛，与到期日远近无关）。
		{"beyond jitter window", 7 * time.Hour, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, database := newClusterTestService(t)
			setRenewalDays(t, database, 30)
			seedJitterGateJob(t, database, "rule-1", "jitter.example.com", time.Now().Add(window+tc.extra))
			// 行带可用材料（覆盖规则域名的有效证书，NotAfter=expires_at）：
			// 抖动闸门走运行期候选的真实 NotAfter 路径。
			certPEM, keyPEM := certificatePairForDomains(t, time.Now().Add(-90*24*time.Hour), time.Now().Add(window+tc.extra), "jitter.example.com")
			if _, err := database.Exec(`UPDATE cert_jobs SET cert_pem=?, key_pem=? WHERE rule_id='rule-1'`, certPEM, keyPEM); err != nil {
				t.Fatalf("seed material: %v", err)
			}

			jobs, _, err := (&CertificateService{}).CheckExpiration(context.Background())
			if err != nil {
				t.Fatalf("check expiration: %v", err)
			}
			if got := len(jobs) == 1; got != tc.wantRenew {
				t.Fatalf("candidates=%d, want renew=%v（expires_at=now+窗口%+v）", len(jobs), tc.wantRenew, tc.extra)
			}
		})
	}
}

// 有证书材料的正常在役规则同样必须按抖动槽入队；此前 PEM 窗口门先于
// 抖动门短路，所有已签发证书仍在窗口边界扎堆。
func TestCheckExpiration_renewalJitterAppliesToMaterialRows(t *testing.T) {
	const window = 30 * 24 * time.Hour
	const jitter = int64(7281) // rule-1 固定向量
	now := time.Now()
	notAfter := now.Add(window).Add(time.Duration(jitter-60) * time.Second)
	domain := "material-jitter.example.com"
	certPEM, keyPEM := certificatePairForDomains(t, notAfter.Add(-90*24*time.Hour), notAfter, domain)

	_, database := newClusterTestService(t)
	setRenewalDays(t, database, 30)
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source)
		VALUES ('rule-1','jitter',?,'http',8080,1,1,'acme_dns')`, domain); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,expires_at,cert_pem,key_pem)
		VALUES ('rule-1',?,'issued',?,?,?)`, domain, CanonicalDatetimeValue(notAfter), certPEM, keyPEM); err != nil {
		t.Fatalf("seed material job: %v", err)
	}

	jobs, _, err := (&CertificateService{}).CheckExpiration(context.Background())
	if err != nil {
		t.Fatalf("check expiration: %v", err)
	}
	if len(jobs) != 1 {
		t.Fatalf("material row candidates=%d, want 1（抖动槽已到，PEM 窗口门不得抢先短路）", len(jobs))
	}
}
