package services

import (
	"context"
	"testing"
	"time"

	"lazy-balancer-v2/internal/db"
)

// seedRenewalUnusableJob 播种一条启用 ACME DNS 规则下的证书任务行，材料按
// material 形态给定（空串=缺失；其他非空值=按该字面量写入（不可解析）；
// "pair"=按有效期生成真实证书私钥配对）。
func seedRenewalUnusableJob(t *testing.T, ruleID, domain, material string, expiresAt time.Time) {
	t.Helper()
	if _, err := db.DB.Exec(`INSERT INTO lb_rules (caddy_id,name,domain,protocol,listen_port,enabled,enable_tls,tls_source)
		VALUES (?, 'unusable-material', ?, 'http', 8080, 1, 1, 'acme_dns')`, ruleID, domain); err != nil {
		t.Fatalf("seed rule: %v", err)
	}
	certPEM, keyPEM := "", ""
	switch material {
	case "pair":
		certPEM, keyPEM = certificatePairForDomains(t, time.Now().Add(-time.Hour), expiresAt.Add(-24*time.Hour), domain)
	case "expired_pair":
		// 证书本体已过期（NotAfter 在过去），但 DB expires_at 仍在远期。
		certPEM, keyPEM = certificatePairForDomains(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour), domain)
	case "":
	default:
		certPEM, keyPEM = material, material
	}
	if _, err := db.DB.Exec(`INSERT INTO cert_jobs (rule_id,domain,status,cert_pem,key_pem,expires_at,ca_provider_id)
		VALUES (?, ?, 'issued', ?, ?, ?, 1)`, ruleID, domain, certPEM, keyPEM, expiresAt.UTC().Format("2006-01-02 15:04:05")); err != nil {
		t.Fatalf("seed job: %v", err)
	}
}

// 运行期证书选择语义下「无任何可用候选」（材料缺失/不可解析/已过期/不覆盖规则
// 域名）的规则此刻就无法发布 TLS——续期候选不得因 cert_jobs.expires_at 仍在
// 未来而静默跳过修复；否则存量坏行（损坏/旧版/外部备份带入）在远期到期日下
// 永远不会进入既有续期路径重签。可用候选 + 未到期照常跳过（不重复重签）。
func TestCheckExpiration_unusableMaterialEntersRenewalRegardlessOfFutureExpiry(t *testing.T) {
	far := time.Now().AddDate(1, 0, 0)

	t.Run("unparsable material with far future expiry", func(t *testing.T) {
		_, database := newClusterTestService(t)
		setRenewalDays(t, database, 30)
		seedRenewalUnusableJob(t, "lb_unusable_pem", "unusablepem.example.test", "not-a-pem", far)

		jobs, skipped, err := NewCertificateService().CheckExpiration(context.Background())
		if err != nil {
			t.Fatalf("CheckExpiration: %v", err)
		}
		if len(jobs) != 1 {
			t.Fatalf("candidates=%d skipped=%d, want 1（不可解析材料 + 远期到期日必须进入续期修复）", len(jobs), skipped)
		}
	})

	t.Run("missing material with far future expiry", func(t *testing.T) {
		_, database := newClusterTestService(t)
		setRenewalDays(t, database, 30)
		seedRenewalUnusableJob(t, "lb_unusable_empty", "unusableempty.example.test", "", far)

		jobs, skipped, err := NewCertificateService().CheckExpiration(context.Background())
		if err != nil {
			t.Fatalf("CheckExpiration: %v", err)
		}
		if len(jobs) != 1 {
			t.Fatalf("candidates=%d skipped=%d, want 1（材料缺失同样不得被远期到期日挡住）", len(jobs), skipped)
		}
	})

	t.Run("expired pem with far future db expiry", func(t *testing.T) {
		_, database := newClusterTestService(t)
		setRenewalDays(t, database, 30)
		seedRenewalUnusableJob(t, "lb_unusable_expired", "unusableexpired.example.test", "expired_pair", far)

		jobs, skipped, err := NewCertificateService().CheckExpiration(context.Background())
		if err != nil {
			t.Fatalf("CheckExpiration: %v", err)
		}
		if len(jobs) != 1 {
			t.Fatalf("candidates=%d skipped=%d, want 1（PEM 实际已过期而 DB expires_at 仍在未来时必须进入续期）", len(jobs), skipped)
		}
	})

	t.Run("valid material far future stays skipped", func(t *testing.T) {
		_, database := newClusterTestService(t)
		setRenewalDays(t, database, 30)
		seedRenewalUnusableJob(t, "lb_unusable_valid", "unusablevalid.example.test", "pair", far)

		jobs, skipped, err := NewCertificateService().CheckExpiration(context.Background())
		if err != nil {
			t.Fatalf("CheckExpiration: %v", err)
		}
		if len(jobs) != 0 {
			t.Fatalf("candidates=%d skipped=%d, want 0（有效材料未到期不得重复重签）", len(jobs), skipped)
		}
	})
}
