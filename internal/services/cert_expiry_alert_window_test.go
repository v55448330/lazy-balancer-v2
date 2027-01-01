package services

import (
	"context"
	"testing"
	"time"

	"lazy-balancer-v2/internal/notify"
)

// TestCertExpiryWarningHealthyACMENotNotified ACME 健康证书剩余约 90 天（远超 30 天窗口）
// 以及刚续签回长有效期后都不应发布证书临期预警。
func TestCertExpiryWarningHealthyACMENotNotified(t *testing.T) {
	// Given 一张剩余 90 天的健康 ACME issued 证书，续期窗口设为 30 天
	database := setupIsolatedDB(t)
	if _, err := database.Exec(`UPDATE global_config SET cert_renewal_days=30, cert_expiry_days=30, is_master=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	notAfter1 := now.Add(90 * 24 * time.Hour).Truncate(time.Second)
	cert1, key1 := certificatePairForDomains(t, now.Add(-time.Hour), notAfter1, "healthy-acme-window.example.test")
	seedSnapshotCertificate(t, database, "lb_healthy_window_rule", "healthy-acme-window.example.test", "healthy-acme-window.example.test", cert1, key1, notAfter1, 73101)
	svc := &CertificateService{}

	// When 运行一次续期候选扫描（证书临期预警扫描入口）
	before := notify.PublishedCount(notify.EvtCertExpiryWarning)
	jobs1, _, err := svc.CheckExpiration(context.Background())
	if err != nil {
		t.Fatalf("CheckExpiration #1: %v", err)
	}
	after1 := notify.PublishedCount(notify.EvtCertExpiryWarning)

	// Then 不进入续期候选且不发布任何临期预警事件
	if len(jobs1) != 0 {
		t.Errorf("90-day healthy cert unexpectedly selected as renewal candidate: %d", len(jobs1))
	}
	if delta1 := after1 - before; delta1 != 0 {
		t.Errorf("healthy ACME cert with ~90d remaining published %d cert.expiry_warning event(s), want 0 (renewal window=30d)", delta1)
	}

	// Given 模拟刚完成续签：更换为新签发的长有效期证书材料与新的到期时间戳（不受旧 24h 去重键遮蔽）
	notAfter2 := now.Add(95 * 24 * time.Hour).Truncate(time.Second)
	cert2, key2 := certificatePairForDomains(t, time.Now().UTC().Add(-time.Minute), notAfter2, "healthy-acme-window.example.test")
	if _, err := database.Exec(`UPDATE cert_jobs SET cert_pem=?, key_pem=?, expires_at=? WHERE id=?`, cert2, key2, notAfter2, 73101); err != nil {
		t.Fatal(err)
	}

	// When 再次运行扫描
	jobs2, _, err := svc.CheckExpiration(context.Background())
	if err != nil {
		t.Fatalf("CheckExpiration #2: %v", err)
	}
	after2 := notify.PublishedCount(notify.EvtCertExpiryWarning)

	// Then 刚续签成功的证书同样不发布临期预警
	if len(jobs2) != 0 {
		t.Errorf("freshly renewed cert unexpectedly selected as renewal candidate: %d", len(jobs2))
	}
	if deltaTotal := after2 - before; deltaTotal != 0 {
		t.Errorf("healthy cert published %d cert.expiry_warning events across pre- and post-renewal scans, want 0", deltaTotal)
	}
}

// TestCertExpiryWarningInWindowACMENotifiedOnce 对照：真正进入 30 天窗口的 ACME 证书
// 正常发布 1 次预警，同一去重窗内重复扫描不重复轰炸。
func TestCertExpiryWarningInWindowACMENotifiedOnce(t *testing.T) {
	// Given 寿命 90 天、剩余 10 天（在 30 天窗口内）的 ACME 证书
	database := setupIsolatedDB(t)
	if _, err := database.Exec(`UPDATE global_config SET cert_renewal_days=30, cert_expiry_days=30, is_master=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	notAfter := now.Add(10 * 24 * time.Hour).Truncate(time.Second)
	certPEM, keyPEM := certificatePairForDomains(t, now.Add(-80*24*time.Hour), notAfter, "in-window-acme.example.test")
	seedSnapshotCertificate(t, database, "lb_in_window_acme_rule", "in-window-acme.example.test", "in-window-acme.example.test", certPEM, keyPEM, notAfter, 73102)
	svc := &CertificateService{}

	// When 同一去重窗内连续运行两次扫描
	before := notify.PublishedCount(notify.EvtCertExpiryWarning)
	jobs1, _, err := svc.CheckExpiration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	afterFirst := notify.PublishedCount(notify.EvtCertExpiryWarning)
	_, _, err = svc.CheckExpiration(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	afterSecond := notify.PublishedCount(notify.EvtCertExpiryWarning)

	// Then 选入候选、首轮恰好发 1 次、次轮不重复发
	if len(jobs1) != 1 {
		t.Fatalf("in-window cert candidates=%d, want 1", len(jobs1))
	}
	if afterFirst-before != 1 || afterSecond-before != 1 {
		t.Fatalf("in-window cert publish delta first=%d second=%d, want 1/1 (no repeat within dedup window)",
			afterFirst-before, afterSecond-before)
	}
}

// TestManualCertExpiryCheckPublishesNotification 手动上传证书临期或已过期时向通知中心发布提醒事件。
func TestManualCertExpiryCheckPublishesNotification(t *testing.T) {
	// Given 两张手动上传证书：一张已过期 2 天、一张 5 天后到期（均在 cert_expiry_days=30 提醒口径内）
	database := setupIsolatedDB(t)
	newTaskLogDir(t)
	if _, err := database.Exec(`UPDATE global_config SET cert_expiry_days=30, is_master=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expiredPEM, expiredKey := certificatePairForDomains(t, now.Add(-30*24*time.Hour), now.Add(-2*24*time.Hour), "manual-expired-alert.example.test")
	soonPEM, soonKey := certificatePairForDomains(t, now.Add(-25*24*time.Hour), now.Add(5*24*time.Hour), "manual-soon-alert.example.test")
	for i, row := range []struct {
		id, domain, cert, key string
	}{
		{"lb_manual_expired_alert", "manual-expired-alert.example.test", expiredPEM, expiredKey},
		{"lb_manual_soon_alert", "manual-soon-alert.example.test", soonPEM, soonKey},
	} {
		if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source,tls_cert,tls_key)
			VALUES (?, ?, 'http', ?, ?, 1, 1, 'manual', ?, ?)`,
			row.id, row.domain, row.domain, 18443+i, row.cert, row.key); err != nil {
			t.Fatal(err)
		}
	}

	// When 运行手动证书到期提醒检查（独立告警门避免跨用例去重干扰）
	before := notify.PublishedCount(notify.EvtCertExpiryWarning)
	if err := runManualCertExpiryCheck(context.Background(), newManualCertExpiryAlertGate()); err != nil {
		t.Fatalf("runManualCertExpiryCheck: %v", err)
	}
	after := notify.PublishedCount(notify.EvtCertExpiryWarning)

	// Then 通知中心收到证书临期/过期提醒事件（不能只写日志不发通知）
	if delta := after - before; delta < 1 {
		t.Fatalf("manual expired/expiring certs published %d cert.expiry_warning notification events, want >=1 (notification center must be alerted)", delta)
	}
}

// TestManualCertExpiryCheckHealthyCertNoNotification 对照：未进入提醒阈值的健康手动证书不误发通知。
func TestManualCertExpiryCheckHealthyCertNoNotification(t *testing.T) {
	// Given 一张剩余 60 天的手动证书（阈值 cert_expiry_days=30）
	database := setupIsolatedDB(t)
	newTaskLogDir(t)
	if _, err := database.Exec(`UPDATE global_config SET cert_expiry_days=30, is_master=1 WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	pemStr, keyStr := certificatePairForDomains(t, now.Add(-30*24*time.Hour), now.Add(60*24*time.Hour), "manual-healthy-alert.example.test")
	if _, err := database.Exec(`INSERT INTO lb_rules (caddy_id,name,protocol,domain,listen_port,enabled,enable_tls,tls_source,tls_cert,tls_key)
		VALUES ('lb_manual_healthy_alert', 'manual-healthy-alert', 'http', 'manual-healthy-alert.example.test', 18445, 1, 1, 'manual', ?, ?)`,
		pemStr, keyStr); err != nil {
		t.Fatal(err)
	}

	// When 运行手动证书到期提醒检查
	before := notify.PublishedCount(notify.EvtCertExpiryWarning)
	if err := runManualCertExpiryCheck(context.Background(), newManualCertExpiryAlertGate()); err != nil {
		t.Fatal(err)
	}
	after := notify.PublishedCount(notify.EvtCertExpiryWarning)

	// Then 不发布临期预警事件
	if delta := after - before; delta != 0 {
		t.Fatalf("healthy manual cert (60d > 30d threshold) published %d warning events, want 0", delta)
	}
}
