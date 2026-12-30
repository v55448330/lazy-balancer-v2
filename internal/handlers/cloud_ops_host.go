package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
	"lazy-balancer-v2/internal/taskengine"
)

var _ services.CloudOpsHost = cloudCommandHost{}

// CloudHostInventory 采集本机主机资产（心跳上报用，零外部子进程、零阻塞睡眠）。
func (host cloudCommandHost) CloudHostInventory() services.CloudInventory {
	hostname, _ := os.Hostname()
	osVersion := runtime.GOOS + "/" + runtime.GOARCH
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				pretty := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "PRETTY_NAME=")), `"'`)
				if pretty != "" {
					osVersion = pretty + " (" + runtime.GOOS + "/" + runtime.GOARCH + ")"
				}
				break
			}
		}
	}
	caddyVersion := getCaddyVersion()
	if caddyVersion == "unknown" {
		caddyVersion = ""
	}
	ipsMap := getNetworkIPs()
	localIPs := make([]string, 0, len(ipsMap))
	for _, ip := range ipsMap {
		if ip != "" {
			localIPs = append(localIPs, ip)
		}
	}
	sort.Strings(localIPs)

	var memPercent float64
	// 直接读 /proc/meminfo 算内存比例（微秒级），不跑 getSystemMetrics 里的磁盘/CPU 子进程采样。
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		if total, used, err := parseMemInfo(string(raw)); err == nil && total > 0 {
			memPercent = float64(used) / float64(total) * 100
		}
	}
	inv := services.CloudInventory{
		Hostname:      hostname,
		OSVersion:     osVersion,
		CaddyVersion:  caddyVersion,
		LocalIPs:      localIPs,
		MemoryPercent: memPercent,
		Arch:          runtime.GOARCH,
		CPUCores:      runtime.NumCPU(),
	}
	if cs, err := sampleConnectionStatsDirect(); err == nil {
		inv.ActiveConnections = cs.Established
	}
	if host.h != nil && host.h.metricsService != nil {
		ov := host.h.metricsService.GetOverview()
		inv.RPS = ov.RequestsPerSec
		if ov.BytesIn > 0 {
			inv.BytesIn = uint64(ov.BytesIn)
		}
		if ov.BytesOut > 0 {
			inv.BytesOut = uint64(ov.BytesOut)
		}
	}
	return inv
}

// CloudRunLocalBackup 立即触发一次主节点本地备份（与面板手动触发共用任务引擎入口；已在跑则幂等返回）。
func (host cloudCommandHost) CloudRunLocalBackup(_ context.Context) (map[string]any, error) {
	if err := cloudOpsWriteAllowed(); err != nil {
		return nil, err
	}
	status, envelope := host.h.cloudCall(context.Background(), http.MethodPost, "/api/v1/auto-backup/run", nil,
		map[string]any{}, host.h.RunAutoBackupNow)
	if status == http.StatusConflict && envelope.MessageKey == "backup.autoBackupTriggerAlreadyRunning" {
		return map[string]any{"started": true, "already_running": true, "action": "local_backup"}, nil
	}
	if status >= http.StatusBadRequest {
		return nil, cloudOpsEnvelopeError(envelope, "backup.autoBackupTriggerFailed")
	}
	return map[string]any{"started": true, "action": "local_backup"}, nil
}

// CloudAssetSummary 汇总地址列表（仅主节点）、证书台账与反代规则摘要（不含 PEM/私钥/凭据）。
func (host cloudCommandHost) CloudAssetSummary() services.CloudAssetsPayload {
	out := services.CloudAssetsPayload{
		IPLists:      []services.CloudIPListSummary{},
		Certs:        []services.CloudCertSummaryItem{},
		CertSummary:  map[string]int{"total": 0, "valid": 0, "expiring_30d": 0, "expired": 0, "failed": 0, "issuing": 0},
		ProxyRules:   []services.CloudProxyRuleSummary{},
		ProxySummary: map[string]int{"total": 0, "enabled": 0, "disabled": 0, "tls_enabled": 0},
	}
	if db.DB == nil {
		return out
	}
	isMaster := false
	if ok, err := services.RoleOf(context.Background(), db.DB); err == nil {
		isMaster = ok
	}
	if isMaster {
		out.IPLists = collectCloudIPListSummaries()
	}
	out.Certs, out.CertSummary = collectCloudCertSummaries()
	out.ProxyRules, out.ProxySummary = collectCloudProxySummaries()
	return out
}

func collectCloudCertSummaries() ([]services.CloudCertSummaryItem, map[string]int) {
	summary := map[string]int{"total": 0, "valid": 0, "expiring_30d": 0, "expired": 0, "failed": 0, "issuing": 0}
	items := []services.CloudCertSummaryItem{}
	// 只读状态、到期时间、错误码、tls_source 与 CA 名——绝不读取 cert_pem / key_pem / dns_credentials。
	rows, err := db.DB.Query(`SELECT j.rule_id, COALESCE(j.domain,''), COALESCE(j.status,''), j.expires_at, COALESCE(j.last_error_code,''), COALESCE(r.tls_source,''), COALESCE(p.name,'')
		FROM cert_jobs j
		LEFT JOIN lb_rules r ON r.caddy_id = j.rule_id
		LEFT JOIN ca_providers p ON p.id = j.ca_provider_id
		ORDER BY j.id DESC`)
	if err != nil {
		return items, summary
	}
	defer rows.Close()
	type timedItem struct {
		item    services.CloudCertSummaryItem
		hasTime bool
	}
	var all []timedItem
	now := time.Now()
	for rows.Next() {
		var c services.CloudCertSummaryItem
		var expiresAt sql.NullTime
		if err := rows.Scan(&c.RuleID, &c.Domain, &c.JobStatus, &expiresAt, &c.ErrorCode, &c.TLSSource, &c.Issuer); err != nil {
			return items, summary
		}
		summary["total"]++
		switch {
		case c.JobStatus == "failed":
			c.Status = "failed"
		case c.JobStatus != "issued":
			c.Status = "issuing"
		case expiresAt.Valid:
			c.NotAfter = expiresAt.Time.UTC().Format(time.RFC3339)
			days := int(math.Ceil(expiresAt.Time.Sub(now).Hours() / 24))
			c.DaysRemaining = days
			switch {
			case days > 30:
				c.Status = "valid"
			case days > 0:
				c.Status = "expiring"
			default:
				c.Status = "expired"
			}
		default:
			c.Status = "valid"
		}
		switch c.Status {
		case "valid":
			summary["valid"]++
		case "expiring":
			summary["expiring_30d"]++
		case "expired":
			summary["expired"]++
		case "failed":
			summary["failed"]++
		case "issuing":
			summary["issuing"]++
		}
		all = append(all, timedItem{item: c, hasTime: expiresAt.Valid})
	}
	// 临期优先：已到期的排最前，其余按剩余天数升序，无到期时间的排最后。
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].hasTime != all[j].hasTime {
			return all[i].hasTime
		}
		return all[i].item.DaysRemaining < all[j].item.DaysRemaining
	})
	if len(all) > 300 {
		all = all[:300]
	}
	for _, t := range all {
		items = append(items, t.item)
	}
	return items, summary
}

func collectCloudProxySummaries() ([]services.CloudProxyRuleSummary, map[string]int) {
	summary := map[string]int{"total": 0, "enabled": 0, "disabled": 0, "tls_enabled": 0}
	items := []services.CloudProxyRuleSummary{}
	if db.DB == nil {
		return items, summary
	}
	type upstreamStat struct{ total, enabled int }
	upstreams := map[string]upstreamStat{}
	if urows, err := db.DB.Query(`SELECT rule_id, COUNT(*), COALESCE(SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END),0) FROM upstreams GROUP BY rule_id`); err == nil {
		for urows.Next() {
			var rid string
			var st upstreamStat
			if urows.Scan(&rid, &st.total, &st.enabled) == nil {
				upstreams[rid] = st
			}
		}
		_ = urows.Close()
	}
	policyNames := map[string][]string{}
	if prows, err := db.DB.Query(`SELECT b.rule_caddy_id, COALESCE(p.name,'') FROM security_policy_bindings b JOIN security_policies p ON p.id=b.policy_id ORDER BY b.rank, p.id`); err == nil {
		for prows.Next() {
			var rid, name string
			if prows.Scan(&rid, &name) == nil {
				policyNames[rid] = append(policyNames[rid], name)
			}
		}
		_ = prows.Close()
	}
	rows, err := db.DB.Query(`SELECT caddy_id, COALESCE(name,''), COALESCE(domain,''), COALESCE(protocol,''), COALESCE(listen_port,0), COALESCE(enabled,0), COALESCE(enable_tls,0), COALESCE(tls_source,'') FROM lb_rules ORDER BY caddy_id`)
	if err != nil {
		return items, summary
	}
	defer rows.Close()
	var all []services.CloudProxyRuleSummary
	for rows.Next() {
		var p services.CloudProxyRuleSummary
		var enabled, enableTLS int
		if err := rows.Scan(&p.CaddyID, &p.Name, &p.Domain, &p.Protocol, &p.ListenPort, &enabled, &enableTLS, &p.TLSSource); err != nil {
			return items, summary
		}
		p.Enabled = enabled != 0
		p.EnableTLS = enableTLS != 0
		p.UpstreamTotal = upstreams[p.CaddyID].total
		p.UpstreamEnabled = upstreams[p.CaddyID].enabled
		names := policyNames[p.CaddyID]
		p.PolicyNames = append([]string{}, names...)
		p.PolicyCount = len(names)
		summary["total"]++
		if p.Enabled {
			summary["enabled"]++
		} else {
			summary["disabled"]++
		}
		if p.EnableTLS {
			summary["tls_enabled"]++
		}
		all = append(all, p)
	}
	if len(all) > 500 {
		all = all[:500]
	}
	return append(items, all...), summary
}

type proxyRuleActionRequest struct {
	CaddyID string `json:"caddy_id"`
	Action  string `json:"action"`
}

// ProxyRuleAction 云控远程启停反代规则（复用本地 EnableRule / DisableRule 校验与下发门）。
func (host cloudCommandHost) ProxyRuleAction(payload json.RawMessage) (any, error) {
	if err := cloudOpsWriteAllowed(); err != nil {
		return nil, err
	}
	var req proxyRuleActionRequest
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || strings.TrimSpace(req.CaddyID) == "" {
		return nil, errors.New("common.invalidRequestParams")
	}
	req.CaddyID = strings.TrimSpace(req.CaddyID)
	var handler func(*gin.Context)
	switch req.Action {
	case "enable":
		handler = host.h.EnableRule
	case "disable":
		handler = host.h.DisableRule
	default:
		return nil, errors.New("invalid_proxy_rule_action")
	}
	status, envelope := host.h.cloudCall(context.Background(), http.MethodPost, "/api/v1/rules/"+req.CaddyID+"/"+req.Action,
		gin.Params{{Key: "caddy_id", Value: req.CaddyID}}, map[string]any{}, handler)
	if status >= http.StatusBadRequest {
		return nil, cloudOpsEnvelopeError(envelope, "common.serverInternalError")
	}
	return map[string]any{"caddy_id": req.CaddyID, "enabled": req.Action == "enable", "action": req.Action}, nil
}

type certActionRequest struct {
	Action  string `json:"action"`
	CaddyID string `json:"caddy_id"`
	Domain  string `json:"domain"`
	JobID   int64  `json:"job_id"`
}

// CertAction 云控远程证书动作（申请入队 / 失败任务重试 / 续期扫描）。
func (host cloudCommandHost) CertAction(payload json.RawMessage) (any, error) {
	if err := cloudOpsWriteAllowed(); err != nil {
		return nil, err
	}
	var req certActionRequest
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return nil, errors.New("common.invalidRequestParams")
	}
	switch req.Action {
	case "issue":
		caddyID := strings.TrimSpace(req.CaddyID)
		if caddyID == "" && strings.TrimSpace(req.Domain) != "" {
			err := db.DB.QueryRow(`SELECT caddy_id FROM lb_rules WHERE domain=? ORDER BY caddy_id LIMIT 1`, strings.TrimSpace(req.Domain)).Scan(&caddyID)
			if err != nil {
				return nil, errors.New("rule.ruleNotFound")
			}
		}
		if caddyID == "" {
			return nil, errors.New("common.invalidRequestParams")
		}
		status, envelope := host.h.cloudCall(context.Background(), http.MethodPost, "/api/v1/certificates/issue", nil,
			map[string]any{"caddy_id": caddyID}, host.h.IssueCertificate)
		if status >= http.StatusBadRequest {
			return nil, cloudOpsEnvelopeError(envelope, "common.serverInternalError")
		}
		return map[string]any{"queued": true, "action": "issue", "targets": 1}, nil
	case "retry_job":
		if req.JobID <= 0 {
			return nil, errors.New("cert.jobIdInvalid")
		}
		idValue := strconv.FormatInt(req.JobID, 10)
		status, envelope := host.h.cloudCall(context.Background(), http.MethodPost, "/api/v1/certificates/jobs/"+idValue+"/retry",
			gin.Params{{Key: "id", Value: idValue}}, map[string]any{}, host.h.RetryCertJob)
		if status >= http.StatusBadRequest {
			return nil, cloudOpsEnvelopeError(envelope, "common.serverInternalError")
		}
		return map[string]any{"queued": true, "action": "retry_job"}, nil
	case "renewal_scan":
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		err := services.CertRenewalScanOnce(ctx)
		if errors.Is(err, taskengine.ErrTaskSkipped) {
			// 证书调度未运行时如实返回未扫描，不假报 scanned=true。
			return map[string]any{"scanned": false, "skipped": true, "action": "renewal_scan"}, nil
		}
		if err != nil {
			return nil, err
		}
		return map[string]any{"scanned": true, "action": "renewal_scan"}, nil
	default:
		return nil, errors.New("invalid_cert_action")
	}
}

// RunCloudBackupNow 触发一次本节点立即云备份（主节点限定；已在运行时幂等返回 started=true, already_running=true）。
func (host cloudCommandHost) RunCloudBackupNow(payload json.RawMessage) (any, error) {
	if err := cloudOpsWriteAllowed(); err != nil {
		return nil, err
	}
	if !services.CloudBackupLicensed() {
		return nil, errors.New(cloudBackupUnavailableKey())
	}
	if task, ok := services.CloudBackupTaskView(); ok && task.Status == services.TaskStatusRunning {
		return map[string]any{"started": true, "already_running": true, "task_id": services.CloudBackupTaskID}, nil
	}
	status, envelope := host.h.cloudCall(context.Background(), http.MethodPost, "/api/v1/settings/cloud-backup/run", nil,
		map[string]any{}, host.h.RunCloudBackupNow)
	if status == http.StatusConflict && envelope.MessageKey == "cloudbackup.triggerAlreadyRunning" {
		return map[string]any{"started": true, "already_running": true, "task_id": services.CloudBackupTaskID}, nil
	}
	if status >= http.StatusBadRequest {
		return nil, cloudOpsEnvelopeError(envelope, "cloudbackup.triggerFailed")
	}
	return map[string]any{"started": true, "task_id": services.CloudBackupTaskID}, nil
}

// PreviewCloudBackup 云控只读云备份预览：在本机用设备私钥解密并复用还原预览校验链，只回传计数与警告/冲突摘要。
func (host cloudCommandHost) PreviewCloudBackup(payload json.RawMessage) (any, error) {
	var req struct {
		BackupID string `json:"backup_id"`
		Ticket   string `json:"ticket"`
	}
	if err := json.Unmarshal(payload, &req); err != nil || strings.TrimSpace(req.BackupID) == "" {
		return nil, errors.New("cloudbackup.backupIdRequired")
	}
	if !services.CloudBackupLicensed() {
		return nil, errors.New(cloudBackupUnavailableKey())
	}
	status, envelope := host.h.cloudCall(context.Background(), http.MethodPost, "/api/v1/settings/cloud-backup/restore/preview", nil,
		map[string]any{"backup_id": strings.TrimSpace(req.BackupID), "ticket": strings.TrimSpace(req.Ticket)}, host.h.CloudBackupRestorePreview)
	if status >= http.StatusBadRequest {
		return nil, cloudOpsEnvelopeError(envelope, "cloudbackup.previewFailed")
	}
	return envelope.Data, nil
}

func cloudOpsEnvelopeError(envelope cloudEnvelope, fallbackKey string) error {
	if envelope.MessageKey != "" {
		return errors.New(envelope.MessageKey)
	}
	if strings.TrimSpace(envelope.Message) != "" && strings.Contains(envelope.Message, ".") && !strings.Contains(envelope.Message, " ") {
		return errors.New(envelope.Message)
	}
	return fmt.Errorf("%s: %s", fallbackKey, envelope.Message)
}
