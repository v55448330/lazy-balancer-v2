package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"lazy-balancer-v2/internal/db"
	"lazy-balancer-v2/internal/services"
)

func cloudAtomicUseCountingCaddy(t *testing.T, h *Handlers) *atomic.Int32 {
	t.Helper()
	loads := &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/load") {
			loads.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	h.cfg.CaddyAdminURL = srv.URL
	h.caddyService = services.NewCaddyService(srv.URL)
	return loads
}

func cloudAtomicPolicyRow(t *testing.T, name string) []string {
	t.Helper()
	var pt, mode, refs, aux string
	var enabled int
	err := db.DB.QueryRow(`SELECT COALESCE(policy_type,''), COALESCE(mode,''), COALESCE(enabled,0), COALESCE(rule_pack_refs,''), COALESCE(policy_aux_config,'') FROM security_policies WHERE name=? ORDER BY id LIMIT 1`, name).
		Scan(&pt, &mode, &enabled, &refs, &aux)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		t.Fatalf("查询策略行 %s: %v", name, err)
	}
	return []string{pt, mode, fmt.Sprint(enabled), refs, aux}
}

func cloudAtomicAllBindings(t *testing.T) []string {
	t.Helper()
	rows, err := db.DB.Query(`SELECT rule_caddy_id, CAST(policy_id AS TEXT), CAST(COALESCE(rank,0) AS TEXT) FROM security_policy_bindings ORDER BY rule_caddy_id, policy_id`)
	if err != nil {
		t.Fatalf("读取策略绑定: %v", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var cid, pid, rank string
		if err := rows.Scan(&cid, &pid, &rank); err != nil {
			t.Fatal(err)
		}
		out = append(out, cid+"|"+pid+"|"+rank)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func cloudAtomicSeedHTTPSite(t *testing.T, caddyID, domain string, tlsSource string, listenPort int) {
	t.Helper()
	seedCloudOpsRule(t, caddyID, domain, true, tlsSource)
	seedCloudOpsUpstream(t, caddyID, 1, 1)
	if _, err := db.DB.Exec(`UPDATE lb_rules SET listen_port=? WHERE caddy_id=?`, listenPort, caddyID); err != nil {
		t.Fatal(err)
	}
}

func TestCloudCommandHost_ApplySecurityPolicyRollsBackOnMidStepFailure(t *testing.T) {
	t.Run("create_http_then_tcp_binding_fails", func(t *testing.T) {
		// Given：目标同时含 HTTP 站与 TCP 站；HTTP 站预先已有其它策略绑定。
		h := newBackupTestHandlers(t)
		host := cloudCommandHost{h: h}
		cloudAtomicSeedHTTPSite(t, "ca-http-a", "ca-a.example.test", "manual", 19001)
		seedCloudOpsRule(t, "ca-tcp-b", "ca-tcp-b.example.test", true, "manual")
		if _, err := db.DB.Exec(`UPDATE lb_rules SET protocol='tcp', listen_port=19002 WHERE caddy_id='ca-tcp-b'`); err != nil {
			t.Fatal(err)
		}
		if _, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"ca-baseline-pol","policy_type":"stage3","mode":"blocking","bind_mode":"append","site_caddy_ids":["ca-http-a"]}`)); err != nil {
			t.Fatalf("seed baseline policy binding: %v", err)
		}
		loads := cloudAtomicUseCountingCaddy(t, h)
		beforeRow := cloudAtomicPolicyRow(t, "ca-atomic-create")
		beforeBindings := cloudAtomicAllBindings(t)
		beforeLoads := loads.Load()

		// When：下发一个预检放行或校验阶段才失败的策略，后续 TCP 绑定门拒绝。
		payload := `{"name":"ca-atomic-create","policy_type":"stage3","mode":"blocking","bind_mode":"append","site_caddy_ids":["ca-http-a","ca-tcp-b"]}`
		_, applyErr := host.ApplySecurityPolicy(json.RawMessage(payload))

		// Then：返回失败回执时，DB 无新建策略、无任何绑定变化，也不向 Caddy 下发半套配置。
		if applyErr == nil {
			t.Errorf("含不受支持 TCP 站点目标的 stage3 下发未返回错误")
		}
		if afterRow := cloudAtomicPolicyRow(t, "ca-atomic-create"); !reflect.DeepEqual(afterRow, beforeRow) {
			t.Errorf("失败原子性违背：新建策略在失败后仍残留在库 before=%v after=%v（applyErr=%v）", beforeRow, afterRow, applyErr)
		}
		if afterBinds := cloudAtomicAllBindings(t); !reflect.DeepEqual(afterBinds, beforeBindings) {
			t.Errorf("失败原子性违背：失败后站点策略绑定发生部分变更 before=%v after=%v", beforeBindings, afterBinds)
		}
		if delta := loads.Load() - beforeLoads; delta != 0 {
			t.Errorf("失败原子性违背：下发失败但已触发 %d 次 Caddy /load 配置下发", delta)
		}
	})

	t.Run("update_existing_policy_rolls_back_fields_and_bindings", func(t *testing.T) {
		// Given：既有策略 name 已存在且为 blocking，绑定在 HTTP 站 A。
		h := newBackupTestHandlers(t)
		host := cloudCommandHost{h: h}
		cloudAtomicSeedHTTPSite(t, "ca-upd-http-a", "ca-upd-a.example.test", "manual", 19101)
		seedCloudOpsRule(t, "ca-upd-tcp-b", "ca-upd-b.example.test", true, "manual")
		if _, err := db.DB.Exec(`UPDATE lb_rules SET protocol='tcp', listen_port=19102 WHERE caddy_id='ca-upd-tcp-b'`); err != nil {
			t.Fatal(err)
		}
		if _, err := host.ApplySecurityPolicy(json.RawMessage(`{"name":"ca-atomic-upd","policy_type":"stage3","mode":"blocking","bind_mode":"append","site_caddy_ids":["ca-upd-http-a"]}`)); err != nil {
			t.Fatalf("seed existing policy: %v", err)
		}
		loads := cloudAtomicUseCountingCaddy(t, h)
		beforeRow := cloudAtomicPolicyRow(t, "ca-atomic-upd")
		beforeBindings := cloudAtomicAllBindings(t)
		beforeLoads := loads.Load()

		// When：同名更新先把策略改成 detection，再在后续绑定 TCP 站时失败。
		payload := `{"name":"ca-atomic-upd","policy_type":"stage3","mode":"detection","bind_mode":"append","site_caddy_ids":["ca-upd-http-a","ca-upd-tcp-b"]}`
		_, applyErr := host.ApplySecurityPolicy(json.RawMessage(payload))

		// Then：策略字段与全部站点绑定均回滚到执行前快照，Caddy 无部分重载。
		if applyErr == nil {
			t.Errorf("混合 TCP 目标下发未返回错误")
		}
		if afterRow := cloudAtomicPolicyRow(t, "ca-atomic-upd"); !reflect.DeepEqual(afterRow, beforeRow) {
			t.Errorf("失败原子性违背：既有策略字段被部分提交后未回滚 before=%v after=%v", beforeRow, afterRow)
		}
		if afterBinds := cloudAtomicAllBindings(t); !reflect.DeepEqual(afterBinds, beforeBindings) {
			t.Errorf("失败原子性违背：既有站点绑定发生部分变更 before=%v after=%v", beforeBindings, afterBinds)
		}
		if delta := loads.Load() - beforeLoads; delta != 0 {
			t.Errorf("失败原子性违背：更新下发失败但已触发 %d 次 Caddy /load", delta)
		}
	})

	t.Run("hsts_response_headers_non_tls_second_site", func(t *testing.T) {
		// Given：两个 HTTP 站点（第一个启用 TLS、第二个未启用 TLS），云控 UI 站点选择器均可选。
		h := newBackupTestHandlers(t)
		host := cloudCommandHost{h: h}
		cloudAtomicSeedHTTPSite(t, "ca-hsts-tls", "ca-tls.example.test", "acme_dns", 19201)
		cloudAtomicSeedHTTPSite(t, "ca-hsts-plain", "ca-plain.example.test", "manual", 19202)
		loads := cloudAtomicUseCountingCaddy(t, h)
		beforeRow := cloudAtomicPolicyRow(t, "ca-atomic-hsts")
		beforeBindings := cloudAtomicAllBindings(t)
		beforeLoads := loads.Load()

		// When：下发 HSTS 响应头策略绑定两个站点（TLS 站先绑成功、非 TLS 站触发 HSTS 门）。
		payload := `{"name":"ca-atomic-hsts","policy_type":"response_headers","mode":"blocking","settings":{"hsts":true},"bind_mode":"append","site_caddy_ids":["ca-hsts-tls","ca-hsts-plain"]}`
		_, applyErr := host.ApplySecurityPolicy(json.RawMessage(payload))

		// Then：失败回执必须对应 DB 零净变更与 Caddy 零下发。
		if applyErr == nil {
			t.Errorf("含非 TLS 站点的 HSTS 下发未返回错误")
		}
		if afterRow := cloudAtomicPolicyRow(t, "ca-atomic-hsts"); !reflect.DeepEqual(afterRow, beforeRow) {
			t.Errorf("HSTS 下发部分生效：失败后策略行已落库 before=%v after=%v", beforeRow, afterRow)
		}
		if afterBinds := cloudAtomicAllBindings(t); !reflect.DeepEqual(afterBinds, beforeBindings) {
			t.Errorf("HSTS 下发部分生效：失败后站点绑定部分变更 before=%v after=%v", beforeBindings, afterBinds)
		}
		if delta := loads.Load() - beforeLoads; delta != 0 {
			t.Errorf("HSTS 下发失败但已触发 %d 次 Caddy /load", delta)
		}
	})

	t.Run("rule_pack_step_failure_leaves_no_policy", func(t *testing.T) {
		// Given：社区版授权节点无商业 WAF 规则包权益。
		h := newBackupTestHandlers(t)
		host := cloudCommandHost{h: h}
		useCommunityEntitlement(t)
		loads := cloudAtomicUseCountingCaddy(t, h)
		beforeRow := cloudAtomicPolicyRow(t, "ca-atomic-rp")
		beforeBindings := cloudAtomicAllBindings(t)
		beforeLoads := loads.Load()

		// When：策略本体先落库、规则包步骤随后失败的下发。
		payload := `{"name":"ca-atomic-rp","policy_type":"stage3","mode":"blocking","settings":{"rule_packs":["pack-x"]},"bind_mode":"none"}`
		_, applyErr := host.ApplySecurityPolicy(json.RawMessage(payload))

		// Then：报失败回执则策略本体不得残留落库，也不触发 Caddy 重载。
		if applyErr == nil {
			t.Errorf("无规则包授权的下发未返回错误")
		}
		if afterRow := cloudAtomicPolicyRow(t, "ca-atomic-rp"); !reflect.DeepEqual(afterRow, beforeRow) {
			t.Errorf("规则包步骤失败但策略本体已提前落库残留：before=%v after=%v（applyErr=%v）", beforeRow, afterRow, applyErr)
		}
		if afterBinds := cloudAtomicAllBindings(t); !reflect.DeepEqual(afterBinds, beforeBindings) {
			t.Errorf("规则包步骤失败后绑定发生变化 before=%v after=%v", beforeBindings, afterBinds)
		}
		if delta := loads.Load() - beforeLoads; delta != 0 {
			t.Errorf("规则包步骤失败下发已触发 %d 次 Caddy /load", delta)
		}
	})
}
