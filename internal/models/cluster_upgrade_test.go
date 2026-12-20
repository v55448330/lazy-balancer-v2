package models

import (
	"encoding/json"
	"strings"
	"testing"
)

// 服务控制请求要能把一份签名发布清单带给从节点（主节点面板 › 升级版本）；
// 其它动作序列化后不得多出 manifest 键——旧从节点按未知字段拒绝整条请求。
func TestClusterServiceControlRequest_carriesUpgradeManifestOnlyForIt(t *testing.T) {
	if !IsValidClusterServiceAction(ClusterServiceActionUpgrade) {
		t.Fatal("upgrade must be a service-control action: the master hands signed manifests to slaves")
	}
	raw := `{"action":"upgrade","ticket":"t","operator":"admin","manifest":{"channel":"beta","version":"v2.5.4-beta","tag":"v2.5.4-beta","image_ref":"v55448330/lazy-balancer-v2","image_digest":"sha256:` + strings.Repeat("a", 64) + `","published_at":"2026-12-26","signature_b64":"c2ln"}}`
	var req ClusterServiceControlRequest
	if err := json.Unmarshal([]byte(raw), &req); err != nil {
		t.Fatal(err)
	}
	if req.Action != ClusterServiceActionUpgrade || req.Manifest == nil {
		t.Fatalf("decoded = %+v", req)
	}
	if req.Manifest.Channel != "beta" || req.Manifest.Version != "v2.5.4-beta" || req.Manifest.Tag != "v2.5.4-beta" ||
		req.Manifest.ImageRef != "v55448330/lazy-balancer-v2" || req.Manifest.ImageDigest != "sha256:"+strings.Repeat("a", 64) ||
		req.Manifest.PublishedAt != "2026-12-26" || req.Manifest.SignatureB64 != "c2ln" {
		t.Fatalf("manifest = %+v", req.Manifest)
	}

	encoded, err := json.Marshal(ClusterServiceControlRequest{Action: ClusterServiceActionRestartCaddy, Ticket: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "manifest") {
		t.Fatalf("actions without a release must not carry a manifest key: %s", encoded)
	}
}

// 从节点随上报带回本机升级状态；空闲时也带运行形态——主节点面板据此决定「升级版本」给不给按钮。
func TestClusterHealth_appUpgradeRidesAlong(t *testing.T) {
	health := ClusterHealth{LBVersion: "v2.5.2-beta", AppUpgrade: &ClusterNodeAppUpgradeStatus{RuntimeShape: "compose"}}
	encoded, err := json.Marshal(health)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ClusterHealth
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.AppUpgrade == nil || decoded.AppUpgrade.RuntimeShape != "compose" {
		t.Fatalf("decoded app upgrade = %+v", decoded.AppUpgrade)
	}
	if encoded, err := json.Marshal(ClusterHealth{LBVersion: "v2.5.2-beta"}); err != nil || strings.Contains(string(encoded), "app_upgrade") {
		t.Fatalf("nodes without the upgrade service must not emit the key: %s err=%v", encoded, err)
	}
}
