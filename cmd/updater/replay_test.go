package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lazy-balancer-v2/internal/lazysoftsig"
	"lazy-balancer-v2/internal/services/appupgrade"
)

func TestExecute_rejectsReplayAndTamperBeforeMutation(t *testing.T) {
	tests := []struct {
		name            string
		actualVersion   string
		reportedVersion string
		createdAt       time.Time
	}{
		{name: "signed downgrade", actualVersion: "v2.6.0", createdAt: time.Now()},
		{name: "stale request", actualVersion: "v2.4.6", createdAt: time.Now().Add(-16 * time.Minute)},
		{name: "future request", actualVersion: "v2.4.6", createdAt: time.Now().Add(6 * time.Minute)},
		{name: "unsigned current mismatch", actualVersion: "v2.4.7", reportedVersion: "v2.4.6", createdAt: time.Now()},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			path, public := writeRequestForTest(t, private)
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var request appupgrade.Request
			if err := json.Unmarshal(raw, &request); err != nil {
				t.Fatal(err)
			}
			request.CurrentVersion = test.actualVersion
			if test.reportedVersion != "" {
				request.CurrentVersion = test.reportedVersion
			}
			request.CreatedAt = test.createdAt.UTC().Format(time.RFC3339)
			changed, _ := json.Marshal(request)
			if err := os.WriteFile(path, changed, 0o600); err != nil {
				t.Fatal(err)
			}
			engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old", "Env": []any{"APP_VERSION=" + test.actualVersion}}, HostConfig: map[string]any{}}}
			var events []string
			if err := execute(context.Background(), path, public, dependenciesForTest(engine, true, &events)); err == nil {
				t.Fatal("replay/tamper was accepted")
			}
			joined := strings.Join(engine.operations, "\n")
			for _, mutation := range []string{"pull:", "load:", "stop:", "rename:", "create:", "start:", "remove:"} {
				if strings.Contains(joined, mutation) {
					t.Fatalf("replay/tamper caused mutation %q: %s", mutation, joined)
				}
			}
		})
	}
}

// Given 一个正式版节点（v2.4.6）和一份为 beta 通道正确签名、版本更高的清单。
// When 执行升级。
// Then 被接受：通道在签名范围内，验签即可，不要求等于运行版本的通道
// （2026-12-21 用户裁定：检查更新不区分 beta 与正式版，跨通道升级是用户选择）。
func TestExecute_acceptsSignedCrossChannelUpgrade(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var request appupgrade.Request
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	request.Manifest.Channel, request.Manifest.Version, request.Manifest.Tag = "beta", "v2.5.0-beta", "v2.5.0-beta"
	digest := lazysoftsig.ReleaseDigest(request.Manifest.Channel, request.Manifest.Version, request.Manifest.Tag, request.Manifest.ImageRef, request.Manifest.ImageDigest)
	request.Manifest.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(private, digest))
	changed, _ := json.Marshal(request)
	if err := os.WriteFile(path, changed, 0o600); err != nil {
		t.Fatal(err)
	}
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
	var events []string

	if err := execute(context.Background(), path, public, dependenciesForTest(engine, true, &events)); err != nil {
		t.Fatalf("signed cross-channel upgrade was rejected: %v", err)
	}

	if engine.createdName != "lazy-balancer" || engine.started != "lazy-balancer" {
		t.Fatalf("created=%q started=%q", engine.createdName, engine.started)
	}
	if !strings.Contains(strings.Join(engine.operations, "\n"), "pull:") {
		t.Fatalf("the signed beta digest must still be pulled and verified: %s", strings.Join(engine.operations, "\n"))
	}
	status, err := appupgrade.ReadStatus(filepath.Dir(path))
	if err != nil || status.State != appupgrade.StateCompleted {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestExecute_postUpgradeTargetRejectsForgedOldCurrentAndStatus(t *testing.T) {
	// Given an actual v2.6.0 container and a signed older v2.5.0 manifest whose
	// unsigned request/current status pretend the node is still on v2.4.6.
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var request appupgrade.Request
	if err := json.Unmarshal(raw, &request); err != nil {
		t.Fatal(err)
	}
	forged := appupgrade.Status{
		ID: request.ID, State: appupgrade.StateRunning, Stage: appupgrade.StageHealthCheck,
		CurrentVersion: request.CurrentVersion, TargetVersion: request.Manifest.Version,
	}
	if err := appupgrade.WriteStatus(filepath.Dir(path), forged); err != nil {
		t.Fatal(err)
	}
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "current", "Env": []any{"APP_VERSION=v2.6.0"}}, HostConfig: map[string]any{}}}
	var events []string

	// When/Then immutable inspected version wins; the older signed image is not pulled.
	if err := execute(context.Background(), path, public, dependenciesForTest(engine, true, &events)); err == nil {
		t.Fatal("post-upgrade signed downgrade was accepted")
	}
	joined := strings.Join(engine.operations, "\n")
	for _, mutation := range []string{"pull:", "load:", "stop:", "rename:", "create:", "start:", "remove:"} {
		if strings.Contains(joined, mutation) {
			t.Fatalf("forged replay caused mutation %q: %s", mutation, joined)
		}
	}
}

func TestExecute_requiresOriginalAppVersion(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old"}, HostConfig: map[string]any{}}}
	var events []string
	if err := execute(context.Background(), path, public, dependenciesForTest(engine, true, &events)); err == nil {
		t.Fatal("missing immutable current-version evidence was accepted")
	}
	if joined := strings.Join(engine.operations, "\n"); strings.Contains(joined, "pull:") || strings.Contains(joined, "stop:") {
		t.Fatalf("missing version caused mutation: %s", joined)
	}
}
