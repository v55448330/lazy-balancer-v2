package services

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/taskengine"
)

func resetCloudAgentTaskEventStateForTest() {
	cloudAgentTaskEventMu.Lock()
	cloudAgentLastLoggedErrKey = ""
	cloudAgentTaskEventMu.Unlock()
}

func TestReportCloudAgentConnectionEvent_TaskLogOnlyDedupAndRecovery(t *testing.T) {
	dir := t.TempDir()
	prevDir := taskengine.LogDir()
	taskengine.SetLogDir(filepath.Join(dir, "tasks"))
	t.Cleanup(func() { taskengine.SetLogDir(prevDir) })

	// Capture standard library logger output (system runtime log sink) to prove zero runtime spam.
	var runtimeBuf bytes.Buffer
	prevOut := log.Writer()
	log.SetOutput(&runtimeBuf)
	t.Cleanup(func() { log.SetOutput(prevOut) })

	// Reset dedup state between runs.
	resetCloudAgentTaskEventStateForTest()

	ctx := context.Background()
	ReportCloudAgentConnectionEvent(ctx, false, "credential_rejected", "ws dial status 401")
	ReportCloudAgentConnectionEvent(ctx, false, "credential_rejected", "ws dial status 401")
	ReportCloudAgentConnectionEvent(ctx, false, "credential_rejected", "ws dial status 401")
	ReportCloudAgentConnectionEvent(ctx, false, "network_timeout", "i/o timeout")

	path := taskengine.TaskLogPath(CloudAgentTaskID)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("cloud-agent task log must exist at %s: %v", path, err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 deduplicated task log lines, got %d: %s", len(lines), string(raw))
	}
	if !strings.Contains(lines[0], "credential_rejected") || !strings.Contains(lines[1], "network_timeout") {
		t.Fatalf("task log lines must carry stable error keys: %s", string(raw))
	}

	// Recovery after failure writes one INFO recovery line to the task log.
	ReportCloudAgentConnectionEvent(ctx, true, "", "")
	raw2, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines2 := strings.Split(strings.TrimSpace(string(raw2)), "\n")
	if len(lines2) != 3 || !strings.Contains(lines2[2], "已恢复") {
		t.Fatalf("expected one recovery INFO line after errors, got %d lines: %s", len(lines2), string(raw2))
	}

	if runtimeBuf.Len() != 0 {
		t.Fatalf("cloud agent connection events must NEVER write to system runtime log, got: %s", runtimeBuf.String())
	}
}
