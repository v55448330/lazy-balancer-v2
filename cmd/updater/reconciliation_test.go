package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/services/appupgrade"
)

func TestExecute_postStopStatusWriteFailuresReconcileOriginal(t *testing.T) {
	for _, failedStage := range []string{appupgrade.StageRecreating, appupgrade.StageHealthCheck, appupgrade.StageCompleted} {
		t.Run(failedStage, func(t *testing.T) {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			path, public := writeRequestForTest(t, private)
			engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
			var events []string
			deps := dependenciesForTest(engine, true, &events)
			deps.writeStatus = func(jobDir string, status appupgrade.Status) error {
				if status.Stage == failedStage {
					return errors.New("durable status unavailable")
				}
				return appupgrade.WriteStatus(jobDir, status)
			}
			if err := execute(context.Background(), path, public, deps); err == nil {
				t.Fatal("post-stop status failure must not report success")
			}
			assertOriginalRestored(t, engine)
			status, err := appupgrade.ReadStatus(filepath.Dir(path))
			if err != nil {
				t.Fatal(err)
			}
			if status.State != appupgrade.StateRolledBack {
				t.Fatalf("status=%+v", status)
			}
		})
	}
}

func TestExecute_persistentStatusFailureStillRestoresOriginal(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
	var events []string
	deps := dependenciesForTest(engine, true, &events)
	deps.writeStatus = func(jobDir string, status appupgrade.Status) error {
		switch status.Stage {
		case appupgrade.StageRecreating, appupgrade.StageRollingBack, appupgrade.StageRolledBack, appupgrade.StageFailed:
			return errors.New("persistent disk failure")
		default:
			return appupgrade.WriteStatus(jobDir, status)
		}
	}
	if err := execute(context.Background(), path, public, deps); err == nil {
		t.Fatal("status failure must remain visible to caller")
	}
	assertOriginalRestored(t, engine)
}

type operationFailureEngine struct {
	*fakeEngine
	operation           string
	startAttempts       int
	reverseRenameFailed bool
}

func (e *operationFailureEngine) InspectContainer(ctx context.Context, name string) (containerSpec, error) {
	if e.operation == "rename" && name != appupgrade.DefaultContainerName {
		return containerSpec{}, errDockerNotFound
	}
	if e.reverseRenameFailed && name == appupgrade.DefaultContainerName {
		return containerSpec{}, errDockerNotFound
	}
	return e.fakeEngine.InspectContainer(ctx, name)
}
func (e *operationFailureEngine) RenameContainer(ctx context.Context, name, replacement string) error {
	if e.operation == "rename" || ((e.operation == "remove" || e.operation == "rollback-rename") && replacement == appupgrade.DefaultContainerName) {
		e.operations = append(e.operations, "rename:"+name+":"+replacement)
		if replacement == appupgrade.DefaultContainerName {
			e.reverseRenameFailed = true
		}
		return errors.New("injected rename failure")
	}
	return e.fakeEngine.RenameContainer(ctx, name, replacement)
}
func (e *operationFailureEngine) CreateContainer(ctx context.Context, name string, request createContainerRequest) error {
	if e.operation == "create" {
		e.operations = append(e.operations, "create:"+name)
		return errors.New("injected create failure")
	}
	return e.fakeEngine.CreateContainer(ctx, name, request)
}
func (e *operationFailureEngine) RemoveContainer(ctx context.Context, name string) error {
	if e.operation == "remove" {
		e.operations = append(e.operations, "remove:"+name)
		return errors.New("injected remove failure")
	}
	return e.fakeEngine.RemoveContainer(ctx, name)
}
func (e *operationFailureEngine) StartContainer(ctx context.Context, name string) error {
	e.startAttempts++
	if e.operation == "start" && e.startAttempts == 1 {
		e.operations = append(e.operations, "start:"+name)
		return errors.New("injected candidate start failure")
	}
	return e.fakeEngine.StartContainer(ctx, name)
}

func TestExecute_postStopOperationFailuresReconcileOriginal(t *testing.T) {
	for _, operation := range []string{"rename", "create", "start"} {
		t.Run(operation, func(t *testing.T) {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			path, public := writeRequestForTest(t, private)
			base := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
			engine := &operationFailureEngine{fakeEngine: base, operation: operation}
			var events []string
			if err := execute(context.Background(), path, public, dependenciesForTest(engine, true, &events)); err == nil {
				t.Fatal("operation failure must not report success")
			}
			assertOriginalRestored(t, base)
		})
	}
}

func TestExecute_rollbackNameFailuresStillStartOriginalWorkload(t *testing.T) {
	for _, operation := range []string{"remove", "rollback-rename"} {
		t.Run(operation, func(t *testing.T) {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			path, public := writeRequestForTest(t, private)
			base := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
			engine := &operationFailureEngine{fakeEngine: base, operation: operation}
			var events []string
			deps := dependenciesForTest(engine, false, &events)
			deps.health = func(context.Context) bool { return base.startCount > 1 }
			if err := execute(context.Background(), path, public, deps); err == nil {
				t.Fatal("reconciliation failure must remain visible")
			}
			backupName := appupgrade.DefaultContainerName + "-lb-upgrade-backup-111111111111"
			if base.started != backupName {
				t.Fatalf("both managers may be stopped; last started=%q operations=%v", base.started, base.operations)
			}
		})
	}
}

func TestExecute_rollbackUsesBoundedHealthPolling(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}
	var events []string
	deps := dependenciesForTest(engine, false, &events)
	rollbackProbes := 0
	deps.health = func(context.Context) bool {
		if engine.startCount < 2 {
			return false
		}
		rollbackProbes++
		return rollbackProbes >= 3
	}
	if err := execute(context.Background(), path, public, deps); err == nil || !strings.Contains(err.Error(), appupgrade.ErrorHealthGate) {
		t.Fatalf("error=%v", err)
	}
	if rollbackProbes != 3 {
		t.Fatalf("rollback health probes=%d, want 3", rollbackProbes)
	}
	assertOriginalRestored(t, engine)
}

func assertOriginalRestored(t *testing.T, engine *fakeEngine) {
	t.Helper()
	if len(engine.operations) == 0 || engine.operations[len(engine.operations)-1] != "start:lazy-balancer" {
		t.Fatalf("original was not finally started: %v", engine.operations)
	}
	if engine.started != "lazy-balancer" {
		t.Fatalf("last started container=%q", engine.started)
	}
}
