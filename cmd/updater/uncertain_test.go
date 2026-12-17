package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"lazy-balancer-v2/internal/services/appupgrade"
)

type uncertainContainer struct {
	id      string
	running bool
	spec    containerSpec
}

type uncertainEngine struct {
	containers map[string]*uncertainContainer
	failAfter  string
}

func newUncertainEngine() *uncertainEngine {
	return &uncertainEngine{containers: map[string]*uncertainContainer{
		appupgrade.DefaultContainerName: {id: "original", running: true, spec: containerSpec{
			ID: "original", Name: "/lazy-balancer", State: containerState{Running: true},
			Config: map[string]any{"Image": "old:v1", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{},
		}},
	}}
}

func (e *uncertainEngine) Pull(context.Context, string) error                { return nil }
func (e *uncertainEngine) Load(context.Context, string) error                { return nil }
func (e *uncertainEngine) VerifyImage(context.Context, string, string) error { return nil }
func (e *uncertainEngine) InspectContainer(_ context.Context, name string) (containerSpec, error) {
	container := e.containers[name]
	if container == nil {
		return containerSpec{}, errDockerNotFound
	}
	spec := container.spec
	spec.State.Running = container.running
	spec.Config = make(map[string]any, len(container.spec.Config))
	for key, value := range container.spec.Config {
		spec.Config[key] = value
	}
	if entries, ok := container.spec.Config["Env"].([]any); ok {
		spec.Config["Env"] = append([]any(nil), entries...)
	}
	spec.HostConfig = make(map[string]any, len(container.spec.HostConfig))
	for key, value := range container.spec.HostConfig {
		spec.HostConfig[key] = value
	}
	return spec, nil
}
func (e *uncertainEngine) StopContainer(_ context.Context, name string) error {
	container := e.containers[name]
	if container == nil {
		return errDockerNotFound
	}
	container.running = false
	if e.failAfter == "stop" || (e.failAfter == "rollback-stop" && container.id != "original") {
		return errors.New("stop response lost")
	}
	return nil
}
func (e *uncertainEngine) RenameContainer(_ context.Context, name, replacement string) error {
	container := e.containers[name]
	if container == nil {
		return errDockerNotFound
	}
	if e.containers[replacement] != nil {
		return errors.New("name conflict")
	}
	delete(e.containers, name)
	e.containers[replacement] = container
	container.spec.Name = "/" + replacement
	if e.failAfter == "rename" {
		return errors.New("rename response lost")
	}
	return nil
}
func (e *uncertainEngine) CreateContainer(_ context.Context, name string, request createContainerRequest) error {
	if e.containers[name] != nil {
		return errors.New("name conflict")
	}
	container := &uncertainContainer{id: "candidate", spec: containerSpec{ID: "candidate", Name: "/" + name, Config: request.Config, HostConfig: request.HostConfig}}
	e.containers[name] = container
	if e.failAfter == "create" {
		return errors.New("create response lost")
	}
	return nil
}
func (e *uncertainEngine) StartContainer(_ context.Context, name string) error {
	container := e.containers[name]
	if container == nil {
		return errDockerNotFound
	}
	container.running = true
	if e.failAfter == "start" || (e.failAfter == "original-start" && container.id == "original") {
		return errors.New("start response lost")
	}
	return nil
}
func (e *uncertainEngine) RemoveContainer(_ context.Context, name string) error {
	container := e.containers[name]
	if container == nil {
		return errDockerNotFound
	}
	if container.running {
		return errors.New("container running")
	}
	delete(e.containers, name)
	if e.failAfter == "remove" {
		return errors.New("remove response lost")
	}
	return nil
}

func uncertainDependencies(engine *uncertainEngine) dependencies {
	events := []string{}
	deps := dependenciesForTest(engine, true, &events)
	deps.startMaintenance = func(jobDir string) (maintenanceServer, error) {
		for _, container := range engine.containers {
			if container.running {
				return nil, errors.New("maintenance port still owned")
			}
		}
		return &fakeMaintenance{jobDir: jobDir, events: &events}, nil
	}
	deps.health = func(context.Context) bool {
		for _, container := range engine.containers {
			if container.running {
				return container.id == "original" || (engine.failAfter != "remove" && engine.failAfter != "rollback-stop" && engine.failAfter != "original-start")
			}
		}
		return false
	}
	return deps
}

func TestExecute_stopAppliedButErrorProceedsFromActualStoppedState(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := newUncertainEngine()
	engine.failAfter = "stop"
	if err := execute(context.Background(), path, public, uncertainDependencies(engine)); err != nil {
		t.Fatalf("applied stop should proceed after read-back: %v", err)
	}
	candidate := engine.containers[appupgrade.DefaultContainerName]
	if candidate == nil || candidate.id != "candidate" || !candidate.running {
		t.Fatalf("candidate state=%+v containers=%v", candidate, engine.containers)
	}
}

func TestExecute_renameAppliedButErrorRestoresOriginal(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := newUncertainEngine()
	engine.failAfter = "rename"
	if err := execute(context.Background(), path, public, uncertainDependencies(engine)); err == nil {
		t.Fatal("rename failure must remain visible")
	}
	original := engine.containers[appupgrade.DefaultContainerName]
	if original == nil || original.id != "original" || !original.running {
		t.Fatalf("original not restored: %+v", original)
	}
	status, err := appupgrade.ReadStatus(filepath.Dir(path))
	if err != nil || status.State != appupgrade.StateRolledBack {
		t.Fatalf("status=%+v err=%v", status, err)
	}
}

func TestExecute_createAndStartAppliedButErrorAreRolledBack(t *testing.T) {
	for _, operation := range []string{"create", "start", "rollback-stop"} {
		t.Run(operation, func(t *testing.T) {
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			path, public := writeRequestForTest(t, private)
			engine := newUncertainEngine()
			engine.failAfter = operation
			if err := execute(context.Background(), path, public, uncertainDependencies(engine)); err == nil {
				t.Fatal("operation failure must remain visible")
			}
			original := engine.containers[appupgrade.DefaultContainerName]
			if original == nil || original.id != "original" || !original.running {
				t.Fatalf("original not restored after %s: %+v; containers=%v", operation, original, engine.containers)
			}
		})
	}
}

func TestExecute_originalStartAppliedButErrorPersistsRolledBack(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := newUncertainEngine()
	engine.failAfter = "original-start"
	err = execute(context.Background(), path, public, uncertainDependencies(engine))
	if err == nil || !strings.Contains(err.Error(), appupgrade.ErrorHealthGate) || strings.Contains(err.Error(), appupgrade.ErrorRollback) {
		t.Fatalf("original start applied but error misclassified: %v", err)
	}
	original := engine.containers[appupgrade.DefaultContainerName]
	if original == nil || original.id != "original" || !original.running {
		t.Fatalf("original not running: %+v", original)
	}
	status, readErr := appupgrade.ReadStatus(filepath.Dir(path))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if status.State != appupgrade.StateRolledBack || status.ErrorKey != appupgrade.ErrorHealthGate {
		t.Fatalf("durable status=%+v, want rolled_back with original health-gate cause", status)
	}
}

func TestExecute_removeAppliedButErrorDoesNotFakeRollbackFailure(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	engine := newUncertainEngine()
	engine.failAfter = "remove"
	err = execute(context.Background(), path, public, uncertainDependencies(engine))
	if err == nil || !strings.Contains(err.Error(), appupgrade.ErrorHealthGate) || strings.Contains(err.Error(), appupgrade.ErrorRollback) {
		t.Fatalf("remove was applied but error misclassified: %v", err)
	}
	original := engine.containers[appupgrade.DefaultContainerName]
	if original == nil || original.id != "original" || !original.running {
		t.Fatalf("original not restored: %+v", original)
	}
	status, _ := appupgrade.ReadStatus(filepath.Dir(path))
	if status.State != appupgrade.StateRolledBack || status.ErrorKey != appupgrade.ErrorHealthGate {
		t.Fatalf("status=%+v", status)
	}
}

func (e *uncertainEngine) String() string {
	return fmt.Sprintf("%v", e.containers)
}
