package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type processEngine struct {
	*fakeEngine
	logPath string
}

func (e *processEngine) Pull(_ context.Context, reference string) error {
	file, err := os.OpenFile(e.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = file.WriteString("pull\n")
	file.Close()
	if err != nil {
		return err
	}
	if os.Getenv("UPDATER_HELPER_BLOCK") == "1" {
		if err := os.WriteFile(os.Getenv("UPDATER_HELPER_READY"), []byte("pull"), 0o600); err != nil {
			return err
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat(os.Getenv("UPDATER_HELPER_RELEASE")); err == nil {
				break
			}
			if time.Now().After(deadline) {
				return errors.New("test release timeout")
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	return e.fakeEngine.Pull(context.Background(), reference)
}

func TestUpdaterCompetingProcessHelper(t *testing.T) {
	if os.Getenv("UPDATER_HELPER_REQUEST") == "" {
		return
	}
	path := os.Getenv("UPDATER_HELPER_REQUEST")
	engine := &processEngine{fakeEngine: &fakeEngine{spec: containerSpec{Config: map[string]any{"Image": "old", "Env": []any{"APP_VERSION=v2.4.6"}}, HostConfig: map[string]any{}}}, logPath: os.Getenv("UPDATER_HELPER_LOG")}
	var events []string
	deps := dependenciesForTest(engine, true, &events)
	deps.hostLock = func() (func(), error) { return acquireHostLock(os.Getenv("UPDATER_HELPER_LOCK")) }
	if err := execute(context.Background(), path, os.Getenv("UPDATER_HELPER_PUBLIC"), deps); err != nil {
		t.Fatal(err)
	}
}

func TestExecute_twoRealProcessesHaveExactlyOneExecutor(t *testing.T) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path, public := writeRequestForTest(t, private)
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "host-owned.lock")
	logPath := filepath.Join(dir, "operations.log")
	readyPath := filepath.Join(dir, "ready")
	releasePath := filepath.Join(dir, "release")
	environment := []string{
		"UPDATER_HELPER_REQUEST=" + path, "UPDATER_HELPER_PUBLIC=" + public,
		"UPDATER_HELPER_LOCK=" + lockPath, "UPDATER_HELPER_LOG=" + logPath,
		"UPDATER_HELPER_READY=" + readyPath, "UPDATER_HELPER_RELEASE=" + releasePath,
	}
	firstCtx, cancelFirst := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelFirst()
	first := exec.CommandContext(firstCtx, binary, "-test.run=^TestUpdaterCompetingProcessHelper$")
	first.Env = append(os.Environ(), environment...)
	first.Env = append(first.Env, "UPDATER_HELPER_BLOCK=1")
	var firstOutput strings.Builder
	first.Stdout, first.Stderr = &firstOutput, &firstOutput
	if err := first.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(readyPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("first process did not enter pull: %s", firstOutput.String())
		}
		time.Sleep(5 * time.Millisecond)
	}

	secondCtx, cancelSecond := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelSecond()
	second := exec.CommandContext(secondCtx, binary, "-test.run=^TestUpdaterCompetingProcessHelper$")
	second.Env = append(os.Environ(), environment...)
	secondOutput, secondErr := second.CombinedOutput()
	if secondErr == nil {
		t.Fatal("second competing executor unexpectedly succeeded")
	}
	if !strings.Contains(string(secondOutput), appUpgradeActiveKey) {
		t.Fatalf("second error=%s", secondOutput)
	}
	if raw, err := os.ReadFile(logPath); err != nil || strings.Count(string(raw), "pull\n") != 1 {
		t.Fatalf("second process reached container mutation: log=%q err=%v", raw, err)
	}
	if err := os.WriteFile(releasePath, []byte("release"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := first.Wait(); err != nil {
		t.Fatalf("first process failed: %v: %s", err, firstOutput.String())
	}
}

const appUpgradeActiveKey = "upgrade.active"
