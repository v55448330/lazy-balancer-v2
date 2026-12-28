package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestComposeBindMountDirsIgnoredAndUntracked(t *testing.T) {
	root := repoRootForTest(t)
	gi, err := os.ReadFile(root + "/.gitignore")
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	text := string(gi)
	for _, want := range []string{"/logs", "/certs", "/waf", "/backup", "/logs-slave", "/certs-slave", "/waf-slave"} {
		found := false
		for _, line := range strings.Split(text, "\n") {
			line = strings.TrimSpace(line)
			if line == want || line == want+"/" {
				found = true
			}
		}
		if !found {
			t.Errorf(".gitignore must contain exact root mount ignore %q (or %q/)", want, want)
		}
	}
	if strings.Contains(text, "backup*/") {
		t.Error(".gitignore must not use overly broad backup*/ pattern that hides unrelated source dirs")
	}

	cmd := exec.Command("git", "-C", root, "ls-files", "--", "logs", "certs", "waf", "backup", "logs-slave", "certs-slave", "waf-slave")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git ls-files failed: %v (%s)", err, string(out))
	}
	tracked := strings.TrimSpace(string(out))
	if tracked != "" {
		t.Errorf("runtime mount directories must never contain git-tracked files (blocks user git pull):\n%s", tracked)
	}
}

func repoRootForTest(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := os.Stat(dir + "/go.mod"); err == nil {
			return dir
		}
		dir = dir + "/.."
	}
	t.Fatal("go.mod root not found")
	return ""
}
