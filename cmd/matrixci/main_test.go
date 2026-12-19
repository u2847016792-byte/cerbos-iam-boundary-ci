package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestVerifyCheckoutRejectsDirtySource(t *testing.T) {
	dir := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v: %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("config", "user.name", "CI Test")
	git("config", "user.email", "ci@example.invalid")
	file := filepath.Join(dir, "check.go")
	if err := os.WriteFile(file, []byte("package test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", "check.go")
	git("commit", "-qm", "initial")
	pin := git("rev-parse", "HEAD")
	if err := verifyCheckout(dir, pin); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("package changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := verifyCheckout(dir, pin); err == nil || !strings.Contains(err.Error(), "tracked changes") {
		t.Fatalf("expected dirty checkout rejection, got %v", err)
	}
}
