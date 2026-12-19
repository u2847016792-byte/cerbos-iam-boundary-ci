package inventory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanTreeDetectsUnboundFilesAndSeparatesTopLevelFromFunction(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("internal/new/auth.go", "package new\nconst Limit = 1\nfunc Permit(x int) bool { return x > Limit }\n")
	write("internal/new/auth_test.go", "package new\nfunc TestPermit() {}\n")
	write("api/access.proto", "syntax = \"proto3\";\n")
	first, err := ScanTree(root)
	if err != nil {
		t.Fatal(err)
	}
	get := func(units []SourceUnit, path, symbol string) string {
		t.Helper()
		for _, u := range units {
			if u.Path == path && u.Symbol == symbol {
				return u.SHA256
			}
			if u.Path == "internal/new/auth_test.go" {
				t.Fatal("test source must not enter production review")
			}
		}
		t.Fatalf("missing %s %s in %+v", path, symbol, units)
		return ""
	}
	functionBefore := get(first, "internal/new/auth.go", "Permit")
	outsideBefore := get(first, "internal/new/auth.go", "<file>")
	get(first, "api/access.proto", "<file>")
	write("internal/new/auth.go", "package new\nconst Limit = 1\nfunc Permit(x int) bool { return x >= Limit }\n")
	second, err := ScanTree(root)
	if err != nil {
		t.Fatal(err)
	}
	if get(second, "internal/new/auth.go", "Permit") == functionBefore || get(second, "internal/new/auth.go", "<file>") != outsideBefore {
		t.Fatal("function change should alter only its own fingerprint")
	}
	write("internal/new/auth.go", "package new\nconst Limit = 2\nfunc Permit(x int) bool { return x >= Limit }\n")
	third, err := ScanTree(root)
	if err != nil {
		t.Fatal(err)
	}
	if get(third, "internal/new/auth.go", "<file>") == outsideBefore {
		t.Fatal("top-level change was not detected")
	}
}
