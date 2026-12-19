package inventory

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/catalog"
)

func TestSourceChangesAffectExpectedHashes(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "pkg", "check.go")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	c := catalog.Catalog{
		Project:  catalog.Project{Repository: "https://github.com/cerbos/cerbos", Revision: strings.Repeat("a", 40)},
		Matrices: []catalog.Matrix{{SourceRefs: []string{"pkg/check.go"}}},
	}
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	scan := func() File {
		t.Helper()
		got, err := Scan(c, root)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Files) != 1 || len(got.Files[0].Units) != 1 || got.Files[0].Units[0].Symbol != "(*Checker).Check" {
			t.Fatalf("unexpected source inventory: %+v", got)
		}
		return got.Files[0]
	}
	function := "type Checker struct{}\nfunc (*Checker) Check(x int) bool { return x > 0 }\n"
	write("package pkg\nimport \"fmt\"\n" + function)
	first := scan()
	write("package pkg\nimport \"strings\"\n" + function)
	importsOnly := scan()
	if first.SHA256 == importsOnly.SHA256 || first.Units[0].SHA256 != importsOnly.Units[0].SHA256 {
		t.Fatal("an import change must change the file hash but not the function hash")
	}
	write("package pkg\nimport \"strings\"\n" + strings.Replace(function, "x > 0", "x >= 0", 1))
	codeChange := scan()
	if importsOnly.Units[0].SHA256 == codeChange.Units[0].SHA256 {
		t.Fatal("a function-body change was not detected")
	}
}

func TestRejectsMalformedGoSource(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "broken.go"), []byte("package broken\nfunc ("), 0o644); err != nil {
		t.Fatal(err)
	}
	c := catalog.Catalog{Matrices: []catalog.Matrix{{SourceRefs: []string{"broken.go"}}}}
	if _, err := Scan(c, root); err == nil || !strings.Contains(err.Error(), "parse source") {
		t.Fatalf("expected parse error, got %v", err)
	}
}

func TestNonGoSourceRefGetsFileFingerprint(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := catalog.Catalog{Matrices: []catalog.Matrix{{SourceRefs: []string{"go.mod"}}}}
	got, err := Scan(c, root)
	if err != nil || len(got.Files) != 1 || len(got.Files[0].Units) != 1 || got.Files[0].Units[0].Symbol != "<file>" || got.Files[0].Units[0].SHA256 != got.Files[0].SHA256 {
		t.Fatalf("expected a file-level module fingerprint, got %+v: %v", got, err)
	}
}
