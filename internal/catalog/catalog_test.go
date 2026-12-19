package catalog

import (
	"os"
	"strings"
	"testing"
)

func currentCatalog(t *testing.T) (Catalog, string) {
	t.Helper()
	c, err := Load("../../security/matrices/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile("../../security/cerbos-revision.txt")
	if err != nil {
		t.Fatal(err)
	}
	return c, strings.TrimSpace(string(data))
}

func TestCurrentCatalog(t *testing.T) {
	c, pin := currentCatalog(t)
	if err := c.Validate(pin); err != nil {
		t.Fatal(err)
	}
	if c.Counts.Matrices != 18 || c.Counts.Scenarios != 48 {
		t.Fatalf("unexpected baseline: %d matrices, %d scenarios", c.Counts.Matrices, c.Counts.Scenarios)
	}
}

func TestRejectsDuplicateScenario(t *testing.T) {
	c, pin := currentCatalog(t)
	c.Matrices[0].Scenarios[1].ID = c.Matrices[0].Scenarios[0].ID
	if err := c.Validate(pin); err == nil || !strings.Contains(err.Error(), "duplicate scenario") {
		t.Fatalf("expected duplicate scenario error, got %v", err)
	}
}

func TestRejectsUnsafeSourcePath(t *testing.T) {
	c, pin := currentCatalog(t)
	c.Matrices[0].SourceRefs[0] = "../outside.go"
	if err := c.Validate(pin); err == nil || !strings.Contains(err.Error(), "unsafe") {
		t.Fatalf("expected unsafe source path error, got %v", err)
	}
}

func TestRejectsMismatchedRevision(t *testing.T) {
	c, _ := currentCatalog(t)
	if err := c.Validate(strings.Repeat("0", 40)); err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("expected revision error, got %v", err)
	}
}
