package review

import (
	"strings"
	"testing"

	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/catalog"
	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/inventory"
)

func TestReviewRequiresExactCurrentFingerprint(t *testing.T) {
	path, symbol := "internal/engine/new.go", "Permit"
	before, after := "sha256:"+strings.Repeat("a", 64), "sha256:"+strings.Repeat("b", 64)
	base := []inventory.SourceUnit{{Path: path, Symbol: symbol, SHA256: before}}
	head := []inventory.SourceUnit{{Path: path, Symbol: symbol, SHA256: after}}
	c := testCatalog(path, "M1", "M1-P1")
	r, err := Build(base, head, DecisionFile{SchemaVersion: SchemaVersion}, c, c, "base", "head")
	if err != nil || r.Complete || r.ReviewRequiredCount != 1 || r.Changes[0].Status != "REVIEW_REQUIRED" {
		t.Fatalf("unreviewed change must block CI: %+v %v", r, err)
	}
	d := Decision{Path: path, Symbol: symbol, Change: "modified", BeforeSHA256: before, AfterSHA256: after,
		Resolution: "existing_rule", Rationale: "The existing scenario reaches the updated path.", MatrixIDs: []string{"M1"}, ScenarioIDs: []string{"M1-P1"}}
	r, err = Build(base, head, DecisionFile{SchemaVersion: SchemaVersion, Decisions: []Decision{d}}, c, c, "base", "head")
	if err != nil || !r.Complete || r.AcceptedCount != 1 {
		t.Fatalf("exact decision must pass: %+v %v", r, err)
	}
	d.AfterSHA256 = "sha256:" + strings.Repeat("c", 64)
	r, err = Build(base, head, DecisionFile{SchemaVersion: SchemaVersion, Decisions: []Decision{d}}, c, c, "base", "head")
	if err != nil || r.Complete || r.ReviewRequiredCount != 1 {
		t.Fatalf("stale decision must not pass: %+v %v", r, err)
	}
	d.AfterSHA256 = after
	d.MatrixIDs = []string{"MISSING"}
	r, err = Build(base, head, DecisionFile{SchemaVersion: SchemaVersion, Decisions: []Decision{d}}, c, c, "base", "head")
	if err != nil || r.Complete || r.ReviewRequiredCount != 1 || !strings.Contains(r.Changes[0].Reason, "unknown matrix") {
		t.Fatalf("invalid current decision must be reported, not accepted: %+v %v", r, err)
	}
}

func TestReviewCatchesNewUnboundFileAndDeletion(t *testing.T) {
	h := "sha256:" + strings.Repeat("a", 64)
	newUnit := inventory.SourceUnit{Path: "internal/new/entry.go", Symbol: "Entry", SHA256: h}
	r, err := Build(nil, []inventory.SourceUnit{newUnit}, DecisionFile{SchemaVersion: SchemaVersion}, catalog.Catalog{}, catalog.Catalog{}, "base", "head")
	if err != nil || r.Complete || r.Changes[0].Kind != "added" || len(r.Changes[0].CandidateMatrixIDs) != 0 {
		t.Fatalf("new unbound file must need review: %+v %v", r, err)
	}
	r, err = Build([]inventory.SourceUnit{newUnit}, nil, DecisionFile{SchemaVersion: SchemaVersion}, catalog.Catalog{}, catalog.Catalog{}, "base", "head")
	if err != nil || r.Complete || r.Changes[0].Kind != "deleted" {
		t.Fatalf("deletion must need review: %+v %v", r, err)
	}
}

func TestDecisionKindsRequireRealCatalogLinks(t *testing.T) {
	h := "sha256:" + strings.Repeat("a", 64)
	path := "internal/engine/check.go"
	base := testCatalog(path, "M1", "M1-P1")
	current := testCatalog(path, "M1", "M1-P1")
	current.Matrices[0].Scenarios = append(current.Matrices[0].Scenarios, catalog.Scenario{ID: "M1-N1"})
	current.Matrices = append(current.Matrices, catalog.Matrix{ID: "M2", SourceRefs: []string{path}, Scenarios: []catalog.Scenario{{ID: "M2-P1"}}})
	makeDecision := func(resolution string, matrices, scenarios []string) Decision {
		return Decision{Path: path, Symbol: "<file>", Change: "added", AfterSHA256: h,
			Resolution: resolution, Rationale: "Explained against actual IAM code and scenario.", MatrixIDs: matrices, ScenarioIDs: scenarios}
	}
	for _, d := range []Decision{
		makeDecision("existing_rule", []string{"M1"}, []string{"M1-P1"}),
		makeDecision("add_variant", []string{"M1"}, []string{"M1-N1"}),
		makeDecision("new_matrix", []string{"M2"}, []string{"M2-P1"}),
		makeDecision("not_security", nil, nil),
	} {
		if err := validateDecision(d, current, base); err != nil {
			t.Fatalf("%s should be valid: %v", d.Resolution, err)
		}
	}
	for _, d := range []Decision{
		makeDecision("add_variant", []string{"M1"}, []string{"M1-P1"}),
		makeDecision("new_matrix", []string{"M1"}, []string{"M1-P1"}),
		makeDecision("existing_rule", []string{"M2"}, []string{"M1-P1"}),
	} {
		if err := validateDecision(d, current, base); err == nil {
			t.Fatalf("%s with false binding should be rejected", d.Resolution)
		}
	}
	wrongPath := makeDecision("existing_rule", []string{"M1"}, []string{"M1-P1"})
	wrongPath.Path = "internal/unbound/new.go"
	if err := validateDecision(wrongPath, current, base); err == nil {
		t.Fatal("decision cannot claim coverage for an unbound path")
	}
}

func TestHistoricalDecisionDoesNotNeedToBeNewAgainstLaterBase(t *testing.T) {
	h := "sha256:" + strings.Repeat("a", 64)
	c := testCatalog("internal/engine/check.go", "M1", "M1-P1")
	d := Decision{Path: "internal/engine/check.go", Symbol: "Old", Change: "added", AfterSHA256: h,
		Resolution: "add_variant", Rationale: "This was reviewed in an earlier pull request.",
		MatrixIDs: []string{"M1"}, ScenarioIDs: []string{"M1-P1"}}
	r, err := Build(nil, nil, DecisionFile{SchemaVersion: SchemaVersion, Decisions: []Decision{d}}, c, c, "base", "head")
	if err != nil || !r.Complete || r.ChangedCount != 0 {
		t.Fatalf("historical decision should remain in journal without blocking later runs: %+v %v", r, err)
	}
}

func testCatalog(path, matrix, scenario string) catalog.Catalog {
	return catalog.Catalog{Matrices: []catalog.Matrix{{ID: matrix, SourceRefs: []string{path}, Scenarios: []catalog.Scenario{{ID: scenario}}}}}
}
