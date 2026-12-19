package review

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/catalog"
	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/inventory"
)

const SchemaVersion = "1.0"

var shaPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type DecisionFile struct {
	SchemaVersion string     `json:"schema_version"`
	Decisions     []Decision `json:"decisions"`
}

// A decision applies only to this precise before/after source change. A new
// revision cannot inherit an old approval merely because the path still exists.
type Decision struct {
	Path         string   `json:"path"`
	Symbol       string   `json:"symbol"`
	Change       string   `json:"change"`
	BeforeSHA256 string   `json:"before_sha256,omitempty"`
	AfterSHA256  string   `json:"after_sha256,omitempty"`
	Resolution   string   `json:"resolution"`
	Rationale    string   `json:"rationale"`
	MatrixIDs    []string `json:"matrix_ids"`
	ScenarioIDs  []string `json:"scenario_ids"`
}

type Change struct {
	Path               string    `json:"path"`
	Symbol             string    `json:"symbol"`
	Kind               string    `json:"kind"`
	BeforeSHA256       string    `json:"before_sha256,omitempty"`
	AfterSHA256        string    `json:"after_sha256,omitempty"`
	CandidateMatrixIDs []string  `json:"candidate_matrix_ids"`
	Status             string    `json:"status"`
	Reason             string    `json:"reason,omitempty"`
	Decision           *Decision `json:"decision,omitempty"`
}

type Report struct {
	SchemaVersion       string   `json:"schema_version"`
	BaseRevision        string   `json:"base_revision"`
	HeadRevision        string   `json:"head_revision"`
	Scope               string   `json:"scope"`
	ChangedCount        int      `json:"changed_count"`
	AcceptedCount       int      `json:"accepted_count"`
	ReviewRequiredCount int      `json:"review_required_count"`
	Complete            bool     `json:"complete"`
	Changes             []Change `json:"changes"`
}

type key struct{ path, symbol string }
type decisionKey struct{ path, symbol, change, before, after string }

func Build(base, head []inventory.SourceUnit, file DecisionFile, current, previous catalog.Catalog, baseRevision, headRevision string) (Report, error) {
	if file.SchemaVersion != SchemaVersion {
		return Report{}, fmt.Errorf("unsupported decision schema %q", file.SchemaVersion)
	}
	index := make(map[decisionKey]Decision)
	for _, d := range file.Decisions {
		if err := validateDecisionShape(d); err != nil {
			return Report{}, err
		}
		k := decisionKey{d.Path, d.Symbol, d.Change, d.BeforeSHA256, d.AfterSHA256}
		if _, ok := index[k]; ok {
			return Report{}, fmt.Errorf("duplicate decision for %s %s %s", d.Path, d.Symbol, d.Change)
		}
		index[k] = d
	}
	baseMap := make(map[key]string)
	headMap := make(map[key]string)
	for _, u := range base {
		k := key{u.Path, u.Symbol}
		if _, ok := baseMap[k]; ok {
			return Report{}, fmt.Errorf("duplicate base source unit %s %s", u.Path, u.Symbol)
		}
		baseMap[k] = u.SHA256
	}
	for _, u := range head {
		k := key{u.Path, u.Symbol}
		if _, ok := headMap[k]; ok {
			return Report{}, fmt.Errorf("duplicate head source unit %s %s", u.Path, u.Symbol)
		}
		headMap[k] = u.SHA256
	}
	keys := make(map[key]bool)
	for k := range baseMap {
		keys[k] = true
	}
	for k := range headMap {
		keys[k] = true
	}
	ordered := make([]key, 0, len(keys))
	for k := range keys {
		ordered = append(ordered, k)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].path != ordered[j].path {
			return ordered[i].path < ordered[j].path
		}
		return ordered[i].symbol < ordered[j].symbol
	})
	report := Report{SchemaVersion: SchemaVersion, BaseRevision: baseRevision, HeadRevision: headRevision,
		Scope: "production Go and proto sources plus go.mod/go.sum; testdata and vendor excluded", Changes: make([]Change, 0)}
	for _, k := range ordered {
		before, hadBefore := baseMap[k]
		after, hasAfter := headMap[k]
		if hadBefore && hasAfter && before == after {
			continue
		}
		kind := "modified"
		if !hadBefore {
			kind = "added"
		}
		if !hasAfter {
			kind = "deleted"
		}
		change := Change{Path: k.path, Symbol: k.symbol, Kind: kind, BeforeSHA256: before,
			AfterSHA256: after, CandidateMatrixIDs: candidateMatrices(current, k.path), Status: "REVIEW_REQUIRED",
			Reason: "no current decision for this exact source change"}
		if d, found := index[decisionKey{k.path, k.symbol, kind, before, after}]; found {
			copy := d
			change.Decision = &copy
			if err := validateDecision(d, current, previous); err != nil {
				change.Reason = err.Error()
				report.ReviewRequiredCount++
			} else {
				change.Status = "ACCEPTED"
				change.Reason = ""
				report.AcceptedCount++
			}
		} else {
			report.ReviewRequiredCount++
		}
		report.Changes = append(report.Changes, change)
	}
	report.ChangedCount = len(report.Changes)
	report.Complete = report.ReviewRequiredCount == 0
	return report, nil
}

func validateDecision(d Decision, current, previous catalog.Catalog) error {
	if err := validateDecisionShape(d); err != nil {
		return err
	}
	if d.Resolution == "not_security" {
		return nil
	}
	if len(d.MatrixIDs) == 0 || len(d.ScenarioIDs) == 0 {
		return fmt.Errorf("%s for %s requires matrix and scenario IDs", d.Resolution, d.Path)
	}
	matrixIDs := make(map[string]bool)
	previousMatrices := make(map[string]bool)
	previousScenarios := make(map[string]bool)
	for _, m := range previous.Matrices {
		previousMatrices[m.ID] = true
		for _, s := range m.Scenarios {
			previousScenarios[s.ID] = true
		}
	}
	currentScenarios := make(map[string]string)
	for _, m := range current.Matrices {
		for _, s := range m.Scenarios {
			currentScenarios[s.ID] = m.ID
		}
	}
	newMatrix := false
	for _, id := range d.MatrixIDs {
		if matrixIDs[id] {
			return fmt.Errorf("duplicate matrix ID %q in decision", id)
		}
		matrixIDs[id] = true
		found := false
		for _, m := range current.Matrices {
			if m.ID == id {
				found = true
				bound := false
				for _, ref := range m.SourceRefs {
					if ref == d.Path {
						bound = true
						break
					}
				}
				if !bound {
					return fmt.Errorf("matrix %q does not bind source %q", id, d.Path)
				}
				break
			}
		}
		if !found {
			return fmt.Errorf("decision refers to unknown matrix %q", id)
		}
		if !previousMatrices[id] {
			newMatrix = true
		}
	}
	newScenario := false
	seenScenarios := make(map[string]bool)
	for _, id := range d.ScenarioIDs {
		if seenScenarios[id] || !matrixIDs[currentScenarios[id]] {
			return fmt.Errorf("decision scenario %q is unknown, duplicate or outside listed matrices", id)
		}
		seenScenarios[id] = true
		if !previousScenarios[id] {
			newScenario = true
		}
	}
	if d.Resolution == "add_variant" && !newScenario {
		return fmt.Errorf("add_variant for %s must reference a new scenario ID", d.Path)
	}
	if d.Resolution == "new_matrix" && !newMatrix {
		return fmt.Errorf("new_matrix for %s must reference a new matrix ID", d.Path)
	}
	return nil
}

func validateDecisionShape(d Decision) error {
	if d.Path == "" || strings.HasPrefix(d.Path, "/") || strings.Contains(d.Path, "\\") || strings.Contains(d.Path, "..") || d.Symbol == "" {
		return fmt.Errorf("invalid decision source %q %q", d.Path, d.Symbol)
	}
	if d.Change != "added" && d.Change != "modified" && d.Change != "deleted" {
		return fmt.Errorf("invalid change kind %q for %s", d.Change, d.Path)
	}
	if (d.Change == "added" && (d.BeforeSHA256 != "" || !shaPattern.MatchString(d.AfterSHA256))) ||
		(d.Change == "deleted" && (!shaPattern.MatchString(d.BeforeSHA256) || d.AfterSHA256 != "")) ||
		(d.Change == "modified" && (!shaPattern.MatchString(d.BeforeSHA256) || !shaPattern.MatchString(d.AfterSHA256) || d.BeforeSHA256 == d.AfterSHA256)) {
		return fmt.Errorf("invalid fingerprint pair for %s %s", d.Path, d.Symbol)
	}
	if len(strings.TrimSpace(d.Rationale)) < 20 {
		return fmt.Errorf("decision for %s %s needs a specific rationale", d.Path, d.Symbol)
	}
	switch d.Resolution {
	case "existing_rule", "add_variant", "new_matrix", "not_security":
	default:
		return fmt.Errorf("invalid resolution %q", d.Resolution)
	}
	if d.Resolution == "not_security" {
		if len(d.MatrixIDs) != 0 || len(d.ScenarioIDs) != 0 {
			return fmt.Errorf("not_security for %s must not claim matrix coverage", d.Path)
		}
	}
	return nil
}

func candidateMatrices(c catalog.Catalog, path string) []string {
	var ids []string
	for _, m := range c.Matrices {
		for _, ref := range m.SourceRefs {
			if ref == path {
				ids = append(ids, m.ID)
				break
			}
		}
	}
	sort.Strings(ids)
	return ids
}

func Markdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### Source coverage review\n\nBase Cerbos: `%s` · Head Cerbos: `%s`\n\n", r.BaseRevision, r.HeadRevision)
	fmt.Fprintf(&b, "Changed units: **%d** · accepted decisions: **%d** · REVIEW_REQUIRED: **%d**\n\n", r.ChangedCount, r.AcceptedCount, r.ReviewRequiredCount)
	if len(r.Changes) == 0 {
		b.WriteString("No upstream production source change in this comparison.\n")
		return b.String()
	}
	b.WriteString("| Source unit | Change | Coverage | Reason | Candidate matrices |\n| --- | --- | --- | --- | --- |\n")
	for i, c := range r.Changes {
		if i == 100 {
			fmt.Fprintf(&b, "\nShowing first 100 of %d; see `source-review.json` for every unit.\n", len(r.Changes))
			break
		}
		fmt.Fprintf(&b, "| `%s :: %s` | %s | **%s** | %s | %s |\n", markdownEscape(c.Path), markdownEscape(c.Symbol), c.Kind, c.Status, markdownEscape(c.Reason), strings.Join(c.CandidateMatrixIDs, ", "))
	}
	return b.String()
}

func markdownEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "`", "'").Replace(s)
}
