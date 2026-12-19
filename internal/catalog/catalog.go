package catalog

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

type Catalog struct {
	SchemaVersion        string            `json:"schema_version"`
	Title                string            `json:"title"`
	Project              Project           `json:"project"`
	Scope                Scope             `json:"scope"`
	Counts               Counts            `json:"counts"`
	Execution            Execution         `json:"execution"`
	TestProfiles         map[string]string `json:"test_profiles"`
	KnownBehaviorToTrack []KnownBehavior   `json:"known_behavior_to_track"`
	Boundaries           []Boundary        `json:"boundaries"`
	Matrices             []Matrix          `json:"matrices"`
}

type Project struct {
	Name       string `json:"name"`
	Repository string `json:"repository"`
	Revision   string `json:"revision"`
}

type Scope struct {
	Included    []string `json:"included"`
	Excluded    []string `json:"excluded"`
	SourceLimit string   `json:"source_limit"`
}

type Counts struct {
	Boundaries        int `json:"boundaries"`
	Matrices          int `json:"matrices"`
	Scenarios         int `json:"scenarios"`
	PositiveScenarios int `json:"positive_scenarios"`
	NegativeScenarios int `json:"negative_scenarios"`
}

type Execution struct {
	AuditExecuted            bool   `json:"audit_executed"`
	ResultStatusesInThisFile bool   `json:"result_statuses_in_this_file"`
	Note                     string `json:"note"`
}

type KnownBehavior struct {
	Area              string   `json:"area"`
	Note              string   `json:"note"`
	SourceRefs        []string `json:"source_refs"`
	DocumentationRefs []string `json:"documentation_refs"`
}

type Boundary struct {
	ID    string `json:"id"`
	From  string `json:"from"`
	To    string `json:"to"`
	Asset string `json:"asset"`
}

type Matrix struct {
	ID                string     `json:"id"`
	Title             string     `json:"title"`
	BoundaryID        string     `json:"boundary_id"`
	Asset             string     `json:"asset"`
	Obligation        string     `json:"obligation"`
	Priority          string     `json:"priority"`
	Applicability     string     `json:"applicability"`
	SourceRefs        []string   `json:"source_refs"`
	DocumentationRefs []string   `json:"documentation_refs"`
	Scenarios         []Scenario `json:"scenarios"`
}

type Scenario struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	TestProfile string `json:"test_profile"`
	Given       string `json:"given"`
	Action      string `json:"action"`
	Expected    string `json:"expected"`
	Oracle      string `json:"oracle"`
}

var revisionPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)

func Load(filePath string) (Catalog, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return Catalog{}, err
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var c Catalog
	if err := dec.Decode(&c); err != nil {
		return Catalog{}, fmt.Errorf("decode catalog: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return Catalog{}, fmt.Errorf("catalog contains more than one JSON value")
		}
		return Catalog{}, fmt.Errorf("catalog trailing data: %w", err)
	}
	return c, nil
}

func (c Catalog) Validate(pinnedRevision string) error {
	if c.SchemaVersion != "1.0" {
		return fmt.Errorf("unsupported catalog schema version %q", c.SchemaVersion)
	}
	if c.Project.Repository != "https://github.com/cerbos/cerbos" {
		return fmt.Errorf("unexpected project repository %q", c.Project.Repository)
	}
	if !revisionPattern.MatchString(c.Project.Revision) || c.Project.Revision != pinnedRevision {
		return fmt.Errorf("catalog revision %q differs from pinned revision %q", c.Project.Revision, pinnedRevision)
	}
	if c.Execution.AuditExecuted || c.Execution.ResultStatusesInThisFile {
		return fmt.Errorf("catalog must describe scenarios, not claim execution results")
	}
	if len(c.Boundaries) == 0 || len(c.Matrices) == 0 || len(c.TestProfiles) == 0 {
		return fmt.Errorf("catalog has no boundaries, matrices, or test profiles")
	}

	boundaryIDs := make(map[string]bool)
	for _, b := range c.Boundaries {
		if b.ID == "" || b.From == "" || b.To == "" || b.Asset == "" {
			return fmt.Errorf("boundary %q is incomplete", b.ID)
		}
		if boundaryIDs[b.ID] {
			return fmt.Errorf("duplicate boundary %q", b.ID)
		}
		boundaryIDs[b.ID] = true
	}
	for name, description := range c.TestProfiles {
		if name == "" || strings.TrimSpace(description) == "" {
			return fmt.Errorf("empty test profile %q", name)
		}
	}

	matrixIDs := make(map[string]bool)
	scenarioIDs := make(map[string]bool)
	positive, negative := 0, 0
	for _, m := range c.Matrices {
		if m.ID == "" || m.Title == "" || m.Asset == "" || m.Obligation == "" || m.Priority == "" {
			return fmt.Errorf("matrix %q is incomplete", m.ID)
		}
		if matrixIDs[m.ID] {
			return fmt.Errorf("duplicate matrix %q", m.ID)
		}
		matrixIDs[m.ID] = true
		if !boundaryIDs[m.BoundaryID] {
			return fmt.Errorf("matrix %q references unknown boundary %q", m.ID, m.BoundaryID)
		}
		if len(m.SourceRefs) == 0 || len(m.Scenarios) == 0 {
			return fmt.Errorf("matrix %q lacks source references or scenarios", m.ID)
		}
		for _, profile := range strings.Split(m.Applicability, ",") {
			profile = strings.TrimSpace(profile)
			if profile == "" || c.TestProfiles[profile] == "" {
				return fmt.Errorf("matrix %q has unknown applicability profile %q", m.ID, profile)
			}
		}
		for _, source := range m.SourceRefs {
			if err := SafeSourcePath(source); err != nil {
				return fmt.Errorf("matrix %q: %w", m.ID, err)
			}
		}
		for _, s := range m.Scenarios {
			if scenarioIDs[s.ID] {
				return fmt.Errorf("duplicate scenario %q", s.ID)
			}
			scenarioIDs[s.ID] = true
			if !strings.HasPrefix(s.ID, m.ID+"-") || s.Given == "" || s.Action == "" || s.Expected == "" || s.Oracle == "" {
				return fmt.Errorf("matrix %q has incomplete or mismatched scenario %q", m.ID, s.ID)
			}
			if c.TestProfiles[s.TestProfile] == "" {
				return fmt.Errorf("scenario %q uses unknown test profile %q", s.ID, s.TestProfile)
			}
			switch s.Kind {
			case "positive":
				if !regexp.MustCompile(`-P[0-9]+$`).MatchString(s.ID) {
					return fmt.Errorf("positive scenario %q must have a P suffix", s.ID)
				}
				positive++
			case "negative":
				if !regexp.MustCompile(`-N[0-9]+$`).MatchString(s.ID) {
					return fmt.Errorf("negative scenario %q must have an N suffix", s.ID)
				}
				negative++
			default:
				return fmt.Errorf("scenario %q has unknown kind %q", s.ID, s.Kind)
			}
		}
	}
	if c.Counts.Boundaries != len(c.Boundaries) || c.Counts.Matrices != len(c.Matrices) ||
		c.Counts.Scenarios != len(scenarioIDs) || c.Counts.PositiveScenarios != positive || c.Counts.NegativeScenarios != negative {
		return fmt.Errorf("catalog counts do not match entries: got %d boundaries, %d matrices, %d scenarios (%d positive, %d negative)",
			len(c.Boundaries), len(c.Matrices), len(scenarioIDs), positive, negative)
	}
	return nil
}

func SafeSourcePath(ref string) error {
	if ref == "" || path.IsAbs(ref) || strings.Contains(ref, `\`) || path.Clean(ref) != ref ||
		ref == ".." || strings.HasPrefix(ref, "../") ||
		!(strings.HasSuffix(ref, ".go") || strings.HasSuffix(ref, ".proto") || path.Base(ref) == "go.mod" || path.Base(ref) == "go.sum") {
		return fmt.Errorf("unsafe or unsupported source path %q", ref)
	}
	return nil
}
