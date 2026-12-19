package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/catalog"
	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/inventory"
	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/review"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "matrixci:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || (args[0] != "validate" && args[0] != "inventory" && args[0] != "review") {
		return fmt.Errorf("usage: matrixci <validate|inventory|review> [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	catalogPath := fs.String("catalog", "security/matrices/catalog.json", "matrix catalog")
	revisionPath := fs.String("revision-file", "security/cerbos-revision.txt", "pinned Cerbos revision")
	var sourceDir, outputPath *string
	var baseSourceDir, baseRevision, baseCatalogPath, decisionPath, markdownPath *string
	if args[0] == "inventory" {
		sourceDir = fs.String("source-dir", "", "pinned Cerbos checkout")
		outputPath = fs.String("output", "-", "JSON output path, or - for stdout")
	}
	if args[0] == "review" {
		baseSourceDir = fs.String("base-source-dir", "", "base Cerbos checkout")
		sourceDir = fs.String("head-source-dir", "", "head Cerbos checkout")
		baseRevision = fs.String("base-revision", "", "base Cerbos commit SHA")
		baseCatalogPath = fs.String("base-catalog", "", "matrix catalog from base CI repository commit")
		decisionPath = fs.String("decisions", "security/matrices/code_decisions.json", "source coverage decisions")
		outputPath = fs.String("output", "artifacts/source-review.json", "JSON report")
		markdownPath = fs.String("markdown", "artifacts/source-review.md", "Markdown summary")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	pinBytes, err := os.ReadFile(*revisionPath)
	if err != nil {
		return fmt.Errorf("read revision file: %w", err)
	}
	pin := strings.TrimSpace(string(pinBytes))
	c, err := catalog.Load(*catalogPath)
	if err != nil {
		return err
	}
	if err := c.Validate(pin); err != nil {
		return err
	}
	if args[0] == "validate" {
		fmt.Printf("catalog valid: %d boundaries, %d matrices, %d scenarios at %s\n", c.Counts.Boundaries, c.Counts.Matrices, c.Counts.Scenarios, pin)
		return nil
	}
	if args[0] == "review" {
		if *sourceDir == "" || *baseSourceDir == "" || *baseRevision == "" || *baseCatalogPath == "" {
			return fmt.Errorf("review requires --base-source-dir, --head-source-dir, --base-revision and --base-catalog")
		}
		if err := verifyCheckout(*baseSourceDir, *baseRevision); err != nil {
			return fmt.Errorf("base checkout: %w", err)
		}
		if err := verifyCheckout(*sourceDir, pin); err != nil {
			return fmt.Errorf("head checkout: %w", err)
		}
		previous, err := catalog.Load(*baseCatalogPath)
		if err != nil {
			return fmt.Errorf("base catalog: %w", err)
		}
		if err := previous.Validate(*baseRevision); err != nil {
			return fmt.Errorf("base catalog: %w", err)
		}
		baseUnits, err := inventory.ScanTree(*baseSourceDir)
		if err != nil {
			return fmt.Errorf("base source: %w", err)
		}
		headUnits, err := inventory.ScanTree(*sourceDir)
		if err != nil {
			return fmt.Errorf("head source: %w", err)
		}
		decisions, err := loadDecisions(*decisionPath)
		if err != nil {
			return err
		}
		report, err := review.Build(baseUnits, headUnits, decisions, c, previous, *baseRevision, pin)
		if err != nil {
			return err
		}
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		if err := writeReport(*outputPath, append(data, '\n')); err != nil {
			return err
		}
		if err := writeReport(*markdownPath, []byte(review.Markdown(report))); err != nil {
			return err
		}
		fmt.Printf("source review: %d changed, %d accepted, %d REVIEW_REQUIRED\n", report.ChangedCount, report.AcceptedCount, report.ReviewRequiredCount)
		if !report.Complete {
			return fmt.Errorf("source coverage needs review; see %s", *outputPath)
		}
		return nil
	}
	if *sourceDir == "" {
		return fmt.Errorf("inventory requires --source-dir")
	}
	if err := verifyCheckout(*sourceDir, pin); err != nil {
		return err
	}
	result, err := inventory.Scan(c, *sourceDir)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if *outputPath == "-" {
		_, err = os.Stdout.Write(data)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outputPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(*outputPath, data, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %d Cerbos source files to %s\n", len(result.Files), *outputPath)
	return nil
}

func loadDecisions(path string) (review.DecisionFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return review.DecisionFile{}, fmt.Errorf("open decisions: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var result review.DecisionFile
	if err := dec.Decode(&result); err != nil {
		return result, fmt.Errorf("decode decisions: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return result, fmt.Errorf("decisions contain trailing JSON")
	}
	return result, nil
}

func writeReport(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func verifyCheckout(sourceDir, pin string) error {
	head, err := exec.Command("git", "-C", sourceDir, "rev-parse", "HEAD").Output()
	if err != nil {
		return fmt.Errorf("read Cerbos HEAD: %w", err)
	}
	if strings.TrimSpace(string(head)) != pin {
		return fmt.Errorf("Cerbos HEAD %q differs from pinned revision %q", strings.TrimSpace(string(head)), pin)
	}
	status, err := exec.Command("git", "-C", sourceDir, "status", "--porcelain", "--untracked-files=no").Output()
	if err != nil {
		return fmt.Errorf("check Cerbos working tree: %w", err)
	}
	if len(bytes.TrimSpace(status)) != 0 {
		return fmt.Errorf("Cerbos checkout has tracked changes; source hashes would not describe pinned HEAD")
	}
	return nil
}
