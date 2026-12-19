package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/catalog"
	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/inventory"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "matrixci:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 || (args[0] != "validate" && args[0] != "inventory") {
		return fmt.Errorf("usage: matrixci <validate|inventory> [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	catalogPath := fs.String("catalog", "security/matrices/catalog.json", "matrix catalog")
	revisionPath := fs.String("revision-file", "security/cerbos-revision.txt", "pinned Cerbos revision")
	var sourceDir, outputPath *string
	if args[0] == "inventory" {
		sourceDir = fs.String("source-dir", "", "pinned Cerbos checkout")
		outputPath = fs.String("output", "-", "JSON output path, or - for stdout")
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
