package inventory

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SourceUnit identifies one versioned part of the upstream source tree.
// <file> contains bytes outside Go function declarations (imports, constants,
// comments and other top-level code), or all bytes of a non-Go source file.
type SourceUnit struct {
	Path   string `json:"path"`
	Symbol string `json:"symbol"`
	SHA256 string `json:"sha256"`
}

// ScanTree walks production Go and proto sources, including files that are not
// yet mentioned in the matrix catalog. This is intentionally broader than Scan.
func ScanTree(root string) ([]SourceUnit, error) {
	var units []SourceUnit
	err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if name != root && (entry.Name() == ".git" || entry.Name() == "vendor" || entry.Name() == "testdata") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if !trackedSource(rel) {
			return nil
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("source %q is not a regular file", rel)
		}
		content, err := os.ReadFile(name)
		if err != nil {
			return fmt.Errorf("read %q: %w", rel, err)
		}
		if !strings.HasSuffix(rel, ".go") {
			units = append(units, SourceUnit{Path: rel, Symbol: "<file>", SHA256: digest(content)})
			return nil
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, name, content, parser.ParseComments)
		if err != nil {
			return fmt.Errorf("parse %q: %w", rel, err)
		}
		outside := make([]byte, 0, len(content))
		last := 0
		seen := make(map[string]bool)
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			symbol, err := functionSymbol(fset, fn)
			if err != nil {
				return fmt.Errorf("symbol in %q: %w", rel, err)
			}
			if seen[symbol] {
				return fmt.Errorf("duplicate symbol %q in %q", symbol, rel)
			}
			seen[symbol] = true
			start := fset.Position(fn.Pos()).Offset
			end := fset.Position(fn.End()).Offset
			if start < last || end > len(content) || start >= end {
				return fmt.Errorf("invalid function span in %q", rel)
			}
			outside = append(outside, content[last:start]...)
			units = append(units, SourceUnit{Path: rel, Symbol: symbol, SHA256: digest(content[start:end])})
			last = end
		}
		outside = append(outside, content[last:]...)
		units = append(units, SourceUnit{Path: rel, Symbol: "<file>", SHA256: digest(outside)})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(units, func(i, j int) bool {
		if units[i].Path != units[j].Path {
			return units[i].Path < units[j].Path
		}
		return units[i].Symbol < units[j].Symbol
	})
	return units, nil
}

func trackedSource(path string) bool {
	base := filepath.Base(path)
	if base == "go.mod" || base == "go.sum" {
		return true
	}
	if strings.HasSuffix(base, "_test.go") {
		return false
	}
	return strings.HasSuffix(base, ".go") || strings.HasSuffix(base, ".proto")
}
