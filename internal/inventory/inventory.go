package inventory

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/u2847016792-byte/cerbos-iam-boundary-ci/internal/catalog"
)

type Inventory struct {
	SchemaVersion string `json:"schema_version"`
	Repository    string `json:"repository"`
	Revision      string `json:"revision"`
	Files         []File `json:"files"`
}

type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Units  []Unit `json:"units"`
}

type Unit struct {
	Symbol string `json:"symbol"`
	SHA256 string `json:"sha256"`
}

func Scan(c catalog.Catalog, sourceDir string) (Inventory, error) {
	paths := make(map[string]bool)
	for _, matrix := range c.Matrices {
		for _, ref := range matrix.SourceRefs {
			if err := catalog.SafeSourcePath(ref); err != nil {
				return Inventory{}, err
			}
			paths[ref] = true
		}
	}
	ordered := make([]string, 0, len(paths))
	for ref := range paths {
		ordered = append(ordered, ref)
	}
	sort.Strings(ordered)

	result := Inventory{
		SchemaVersion: "1.0",
		Repository:    c.Project.Repository,
		Revision:      c.Project.Revision,
		Files:         make([]File, 0, len(ordered)),
	}
	for _, ref := range ordered {
		filePath := filepath.Join(sourceDir, filepath.FromSlash(ref))
		info, err := os.Lstat(filePath)
		if err != nil {
			return Inventory{}, fmt.Errorf("source %q: %w", ref, err)
		}
		if !info.Mode().IsRegular() {
			return Inventory{}, fmt.Errorf("source %q is not a regular file", ref)
		}
		content, err := os.ReadFile(filePath)
		if err != nil {
			return Inventory{}, fmt.Errorf("read source %q: %w", ref, err)
		}
		file := File{Path: ref, SHA256: digest(content), Units: make([]Unit, 0)}
		if !strings.HasSuffix(ref, ".go") {
			file.Units = append(file.Units, Unit{Symbol: "<file>", SHA256: file.SHA256})
			result.Files = append(result.Files, file)
			continue
		}
		fset := token.NewFileSet()
		parsed, err := parser.ParseFile(fset, filePath, content, parser.ParseComments)
		if err != nil {
			return Inventory{}, fmt.Errorf("parse source %q: %w", ref, err)
		}
		seen := make(map[string]bool)
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			symbol, err := functionSymbol(fset, fn)
			if err != nil {
				return Inventory{}, fmt.Errorf("symbol in %q: %w", ref, err)
			}
			if seen[symbol] {
				return Inventory{}, fmt.Errorf("duplicate Go symbol %q in %q", symbol, ref)
			}
			seen[symbol] = true
			start := fset.Position(fn.Pos()).Offset
			end := fset.Position(fn.End()).Offset
			if start < 0 || end > len(content) || start >= end {
				return Inventory{}, fmt.Errorf("invalid source span for %q in %q", symbol, ref)
			}
			file.Units = append(file.Units, Unit{Symbol: symbol, SHA256: digest(content[start:end])})
		}
		sort.Slice(file.Units, func(i, j int) bool { return file.Units[i].Symbol < file.Units[j].Symbol })
		result.Files = append(result.Files, file)
	}
	return result, nil
}

func functionSymbol(fset *token.FileSet, fn *ast.FuncDecl) (string, error) {
	if fn.Recv == nil || len(fn.Recv.List) == 0 {
		return fn.Name.Name, nil
	}
	var receiver bytes.Buffer
	if err := format.Node(&receiver, fset, fn.Recv.List[0].Type); err != nil {
		return "", err
	}
	return "(" + receiver.String() + ")." + fn.Name.Name, nil
}

func digest(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}
