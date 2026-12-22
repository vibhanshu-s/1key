package archtest

// Static raw-logging boundary rules R1-R5 implemented for per
// 1API_REDACTION_DENY_DEFAULT_DESIGN.md §12.4.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

type loggingViolation struct {
	File   string // repo-relative slash path
	Line   int
	Rule   string // R1..R5
	Detail string
}

type loggingScanStats struct {
	Total int
	ByDir map[string]int
}

var forbiddenLoggerImports = map[string]bool{
	"log":        true,
	"log/slog":   true,
	"log/syslog": true,
}

var r2ForbiddenFmt = map[string]bool{
	"Print":    true,
	"Printf":   true,
	"Println":  true,
	"Fprint":   true,
	"Fprintf":  true,
	"Fprintln": true,
}

// r2ForbiddenLogOutput forbids stdlib log package-level output calls in
// non-test internal/logx files. R1 permits the log import there because
// StdLogger returns *log.Logger and uses log.New; only those non-output uses
// are allowed.
var r2ForbiddenLogOutput = map[string]bool{
	"Print":   true,
	"Printf":  true,
	"Println": true,
	"Fatal":   true,
	"Fatalf":  true,
	"Fatalln": true,
	"Panic":   true,
	"Panicf":  true,
	"Panicln": true,
}

var r3DotImportPaths = map[string]bool{
	"os":         true,
	"fmt":        true,
	"log":        true,
	"log/slog":   true,
	"log/syslog": true,
}

var logxImportAllowlist = map[string]bool{
	"bytes":                              true,
	"encoding/json":                      true,
	"errors":                             true,
	"io":                                 true,
	"log":                                true,
	"strings":                            true,
	"sync":                               true,
	"time":                               true,
	"unicode/utf8":                       true,
	"1api.local/core/internal/redaction": true,
}

// thirdPartyLoggerDenylist is a non-exhaustive defense-in-depth denylist
// (R5). Third-party logger imports/use are also governed by ADR002-E1 and
// SEC-05 dependency review.
var thirdPartyLoggerDenylist = []string{
	"go.uber.org/zap",
	"github.com/rs/zerolog",
	"github.com/sirupsen/logrus",
	"github.com/hashicorp/go-hclog",
	"github.com/go-kit/log",
	"github.com/go-kit/kit/log",
	"github.com/inconshreveable/log15",
	"golang.org/x/exp/slog",
	"github.com/golang/glog",
	"google.golang.org/grpc/grpclog",
	"github.com/go-logr/logr",
	"github.com/charmbracelet/log",
	"github.com/apex/log",
	"k8s.io/klog",
}

func isDeniedThirdPartyLogger(importPath string) bool {
	for _, denied := range thirdPartyLoggerDenylist {
		if importPath == denied || strings.HasPrefix(importPath, denied+"/") {
			return true
		}
	}
	return false
}

func underLoggingDir(relPath, dir string) bool {
	return strings.HasPrefix(relPath, dir+"/")
}

func slashDir(relPath string) string {
	if idx := strings.LastIndex(relPath, "/"); idx >= 0 {
		return relPath[:idx]
	}
	return "."
}

// findLoggingViolations scans every *.go file under root (excluding
// testdata, vendor and hidden directories at any depth; symlinks skipped) and
// returns R1-R5 violations plus non-vacuous per-directory scan counts.
//
// Residual: R1 permits log/log/slog/log/syslog imports inside the trusted
// packages internal/logx and internal/redaction. Non-test
// internal/logx log.Print*/Fatal*/Panic* references are additionally flagged
// under R2; log/slog usage inside allowed packages remains a trusted-code
// review residual and a raw-logging negative vector.
func findLoggingViolations(root string) ([]loggingViolation, loggingScanStats, error) {
	stats := loggingScanStats{ByDir: make(map[string]int)}
	var violations []loggingViolation
	fset := token.NewFileSet()

	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			name := d.Name()
			if name == "testdata" || name == "vendor" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		relPath, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		relPath = filepath.ToSlash(relPath)

		file, parseErr := parser.ParseFile(fset, path, nil, 0)
		if parseErr != nil {
			return parseErr
		}
		stats.Total++
		stats.ByDir[slashDir(relPath)]++

		isTest := strings.HasSuffix(relPath, "_test.go")
		inLogx := underLoggingDir(relPath, "internal/logx")
		inRedaction := underLoggingDir(relPath, "internal/redaction")
		inCmd := underLoggingDir(relPath, "cmd")

		type importInfo struct {
			path  string
			alias string // effective local name; "" for blank/dot
			line  int
		}
		imports := make([]importInfo, 0, len(file.Imports))
		for _, spec := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				return unquoteErr
			}
			line := fset.Position(spec.Path.Pos()).Line

			// R1: forbidden stdlib logger imports.
			if forbiddenLoggerImports[importPath] && !inLogx && !inRedaction {
				violations = append(violations, loggingViolation{
					File: relPath, Line: line, Rule: "R1",
					Detail: `import "` + importPath + `"`,
				})
			}

			effective := ""
			if spec.Name != nil {
				effective = spec.Name.Name
			} else {
				if idx := strings.LastIndex(importPath, "/"); idx >= 0 {
					effective = importPath[idx+1:]
				} else {
					effective = importPath
				}
			}

			// R3: no dot imports for output-capable packages.
			if spec.Name != nil && spec.Name.Name == "." && r3DotImportPaths[importPath] {
				violations = append(violations, loggingViolation{
					File: relPath, Line: line, Rule: "R3",
					Detail: `dot import "." ` + importPath,
				})
			}

			// R4: internal/logx non-test dependency allowlist.
			if inLogx && !isTest && !logxImportAllowlist[importPath] {
				violations = append(violations, loggingViolation{
					File: relPath, Line: line, Rule: "R4",
					Detail: `import "` + importPath + `"`,
				})
			}

			// R5: third-party logger denylist (all scanned files, including tests).
			if isDeniedThirdPartyLogger(importPath) {
				violations = append(violations, loggingViolation{
					File: relPath, Line: line, Rule: "R5",
					Detail: `import "` + importPath + `"`,
				})
			}

			alias := effective
			if alias == "_" || alias == "." {
				alias = ""
			}
			imports = append(imports, importInfo{path: importPath, alias: alias, line: line})
		}

		// R2: non-test files outside cmd/ may not reference fmt.Print*/
		// fmt.Fprint*, os.Stdout/os.Stderr, or reference builtin print/println (direct calls and function-value/reference uses).
		if !isTest && !inCmd {
			fmtNames := make(map[string]bool)
			osNames := make(map[string]bool)
			logNames := make(map[string]bool)
			for _, imp := range imports {
				if imp.alias == "" {
					continue
				}
				switch imp.path {
				case "fmt":
					fmtNames[imp.alias] = true
				case "os":
					osNames[imp.alias] = true
				case "log":
					if inLogx {
						logNames[imp.alias] = true
					}
				}
			}
			if len(fmtNames) > 0 || len(osNames) > 0 || len(logNames) > 0 {
				ast.Inspect(file, func(n ast.Node) bool {
					sel, ok := n.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					ident, ok := sel.X.(*ast.Ident)
					if !ok {
						return true
					}
					if fmtNames[ident.Name] && r2ForbiddenFmt[sel.Sel.Name] {
						violations = append(violations, loggingViolation{
							File: relPath, Line: fset.Position(sel.Pos()).Line, Rule: "R2",
							Detail: "fmt." + sel.Sel.Name,
						})
					}
					if osNames[ident.Name] && (sel.Sel.Name == "Stdout" || sel.Sel.Name == "Stderr") {
						violations = append(violations, loggingViolation{
							File: relPath, Line: fset.Position(sel.Pos()).Line, Rule: "R2",
							Detail: "os." + sel.Sel.Name,
						})
					}
					if logNames[ident.Name] && r2ForbiddenLogOutput[sel.Sel.Name] {
						violations = append(violations, loggingViolation{
							File: relPath, Line: fset.Position(sel.Pos()).Line, Rule: "R2",
							Detail: "log." + sel.Sel.Name,
						})
					}
					return true
				})
			}
			// Builtin print/println: flag any non-selector reference to the
			// predeclared identifiers in R2 scope, not only direct
			// CallExpr{Fun: *ast.Ident} calls (p := println; f(print)).
			// Declaration/name positions, selector components (x.print,
			// pkg.print) and qualified names (pkg.Func) are ignored. Local or
			// package declarations named print/println do not suppress
			// detection of references to the name: the rule is conservative
			// fail-closed, and no production package declares print/println.
			ignoredBuiltinIdents := map[*ast.Ident]bool{}
			ast.Inspect(file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					// file.Name (package clause) is recorded below.
				case *ast.ImportSpec:
					if x.Name != nil {
						ignoredBuiltinIdents[x.Name] = true
					}
				case *ast.TypeSpec:
					ignoredBuiltinIdents[x.Name] = true
				case *ast.ValueSpec:
					for _, name := range x.Names {
						ignoredBuiltinIdents[name] = true
					}
				case *ast.FuncDecl:
					ignoredBuiltinIdents[x.Name] = true
				case *ast.Field:
					for _, name := range x.Names {
						ignoredBuiltinIdents[name] = true
					}
				case *ast.SelectorExpr:
					ignoredBuiltinIdents[x.Sel] = true
					if id, ok := x.X.(*ast.Ident); ok {
						ignoredBuiltinIdents[id] = true
					}
				case *ast.KeyValueExpr:
					if id, ok := x.Key.(*ast.Ident); ok {
						ignoredBuiltinIdents[id] = true
					}
				case *ast.LabeledStmt:
					ignoredBuiltinIdents[x.Label] = true
				case *ast.BranchStmt:
					if x.Label != nil {
						ignoredBuiltinIdents[x.Label] = true
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if id, ok := lhs.(*ast.Ident); ok {
							ignoredBuiltinIdents[id] = true
						}
					}
				case *ast.RangeStmt:
					if id, ok := x.Key.(*ast.Ident); ok {
						ignoredBuiltinIdents[id] = true
					}
					if id, ok := x.Value.(*ast.Ident); ok {
						ignoredBuiltinIdents[id] = true
					}
				}
				return true
			})
			if file.Name != nil {
				ignoredBuiltinIdents[file.Name] = true
			}
			ast.Inspect(file, func(n ast.Node) bool {
				ident, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				if ident.Name != "print" && ident.Name != "println" {
					return true
				}
				if ignoredBuiltinIdents[ident] {
					return true
				}
				violations = append(violations, loggingViolation{
					File: relPath, Line: fset.Position(ident.Pos()).Line, Rule: "R2",
					Detail: ident.Name,
				})
				return true
			})
		}
		return nil
	})
	if walkErr != nil {
		return nil, stats, walkErr
	}

	sort.Slice(violations, func(i, j int) bool {
		a, b := violations[i], violations[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.Detail < b.Detail
	})
	return violations, stats, nil
}
