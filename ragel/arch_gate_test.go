package ragel

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestGeneralityGate is kept as a stable compatibility entry point for
// existing scripts and CI selectors; all architectural purity checks live
// in TestArchGate.
func TestGeneralityGate(t *testing.T) {
	TestArchGate(t)
}

// TestArchGate permanently enforces Minirehs architectural purity via Go AST
// and C99 source inspection:
//   - DomainPurity: zero WAF/security domain identifiers or hardcoded security/anti-FP literals.
//   - ZeroStdRegexp: zero non-test `import "regexp"` in package ragel.
//   - SinglePassNoMultiContains: zero runtime ToLower/ToUpper/Split heap allocations,
//     zero chained multi-pass Contains/indexFold calls, and ratchet ceilings on
//     per-file Contains/indexFold/Count scans.
//   - ZeroRawLeak: exported RegionOutput/ActionFacts methods never return []byte, *Scratch, or *RegionScanner.
//   - ZeroBridgeRemnants: zero `internal/regionbridge` or `.BorrowView(` across the entire repo.
//   - SelfCheck: verifies scan coverage floor and forbids t.Skip in this gate.
func TestArchGate(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	type parsedGoFile struct {
		name string
		file *ast.File
	}
	var goFiles []parsedGoFile
	var cFiles []string
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		if strings.HasSuffix(name, ".c") || strings.HasSuffix(name, ".h") {
			cFiles = append(cFiles, name)
			continue
		}
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		goFiles = append(goFiles, parsedGoFile{name: name, file: f})
	}

	t.Run("DomainPurity", func(t *testing.T) {
		forbiddenWordAcronyms := map[string]bool{
			"sqli": true, "xss": true, "ssrf": true, "cmdi": true,
			"ssti": true, "xxe": true, "csrf": true, "waf": true,
		}
		forbiddenIdentSubstrs := []string{
			"openredirect", "fileupload", "smuggling", "authtamper",
			"deserialization", "webshell", "clickjack", "hijack",
			"malicious", "benign", "attack", "danger", "threat",
			"secvec", "snort", "yara", "suricata", "mybatis",
			"sqlmock", "boomerang", "jsfuck", "mako", "serverscript",
			"transparentoverlay", "obfuscatedscript", "multiparttraversal",
			"tutorialexcerpt", "inertcookielink", "plainproseorsearch",
			"sqlinjection", "commandinjection", "pathtraversal",
			"prototypepollution", "ysoserial", "invokertransformer",
			"objectdataprovider", "backdoor", "exploit",
		}
		forbiddenStringLits := []string{
			"<script", "javascript:", "onerror", "onload", "<iframe",
			"void(0)", "# snort", "# threat intelligence", "alert tcp ",
			"selectkey", "<selectkey", "%2e%2e", "%e2%80%8b", `\u200b`,
			"pointer-events", "/etc/passwd", "cmd.exe", "/bin/sh",
			"alert(", "document.cookie", "union select",
			"invokertransformer", "objectdataprovider",
		}
		cForbidden := []string{
			"secvec", "snort", "yara", "mybatis", "sqlmock", "boomerang",
			"clickjack", "webshell", "malicious", "attack", "smuggling",
			"ysoserial", "exploit", "backdoor", "sqlinjection",
		}

		for _, name := range cFiles {
			src, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			lower := strings.ToLower(string(src))
			for _, bad := range cForbidden {
				if strings.Contains(lower, bad) {
					t.Errorf("%s: forbidden domain term %q in C99 source", name, bad)
				}
			}
		}

		for _, pf := range goFiles {
			isFactOrView := isArchFactOrViewFile(pf.name)
			ast.Inspect(pf.file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.TypeSpec:
					checkForbiddenIdent(t, fset, pf.name, x.Name, forbiddenWordAcronyms, forbiddenIdentSubstrs)
					if st, ok := x.Type.(*ast.StructType); ok && st.Fields != nil {
						for _, fld := range st.Fields.List {
							for _, fn := range fld.Names {
								checkForbiddenIdent(t, fset, pf.name, fn, forbiddenWordAcronyms, forbiddenIdentSubstrs)
							}
						}
					}
				case *ast.ValueSpec:
					for _, vn := range x.Names {
						checkForbiddenIdent(t, fset, pf.name, vn, forbiddenWordAcronyms, forbiddenIdentSubstrs)
					}
				case *ast.FuncDecl:
					checkForbiddenIdent(t, fset, pf.name, x.Name, forbiddenWordAcronyms, forbiddenIdentSubstrs)
				case *ast.BasicLit:
					if x.Kind != token.STRING {
						break
					}
					val, err := strconv.Unquote(x.Value)
					if err != nil {
						break
					}
					lv := strings.ToLower(val)
					if isFactOrView && lv == "__" {
						t.Errorf("%s:%d: hardcoded dunder literal %q; inject via caller LiteralMask",
							pf.name, fset.Position(x.Pos()).Line, val)
					}
					for _, bad := range forbiddenStringLits {
						if strings.Contains(lv, bad) {
							t.Errorf("%s:%d: hardcoded domain/security literal %q (matches %q); inject via caller Spec",
								pf.name, fset.Position(x.Pos()).Line, val, bad)
						}
					}
				}
				return true
			})
		}
	})

	t.Run("ZeroStdRegexp", func(t *testing.T) {
		for _, pf := range goFiles {
			for _, imp := range pf.file.Imports {
				if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == "regexp" {
					t.Errorf("%s:%d: forbidden import \"regexp\" in package ragel",
						pf.name, fset.Position(imp.Pos()).Line)
				}
			}
		}
	})

	t.Run("SinglePassNoMultiContains", func(t *testing.T) {
		// Per-file ratchet ceilings for legacy runtime Contains/indexFold/Count
		// calls. New fact/view/schema/plan/eval files default to <= 1.
		legacyScanRatchet := map[string]int{
			"delim_doc_facts.go":    2,
			"region_views.go":       4,
			"request_views.go":      2,
			"path_archive_facts.go": 1,
			"expr_facts.go":         1,
			"json_facts.go":         1,
			"stream_decode.go":      6,
		}
		// Legacy runtime ToLower exceptions (compile-time calls are ignored).
		legacyAllocCaseRatchet := map[string]int{
			"header_name.go": 2,
		}

		for _, pf := range goFiles {
			isFactOrView := isArchFactOrViewFile(pf.name)
			fileScans := 0
			fileAllocCase := 0

			for _, decl := range pf.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				if isRagelCompileTimeFunc(fn.Name.Name) {
					continue
				}
				fnScans := 0
				ast.Inspect(fn.Body, func(bn ast.Node) bool {
					switch b := bn.(type) {
					case *ast.CallExpr:
						fnName := callExprName(b.Fun)
						switch fnName {
						case "bytes.ToLower", "bytes.ToUpper", "strings.ToLower", "strings.ToUpper", "strings.Split", "bytes.Split":
							if isFactOrView {
								t.Errorf("%s:%d: %s allocates on heap in %s; use zero-alloc ASCII folding",
									pf.name, fset.Position(b.Pos()).Line, fnName, fn.Name.Name)
							}
							fileAllocCase++
						case "bytes.Contains", "strings.Contains", "containsFoldASCIIBytes", "indexFoldASCIIBytes", "bytes.Count", "strings.Count":
							if fn.Name.Name != "containsFoldASCIIBytes" && fn.Name.Name != "indexFoldASCIIBytes" {
								fnScans++
								fileScans++
							}
						}
					case *ast.BinaryExpr:
						if isFactOrView && (b.Op == token.LOR || b.Op == token.LAND) {
							if isFullScanCall(b.X) && isFullScanCall(b.Y) {
								t.Errorf("%s:%d: chained multi-pass full-buffer scan in %s; fuse into LiteralMask or single-pass loop",
									pf.name, fset.Position(b.Pos()).Line, fn.Name.Name)
							}
						}
					}
					return true
				})
				if isFactOrView && fnScans > 2 {
					t.Errorf("%s:%d: function %s has %d full-buffer Contains/indexFold/Count scans (max 2); use CharMask/LiteralMask or single pass",
						pf.name, fset.Position(fn.Pos()).Line, fn.Name.Name, fnScans)
				}
			}

			maxAlloc := legacyAllocCaseRatchet[pf.name]
			if fileAllocCase > maxAlloc {
				t.Errorf("%s: runtime ToLower/ToUpper/Split count = %d exceeds ratchet ceiling %d",
					pf.name, fileAllocCase, maxAlloc)
			} else if maxAlloc > 0 && fileAllocCase < maxAlloc {
				t.Logf("ratchet tightening opportunity: %s allocCase %d -> %d", pf.name, maxAlloc, fileAllocCase)
			}

			maxScans, hasLegacy := legacyScanRatchet[pf.name]
			if !hasLegacy {
				if isFactOrView {
					maxScans = 1
				} else {
					maxScans = 0
				}
			}
			if fileScans > maxScans {
				t.Errorf("%s: runtime Contains/indexFold/Count count = %d exceeds ratchet ceiling %d",
					pf.name, fileScans, maxScans)
			} else if hasLegacy && fileScans < maxScans {
				t.Logf("ratchet tightening opportunity: %s scans %d -> %d", pf.name, maxScans, fileScans)
			}
		}
	})

	t.Run("ZeroRawLeak", func(t *testing.T) {
		for _, pf := range goFiles {
			for _, decl := range pf.file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil || !d.Name.IsExported() || d.Type.Results == nil {
						continue
					}
					recvName := recvTypeName(d.Recv)
					if recvName != "RegionOutput" && recvName != "ActionFacts" {
						continue
					}
					for _, res := range d.Type.Results.List {
						if isForbiddenReturnType(res.Type) {
							t.Errorf("%s:%d: %s.%s leaks raw []byte, *Scratch, or *RegionScanner in return signature",
								pf.name, fset.Position(d.Pos()).Line, recvName, d.Name.Name)
						}
					}
				case *ast.GenDecl:
					for _, sp := range d.Specs {
						ts, ok := sp.(*ast.TypeSpec)
						if !ok || (ts.Name.Name != "RegionOutput" && ts.Name.Name != "ActionFacts") {
							continue
						}
						st, ok := ts.Type.(*ast.StructType)
						if !ok || st.Fields == nil {
							continue
						}
						for _, fld := range st.Fields.List {
							for _, fn := range fld.Names {
								if fn.IsExported() && isForbiddenReturnType(fld.Type) {
									t.Errorf("%s:%d: exported field %s.%s leaks raw []byte, *Scratch, or *RegionScanner",
										pf.name, fset.Position(fn.Pos()).Line, ts.Name.Name, fn.Name)
								}
							}
						}
					}
				}
			}
		}
	})

	t.Run("SurfaceBudgetGate", func(t *testing.T) {
		const maxRegionOutputExportedMethods = 77
		roMethods := 0
		for _, pf := range goFiles {
			for _, decl := range pf.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if ok && fn.Recv != nil && fn.Name.IsExported() && recvTypeName(fn.Recv) == "RegionOutput" {
					roMethods++
				}
			}
		}
		if roMethods > maxRegionOutputExportedMethods {
			t.Errorf("RegionOutput exported methods = %d exceeds hard ceiling %d", roMethods, maxRegionOutputExportedMethods)
		}
		repoRoot := filepath.Dir(dir)
		goMod, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(goMod), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "replace ") || strings.HasPrefix(trimmed, "replace\t") || trimmed == "replace" || trimmed == "replace (" || strings.HasPrefix(trimmed, "replace(") {
				t.Errorf("go.mod:%d: forbidden replace directive in repository go.mod: %s", i+1, trimmed)
			}
		}
	})

	t.Run("ZeroBridgeRemnants", func(t *testing.T) {
		repoRoot := filepath.Dir(dir)
		bridgeDir := filepath.Join(repoRoot, "internal", "regionbridge")
		if _, err := os.Stat(bridgeDir); err == nil {
			t.Errorf("forbidden bridge directory still exists: %s", bridgeDir)
		}
		err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if d.Name() == ".git" || d.Name() == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") || strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(repoRoot, path)
			text := string(src)
			if strings.Contains(text, "internal/regionbridge") {
				t.Errorf("%s: references forbidden internal/regionbridge", rel)
			}
			if strings.Contains(text, ".BorrowView(") || strings.Contains(text, "func BorrowView(") {
				t.Errorf("%s: references forbidden BorrowView", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})

	t.Run("SelfCheck", func(t *testing.T) {
		if len(goFiles) < 50 {
			t.Fatalf("expected >= 50 non-test Go files in ragel/, scanned only %d", len(goFiles))
		}
		selfSrc, err := os.ReadFile(filepath.Join(dir, "arch_gate_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, "arch_gate_test.go", selfSrc, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" || sel.Sel.Name == "SkipNow") {
					t.Errorf("arch_gate_test.go:%d: TestArchGate must never call t.%s",
						fset.Position(call.Pos()).Line, sel.Sel.Name)
				}
			}
			return true
		})
	})
}

func isArchFactOrViewFile(name string) bool {
	return strings.HasSuffix(name, "_facts.go") ||
		strings.HasSuffix(name, "_views.go") ||
		strings.HasSuffix(name, "_schema.go") ||
		strings.HasSuffix(name, "_plan.go") ||
		strings.HasSuffix(name, "_eval.go") ||
		name == "wire_format.go"
}

func isRagelCompileTimeFunc(name string) bool {
	return name == "init" ||
		strings.HasPrefix(name, "Compile") ||
		strings.HasPrefix(name, "compile") ||
		strings.HasPrefix(name, "Build") ||
		strings.HasPrefix(name, "build")
}

func checkForbiddenIdent(t *testing.T, fset *token.FileSet, file string, id *ast.Ident, acronyms map[string]bool, forbidden []string) {
	if id == nil {
		return
	}
	lower := strings.ToLower(id.Name)
	for _, bad := range forbidden {
		if strings.Contains(lower, bad) {
			t.Errorf("%s:%d: forbidden security/domain identifier %q (contains %q)",
				file, fset.Position(id.Pos()).Line, id.Name, bad)
			return
		}
	}
	for _, w := range splitCamelWords(id.Name) {
		if acronyms[w] {
			// Allow standard SQL ILIKE operator constant (`SQLILike`).
			if w == "sqli" && strings.HasSuffix(id.Name, "ILike") {
				continue
			}
			t.Errorf("%s:%d: forbidden security/domain acronym %q in identifier %q",
				file, fset.Position(id.Pos()).Line, w, id.Name)
			return
		}
	}
}

func splitCamelWords(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '_' {
			if i > start {
				out = append(out, strings.ToLower(s[start:i]))
			}
			start = i + 1
			continue
		}
		if i > start && s[i] >= 'A' && s[i] <= 'Z' {
			prevLower := s[i-1] >= 'a' && s[i-1] <= 'z'
			nextLower := i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z'
			if prevLower || (s[i-1] >= 'A' && s[i-1] <= 'Z' && nextLower) {
				out = append(out, strings.ToLower(s[start:i]))
				start = i
			}
		}
	}
	if start < len(s) {
		out = append(out, strings.ToLower(s[start:]))
	}
	return out
}

func recvTypeName(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	expr := fl.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	if id, ok := expr.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func unwrapParenExpr(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

func isForbiddenReturnType(expr ast.Expr) bool {
	expr = unwrapParenExpr(expr)
	switch e := expr.(type) {
	case *ast.ArrayType:
		if e.Len == nil {
			if id, ok := unwrapParenExpr(e.Elt).(*ast.Ident); ok && (id.Name == "byte" || id.Name == "uint8") {
				return true
			}
		}
	case *ast.StarExpr:
		if id, ok := unwrapParenExpr(e.X).(*ast.Ident); ok && (id.Name == "Scratch" || id.Name == "RegionScanner") {
			return true
		}
	}
	return false
}

func callExprName(fun ast.Expr) string {
	fun = unwrapParenExpr(fun)
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		if id, ok := unwrapParenExpr(f.X).(*ast.Ident); ok {
			return id.Name + "." + f.Sel.Name
		}
	}
	return ""
}

func isFullScanCall(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.CallExpr:
		switch callExprName(e.Fun) {
		case "bytes.Contains", "strings.Contains", "containsFoldASCIIBytes", "indexFoldASCIIBytes":
			return true
		}
	case *ast.UnaryExpr:
		return isFullScanCall(e.X)
	case *ast.ParenExpr:
		return isFullScanCall(e.X)
	case *ast.BinaryExpr:
		if e.Op == token.GTR || e.Op == token.GEQ || e.Op == token.LSS || e.Op == token.EQL || e.Op == token.NEQ {
			return isFullScanCall(e.X) || isFullScanCall(e.Y)
		}
		if e.Op == token.LOR || e.Op == token.LAND {
			return isFullScanCall(e.X) || isFullScanCall(e.Y)
		}
	}
	return false
}
