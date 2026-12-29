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
// and C99 source inspection across the ENTIRE repository (ragel/, morpheme/,
// and all other non-test Go subpackages):
//   - DomainPurity: zero WAF/security domain identifiers, hardcoded security/anti-FP
//     literals, hex-encoded BE/LE ASCII magic, or product/domain comments.
//   - ZeroStdRegexp: zero non-test `import "regexp"` in ragel/, morpheme/, and all
//     subpackages (only the 4 root package-minirehs verifier/stdlib-backend files allowed).
//   - ZeroExternalPrescanner: bans resurrected external pre-scanner symbols in Go + C99.
//   - SinglePassNoMultiContains: zero runtime ToLower/ToUpper/Split heap allocations,
//     zero chained multi-pass Contains/indexFold calls, and ratchet ceilings on
//     per-file Contains/indexFold/Count scans.
//   - ZeroRawLeak: exported RegionOutput/ActionFacts methods never return []byte, *Scratch, or *RegionScanner.
//   - SurfaceBudgetGate: hard ceilings on RegionOutput exported methods, EvalOn rescan
//     methods (*On taking RegionOutput), and zero go.mod replace directives.
//   - ZeroBridgeRemnants: zero `internal/regionbridge` or `.BorrowView(` across the entire repo.
//   - SelfCheck: verifies scan coverage floors, forbids t.Skip, and unit-tests G2/G3 detectors.
func TestArchGate(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(dir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	type parsedGoFile struct {
		name string // basename inside ragel/ (or slash-rel for repoGoFiles)
		rel  string // slash-normalized path relative to repoRoot
		path string // absolute path
		file *ast.File
	}
	var goFiles []parsedGoFile
	var repoGoFiles []parsedGoFile
	var cFiles []string
	var repoCFiles []string
	morphemeGoCount := 0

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
	}

	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasSuffix(name, ".c") || strings.HasSuffix(name, ".h") {
			repoCFiles = append(repoCFiles, rel)
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", rel, err)
		}
		pf := parsedGoFile{name: name, rel: rel, path: path, file: f}
		repoGoFiles = append(repoGoFiles, pf)
		if filepath.Dir(path) == dir {
			goFiles = append(goFiles, pf)
		}
		if strings.HasPrefix(rel, "morpheme/") {
			morphemeGoCount++
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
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
			"secvec", "pvec2x", "snort", "yara", "suricata", "mybatis",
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
			"homoglyph", "ro0ab", "/wep", "/wey", "!ruby/", "gopher",
			"secvec", "pvec2x",
		}
		forbiddenCommentWords := map[string]bool{
			"sqli": true, "xss": true, "ssrf": true, "cmdi": true,
			"ssti": true, "xxe": true, "csrf": true, "waf": true,
			"secvec": true, "pvec2x": true, "snort": true, "yara": true,
			"suricata": true, "ysoserial": true, "webshell": true,
			"clickjack": true, "smuggling": true, "onload": true,
			"onerror": true, "backdoor": true, "exploit": true,
			"malware": true, "shellcode": true,
		}
		forbiddenCommentSubstrs := []string{
			"secvec", "pvec2x", "onload=", "onerror=", "alert(",
			"waf smuggling", "ysoserial", "document.cookie",
		}
		morphemeExtraCommentSubstrs := []string{
			"javascript:", "<script", "</script", "union select",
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

		for _, pf := range repoGoFiles {
			if pf.rel == "ragel/morpheme.go" {
				raw, err := os.ReadFile(pf.path)
				if err != nil {
					t.Fatal(err)
				}
				checkPackedKeywordTableSmuggling(t, pf.rel, string(raw))
			}
			isFactOrView := strings.HasPrefix(pf.rel, "ragel/") && isArchFactOrViewFile(pf.name)
			isMorpheme := strings.HasPrefix(pf.rel, "morpheme/")
			for _, cg := range pf.file.Comments {
				for _, c := range cg.List {
					low := strings.ToLower(c.Text)
					line := fset.Position(c.Pos()).Line
					for _, bad := range forbiddenCommentSubstrs {
						if strings.Contains(low, bad) {
							t.Errorf("%s:%d: forbidden product/security domain term %q in Go comment", pf.rel, line, bad)
						}
					}
					if isMorpheme {
						for _, bad := range morphemeExtraCommentSubstrs {
							if strings.Contains(low, bad) {
								t.Errorf("%s:%d: forbidden security example %q in morpheme comment", pf.rel, line, bad)
							}
						}
					}
					for _, tok := range strings.FieldsFunc(low, func(r rune) bool {
						return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
					}) {
						if forbiddenCommentWords[tok] {
							t.Errorf("%s:%d: forbidden product/security domain word %q in Go comment", pf.rel, line, tok)
						}
					}
				}
			}
			ast.Inspect(pf.file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.TypeSpec:
					checkForbiddenIdent(t, fset, pf.rel, x.Name, forbiddenWordAcronyms, forbiddenIdentSubstrs)
					if st, ok := x.Type.(*ast.StructType); ok && st.Fields != nil {
						for _, fld := range st.Fields.List {
							for _, fn := range fld.Names {
								checkForbiddenIdent(t, fset, pf.rel, fn, forbiddenWordAcronyms, forbiddenIdentSubstrs)
							}
						}
					}
				case *ast.ValueSpec:
					for _, vn := range x.Names {
						checkForbiddenIdent(t, fset, pf.rel, vn, forbiddenWordAcronyms, forbiddenIdentSubstrs)
					}
				case *ast.FuncDecl:
					checkForbiddenIdent(t, fset, pf.rel, x.Name, forbiddenWordAcronyms, forbiddenIdentSubstrs)
				case *ast.BasicLit:
					if x.Kind == token.INT && (strings.HasPrefix(x.Value, "0x") || strings.HasPrefix(x.Value, "0X")) {
						checkHexASCIISmuggling(t, pf.rel, fset.Position(x.Pos()).Line, x.Value[2:])
						break
					}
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
							pf.rel, fset.Position(x.Pos()).Line, val)
					}
					for _, bad := range forbiddenStringLits {
						if strings.Contains(lv, bad) {
							t.Errorf("%s:%d: hardcoded domain/security literal %q (matches %q); inject via caller Spec",
								pf.rel, fset.Position(x.Pos()).Line, val, bad)
						}
					}
				}
				return true
			})
		}
	})

	t.Run("ZeroStdRegexp", func(t *testing.T) {
		// Only the 4 root package-minirehs stdlib-fallback/verifier files may import "regexp".
		// ragel/, morpheme/, and EVERY other non-test subpackage must have strictly 0 imports.
		allowedRootRegexp := map[string]bool{
			"database.go":     true,
			"feature_gate.go": true,
			"regexputil.go":   true,
			"verifier.go":     true,
		}
		for _, pf := range repoGoFiles {
			for _, imp := range pf.file.Imports {
				if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == "regexp" {
					if !allowedRootRegexp[pf.rel] {
						t.Errorf("%s:%d: forbidden import \"regexp\" outside root minirehs stdlib verifier",
							pf.rel, fset.Position(imp.Pos()).Line)
					}
				}
			}
		}
	})

	t.Run("ZeroExternalPrescanner", func(t *testing.T) {
		bannedPrescannerSubstrs := []string{
			"safe_cert", "safecert",
			"fast_certify", "fastcertify",
			"tryfastsafetoken", "try_fast_safe_token",
			"fastsafetoken", "fast_safe_token",
			"prescansafe", "prescan_safe",
		}
		checkPrescanIdent := func(file string, line int, name string) {
			low := strings.ToLower(name)
			for _, bad := range bannedPrescannerSubstrs {
				if strings.Contains(low, bad) {
					t.Errorf("%s:%d: forbidden external pre-scanner symbol %q (matches %q); rejected architecture must never be resurrected",
						file, line, name, bad)
					return
				}
			}
		}
		for _, pf := range repoGoFiles {
			ast.Inspect(pf.file, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.Ident:
					checkPrescanIdent(pf.rel, fset.Position(x.Pos()).Line, x.Name)
				case *ast.SelectorExpr:
					checkPrescanIdent(pf.rel, fset.Position(x.Pos()).Line, x.Sel.Name)
				}
				return true
			})
		}
		for _, rel := range repoCFiles {
			raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			line := 1
			for i := 0; i < len(src); {
				c := src[i]
				if c == '\n' {
					line++
					i++
					continue
				}
				if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
					start := i
					for i < len(src) && ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z') || (src[i] >= '0' && src[i] <= '9') || src[i] == '_') {
						i++
					}
					checkPrescanIdent(rel, line, src[start:i])
					continue
				}
				i++
			}
		}
	})

	t.Run("SinglePassNoMultiContains", func(t *testing.T) {
		// Per-file ratchet ceilings for legacy runtime Contains/indexFold/Count
		// calls. New fact/view/schema/plan/eval files default to <= 1.
		legacyScanRatchet := map[string]int{
			"delim_doc_facts.go":    2,
			"region_views.go":       2,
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
			if pf.name == "morpheme.go" {
				raw, err := os.ReadFile(filepath.Join(dir, pf.name))
				if err != nil {
					t.Fatal(err)
				}
				checkPackedKeywordTableSmuggling(t, pf.name, string(raw))
			}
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
		guarded := map[string]bool{
			"RegionOutput":      true,
			"RegionMeta":        true,
			"RegionFacts":       true,
			"RegionRescanViews": true,
			"ActionFacts":       true,
		}
		for _, pf := range goFiles {
			for _, decl := range pf.file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil || !d.Name.IsExported() || d.Type.Results == nil {
						continue
					}
					recvName := recvTypeName(d.Recv)
					if !guarded[recvName] {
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
						if !ok || !guarded[ts.Name.Name] {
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
		const (
			maxRegionOutputExportedMethods = 12
			maxRescanViewMethods           = 4
			maxRegionFactsMethods          = 16
			// Monotonic ratchets blocking EvalOn/rescan surface transfer bloat:
			//   - maxEvalOnRescanCount caps ALL exported *On methods on non-RegionOutput
			//     receivers that accept a RegionOutput parameter (covers *Plan.*On, *Spec.*On,
			//     *Query.*On, *Classifier.*On).
			//   - maxPlanOnRescanCount caps exported *Plan.*On(RegionOutput, ...) methods specifically.
			maxEvalOnRescanCount = 18
			maxPlanOnRescanCount = 12
		)
		roMethods := 0
		rescanViewMethods := 0
		factsMethods := 0
		evalOnRescans := 0
		planOnRescans := 0
		for _, pf := range goFiles {
			for _, decl := range pf.file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv == nil || !fn.Name.IsExported() {
					continue
				}
				rn := recvTypeName(fn.Recv)
				switch rn {
				case "RegionOutput":
					roMethods++
					continue
				case "RegionRescanViews":
					rescanViewMethods++
					continue
				case "RegionFacts":
					factsMethods++
					continue
				}
				if hasRegionOutputParam(fn) && strings.HasSuffix(fn.Name.Name, "On") {
					evalOnRescans++
					if strings.HasSuffix(rn, "Plan") {
						planOnRescans++
					}
				}
			}
		}
		if roMethods > maxRegionOutputExportedMethods {
			t.Errorf("RegionOutput exported methods = %d exceeds hard ceiling %d", roMethods, maxRegionOutputExportedMethods)
		} else if roMethods < maxRegionOutputExportedMethods {
			t.Logf("ratchet tightening opportunity: maxRegionOutputExportedMethods %d -> %d", maxRegionOutputExportedMethods, roMethods)
		}
		if rescanViewMethods > maxRescanViewMethods {
			t.Errorf("RegionRescanViews exported methods = %d exceeds hard ceiling %d", rescanViewMethods, maxRescanViewMethods)
		} else if rescanViewMethods < maxRescanViewMethods {
			t.Logf("ratchet tightening opportunity: maxRescanViewMethods %d -> %d", maxRescanViewMethods, rescanViewMethods)
		}
		if factsMethods > maxRegionFactsMethods {
			t.Errorf("RegionFacts exported methods = %d exceeds hard ceiling %d", factsMethods, maxRegionFactsMethods)
		} else if factsMethods < maxRegionFactsMethods {
			t.Logf("ratchet tightening opportunity: maxRegionFactsMethods %d -> %d", maxRegionFactsMethods, factsMethods)
		}
		if evalOnRescans > maxEvalOnRescanCount {
			t.Errorf("exported *On(RegionOutput) rescan methods = %d exceeds hard ceiling %d", evalOnRescans, maxEvalOnRescanCount)
		} else if evalOnRescans < maxEvalOnRescanCount {
			t.Logf("ratchet tightening opportunity: maxEvalOnRescanCount %d -> %d", maxEvalOnRescanCount, evalOnRescans)
		}
		if planOnRescans > maxPlanOnRescanCount {
			t.Errorf("exported *Plan.*On(RegionOutput) rescan methods = %d exceeds hard ceiling %d", planOnRescans, maxPlanOnRescanCount)
		} else if planOnRescans < maxPlanOnRescanCount {
			t.Logf("ratchet tightening opportunity: maxPlanOnRescanCount %d -> %d", maxPlanOnRescanCount, planOnRescans)
		}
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
		if morphemeGoCount < 40 {
			t.Fatalf("expected >= 40 non-test Go files in morpheme/, scanned only %d", morphemeGoCount)
		}
		if len(repoGoFiles) < 120 {
			t.Fatalf("expected >= 120 non-test Go files across Minirehs repo, scanned only %d", len(repoGoFiles))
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

		// Self-verify G3 bidirectional BE + LE hex-ASCII anti-smuggling detector.
		for _, tc := range []struct {
			hex  string
			want bool
		}{
			{"6a6e6469", true},     // "jndi" BE
			{"69646e6a", true},     // "jndi" LE
			{"65794a", true},       // "eyJ" BE
			{"4a7965", true},       // "eyJ" LE
			{"726568706f67", true}, // "gopher" LE
			{"747069726373", true}, // "script" LE
			{"6964_6e6a", true},    // "jndi" LE with underscore separator
			{"20202020", false},    // uniform ASCII mask
			{"7f7f7f7f", false},    // uniform mask
		} {
			_, _, _, hit := detectHexASCIISmuggling(tc.hex)
			if hit != tc.want {
				t.Errorf("SelfCheck G3 detectHexASCIISmuggling(0x%s) = %v, want %v", tc.hex, hit, tc.want)
			}
		}

		// Self-verify G2 consecutive C99 char-literal comparison anti-smuggling detector.
		for _, tc := range []struct {
			name string
			src  string
			want int
		}{
			{"eyJ", `if (b == 'e' && d[1] == 'y' && d[2] == 'J') {}`, 1},
			{"jndi_casefold", `if ((a=='j'||a=='J') && (b=='n'||b=='N') && (c=='d'||c=='D') && (d=='i'||d=='I')) {}`, 1},
			{"yoda_gopher", `if ('g' == s[0] && 'o' == s[1] && 'p' == s[2] && 'h' == s[3] && 'e' == s[4] && 'r' == s[5]) {}`, 1},
			{"bgqf_pct", `if (lo(s[1]) == 'b' && lo(s[2]) == 'g' && s[3] == '%' && lo(s[4]) == 'q' && lo(s[5]) == 'f') {}`, 1},
			{"benign_json", `if (s[0]=='t'&&s[1]=='r'&&s[2]=='u'&&s[3]=='e') {}`, 0},
			{"benign_gmt", `if (s[0]=='G'&&s[1]=='M'&&s[2]=='T') {}`, 0},
		} {
			hits := detectC99CharCompareSmuggling(tc.src)
			if len(hits) != tc.want {
				t.Errorf("SelfCheck G2 %s: got %d hits (%v), want %d", tc.name, len(hits), hits, tc.want)
			}
		}
	})
}

// TestC99DomainPurityGate permanently enforces domain purity across ALL C99
// source and header files (*.c, *.h) under ragel/ and morpheme/ using a
// channel-separated C99 lexical scanner (identifiers, comments, strict string
// literal allowlist, and hex-ASCII smuggling detection).
func TestC99DomainPurityGate(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(dir)
	scanDirs := []string{
		filepath.Join(repoRoot, "ragel"),
		filepath.Join(repoRoot, "morpheme"),
	}

	// Temporary monotonic ratchet ONLY for pre-B1 struct ABI field identifiers
	// declared in stream_fast.h (evasion_unicode_hits, s*_strip_*, b64_jwt*,
	// BYTE_JWT) while Main Session completes B1 MessageSession refactor.
	// Every other C99 file (morpheme_fast.h, morph_block.h, morpheme_tables.h,
	// raw_block.h, and any new file) has an unconditional ceiling of 0.
	pendingB1ABIRatchet := map[string]int{}
	// All C99 files permanently enforce 0 consecutive char-comparison smuggling.
	pendingB1CharSmuggleRatchet := map[string]int{}

	scanned := 0
	for _, root := range scanDirs {
		if _, err := os.Stat(root); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			name := d.Name()
			if !strings.HasSuffix(name, ".c") && !strings.HasSuffix(name, ".h") {
				return nil
			}
			scanned++
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(repoRoot, path)
			rel = filepath.ToSlash(rel)
			abiHits, charHits := checkC99DomainPurity(t, rel, string(raw))
			limit := pendingB1ABIRatchet[rel]
			if abiHits > limit {
				t.Errorf("%s: pending B1 ABI domain-identifier count = %d exceeds ratchet ceiling %d",
					rel, abiHits, limit)
			} else if limit > 0 && abiHits < limit {
				t.Logf("ratchet tightening opportunity: %s pendingB1ABI %d -> %d", rel, limit, abiHits)
			}
			charLimit := pendingB1CharSmuggleRatchet[rel]
			if len(charHits) > charLimit {
				for _, h := range charHits {
					t.Errorf("%s:%d: C99 consecutive char-comparison domain smuggling %q (matched %q); inject via caller Spec",
						rel, h.line, h.seq, h.bad)
				}
				if charLimit > 0 {
					t.Errorf("%s: pending B1 char-comparison smuggling count = %d exceeds ratchet ceiling %d",
						rel, len(charHits), charLimit)
				}
			} else if charLimit > 0 && len(charHits) < charLimit {
				t.Logf("ratchet tightening opportunity: %s pendingB1CharSmuggle %d -> %d", rel, charLimit, len(charHits))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if scanned < 7 {
		t.Fatalf("expected >= 7 C99 .c/.h files under ragel/ and morpheme/, scanned only %d", scanned)
	}
}

func checkPackedKeywordTableSmuggling(t *testing.T, name, src string) {
	t.Helper()
	// Forbid 5-bit/6-bit packed ASCII keyword encoding chains (e.g. "(19u << 25) | (5u << 20)")
	// and hardcoded SQL keyword-op literals/comments in morpheme engines.
	for i, line := range strings.Split(src, "\n") {
		low := strings.ToLower(line)
		has5BitChain := (strings.Contains(low, "<< 15") || strings.Contains(low, "<< 20") || strings.Contains(low, "<< 25") || strings.Contains(low, "<< 30")) &&
			(strings.Contains(low, "<< 5") || strings.Contains(low, "<< 10")) &&
			strings.Contains(low, "|")
		has6BitChain := (strings.Contains(low, "<< 18") || strings.Contains(low, "<< 24") || strings.Contains(low, "<< 30")) &&
			(strings.Contains(low, "<< 6") || strings.Contains(low, "<< 12")) &&
			strings.Contains(low, "|") && strings.Contains(low, "case ")
		if has5BitChain || has6BitChain {
			t.Errorf("%s:%d: forbidden 5-bit/6-bit packed keyword table smuggling; inject via caller SetMorphemeKeywordOps",
				name, i+1)
		}
		if strings.Contains(low, "5-bit") || strings.Contains(low, "6-bit") {
			if strings.Contains(low, "letter") || strings.Contains(low, "keyword") || strings.Contains(low, "ascii") {
				t.Errorf("%s:%d: forbidden packed keyword encoding comment/logic in morpheme engine", name, i+1)
			}
		}
	}
}

type c99CharSmuggleHit struct {
	line int
	seq  string
	bad  string
}

func checkC99DomainPurity(t *testing.T, name, src string) (pendingABIHits int, charSmuggleHits []c99CharSmuggleHit) {
	t.Helper()
	isMorphemeC := name == "ragel/morpheme_fast.h" || name == "ragel/morpheme_ops.c"
	if isMorphemeC {
		checkPackedKeywordTableSmuggling(t, name, src)
	}
	forbiddenMorphemeSQLWords := map[string]bool{
		"select": true, "union": true, "where": true, "from": true,
		"between": true, "like": true, "rlike": true, "ilike": true, "regexp": true,
	}
	forbiddenMorphemeSQLIdents := map[string]bool{
		"RAGEL_MO_IS": true, "RAGEL_MO_LIKE": true, "RAGEL_MO_IN": true, "RAGEL_MO_BETWEEN": true,
		"RAGEL_MO_AND": true, "RAGEL_MO_OR": true, "RAGEL_MO_XOR": true, "RAGEL_MO_NOT": true,
	}
	forbiddenCWords := map[string]bool{
		"secvec": true, "snort": true, "yara": true, "suricata": true,
		"mybatis": true, "sqlmock": true, "boomerang": true, "clickjack": true,
		"webshell": true, "malicious": true, "attack": true, "smuggling": true,
		"ysoserial": true, "exploit": true, "backdoor": true, "sqlinjection": true,
		"sqli": true, "xss": true, "ssrf": true, "cmdi": true,
		"ssti": true, "xxe": true, "csrf": true, "waf": true,
		"log4j": true, "log4shell": true, "jndi": true, "homoglyph": true,
		"eyj": true, "subshell": true, "dunder": true,
		"gopher": true, "vbscript": true, "javascript": true, "fastjson": true,
		"pickle": true, "hessian": true, "viewstate": true,
		"mysql": true, "mssql": true, "postgres": true, "oracle": true,
		"ldap": true, "ldaps": true, "malware": true, "trojan": true,
		"shellcode": true, "owasp": true, "phish": true, "benign": true,
		"threat": true, "danger": true,
	}
	// Pre-B1 struct ABI tokens tracked by pendingB1ABIRatchet (ceiling 0 outside stream_fast.{c,h}/stream_decode_fast.c).
	pendingABIWords := map[string]bool{
		"evasion": true,
		"jwt":     true,
	}
	pendingABISubstrs := []string{
		"strip_shell", "strip_esc_el", "strip_json_split", "b64_jwt", "byte_jwt",
	}
	forbiddenCCommentTerms := []string{
		"log4j", "log4shell", "jndi", "sql inline", "sqli", "webshell",
		"homoglyph", "ysoserial", "fastjson", "mybatis", "secvec",
		"vbscript", "javascript", "gopher", "deserializ", "pickle",
		"viewstate", "php_obj", "attack", "exploit", "malware",
		"shellcode", "cve-", "benign",
	}
	pendingABICommentTerms := []string{
		"evasion", "jwt",
	}
	allowedCStringLits := map[string]bool{
		"0123456789abcdef": true, "0123456789ABCDEF": true,
		// W3C HTML5 named character references (stream_fast.h RAGEL_SD_NAMED_ENTITIES)
		"&lt;": true, "&gt;": true, "&amp;": true, "&quot;": true, "&apos;": true,
		"&tab;": true, "&newline;": true, "&comma;": true, "&colon;": true,
		"&sol;": true, "&lpar;": true, "&rpar;": true,
	}
	allowedISASubstrs := []string{"avx2", "avx512", "popcnt", "neon", "sve", "sse4"}

	line := 1
	n := len(src)
	i := 0
	for i < n {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		// 1. Preprocessor #include "..." -> skip entire line
		if c == '#' {
			end := i
			for end < n && src[end] != '\n' {
				end++
			}
			if strings.Contains(src[i:end], "include") {
				i = end
				continue
			}
		}
		// 2. Line comment //
		if c == '/' && i+1 < n && src[i+1] == '/' {
			start := i
			for i < n && src[i] != '\n' {
				i++
			}
			low := strings.ToLower(src[start:i])
			for _, bad := range forbiddenCCommentTerms {
				if strings.Contains(low, bad) {
					t.Errorf("%s:%d: forbidden domain term %q in C99 comment", name, line, bad)
				}
			}
			if isMorphemeC {
				for _, tok := range strings.FieldsFunc(low, func(r rune) bool { return r < 'a' || r > 'z' }) {
					if forbiddenMorphemeSQLWords[tok] {
						t.Errorf("%s:%d: forbidden SQL keyword %q in %s comment", name, line, tok, name)
					}
				}
			}
			for _, pend := range pendingABICommentTerms {
				if strings.Contains(low, pend) {
					pendingABIHits++
				}
			}
			continue
		}
		// 3. Block comment /* ... */
		if c == '/' && i+1 < n && src[i+1] == '*' {
			startLine := line
			start := i
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					line++
				}
				i++
			}
			if i+1 < n {
				i += 2
			}
			low := strings.ToLower(src[start:i])
			for _, bad := range forbiddenCCommentTerms {
				if strings.Contains(low, bad) {
					t.Errorf("%s:%d: forbidden domain term %q in C99 block comment", name, startLine, bad)
				}
			}
			for _, pend := range pendingABICommentTerms {
				if strings.Contains(low, pend) {
					pendingABIHits++
				}
			}
			continue
		}
		// 4. Char literal '...' -> skip
		if c == '\'' {
			i++
			for i < n && src[i] != '\'' {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		// 5. String literal "..." -> strict allowlist for any literal with >=2 bytes
		if c == '"' {
			startLine := line
			start := i + 1
			i++
			for i < n && src[i] != '"' {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if src[i] == '\n' {
					line++
				}
				i++
			}
			raw := src[start:i]
			if i < n {
				i++
			}
			if len(raw) >= 2 && !allowedCStringLits[raw] {
				isISA := false
				low := strings.ToLower(raw)
				for _, isa := range allowedISASubstrs {
					if strings.Contains(low, isa) {
						isISA = true
						break
					}
				}
				if !isISA {
					t.Errorf("%s:%d: non-whitelisted C99 string literal %q; inject via caller Spec/table",
						name, startLine, raw)
				}
			}
			continue
		}
		// 6. Hex constant 0x... -> anti-smuggling ASCII check
		if c == '0' && i+2 < n && (src[i+1] == 'x' || src[i+1] == 'X') {
			start := i + 2
			j := start
			for j < n && ((src[j] >= '0' && src[j] <= '9') || (src[j] >= 'a' && src[j] <= 'f') || (src[j] >= 'A' && src[j] <= 'F')) {
				j++
			}
			checkHexASCIISmuggling(t, name, line, src[start:j])
			i = j
			continue
		}
		// 7. Identifier -> split on '_' and check exact words + composite substrings
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
			start := i
			for i < n && ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z') || (src[i] >= '0' && src[i] <= '9') || src[i] == '_') {
				i++
			}
			ident := src[start:i]
			if isMorphemeC && forbiddenMorphemeSQLIdents[ident] {
				t.Errorf("%s:%d: forbidden hardcoded SQL operator enum %q in %s; use generic RAGEL_MO_CMP_*/RAGEL_MO_LOGIC_*",
					name, line, ident, name)
			}
			low := strings.ToLower(ident)
			for _, sub := range pendingABISubstrs {
				if strings.Contains(low, sub) {
					pendingABIHits++
				}
			}
			for _, seg := range strings.Split(low, "_") {
				if forbiddenCWords[seg] {
					t.Errorf("%s:%d: forbidden domain token %q in C99 identifier %q", name, line, seg, ident)
				}
				if isMorphemeC && forbiddenMorphemeSQLWords[seg] {
					t.Errorf("%s:%d: forbidden SQL keyword token %q in %s identifier %q", name, line, seg, name, ident)
				}
				if pendingABIWords[seg] {
					pendingABIHits++
				}
			}
			continue
		}
		i++
	}
	charSmuggleHits = detectC99CharCompareSmuggling(src)
	return pendingABIHits, charSmuggleHits
}

func collapseConsecASCII(s string) string {
	if len(s) <= 1 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	var prev byte
	for i := 0; i < len(s); i++ {
		if i == 0 || s[i] != prev {
			b.WriteByte(s[i])
			prev = s[i]
		}
	}
	return b.String()
}

// detectC99CharCompareSmuggling scans non-comment, non-string C99 source for
// 3+ consecutive ASCII alphanumeric char-literal equality/inequality comparisons
// within adjacent 120-byte windows (handling both `b == 'x'` and `'x' == b`, plus
// case-fold pairs like `(b=='j'||b=='J')`), catching byte-by-byte keyword smuggling.
func detectC99CharCompareSmuggling(src string) []c99CharSmuggleHit {
	type charCmp struct {
		off  int
		line int
		ch   byte
	}
	isAlnum := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
	}
	isEqOpBefore := func(pos int) bool {
		j := pos - 1
		for j >= 0 && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n') {
			j--
		}
		if j >= 1 && ((src[j-1] == '=' && src[j] == '=') || (src[j-1] == '!' && src[j] == '=')) {
			if j >= 2 && (src[j-2] == '=' || src[j-2] == '!' || src[j-2] == '<' || src[j-2] == '>') {
				return false
			}
			return true
		}
		return false
	}
	isEqOpAfter := func(pos int) bool {
		j := pos
		for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n') {
			j++
		}
		if j+1 < len(src) && ((src[j] == '=' && src[j+1] == '=') || (src[j] == '!' && src[j+1] == '=')) {
			return true
		}
		return false
	}

	var cmps []charCmp
	n := len(src)
	line := 1
	for i := 0; i < n; {
		c := src[i]
		if c == '\n' {
			line++
			i++
			continue
		}
		// Skip preprocessor #include lines
		if c == '#' {
			end := i
			for end < n && src[end] != '\n' {
				end++
			}
			if strings.Contains(src[i:end], "include") {
				i = end
				continue
			}
		}
		// Skip // comments
		if c == '/' && i+1 < n && src[i+1] == '/' {
			for i < n && src[i] != '\n' {
				i++
			}
			continue
		}
		// Skip /* */ comments
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					line++
				}
				i++
			}
			if i+1 < n {
				i += 2
			}
			continue
		}
		// Skip string literals
		if c == '"' {
			i++
			for i < n && src[i] != '"' {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if src[i] == '\n' {
					line++
				}
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		// Inspect char literals '...'
		if c == '\'' {
			start := i
			startLine := line
			i++
			if i < n && src[i] != '\\' && src[i] != '\'' && i+1 < n && src[i+1] == '\'' {
				ch := src[i]
				endPos := i + 2
				if isAlnum(ch) && (isEqOpBefore(start) || isEqOpAfter(endPos)) {
					cmps = append(cmps, charCmp{off: start, line: startLine, ch: ch})
				}
				i = endPos
				continue
			}
			for i < n && src[i] != '\'' {
				if src[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if src[i] == '\n' {
					line++
				}
				i++
			}
			if i < n {
				i++
			}
			continue
		}
		i++
	}

	if len(cmps) < 3 {
		return nil
	}

	blacklist := []string{
		"eyj", "bgqf", "jndi", "ldap", "gopher", "script",
		"eval", "exec", "phar", "ro0a", "aced", "proto",
		"select", "union", "onload", "onerror", "alert",
		"iframe", "passwd", "cmdexe", "binsh", "vbscr", "javas",
	}

	var hits []c99CharSmuggleHit
	runStart := 0
	for k := 1; k <= len(cmps); k++ {
		if k < len(cmps) && cmps[k].off-cmps[k-1].off <= 120 {
			continue
		}
		run := cmps[runStart:k]
		runStart = k
		if len(run) < 3 {
			continue
		}
		rawBytes := make([]byte, len(run))
		for idx, item := range run {
			ch := item.ch
			if ch >= 'A' && ch <= 'Z' {
				ch += 'a' - 'A'
			}
			rawBytes[idx] = ch
		}
		rawLower := string(rawBytes)
		dedupLower := collapseConsecASCII(rawLower)
		for _, bad := range blacklist {
			if cnt := strings.Count(rawLower, bad); cnt > 0 {
				for m := 0; m < cnt; m++ {
					hits = append(hits, c99CharSmuggleHit{line: run[0].line, seq: rawLower, bad: bad})
				}
				continue
			}
			dedupBad := collapseConsecASCII(bad)
			if len(dedupBad) >= 3 {
				if cnt := strings.Count(dedupLower, dedupBad); cnt > 0 {
					for m := 0; m < cnt; m++ {
						hits = append(hits, c99CharSmuggleHit{line: run[0].line, seq: rawLower, bad: bad})
					}
				}
			}
		}
	}
	return hits
}

func detectHexASCIISmuggling(hexDigits string) (endian, decoded, bad string, ok bool) {
	hexDigits = strings.ReplaceAll(hexDigits, "_", "")
	if len(hexDigits) < 6 || len(hexDigits) > 16 || len(hexDigits)%2 != 0 {
		return "", "", "", false
	}
	var buf, rev [8]byte
	n := len(hexDigits) / 2
	for k := 0; k < n; k++ {
		v, err := strconv.ParseUint(hexDigits[2*k:2*k+2], 16, 8)
		if err != nil || v < 0x20 || v > 0x7e {
			return "", "", "", false
		}
		buf[k] = byte(v)
		rev[n-1-k] = byte(v)
	}
	// Ignore uniform bitmasks like 0x20202020 / 0x7f7f7f7f (<=2 distinct bytes)
	if strings.Count(string(buf[:n]), string(buf[0])) >= n-1 {
		return "", "", "", false
	}
	be := strings.ToLower(string(buf[:n]))
	le := strings.ToLower(string(rev[:n]))
	for _, term := range []string{
		"proto", "const", "class", "ro0a", "gasv", "aced", "phar",
		"jndi", "http", "data", "eyj", "exec", "eval", "ruby",
		"java", "ldap", "gopher", "script", "bgqf",
	} {
		if strings.Contains(be, term) {
			return "BE", be, term, true
		}
		if strings.Contains(le, term) {
			return "LE", le, term, true
		}
	}
	return "", "", "", false
}

func checkHexASCIISmuggling(t *testing.T, file string, line int, hexDigits string) {
	if endian, decoded, _, ok := detectHexASCIISmuggling(hexDigits); ok {
		t.Errorf("%s:%d: hex-encoded ASCII domain magic (%s) 0x%s (%q); inject via caller Spec",
			file, line, endian, hexDigits, decoded)
	}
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

func hasRegionOutputParam(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil {
		return false
	}
	for _, fld := range fn.Type.Params.List {
		expr := unwrapParenExpr(fld.Type)
		if star, ok := expr.(*ast.StarExpr); ok {
			expr = unwrapParenExpr(star.X)
		}
		if id, ok := expr.(*ast.Ident); ok && id.Name == "RegionOutput" {
			return true
		}
	}
	return false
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
