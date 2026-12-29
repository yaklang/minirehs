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
			"homoglyph", "ro0ab", "/wep", "/wey", "!ruby/", "gopher",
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
			if pf.name == "morpheme.go" {
				raw, err := os.ReadFile(filepath.Join(dir, pf.name))
				if err != nil {
					t.Fatal(err)
				}
				checkPackedKeywordTableSmuggling(t, pf.name, string(raw))
			}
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
					if x.Kind == token.INT && (strings.HasPrefix(x.Value, "0x") || strings.HasPrefix(x.Value, "0X")) {
						checkHexASCIISmuggling(t, pf.name, fset.Position(x.Pos()).Line, x.Value[2:])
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
		const maxRegionOutputExportedMethods = 44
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
	pendingB1ABIRatchet := map[string]int{
		"ragel/stream_fast.h":        26,
		"ragel/stream_fast.c":        87,
		"ragel/stream_decode_fast.c": 54,
	}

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
			abiHits := checkC99DomainPurity(t, rel, string(raw))
			limit := pendingB1ABIRatchet[rel]
			if abiHits > limit {
				t.Errorf("%s: pending B1 ABI domain-identifier count = %d exceeds ratchet ceiling %d",
					rel, abiHits, limit)
			} else if limit > 0 && abiHits < limit {
				t.Logf("ratchet tightening opportunity: %s pendingB1ABI %d -> %d", rel, limit, abiHits)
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

func checkC99DomainPurity(t *testing.T, name, src string) (pendingABIHits int) {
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
	return pendingABIHits
}

func checkHexASCIISmuggling(t *testing.T, file string, line int, hexDigits string) {
	if len(hexDigits) < 8 || len(hexDigits) > 16 || len(hexDigits)%2 != 0 {
		return
	}
	var buf [8]byte
	n := len(hexDigits) / 2
	for k := 0; k < n; k++ {
		v, err := strconv.ParseUint(hexDigits[2*k:2*k+2], 16, 8)
		if err != nil || v < 0x20 || v > 0x7e {
			return
		}
		buf[k] = byte(v)
	}
	// Ignore uniform bitmasks like 0x20202020 / 0x7f7f7f7f (<=2 distinct bytes)
	if strings.Count(string(buf[:n]), string(buf[0])) >= n-1 {
		return
	}
	decoded := strings.ToLower(string(buf[:n]))
	for _, bad := range []string{"proto", "const", "class", "ro0a", "gasv", "aced", "phar", "jndi", "http", "data", "eyj", "exec", "ruby", "java", "ldap", "gopher"} {
		if strings.Contains(decoded, bad) {
			t.Errorf("%s:%d: hex-encoded ASCII domain magic 0x%s (%q); inject via caller Spec",
				file, line, hexDigits, decoded)
			return
		}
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
