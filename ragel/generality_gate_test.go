package ragel

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestGeneralityGate permanently enforces Minirehs architectural purity via Go AST
// and C99 source inspection:
//  1. Zero WAF/security domain identifiers or hardcoded security/anti-FP literals.
//  2. Zero non-test `import "regexp"` in package ragel.
//  3. Zero multi-pass bytes.Contains/containsFoldASCII chaining or ToLower/ToUpper
//     heap allocations in view/fact files.
//  4. Zero raw `[]byte` or `*Scratch` leaks from exported RegionOutput/ActionFacts methods.
func TestGeneralityGate(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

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
	}

	forbiddenStringLits := []string{
		"<script", "javascript:", "onerror", "onload", "<iframe",
		"void(0)", "# snort", "# threat intelligence", "alert tcp ",
		"selectkey", "<selectkey", "%2e%2e", "%e2%80%8b", `\u200b`,
		"pointer-events",
	}

	fset := token.NewFileSet()
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		full := filepath.Join(dir, name)
		if strings.HasSuffix(name, ".c") || strings.HasSuffix(name, ".h") {
			src, err := os.ReadFile(full)
			if err != nil {
				t.Fatal(err)
			}
			lower := strings.ToLower(string(src))
			for _, bad := range []string{"secvec", "snort", "yara", "mybatis", "sqlmock", "boomerang", "clickjack", "webshell"} {
				if strings.Contains(lower, bad) {
					t.Errorf("%s: forbidden domain term %q in C99 source", name, bad)
				}
			}
			continue
		}
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		file, err := parser.ParseFile(fset, full, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		// Gate 2: Zero non-test `import "regexp"`
		for _, imp := range file.Imports {
			if p, err := strconv.Unquote(imp.Path.Value); err == nil && p == "regexp" {
				t.Errorf("%s:%d: forbidden import \"regexp\" in package ragel", name, fset.Position(imp.Pos()).Line)
			}
		}

		isFactOrViewFile := strings.HasSuffix(name, "_facts.go") || strings.HasSuffix(name, "_views.go") || name == "wire_format.go"

		// Gate 1, 3, 4 via AST walk
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.TypeSpec:
				checkForbiddenIdent(t, fset, name, x.Name, forbiddenWordAcronyms, forbiddenIdentSubstrs)
				if st, ok := x.Type.(*ast.StructType); ok && st.Fields != nil {
					for _, fld := range st.Fields.List {
						for _, fn := range fld.Names {
							checkForbiddenIdent(t, fset, name, fn, forbiddenWordAcronyms, forbiddenIdentSubstrs)
						}
					}
				}
			case *ast.ValueSpec:
				for _, vn := range x.Names {
					checkForbiddenIdent(t, fset, name, vn, forbiddenWordAcronyms, forbiddenIdentSubstrs)
				}
			case *ast.FuncDecl:
				checkForbiddenIdent(t, fset, name, x.Name, forbiddenWordAcronyms, forbiddenIdentSubstrs)
				// Gate 4: Exported methods on RegionOutput / ActionFacts must not return []byte or *Scratch
				if x.Recv != nil && x.Name.IsExported() {
					recvName := recvTypeName(x.Recv)
					if (recvName == "RegionOutput" || recvName == "ActionFacts") && x.Type.Results != nil {
						for _, res := range x.Type.Results.List {
							if isForbiddenReturnType(res.Type) {
								t.Errorf("%s:%d: %s.%s leaks raw []byte or *Scratch in return signature",
									name, fset.Position(x.Pos()).Line, recvName, x.Name.Name)
							}
						}
					}
				}
				// Gate 3: Multi-pass full-buffer scan & ToLower/ToUpper heap alloc checks
				if isFactOrViewFile && x.Body != nil {
					fullScans := 0
					ast.Inspect(x.Body, func(bn ast.Node) bool {
						switch b := bn.(type) {
						case *ast.CallExpr:
							fnName := callExprName(b.Fun)
							switch fnName {
							case "bytes.ToLower", "bytes.ToUpper", "strings.ToLower", "strings.ToUpper":
								t.Errorf("%s:%d: %s allocates on heap in %s; use zero-alloc ASCII folding",
									name, fset.Position(b.Pos()).Line, fnName, x.Name.Name)
							case "bytes.Contains", "containsFoldASCIIBytes", "indexFoldASCIIBytes", "bytes.Count":
								fullScans++
							}
						case *ast.BinaryExpr:
							if b.Op == token.LOR || b.Op == token.LAND {
								if isFullScanCall(b.X) && isFullScanCall(b.Y) {
									t.Errorf("%s:%d: chained multi-pass full-buffer scan in %s; fuse into LiteralMask or single-pass loop",
										name, fset.Position(b.Pos()).Line, x.Name.Name)
								}
							}
						}
						return true
					})
					if fullScans > 2 {
						t.Errorf("%s:%d: function %s has %d full-buffer Contains/indexFold/Count scans (max 2); use CharMask/LiteralMask or single pass",
							name, fset.Position(x.Pos()).Line, x.Name.Name, fullScans)
					}
				}
			case *ast.BasicLit:
				if isFactOrViewFile && x.Kind == token.STRING {
					val, err := strconv.Unquote(x.Value)
					if err != nil {
						break
					}
					lv := strings.ToLower(val)
					if lv == "__" {
						t.Errorf("%s:%d: hardcoded dunder literal %q in %s; inject via caller LiteralMask",
							name, fset.Position(x.Pos()).Line, val, name)
					}
					for _, bad := range forbiddenStringLits {
						if strings.Contains(lv, bad) {
							t.Errorf("%s:%d: hardcoded domain/security literal %q (matches %q) in %s; inject via caller Spec",
								name, fset.Position(x.Pos()).Line, val, bad, name)
						}
					}
				}
			}
			return true
		})
	}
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

func isForbiddenReturnType(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.ArrayType:
		if e.Len == nil {
			if id, ok := e.Elt.(*ast.Ident); ok && (id.Name == "byte" || id.Name == "uint8") {
				return true
			}
		}
	case *ast.StarExpr:
		if id, ok := e.X.(*ast.Ident); ok && id.Name == "Scratch" {
			return true
		}
	}
	return false
}

func callExprName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		if id, ok := f.X.(*ast.Ident); ok {
			return id.Name + "." + f.Sel.Name
		}
	}
	return ""
}

func isFullScanCall(expr ast.Expr) bool {
	switch e := expr.(type) {
	case *ast.CallExpr:
		switch callExprName(e.Fun) {
		case "bytes.Contains", "containsFoldASCIIBytes", "indexFoldASCIIBytes":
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
