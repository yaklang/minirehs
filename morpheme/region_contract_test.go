package morpheme

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// A committed product cannot be an alias for a view handle. Check the
// method set as well as the signatures accepted at the package boundary.
func TestRegionProductCapabilities(t *testing.T) {
	product := reflect.TypeOf(ragel.RegionProducts{})
	// Source is a second sealed receipt for the original spelling, not
	// a slice or a reader. Check exact input and result capabilities.
	allowed := map[string]reflect.Type{
		"Index":         reflect.TypeFor[func(*ragel.RegionProducts) int](),
		"Width":         reflect.TypeFor[func(*ragel.RegionProducts) int](),
		"CopyPrintable": reflect.TypeFor[func(*ragel.RegionProducts, *ragel.PrintableToken, ragel.GrammarView) bool](),
		"Source":        reflect.TypeFor[func(*ragel.RegionProducts) ragel.RegionProducts](),
	}
	ptr := reflect.PointerTo(product)
	for i := 0; i < ptr.NumMethod(); i++ {
		m := ptr.Method(i)
		if m.Type != allowed[m.Name] {
			t.Errorf("unexpected capability %s", m.Name)
		}
	}
	for _, f := range reflect.VisibleFields(product) {
		if f.IsExported() {
			t.Errorf("exported product field %s", f.Name)
		}
	}
	for _, f := range reflect.VisibleFields(reflect.TypeOf(FieldSelection{})) {
		switch f.Type.Kind() {
		case reflect.Bool, reflect.Uint32:
		default:
			t.Errorf("non scalar selector %s", f.Name)
		}
	}
	var _ func(*FieldPlan, *Workspace, ragel.RegionProducts, InputMode, FieldSelection, *ragel.LexemeWork) bool = (*FieldPlan).Capture
	var _ func(*FieldPlan, ragel.RegionProducts, InputMode) (bool, bool) = (*FieldPlan).Overflow
}

// Walk the production calls from the result readers. A helper introduced
// between a committed field and an input reader must not hide that edge.
func productReads(src map[string]*ast.File) map[string]bool {
	forbidden := map[string]bool{
		"RegionScope": true, "ReduceField": true, "reduceField": true, "FeedChunk": true, "feedChunk": true,
		"feedField": true, "FeedProjected": true, "advanceSymbol": true, "ConsumeSymbol": true,
		"RescanViews": true, "activeRaw": true, "activeNorm": true, "EnsureMorpheme": true,
		"RegionOutput": true, "RegionScanner": true, "NewRegionScanner": true, "Scratch": true,
	}
	funcs := map[string][]*ast.FuncDecl{}
	roots := []*ast.FuncDecl{}
	bad := map[string]bool{}
	for _, f := range src {
		for _, d := range f.Decls {
			switch x := d.(type) {
			case *ast.GenDecl:
				for _, s := range x.Specs {
					if tt, ok := s.(*ast.TypeSpec); ok && tt.Name.Name == "RegionScope" {
						bad["RegionScope"] = true
					}
				}
			case *ast.FuncDecl:
				funcs[x.Name.Name] = append(funcs[x.Name.Name], x)
				if x.Recv == nil {
					continue
				}
				p, ok := x.Recv.List[0].Type.(*ast.StarExpr)
				if !ok {
					continue
				}
				v, ok := p.X.(*ast.Ident)
				if ok && (v.Name == "FieldPlan" && (x.Name.Name == "Capture" || x.Name.Name == "Overflow") || v.Name == "DocumentFacts") {
					roots = append(roots, x)
				}
			}
		}
	}
	seen := map[*ast.FuncDecl]bool{}
	for len(roots) > 0 {
		f := roots[0]
		roots = roots[1:]
		if seen[f] {
			continue
		}
		seen[f] = true
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				if forbidden[x.Name] {
					bad[x.Name] = true
				}
			case *ast.CallExpr:
				name := ""
				switch fn := x.Fun.(type) {
				case *ast.Ident:
					name = fn.Name
				case *ast.SelectorExpr:
					name = fn.Sel.Name
				}
				roots = append(roots, funcs[name]...)
			}
			return true
		})
	}
	return bad
}

func TestRegionProductDependencyBoundary(t *testing.T) {
	set := token.NewFileSet()
	files := map[string]*ast.File{}
	dir, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range dir {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, e := parser.ParseFile(set, name, nil, 0)
		if e != nil {
			t.Fatal(e)
		}
		files[name] = f
	}
	if v := productReads(files); len(v) != 0 {
		t.Fatalf("input dependency on the delivery path: %v", v)
	}
	const fixture = "package probe\nfunc (p *FieldPlan) Capture(){ p.wrapper() }\nfunc (p *FieldPlan) wrapper(){ p.feedChunk(p.activeRaw(),nil) }"
	f, e := parser.ParseFile(set, "fixture.go", fixture, 0)
	if e != nil {
		t.Fatal(e)
	}
	if v := productReads(map[string]*ast.File{"fixture": f}); !v["feedChunk"] || !v["activeRaw"] {
		t.Fatal("indirect read escaped gate")
	}
}
