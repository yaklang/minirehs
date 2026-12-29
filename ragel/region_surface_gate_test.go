package ragel

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestRegionOutputSurfaceBudget enforces monotonic slimming of RegionOutput
// (ratchet path: 77 -> 76 -> 61 -> 37 -> <= 12) AND tracks EVERY remaining
// [RESCAN_BYTES] operation across BOTH RegionOutput AND inverted-receiver
// cold *Plan.EvalOn methods so flipping a cold evaluator off RegionOutput can
// NEVER mask or under-report runtime byte rescans.
func TestRegionOutputSurfaceBudget(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()
	type parsedFile struct {
		name string
		file *ast.File
	}
	var goFiles []parsedFile
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		goFiles = append(goFiles, parsedFile{name: name, file: f})
	}

	// Retired dead symbols that must never be resurrected.
	retiredSymbols := map[string]bool{
		"TerminalView":            true,
		"ClassifyPresence":        true,
		"SpanRelMacroProtoRelURL": true,
		"SpanRelPrivateTail":      true,
		"HasDotSlashBack":         true,
		"isExternalRefCandidate":  true,
	}

	// Explicit inventory of remaining HOT [RESCAN_BYTES] methods that MUST NOT
	// be fake-slimmed by merely moving them onto plan.EvalOn(o, v). They may
	// only leave this table when genuinely promoted to single-pass observation.
	hotRescanMethods := map[string]bool{
		"MatchViewMask":      true, // region_views.go (21 prod calls)
		"ClassifyView":       true, // region_views.go (6 prod calls)
		"PrefixView":         true, // region_views.go (2 prod calls)
		"EvalReferenceView":  true, // region_views.go (5 prod calls)
		"EvalWireFormat":     true, // wire_format.go (1 prod call + memo)
		"EvalAuthorityDiff":  true, // wire_format.go (2 prod calls)
		"EvalWireFormatView": true, // wire_format.go (1 prod call)
		"EvalJSONStructure":  true, // json_facts.go (1 prod call)
		"EvalScalarView":     true, // request_views.go (3 prod calls)
		"EvalEdges":          true, // region_edges.go (3 prod calls, <=32B edge scan)
	}

	// Retired RegionOutput methods that must never be resurrected on RegionOutput.
	retiredROMethods := map[string]bool{
		"EnsureSubEOF":          true,
		"Morpheme":              true,
		"CategoryOverlap":       true,
		"Statistics":            true,
		"FieldRole":             true,
		"ObservedMask":          true,
		"ShortLayout":           true,
		"ClassifyFoldedScript":  true,
		"EvalTextView":          true,
		"EvalFormView":          true,
		"EvalRecordView":        true,
		"EvalKVSchema":          true,
		"EvalQueryURLOrProse":   true,
		"EvalLineEnclosure":     true,
		"EvalJSONKeys":          true,
		"EvalTagMarkupDoc":      true,
		"EvalFilterExpr":        true,
		"EvalSQLStmtTokens":     true,
		"EvalDelimTemplate":     true,
		"EvalLineDoc":           true,
		"EvalBracketExpr":       true,
		"EvalSplitTail":         true,
		"EvalNumericRelation":   true,
		"EvalArrowBinding":      true,
		"EvalKVList":            true,
		"EvalDeclBlock":         true,
		"EvalPathName":          true,
		"EvalArchiveContainer":  true,
		"EvalPercent":           true,
		"EvalRequestRecordView": true,
		"EvalSpanRelation":      true,
		"EnsureSpectrum":        true,
		"Edges":                 true,
		// Consolidated into RegionMeta:
		"Origin":              true,
		"Source":              true,
		"Role":                true,
		"FastScalar":          true,
		"Window":              true,
		"Length":              true,
		"ChainFree":           true,
		"ZeroDecisionEffects": true,
		"Health":              true,
		// Consolidated into RegionFacts (non-rescan read-only handle):
		"Profile":             true,
		"Transforms":          true,
		"Envelope":            true,
		"Narrowing":           true,
		"Activity":            true,
		"Relation":            true,
		"Entropy":             true,
		"ContentStats":        true,
		"ContentHistogram":    true,
		"MorphemeIfReady":     true,
		"Coordinates":         true,
		"Range":               true,
		"NormRawRange":        true,
		"DeferredSketch":      true,
		"ReadSyntax":          true,
		"ReadInterpretations": true,
		// Consolidated into explicit RegionRescanViews (still 100% tracked in hotRescanMethods):
		"ClassifyView":       true,
		"PrefixView":         true,
		"MatchViewMask":      true,
		"EvalReferenceView":  true,
		"EvalScalarView":     true,
		"EvalWireFormat":     true,
		"EvalAuthorityDiff":  true,
		"EvalWireFormatView": true,
		"EvalEdges":          true,
	}

	// Cold <1% gated evaluators flipped to inverted-receiver plan.EvalOn(o, ...)
	// that still have a merge shim on RegionOutput for forbidden callers.
	coldShimToCanonical := map[string]string{}

	// Bounded <=8B/<=32B committed layout/edge readers (not full-field rescans).
	boundedCommittedEvalOn := map[string]bool{
		"ShortLayoutPlan.EvalOn":   true,
		"EdgePlan.EvalCommittedOn": true,
	}

	// Strict downward-only ratchets:
	//   - RegionOutput exported methods:      77 -> 76 -> 75 -> 47 -> 44 -> 12 (target <= 12)
	//   - RegionRescanViews exported methods: 9 (explicit HOT [RESCAN_BYTES] handle, downward-only)
	//   - RegionFacts exported methods:       16 (non-rescan read-only handle, downward-only)
	//   - Distinct [RESCAN_BYTES] ops:        36 -> 35 -> 34 (10 HOT + 24 COLD)
	//   - HOT [RESCAN_BYTES] ops:             10 (1 on RegionOutput + 9 on RegionRescanViews)
	const (
		maxRegionOutputMethods      = 12 // strict ratchet: 77 -> 76 -> 75 -> 47 -> 44 -> 12
		maxRescanViewMethods        = 9  // strict ratchet on explicit HOT rescan handle
		maxRegionFactsMethods       = 16 // strict ratchet on non-rescan read-only facts handle
		maxDistinctRescanMethods    = 34 // strict ratchet: 36 -> 35 -> 34 (10 HOT + 24 COLD)
		maxHotRescanMethods         = 10 // explicit hot rescan ceiling (no fake EvalOn hiding!)
		maxRegionViewsROMethods     = 0  // was 14 -> 12 -> 5 -> 4 -> 0
		maxRegionViewsRescanMethods = 4  // 4 HOT methods on RegionRescanViews in region_views.go
		maxRegionViewsColdShims     = 0  // ALL B3/W2 merge shims physically deleted!
	)

	var (
		roTotal             int
		rescanViewTotal     int
		factsTotal          int
		rvFileROMethods     int
		rvFileRescanMethods int
		rvFileColdShims     int
		hotPresent          = map[string]string{}
		distinctRescans     = map[string]string{}
		invertedEvalOns     = map[string]string{}
	)

	hasTag := func(doc *ast.CommentGroup, tag string) bool {
		return doc != nil && strings.Contains(doc.Text(), tag)
	}

	for _, pf := range goFiles {
		for _, decl := range pf.file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if retiredSymbols[d.Name.Name] {
					t.Errorf("%s:%d: retired symbol %s must never be resurrected",
						pf.name, fset.Position(d.Pos()).Line, d.Name.Name)
				}
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil {
					// Track package-level cold Eval*On(o RegionOutput, ...) evaluators
					// so flipping a method to a package function NEVER hides rescans.
					if strings.HasPrefix(d.Name.Name, "Eval") && strings.HasSuffix(d.Name.Name, "On") && takesRegionOutputParam(d.Type.Params) {
						key := "ragel." + d.Name.Name
						invertedEvalOns[key] = pf.name
						distinctRescans[key] = pf.name
					}
					continue
				}
				recv := recvTypeName(d.Recv)
				if recv == "RegionOutput" {
					roTotal++
					if retiredROMethods[d.Name.Name] {
						t.Errorf("%s:%d: retired RegionOutput.%s must never be resurrected",
							pf.name, fset.Position(d.Pos()).Line, d.Name.Name)
					}
					if pf.name == "region_views.go" {
						rvFileROMethods++
						if hasTag(d.Doc, "B3-COLD-SHIM:") {
							rvFileColdShims++
						}
					}
					if hotRescanMethods[d.Name.Name] {
						hotPresent[d.Name.Name] = pf.name
						distinctRescans["RegionOutput."+d.Name.Name] = pf.name
					} else if canon, isColdShim := coldShimToCanonical[d.Name.Name]; isColdShim {
						distinctRescans[canon] = pf.name
					} else if strings.HasPrefix(d.Name.Name, "Eval") || d.Name.Name == "ClassifyPresence" {
						distinctRescans["RegionOutput."+d.Name.Name] = pf.name
					}
					continue
				}
				if recv == "RegionRescanViews" {
					rescanViewTotal++
					if pf.name == "region_views.go" {
						rvFileRescanMethods++
					}
					// Every method on RegionRescanViews is unconditionally accounted
					// in both hotPresent and distinctRescans (zero hidden rescans!).
					hotPresent[d.Name.Name] = pf.name
					distinctRescans["RegionRescanViews."+d.Name.Name] = pf.name
					continue
				}
				if recv == "RegionFacts" {
					factsTotal++
					if hotRescanMethods[d.Name.Name] || strings.HasPrefix(d.Name.Name, "Eval") {
						t.Errorf("%s:%d: RegionFacts.%s must not carry byte-rescan evaluators; use RegionRescanViews or single-pass observation",
							pf.name, fset.Position(d.Pos()).Line, d.Name.Name)
					}
					continue
				}
				// Track every inverted-receiver EvalOn / ClassifyFoldedScriptOn taking RegionOutput
				// so flipping a method off RegionOutput is ALWAYS accounted in distinctRescans.
				if strings.HasSuffix(d.Name.Name, "EvalOn") || strings.HasSuffix(d.Name.Name, "On") {
					if takesRegionOutputParam(d.Type.Params) {
						key := recv + "." + d.Name.Name
						// Enforce NO fake slimming of hot rescan types!
						if recv == "LiteralMask" || recv == "ReferencePlan" || recv == "WireFormatPlan" || recv == "JSONStructureSpec" || recv == "ScalarViewSpec" {
							t.Errorf("%s:%d: forbidden fake slimming of hot rescan %s.%s; promote to single-pass ObserveMasks/facts instead",
								pf.name, fset.Position(d.Pos()).Line, recv, d.Name.Name)
						}
						if !boundedCommittedEvalOn[key] {
							invertedEvalOns[key] = pf.name
							distinctRescans[key] = pf.name
						}
					}
				}
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					switch s := sp.(type) {
					case *ast.ValueSpec:
						for _, nm := range s.Names {
							if retiredSymbols[nm.Name] {
								t.Errorf("%s:%d: retired constant/var %s must never be resurrected",
									pf.name, fset.Position(nm.Pos()).Line, nm.Name)
							}
						}
					case *ast.TypeSpec:
						if st, ok := s.Type.(*ast.StructType); ok && st.Fields != nil {
							for _, fld := range st.Fields.List {
								for _, fn := range fld.Names {
									if retiredSymbols[fn.Name] {
										t.Errorf("%s:%d: retired struct field %s.%s must never be resurrected",
											pf.name, fset.Position(fn.Pos()).Line, s.Name.Name, fn.Name)
									}
								}
							}
						}
					}
				}
			}
		}
	}

	t.Run("RegionOutputMethodBudget", func(t *testing.T) {
		if roTotal > maxRegionOutputMethods {
			t.Errorf("RegionOutput exported methods = %d exceeds strict ratchet ceiling %d", roTotal, maxRegionOutputMethods)
		} else if roTotal < maxRegionOutputMethods {
			t.Logf("ratchet tightening opportunity: maxRegionOutputMethods %d -> %d", maxRegionOutputMethods, roTotal)
		}
		if rescanViewTotal > maxRescanViewMethods {
			t.Errorf("RegionRescanViews exported methods = %d exceeds strict ratchet ceiling %d", rescanViewTotal, maxRescanViewMethods)
		} else if rescanViewTotal < maxRescanViewMethods {
			t.Logf("ratchet tightening opportunity: maxRescanViewMethods %d -> %d", maxRescanViewMethods, rescanViewTotal)
		}
		if factsTotal > maxRegionFactsMethods {
			t.Errorf("RegionFacts exported methods = %d exceeds strict ratchet ceiling %d", factsTotal, maxRegionFactsMethods)
		} else if factsTotal < maxRegionFactsMethods {
			t.Logf("ratchet tightening opportunity: maxRegionFactsMethods %d -> %d", maxRegionFactsMethods, factsTotal)
		}
		if rvFileROMethods > maxRegionViewsROMethods {
			t.Errorf("region_views.go RegionOutput methods = %d exceeds ceiling %d", rvFileROMethods, maxRegionViewsROMethods)
		}
		if rvFileRescanMethods > maxRegionViewsRescanMethods {
			t.Errorf("region_views.go RegionRescanViews methods = %d exceeds ceiling %d", rvFileRescanMethods, maxRegionViewsRescanMethods)
		}
		if rvFileColdShims > maxRegionViewsColdShims {
			t.Errorf("region_views.go cold merge shims = %d exceeds ceiling %d", rvFileColdShims, maxRegionViewsColdShims)
		}
		t.Logf("RegionOutput=%d (<= %d), RegionRescanViews=%d (<= %d), RegionFacts=%d (<= %d); region_views.go RO=%d Rescan=%d shims=%d",
			roTotal, maxRegionOutputMethods, rescanViewTotal, maxRescanViewMethods, factsTotal, maxRegionFactsMethods,
			rvFileROMethods, rvFileRescanMethods, rvFileColdShims)
	})

	t.Run("RescanBytesBudget", func(t *testing.T) {
		if len(distinctRescans) > maxDistinctRescanMethods {
			var names []string
			for k := range distinctRescans {
				names = append(names, k)
			}
			sort.Strings(names)
			t.Errorf("distinct [RESCAN_BYTES] operations = %d exceeds strict ratchet ceiling %d: %v",
				len(distinctRescans), maxDistinctRescanMethods, names)
		} else if len(distinctRescans) < maxDistinctRescanMethods {
			t.Logf("ratchet tightening opportunity: maxDistinctRescanMethods %d -> %d",
				maxDistinctRescanMethods, len(distinctRescans))
		}
		if len(hotPresent) > maxHotRescanMethods {
			t.Errorf("HOT [RESCAN_BYTES] methods = %d exceeds ceiling %d", len(hotPresent), maxHotRescanMethods)
		}
		t.Logf("distinct [RESCAN_BYTES] = %d (ratchet <= %d; hot=%d, coldEvalOn=%d)",
			len(distinctRescans), maxDistinctRescanMethods, len(hotPresent), len(invertedEvalOns))
	})

	t.Run("ZeroRawLeakRegionMeta", func(t *testing.T) {
		guarded := map[string]bool{
			"RegionOutput":      true,
			"RegionMeta":        true,
			"RegionFacts":       true,
			"RegionRescanViews": true,
			"ActionFacts":       true,
			"EnsureRequest":     true,
		}
		for _, pf := range goFiles {
			for _, decl := range pf.file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil || !d.Name.IsExported() || d.Type.Results == nil {
						continue
					}
					recv := recvTypeName(d.Recv)
					if !guarded[recv] {
						continue
					}
					for _, res := range d.Type.Results.List {
						if isForbiddenReturnType(res.Type) {
							t.Errorf("%s:%d: %s.%s leaks raw []byte, *Scratch, or *RegionScanner",
								pf.name, fset.Position(d.Pos()).Line, recv, d.Name.Name)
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

	t.Run("SelfCheck", func(t *testing.T) {
		if len(goFiles) < 50 {
			t.Fatalf("expected >= 50 non-test Go files in ragel/, scanned only %d", len(goFiles))
		}
		selfSrc, err := os.ReadFile(filepath.Join(dir, "region_surface_gate_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, "region_surface_gate_test.go", selfSrc, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if call, ok := n.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && (sel.Sel.Name == "Skip" || sel.Sel.Name == "Skipf" || sel.Sel.Name == "SkipNow") {
					t.Errorf("region_surface_gate_test.go:%d: must never call t.%s",
						fset.Position(call.Pos()).Line, sel.Sel.Name)
				}
			}
			return true
		})
	})
}

func takesRegionOutputParam(params *ast.FieldList) bool {
	if params == nil {
		return false
	}
	for _, f := range params.List {
		if id, ok := unwrapParenExpr(f.Type).(*ast.Ident); ok && id.Name == "RegionOutput" {
			return true
		}
	}
	return false
}
