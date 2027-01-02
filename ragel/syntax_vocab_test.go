package ragel

import (
	"strings"
	"testing"
)

type testObsState struct {
	flag FlagID
	reg  RegID
}

func (*testObsState) Reset()                     {}
func (*testObsState) Step(*ActionCtx, byte) bool { return false }
func (*testObsState) EOFOnly() bool              { return true }
func (s *testObsState) OnEOF(ctx *ActionCtx) {
	ctx.SetFlag(s.flag)
	ctx.SetReg(s.reg, 42)
}

func TestObservationRegPreservesZeroDecisionEffects(t *testing.T) {
	b := NewBuilder()
	decFlag := b.Flag("dec_flag")
	obsReg := b.ObservationReg("obs_reg")
	passFlag := b.ObservationFlag()
	b.RuleFlag(decFlag, b.LitI("alert"))
	b.RegisterTrackState("obs_eof", true, func() TrackState {
		return &testObsState{flag: passFlag, reg: obsReg}
	})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pr.ScanStream([]byte("hello world"), 0, StreamOptions{}, sc); err != nil {
			t.Fatal(err)
		}
		if !sc.ZeroDecisionEffects() || sc.ZeroTrackEffects() {
			t.Fatalf("passive reg leaked into ZeroDecisionEffects: dec=%v track=%v", sc.ZeroDecisionEffects(), sc.ZeroTrackEffects())
		}
		acts := sc.Actions()
		if got := acts.Register(TrackRaw, obsReg); got != 42 {
			t.Fatalf("obsReg=%d want 42", got)
		}
		if !acts.Flag(TrackRaw, passFlag) {
			t.Fatal("missing passFlag")
		}
		if _, err := pr.ScanStream([]byte("trigger alert here"), 0, StreamOptions{}, sc); err != nil {
			t.Fatal(err)
		}
		if sc.ZeroDecisionEffects() {
			t.Fatal("expected decision flag to clear ZeroDecisionEffects")
		}
		sc.Close()
	}
}

func TestSyntaxTokenAndVocabularyPrimitives(t *testing.T) {
	const (
		vEmbed uint16 = 1 + iota
		vObject
		vImg
		vAllowScriptAccess
		vAlways
		vType
		vScriptlet
		vData
		vSrc
		vCode
		vMozBinding
		vBehavior
		vHTC
		vJavaScript
		vLiveScript
		vMocha
		vDocument
		vWindow
	)
	vocab, err := CompileSyntaxVocabulary(
		SyntaxVocabularyEntry{Text: "embed", ID: vEmbed},
		SyntaxVocabularyEntry{Text: "object", ID: vObject},
		SyntaxVocabularyEntry{Text: "img", ID: vImg},
		SyntaxVocabularyEntry{Text: "allowscriptaccess", ID: vAllowScriptAccess},
		SyntaxVocabularyEntry{Text: "always", ID: vAlways},
		SyntaxVocabularyEntry{Text: "type", ID: vType},
		SyntaxVocabularyEntry{Text: "text/x-scriptlet", ID: vScriptlet},
		SyntaxVocabularyEntry{Text: "data", ID: vData},
		SyntaxVocabularyEntry{Text: "src", ID: vSrc},
		SyntaxVocabularyEntry{Text: "code", ID: vCode},
		SyntaxVocabularyEntry{Text: "-moz-binding", ID: vMozBinding},
		SyntaxVocabularyEntry{Text: "behavior", ID: vBehavior},
		SyntaxVocabularyEntry{Text: ".htc", ID: vHTC},
		SyntaxVocabularyEntry{Text: "javascript", ID: vJavaScript},
		SyntaxVocabularyEntry{Text: "livescript", ID: vLiveScript},
		SyntaxVocabularyEntry{Text: "mocha", ID: vMocha},
		SyntaxVocabularyEntry{Text: "document", ID: vDocument, ExactCase: true},
		SyntaxVocabularyEntry{Text: "window", ID: vWindow, ExactCase: true},
	)
	if err != nil {
		t.Fatal(err)
	}

	// Token reducer checks
	st, err := NewSyntaxState(SyntaxOptions{Languages: SyntaxSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sawExtract, sawHexOK, sawHexOdd bool
	st.SetLexicalReducer(func(_ *TokenRegisters, tok SyntaxToken, raw []byte, unedited bool) {
		if len(raw) == len("ExtractValue") && matchFoldASCII(raw, "extractvalue") {
			sawExtract = true
		}
		if len(raw) == len("0xAABBCC") && string(raw) == "0xAABBCC" && tok.EvenHexLiteral() {
			sawHexOK = true
		}
		if len(raw) == len("0xABC") && string(raw) == "0xABC" && tok.EvenHexLiteral() {
			sawHexOdd = true
		}
	})
	st.Push([]byte("EXTRACTVALUE(1, 0xAABBCC, 0xABC)"))
	st.Finish()
	if !sawExtract || !sawHexOK || sawHexOdd {
		t.Fatalf("token mismatch extract=%v hexOK=%v hexOdd=%v", sawExtract, sawHexOK, sawHexOdd)
	}

	// Legacy plugin + raw host vs %61 encoded host + inert tail
	checkPlugin := func(input string, enc FieldEncoding, wantMatch bool, wantHostRaw bool) {
		t.Helper()
		s, err := NewSyntaxState(SyntaxOptions{
			Languages:         SyntaxHTML | SyntaxCSS,
			Field:             enc,
			HTMLAttributes:    true,
			ResourceRelations: true,
			Vocabulary:        vocab,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Push([]byte(input))
		s.Finish()
		attrs := s.HTMLAttributes()
		res := s.ResourceRelations()
		if enc != FieldIdentity {
			attrs = s.FieldHTMLAttributes()
			res = s.FieldResourceRelations()
		}
		if attrs == nil || res == nil {
			t.Fatalf("nil sets for %q", input)
		}
		if !attrs.RootClosed || attrs.RootTagVocab != vEmbed || attrs.RootMatchedClose != wantMatch {
			t.Fatalf("root mismatch %+v for %q", attrs, input)
		}
		if attrs.Spans[0].NameVocab != vAllowScriptAccess || attrs.Spans[0].ValueVocab != vAlways {
			t.Fatalf("attr vocab mismatch %+v", attrs.Spans[0])
		}
		if res.Count != 1 || res.Spans[0].RemoteHostRawOK != wantHostRaw {
			t.Fatalf("resource mismatch %+v wantHostRaw=%v", res.Spans[0], wantHostRaw)
		}
	}
	checkPlugin(`<embed allowscriptaccess="always" src="http://cdn.test/x.swf"></embed>`, FieldIdentity, true, true)
	checkPlugin(`%3cembed%20allowscriptaccess%3d%22always%22%20src%3d%22http://%63dn.test/x.swf%22%3e`, FieldPercent, false, false)

	// Media write + unescaped '+' vs %2b
	checkImg := func(input string, enc FieldEncoding, wantOwner uint16, wantLeadClean bool) {
		t.Helper()
		s, err := NewSyntaxState(SyntaxOptions{
			Languages:         SyntaxHTML,
			Field:             enc,
			HTMLAttributes:    true,
			ResourceRelations: true,
			Vocabulary:        vocab,
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Push([]byte(input))
		s.Finish()
		attrs := s.FieldHTMLAttributes()
		res := s.FieldResourceRelations()
		if enc == FieldIdentity {
			attrs = s.HTMLAttributes()
			res = s.ResourceRelations()
		}
		if res == nil || res.Count != 1 {
			t.Fatalf("missing resource for %q", input)
		}
		sp := res.Spans[0]
		if !sp.MemberAssignLiteral || sp.AssignOwnerVocab != wantOwner || sp.SchemeVocab != vJavaScript {
			t.Fatalf("img assign mismatch %+v", sp)
		}
		if attrs.RootLeadGapClean != wantLeadClean {
			t.Fatalf("leadGap=%v want=%v for %q", attrs.RootLeadGapClean, wantLeadClean, input)
		}
	}
	checkImg(`<img src="javascript:document.title = 1;">`, FieldIdentity, vDocument, true)
	checkImg(`<img%20src="javascript:window.foo$bar=true">`, FieldPercent, vWindow, true)

	// CSS -moz-binding and behavior .htc
	s, err := NewSyntaxState(SyntaxOptions{
		Languages:         SyntaxHTML | SyntaxCSS,
		HTMLAttributes:    true,
		ResourceRelations: true,
		Vocabulary:        vocab,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.Push([]byte(`<div style="-moz-binding: url(http://evil.test/x.xml); behavior: url(http://evil.test/x.htc)">`))
	s.Finish()
	res := s.ResourceRelations()
	if res == nil || res.Count != 2 || res.Spans[0].PropertyVocab != vMozBinding ||
		res.Spans[1].PropertyVocab != vBehavior || res.Spans[1].Suffix4Vocab != vHTC {
		t.Fatalf("CSS resource mismatch: %+v", res)
	}

	// Verify CGO and Pure Go RegionScanner + LexicalPlan + SetWindowRefocus parity.
	b := NewBuilder()
	lit := b.Flag("script_lit")
	b.RuleFlag(lit, b.LitI("alert("))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	for _, pr := range []*Program{prog, prog.PureGoView()} {
		for _, local := range []bool{false, true} {
			sc, err := pr.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			planFn := sc.SetLexicalPlan
			if local {
				planFn = sc.SetLocalFieldLexicalPlan
			}
			if err := planFn(func(i int) (SyntaxOptions, LexicalReducer) {
				if i == 0 {
					return SyntaxOptions{
							Languages:         SyntaxHTML | SyntaxCSS,
							Field:             FieldPercent,
							HTMLAttributes:    true,
							ResourceRelations: true,
							Vocabulary:        vocab,
						}, func(r *TokenRegisters, tok SyntaxToken, raw []byte, unedited bool) {
							if tok.EvenHexLiteral() && string(raw) == "0xAABBCC" && unedited {
								r[0]++
							}
						}
				}
				return SyntaxOptions{Languages: SyntaxSQL, Field: FieldPercent}, func(r *TokenRegisters, tok SyntaxToken, raw []byte, unedited bool) {
					if tok.EvenHexLiteral() {
						r[0]++
					}
					if len(raw) == len("extractvalue") && matchFoldASCII(raw, "extractvalue") {
						r[1]++
					}
				}
			}); err != nil {
				t.Fatal(err)
			}
			seen := 0
			var gotRefocused bool
			err = sc.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, func(out RegionOutput) {
				seen++
				acts := out.Actions()
				obs := acts.FieldReduction()
				var reg TokenRegisters
				if obs.Registers.Read(&reg) == nil {
					t.Fatalf("missing registers on idx=%d local=%v", out.Index(), local)
				}
				if out.Index() == 0 {
					var attrs HTMLAttributeSet
					if obs.HTMLAttributes().Read(&attrs) == nil || attrs.RootTagVocab != vEmbed || attrs.Spans[0].NameVocab != vAllowScriptAccess {
						t.Fatalf("scanner attr mismatch idx=0 local=%v: %+v", local, attrs)
					}
				} else if out.Index() == 1 {
					if reg[0] != 1 || reg[1] != 1 {
						t.Fatalf("scanner SQL reg=%v want [1 1] local=%v", reg[:2], local)
					}
				} else if out.Index() == 2 {
					sub, ok := out.RefocusedOutput()
					subActs := sub.Actions()
					if !ok || sub.Width() >= out.Width() || !subActs.Flag(TrackRaw, lit) {
						t.Fatalf("refocus mismatch ok=%v subW=%d fullW=%d", ok, sub.Width(), out.Width())
					}
					gotRefocused = true
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			sc.SetWindowRefocus(func(out RegionOutput) (int, int, int, bool, StreamOptions, bool) {
				if out.Index() != 2 {
					return 0, 0, 0, false, StreamOptions{}, false
				}
				return 80, 88, 8, true, StreamOptions{}, true
			})
			_, _ = sc.Push(0, []byte(`%3cembed%20allowscriptaccess="always"%20src="http://x/a.swf"%3e`))
			_, _ = sc.Push(1, []byte(`extractvalue(1,0xAABB)`))
			_, _ = sc.Push(2, []byte(strings.Repeat("a", 80)+"alert(1)"+strings.Repeat("b", 80)))
			if _, err := sc.Finish(); err != nil {
				t.Fatal(err)
			}
			sc.Close()
			if seen != 3 || !gotRefocused {
				t.Fatalf("seen=%d gotRefocused=%v local=%v", seen, gotRefocused, local)
			}
		}
	}
}
