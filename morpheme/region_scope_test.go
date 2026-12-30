package morpheme

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRegionScopeEval(t *testing.T) {
	b := ragel.NewBuilder()
	if err := b.ObservePrintableTokens(ragel.RawView); err != nil {
		t.Fatal(err)
	}
	spec := LimitProofSpec()
	spec.PercentRoles = 1
	spec.Percent = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true})
	limits, err := ragel.CompileSymbolFold(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveSymbolFold(limits); err != nil {
		t.Fatal(err)
	}
	f := b.Flag("eval")
	b.OnMatch(b.Lit("eval"), func(c *ragel.ActionCtx) { c.SetFlag(f) })
	prog, err := b.Compile()
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	defer prog.Close()
	rs, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatalf("NewRegionScanner: %v", err)
	}
	defer rs.Close()

	plan, err := CompileIdentifierPlan([]string{"eval"})
	if err != nil {
		t.Fatal(err)
	}
	ws := NewWorkspace()
	var buf ragel.LexemeBuffer
	var work ragel.LexemeWork
	scope, err := CompileFieldPlan(plan, ProductLayout)
	if err != nil {
		t.Fatal(err)
	}
	var (
		reducedOK  bool
		activated  bool
		provenOK   bool
		transferOK bool
		outsideOK  bool
	)
	var leaked ragel.RegionOutput
	err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true}, ragel.RegionLimits{MaxRegions: 4, MaxBytes: 4096}, func(out ragel.RegionOutput) {
		leaked = out
		v, ok := limits.Read(out.Facts(), ragel.ViewPercent)
		provenOK = ok && v == 1
		reducedOK = scope.Capture(ws, ragel.ProductsOf(out), ModeQuery, FieldSelection{Layout: true}, nil)
		_, activated = plan.BeginOutput(out, false, &buf, &work)
		if out.Index() == 1 {
			x, ok := ragel.ReadPrintable(out.Facts(), ragel.RawView)
			transferOK = ok && x.Candidate
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	r0 := []byte("eval(x)")
	r1 := []byte("ZWNobyAx")
	if err := scope.SubscribeNext(rs, ModeQuery, ProductLayout); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Push(0, r0); err != nil {
		t.Fatal(err)
	}
	if err := scope.SubscribeNext(rs, ModeQuery, ProductLayout); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Push(1, r1); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Finish(); err != nil {
		t.Fatal(err)
	}
	outsideOK = scope.Capture(ws, ragel.ProductsOf(leaked), ModeQuery, FieldSelection{}, nil)
	if !ws.Status.IsIncomplete() || ws.EffectiveTotalAtoms() != 0 {
		t.Fatal("expired lease retained evidence")
	}
	if !provenOK || !reducedOK || !activated || !transferOK || outsideOK {
		t.Fatalf("proven=%v reduced=%v activated=%v transfer=%v outside=%v", provenOK, reducedOK, activated, transferOK, outsideOK)
	}
}
