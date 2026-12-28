package morpheme

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRegionEvalBridge(t *testing.T) {
	b := ragel.NewBuilder()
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
		provenOK = ProveRegionLimits(out, ModeQuery, true, nil, true)
		reducedOK = ReduceRegion(ws, out, ModeQuery, FieldRequest{Layout: true})
		_, activated = BeginRegionActivation(plan, out, false, &buf, &work)
		if out.Index() == 1 {
			transferOK = MayHaveRegionTextTransfer(out, false)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Push(0, []byte("eval(x)")); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Push(1, []byte("ZWNobyAx")); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Finish(); err != nil {
		t.Fatal(err)
	}
	outsideOK = ReduceRegion(ws, leaked, ModeQuery, FieldRequest{})
	if !provenOK || !reducedOK || !activated || !transferOK || outsideOK {
		t.Fatalf("proven=%v reduced=%v activated=%v transfer=%v outside=%v", provenOK, reducedOK, activated, transferOK, outsideOK)
	}
}
