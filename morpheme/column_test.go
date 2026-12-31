package morpheme

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestBoundFieldSemantics(t *testing.T) {
	const part ragel.FlowPart = 1
	demand := ragel.ColumnDemand{Parts: 1 << part, GapParts: 1 << part, Gap: '+', Substitute: ' ', Products: ragel.ColumnPredicates | ragel.ColumnArguments}
	for _, bad := range []ragel.ColumnDemand{{}, {Parts: 1}, {Parts: 1, Products: 1, GapParts: 2}, {Parts: 1, Products: 1, GapParts: 1}, {Parts: 1, Products: 1 << 15}} {
		if _, e := CompileColumns(bad, DefaultBudget()); e == nil {
			t.Errorf("accepted invalid demand %+v", bad)
		}
	}
	if _, e := CompileColumns(demand, DefaultBudget()); e != nil {
		t.Fatal(e)
	}
	u := &columnWorker{spec: columnSpec{ColumnDemand: demand, grammars: GrammarCustom | GrammarShiftReduce | GrammarLangObservers | GrammarASTSQL | GrammarProjection | GrammarCallsAndLiterals | GrammarASTCalls | GrammarApplication | GrammarASTShell, budget: DefaultBudget()}}
	ref := NewWorkspace()
	check := func(w Reading, text string) {
		t.Helper()
		if _, ok := w.(interface{ FeedChunk([]byte) }); ok {
			t.Fatal("exposed parser")
		}
		n, done := w.InputExtent()
		if !done || int(n) != len(text) || w.ReadLedger().BytesScanned != n {
			t.Fatalf("extent %d (%v), wanted %d sealed", n, done, len(text))
		}
		cfg := DefaultConfig()
		cfg.DeclaredOnly = true
		cfg.Mode = ModeHTTPField
		cfg.ActiveGrammars = u.spec.grammars
		ref.Reset(cfg)
		ref.FeedChunk([]byte(text))
		ref.InsertTransportBoundary()
		ref.Finish()
		if w.ReadStatus() != ref.Status || w.ProjectCoreVector() != ref.ProjectCoreVector() || w.ProjectContentCoreVector() != ref.ProjectContentCoreVector() {
			t.Fatalf("structural difference for %q status=%d/%d", text, w.ReadStatus(), ref.Status)
		}
	}
	for _, tc := range []struct {
		wire, alt string
		mapped    int
	}{
		{"alpha+beta+gamma", "alpha beta gamma", -1}, {"abc+def", "", 3}, {"a+b+c", "a+b c", 1},
		{"９＋７＝１６", "", -1}, {"%2B%3D", "", -1}, {"", "", -1}, {"end+", "end ", -1}, {"reused", "", -1},
	} {
		u.BeginSymbols(ragel.FlowIdentity{Part: part})
		for i := 0; i < len(tc.wire); i++ {
			src := ragel.UnitLiteral
			if tc.mapped == i {
				src = ragel.UnitMapped
			}
			u.PushSymbol(tc.wire[i], src)
		}
		u.EndSymbols()
		check(&u.first, tc.wire)
		work := u.SymbolWork()
		if int(work.Primary) != len(tc.wire) || u.forked != (tc.alt != "") {
			t.Fatalf("fork %t work %+v", u.forked, work)
		}
		if tc.alt != "" {
			check(&u.second, tc.alt)
			if work.Primary != work.Inherited+work.Alternate {
				t.Fatalf("prefix counted twice %+v", work)
			}
		} else if u.second.reading != nil || work.Alternate != 0 || work.Inherited != 0 {
			t.Fatalf("stale alternate %+v", work)
		}
	}
}
