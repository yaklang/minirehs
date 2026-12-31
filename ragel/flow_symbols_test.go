package ragel

import (
	"strings"
	"testing"
)

type reductionProbe struct {
	data            [257]byte
	n, starts, ends int
}

func (p *reductionProbe) BeginSymbols(FlowIdentity)            { p.n = 0; p.starts++ }
func (p *reductionProbe) PushSymbol(b byte, _ UnitSource) bool { p.data[p.n] = b; p.n++; return true }
func (p *reductionProbe) EndSymbols()                          { p.ends++ }

type symbolProbe struct {
	p, other    *ColumnReduction[*reductionProbe]
	captures    int
	text        string
	d           SymbolDelivery
	left, right int
	ok, wrong   bool
}

func (a *symbolProbe) CommitField(o FlowOutput) {
	a.captures++
	r, x := a.p.Read(o)
	a.d = x
	if y, s := a.other.Read(o); y != nil || s.Committed {
		a.wrong = true
	}
	if r == nil {
		return
	}
	a.text = string(r.data[:r.n])
	a.wrong = a.wrong || r.starts != r.ends
	a.left, a.right, a.ok = o.SymbolSpan(1, 2)
}
func columnProbePlan(t *testing.T) *FlowPlan {
	t.Helper()
	base, _, _, _ := newActionProbe(t, 2048)
	plain, err := CompileFlow(FlowSchema{Grammar: Schema{Grammar: Grammar{Triggers: []Trigger{{InRole(1), ProjectPercent}}}},
		Bindings: []FlowBinding{{Part: FlowContent, Role: 1, Effective: true, RetainSource: true, Actions: base.fields[FlowContent].actions}},
		Sources:  []FlowSource{{Kind: entryPlain, Plan: MustCompileMachine(MachineSpec{Start: "run", States: States{"run": {Otherwise("", Take(1)), AtEnd(Emit(1))}}}), Bindings: []FlowPort{{Role: 1, Part: FlowContent}}}}})
	if err != nil {
		t.Fatal(err)
	}
	return plain
}
func TestCommittedColumnSymbols(t *testing.T) {
	plain := columnProbePlan(t)
	create := func() *reductionProbe { return new(reductionProbe) }
	p, _ := CompileColumnReduction(256, create)
	other, _ := CompileColumnReduction(256, create)
	bound, err := p.Bind(plain, FlowContent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Bind(bound, FlowContent); err == nil {
		t.Fatal("double subscription")
	}
	if _, err := p.Bind(plain, 3); err == nil {
		t.Fatal("unbound")
	}
	var c FlowCursor
	for _, tc := range []struct {
		wire, text string
		want       GrammarStatus
		right      int
	}{
		{"a%2Bb", "a+b", 0, 11}, {"AlphaBeta42", "AlphaBeta42", 0, 9}, {"%2", "", Invalid, 0},
		{strings.Repeat("K", 256), strings.Repeat("K", 256), 0, 9},
		{strings.Repeat("Z", 257), "", Overflow, 0}, {"xyz", "xyz", 0, 9},
	} {
		for cut := 0; cut <= len(tc.wire); cut++ {
			for _, plan := range []*FlowPlan{bound, plain} {
				cap := &symbolProbe{p: p, other: other}
				if e := c.Reset(plan, entryPlain, 7, cap); e != nil {
					t.Fatal(e)
				}
				chunk := []byte(tc.wire)
				if n, e := c.Feed(chunk[:cut], false); n != cut || e != nil {
					t.Fatal(e)
				}
				clear(chunk[:cut])
				if n, e := c.Feed(chunk[cut:], true); n != len(chunk)-cut || e != nil {
					t.Fatal(e)
				}
				clear(chunk)
				if cap.captures != 1 || cap.wrong || cap.d.Committed != (plan == bound) {
					t.Fatalf("stale output cut=%d %#v", cut, cap)
				}
				if plan == plain {
					continue
				}
				if cap.text != tc.text || cap.d.Status != tc.want || cap.d.Reduced > 256 || cap.ok != (tc.want == 0) || cap.ok && (cap.left != 8 || cap.right != tc.right) {
					t.Fatalf("width %d cut %d got %+v, text length %d span [%d,%d), wanted status %v", len(tc.wire), cut, cap.d, len(cap.text), cap.left, cap.right, tc.want)
				}
			}
		}
	}
}
