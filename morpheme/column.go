package morpheme

import (
	"errors"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// ColumnPlan consumes a transport spelling. Unicode folding is an
// independent interpretation. No URL, escape or entity decoder is
// installed by this local grammar.
type ColumnPlan struct {
	compiled *ragel.ColumnReduction[*columnWorker]
	parts    []ragel.FlowPart
}
type columnSpec struct {
	ragel.ColumnDemand
	grammars uint32
	budget   ResourceBudget
}

type columnWorker struct {
	primary            Workspace
	alternate          *Workspace
	first, second      columnWindow
	spec               columnSpec
	substitute, forked bool
	shared             uint32
}

// CompileColumns validates a structural subscription. Call Bind on the
// compiled result to install it on a flow plan before the first message.
func CompileColumns(d ragel.ColumnDemand, budget ResourceBudget) (*ColumnPlan, error) {
	const products = ragel.ColumnPredicates | ragel.ColumnSequences | ragel.ColumnInvocations | ragel.ColumnArguments | ragel.ColumnMarkup
	if d.Parts == 0 || d.Products == 0 || d.Products&^products != 0 || d.GapParts&^d.Parts != 0 || d.GapParts != 0 && d.Gap == d.Substitute {
		return nil, errors.New("morpheme: invalid column demand")
	}
	if budget.MaxInputBytes == 0 {
		budget = DefaultBudget()
	}
	g := GrammarCustom | GrammarShiftReduce | GrammarLangObservers
	if d.Products&(ragel.ColumnPredicates|ragel.ColumnSequences) != 0 {
		g |= GrammarASTSQL | GrammarProjection
	}
	if d.Products&ragel.ColumnSequences != 0 {
		g |= GrammarSequences
	}
	if d.Products&(ragel.ColumnInvocations|ragel.ColumnArguments) != 0 {
		g |= GrammarCallsAndLiterals | GrammarASTCalls
	}
	if d.Products&ragel.ColumnArguments != 0 {
		g |= GrammarApplication | GrammarASTShell
	}
	if d.Products&ragel.ColumnMarkup != 0 {
		g |= GrammarASTMarkup
	}
	spec := columnSpec{ColumnDemand: d, grammars: g, budget: budget}
	c, err := ragel.CompileColumnReduction(int(budget.MaxInputBytes), func() *columnWorker { return &columnWorker{spec: spec} })
	if err != nil {
		return nil, err
	}
	p := &ColumnPlan{compiled: c}
	for i := d.Parts; i != 0; i &= i - 1 {
		p.parts = append(p.parts, ragel.FlowPart(bits.TrailingZeros64(i)))
	}
	return p, nil
}

// Bind installs the subscription on a copy of plan.
func (p *ColumnPlan) Bind(plan *ragel.FlowPlan) (*ragel.FlowPlan, error) {
	return p.compiled.Bind(plan, p.parts...)
}

func (u *columnWorker) BeginSymbols(id ragel.FlowIdentity) {
	cfg := DefaultConfig()
	cfg.DeclaredOnly = true
	cfg.Mode = ModeHTTPField
	cfg.Budget = u.spec.budget
	cfg.ActiveGrammars = u.spec.grammars
	u.primary.Reset(cfg)
	u.primary.Ledger.ChunksFed = 1
	u.forked = false
	u.shared = 0
	u.substitute = u.spec.GapParts&(1<<id.Part) != 0 && u.spec.Gap != u.spec.Substitute
	u.first.reading, u.second.reading = nil, nil
}
func (u *columnWorker) PushSymbol(b byte, source ragel.UnitSource) bool {
	a := b
	if u.substitute && source == ragel.UnitLiteral && b == u.spec.Gap {
		a = u.spec.Substitute
		if !u.forked {
			if u.alternate == nil {
				u.alternate = new(Workspace)
			}
			// Both readers own all token and lexical state inline. This
			// copies bounded parser state, never replays the shared prefix.
			*u.alternate = u.primary
			u.shared = u.primary.Ledger.BytesScanned
			u.forked = true
		}
	}
	if !u.primary.Status.HasOverflow() {
		u.primary.advanceSymbol(b, true, false, false, false, false, false, false)
	}
	if u.forked && !u.alternate.Status.HasOverflow() {
		u.alternate.advanceSymbol(a, true, false, false, false, false, false, false)
	}
	return true
}
func (u *columnWorker) EndSymbols() {
	u.primary.InsertTransportBoundary()
	u.primary.Finish()
	u.first.reading = &u.primary
	if u.forked {
		u.alternate.InsertTransportBoundary()
		u.alternate.Finish()
		u.second.reading = u.alternate
	}
}

// Read exposes only reduced evidence, not the worker or the byte source.
// Both windows expire on the next bound field or reset. A disabled or
// rejected subscription produces no reading.
func (p *ColumnPlan) Read(out ragel.FlowOutput) (primary, alternative Reading, status ragel.SymbolDelivery) {
	worker, status := p.compiled.Read(out)
	if worker == nil {
		return nil, nil, status
	}
	if worker.forked {
		alternative = &worker.second
	}
	return &worker.first, alternative, status
}

// SymbolWork reports only transitions performed by this subscriber.
// A fork shares the prefix by value and advances only its suffix.
func (u *columnWorker) SymbolWork() (w ragel.SymbolWork) {
	w.Primary = u.primary.Ledger.BytesScanned
	if u.forked {
		w.Inherited = u.shared
		w.Alternate = u.alternate.Ledger.BytesScanned - u.shared
	}
	return
}
