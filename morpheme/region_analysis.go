package morpheme

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

// FieldProducts describes independent observers attached to the declared
// spelling. No choice can add a decoder after a field has been submitted.
type FieldProducts uint16

const (
	ProductLayout FieldProducts = 1 << iota
	ProductColumns
	ProductOperand
	ProductCompact
	ProductPair
	ProductNumberAlternative
	ProductPlainAlternative
	ProductConditionalSyntax
	allFieldProducts = ProductConditionalSyntax<<1 - 1
)

// FieldSelection chooses among sealed outputs. It carries no scanner,
// statistics pointer, input view, callback, or replay capability.
type FieldSelection struct {
	Transfer, Hypothesis, Operand, Compact, Columns, Layout, Pair, PreForkDerived bool
	ActiveGrammars                                                                uint32
}

func (r FieldRequest) Selection() FieldSelection {
	return FieldSelection{
		Transfer: r.Transfer, Hypothesis: r.Hypothesis, Operand: r.Operand, Compact: r.Compact,
		Columns: r.Columns, Layout: r.Layout, Pair: r.Pair, PreForkDerived: r.PreForkDerived,
		ActiveGrammars: r.ActiveGrammars,
	}
}

type FieldPlan struct {
	syntax   syntaxSet
	plan     *ragel.RegionReduction[*fieldAnalysis]
	products FieldProducts
}

const productShift = 8

// CompileFieldPlan shares the structural prefix of the optional activation
// dictionary. Anonymous fields need no dictionary subscription.
func CompileFieldPlan(words *IdentifierPlan, products FieldProducts) (*FieldPlan, error) {
	return compileFieldPlan(words, products, allSyntax)
}

// CompileFieldSelections specializes late grammar choices to a union
// of independent consumer requirements. Each element describes the AST
// bits activated together by a single trigger. The maximal grammar is
// retained for diagnostics, full selections and budget observations.
// A request outside the compiled set is explicitly unsupported.
func CompileFieldSelections(words *IdentifierPlan, products FieldProducts, triggers []uint32) (*FieldPlan, error) {
	if products&ProductConditionalSyntax == 0 {
		return nil, errors.New("morpheme: selections require conditional syntax")
	}
	return compileFieldPlan(words, products, reachableSyntax(triggers))
}

func compileFieldPlan(words *IdentifierPlan, products FieldProducts, syntax syntaxSet) (*FieldPlan, error) {
	if products&^allFieldProducts != 0 {
		return nil, errors.New("morpheme: unknown field product")
	}
	var lex *ragel.LexemePlan
	if words != nil {
		lex = words.Lexemes()
	}
	p, e := ragel.CompileRegionReduction(uint64(products)<<productShift|7, func() *fieldAnalysis {
		return &fieldAnalysis{syntax: syntax, cursor: fieldCursor{lex: lex}}
	})
	if e != nil {
		return nil, e
	}
	return &FieldPlan{plan: p, products: products, syntax: syntax}, nil
}

// SubscribeNext binds one field's declared transport and feasible
// alternatives. Different selections cannot alias the same scan.
func (p *FieldPlan) SubscribeNext(s *ragel.RegionScanner, mode InputMode, products FieldProducts) error {
	if p == nil || mode < ModeQuery || mode > ModeHTTPField || products&^p.products != 0 ||
		products&ProductCompact != 0 && mode != ModeQuery && mode != ModeForm ||
		products&ProductNumberAlternative != 0 && mode != ModeJSON ||
		products&ProductPlainAlternative != 0 && mode != ModeForm {
		return errors.New("morpheme: invalid field selection")
	}
	return p.plan.SubscribeNext(s, uint64(mode)|uint64(products)<<productShift)
}

// fieldCursor is live only inside the raw cursor. References to the
// current activation token never enter an exported workspace.
type fieldCursor struct {
	limits                           *syntaxLimits
	beforeSummary                    AnalysisStatus
	beforeDelta                      uint32
	choices                          *[2]syntaxChoices
	lex                              *ragel.LexemePlan
	current                          ragel.RegionSymbol
	compact, pair                    *operandObserver
	usedWords, usedSpaces, usedBytes int
}

func (c *fieldCursor) word(l *laneLexer, ev runeEvent) bool {
	s := c.current
	if c.lex == nil || ev.rawEnd != ev.rawStart+1 || int(ev.rawStart) != s.Offset || rune(s.Byte) != ev.r ||
		l.sigil != 0 || l.tokFlags != AtomFlagMappingExact || l.tokTransform != 0 ||
		uint32(l.inlineLen) != ev.rawStart-l.tokRawStart || !s.WordPrefix(c.lex, int(l.tokRawStart), &l.ident) {
		return false
	}
	if l.view == ViewRaw {
		if ev.rawStart == l.tokRawStart {
			c.usedWords++
		}
		c.usedBytes++
	}
	if l.inlineLen < MaxVerifySpanBytes {
		l.inlineBuf[l.inlineLen] = s.Byte
	}
	if l.inlineLen != ^uint16(0) {
		l.inlineLen++
	}
	return true
}

func (c *fieldCursor) space(l *laneLexer, ev runeEvent) {
	if l.view != ViewRaw || ev.transform != 0 || int(ev.rawStart) != c.current.Offset {
		return
	}
	if start, ok := c.current.SpaceStart(); ok {
		c.usedBytes++
		if start == c.current.Offset {
			c.usedSpaces++
		}
	}
}

type fieldAnalysis struct {
	syntax          syntaxSet
	limits          syntaxLimits
	choices         [2]syntaxChoices
	primary         Workspace
	cursor          fieldCursor
	alternate       *fieldAnalysis
	leadingNumber   bool
	compact, pair   operandObserver
	products        FieldProducts
	forking, forked bool
}

func (a *fieldAnalysis) BeginRegion(width int, variant uint64) {
	mode := InputMode(variant & 7)
	a.products = FieldProducts(variant >> productShift)
	a.cursor = fieldCursor{lex: a.cursor.lex}
	cfg := DefaultConfig()
	cfg.Mode, cfg.DeclaredOnly, cfg.StopOnOverflow = mode, true, true
	w := &a.primary
	w.Reset(cfg)
	if width > 0 {
		w.Ledger.ChunksFed = 1
	}
	w.cursor = &a.cursor
	if a.products&ProductConditionalSyntax != 0 {
		a.limits.count, a.limits.done, a.limits.pending = 0, 0, [2]syntaxSet{}
		a.cursor.limits = &a.limits
		a.cursor.choices = &a.choices
		for i := range a.choices {
			a.choices[i].reset(a.syntax)
		}
	}
	if a.products&ProductLayout != 0 {
		w.ObserveLayout()
	}
	if a.products&ProductColumns != 0 {
		w.ObserveColumns()
	}
	if a.products&ProductOperand != 0 {
		w.ObserveEscapedOperand()
	}
	if a.products&ProductCompact != 0 {
		a.compact = operandObserver{whole: true}
		a.compact.decoder.reset(ModeForm, false, cfg.Budget.MaxDecodeBytes)
		a.compact.decoder.declaredOnly = true
		a.cursor.compact = &a.compact
	}
	if a.products&ProductPair != 0 {
		a.pair = operandObserver{}
		a.pair.pair.active = true
		a.pair.decoder.reset(ModeQuery, false, cfg.Budget.MaxDecodeBytes)
		a.pair.decoder.declaredOnly = true
		a.cursor.pair = &a.pair
	}
	a.forking = a.products&(ProductNumberAlternative|ProductPlainAlternative) != 0
	a.forked, a.leadingNumber = false, false
}

// A conditional spelling shares the complete prefix. Fork only before
// the first possible difference. The numeric alternative is an ASCII
// scalar with a leading digit and no enclosing string escape.
func (a *fieldAnalysis) alternative(s ragel.RegionSymbol) {
	if a.products&ProductNumberAlternative != 0 {
		if !a.leadingNumber {
			if s.Byte == ' ' || s.Byte >= '\t' && s.Byte <= '\r' {
				return
			}
			if s.Byte-'0' > 9 {
				a.forking = false
				return
			}
			a.leadingNumber = true
		}
		if s.Byte >= 128 || s.Byte == '\\' {
			a.forking = false
			return
		}
		if s.Byte != '%' {
			return
		}
	} else if s.Byte != ':' && s.Byte != '=' && !a.primary.isDerivedTriggerByte(s.Byte) {
		return
	}
	if a.alternate == nil {
		a.alternate = new(fieldAnalysis)
	}
	alt := a.alternate
	// There is at most one alternate. It owns no independent source,
	// activation dictionary or input buffer. Resume the exact prefix.
	alt.products = a.products &^ (ProductNumberAlternative | ProductPlainAlternative)
	alt.limits.done, alt.limits.count, alt.limits.pending = 0, 0, [2]syntaxSet{}
	alt.cursor = fieldCursor{}
	if a.cursor.choices != nil {
		alt.cursor.choices = &alt.choices
		alt.cursor.limits = &alt.limits
		for i := range alt.choices {
			alt.choices[i].copyFrom(&a.choices[i])
		}
	}
	w := &alt.primary
	*w = a.primary
	w.cursor = &alt.cursor
	if a.products&ProductNumberAlternative != 0 {
		w.cfg.HypothesisDecode = true
		w.derived.drv.hypothesis = true
		w.observeColumns, w.observeLayout, w.observeOperand = false, false, false
	} else {
		w.cfg.Mode = ModeHTTPField
		w.derived.drv.mode = ModeHTTPField
		w.derivedView = ViewUnicodeFold
	}
	a.forked, a.forking = true, false
}

func (w *Workspace) advanceRegion(b byte) bool {
	if w.Status.HasOverflow() {
		return false
	}
	if w.rawPos >= w.cfg.Budget.MaxInputBytes {
		w.Status |= StatusOverflowBytes | StatusPartial | StatusTruncated
		return false
	}
	mode := w.cfg.Mode
	form := mode == ModeQuery || mode == ModeForm
	w.advanceSymbol(b, true, false, false, form || w.cfg.HypothesisDecode, mode == ModeJSON, false, form)
	return !w.Status.HasOverflow()
}

func (a *fieldAnalysis) ConsumeSymbol(s ragel.RegionSymbol) bool {
	if a.forking {
		a.alternative(s)
	}
	a.cursor.current = s
	live := a.primary.advanceRegion(s.Byte)
	if a.cursor.limits != nil && (a.limits.pending != [2]syntaxSet{} || a.primary.Status&structuralLimit != 0) {
		a.limits.commit(&a.primary)
		live = !a.primary.Status.HasOverflow()
	}
	a.cursor.current = ragel.RegionSymbol{}
	if a.forked {
		live = a.alternate.ConsumeSymbol(s) || live
	}
	return live
}

func (a *fieldAnalysis) EndRegion() {
	w := &a.primary
	w.InsertTransportBoundary()
	for _, o := range []*operandObserver{a.cursor.pair, a.cursor.compact} {
		if o != nil && !o.closed && !o.bad {
			o.close()
			w.checkOperandBudget(o)
		}
	}
	w.Finish()
	w.cursor = nil
	if a.forked {
		a.alternate.EndRegion()
	}
}

func (p *FieldPlan) state(out ragel.RegionProducts, mode InputMode, hyp bool) (*fieldAnalysis, *Workspace) {
	if p == nil {
		return nil, nil
	}
	a, ok := p.plan.Lookup(out)
	if !ok {
		return nil, nil
	}
	w := &a.primary
	if hyp {
		if mode != ModeJSON || a.products&ProductNumberAlternative == 0 || !a.forked {
			return nil, nil
		}
		a = a.alternate
		w = &a.primary
	} else if mode != w.cfg.Mode {
		if mode != ModeHTTPField || a.products&ProductPlainAlternative == 0 {
			return nil, nil
		}
		if a.forked {
			a = a.alternate
			w = &a.primary
		}
	}
	return a, w
}

func (p *FieldPlan) Overflow(out ragel.RegionProducts, mode InputMode) (bool, bool) {
	a, w := p.state(out, mode, false)
	if w == nil {
		return false, false
	}
	return w.Status.HasOverflow() || a.cursor.limits != nil && a.limits.read(0) != nil, true
}

// Capture copies only sealed grammar products. The destination remains
// usable after the region and all of its transport views have expired.
func (p *FieldPlan) Capture(dst *Workspace, out ragel.RegionProducts, mode InputMode, req FieldSelection, work *ragel.LexemeWork) bool {
	if dst == nil {
		return false
	}
	a, w := p.state(out, mode, req.Hypothesis)
	if w == nil || req.ActiveGrammars != 0 && (a.products&ProductConditionalSyntax == 0 || p.syntax&syntaxKey(req.ActiveGrammars) == 0) || req.Layout && a.products&ProductLayout == 0 || req.Columns && a.products&ProductColumns == 0 ||
		req.Compact && a.products&ProductCompact == 0 || !req.Compact && req.Operand && a.products&ProductOperand == 0 ||
		!req.Compact && !req.Operand && req.Pair && a.products&ProductPair == 0 {
		dst.Reset(DefaultConfig())
		dst.Status = StatusUnsupported | StatusPartial
		return false
	}
	var closed *Workspace
	if a.cursor.limits != nil {
		closed = a.limits.read(req.ActiveGrammars)
	}
	if closed != nil {
		*dst = *closed
	} else {
		*dst = *w
	}
	if closed == nil && req.ActiveGrammars != 0 {
		dst.selectSyntax(&a.choices, req.ActiveGrammars, a.cursor.beforeSummary, a.cursor.beforeDelta)
	}
	if req.PreForkDerived && !req.Hypothesis && !req.Transfer && !req.Operand && !req.Pair && !req.Compact && out.Width() < int(dst.cfg.Budget.MaxAtoms) && dst.DerivedChanged() {
		dst.selectEarlyDerived()
	}
	dst.observeColumns = dst.observeColumns && req.Columns
	dst.observeLayout = dst.observeLayout && req.Layout
	dst.observeOperand = dst.observeOperand && req.Operand
	if !req.Hypothesis && (req.Compact || req.Pair && !req.Operand) {
		if req.Compact {
			dst.operand = a.compact
		} else {
			dst.operand = a.pair
		}
		dst.observeOperand = true
	}
	if req.Transfer && !req.Hypothesis {
		dst.captureTransfer(out, mode)
	}
	if work != nil {
		work.UsedWords += a.cursor.usedWords
		work.UsedSpaces += a.cursor.usedSpaces
		work.UsedBytes += a.cursor.usedBytes
	}
	return true
}
