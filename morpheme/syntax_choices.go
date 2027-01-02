package morpheme

import "math/bits"

// A late feature request can select different structures from the same
// lexical stream. The reducer tests five independent conditions. Shell and
// template share a transition. Each bit in a syntaxSet names a possible
// decision vector, not an input-dependent grammar instance. With all AST
// bits clear the public contract enables all of them, so vector zero is
// unreachable. The maximal vector (31) always belongs to the primary lane.
type syntaxSet uint32

const (
	syntaxSQL     syntaxSet = 0xaaaaaaaa
	syntaxMarkup  syntaxSet = 0xcccccccc
	syntaxCommand syntaxSet = 0xf0f0f0f0
	syntaxPath    syntaxSet = 0xff00ff00
	syntaxCalls   syntaxSet = 0xffff0000
	allSyntax     syntaxSet = 0xfffffffe
)

var syntaxMask = func() (m [32]uint32) {
	for i := range m {
		for _, cond := range [...]struct {
			set  syntaxSet
			mask uint32
		}{
			{syntaxSQL, GrammarASTSQL}, {syntaxMarkup, GrammarASTMarkup},
			{syntaxCommand, GrammarASTTemplate | GrammarASTShell}, {syntaxPath, GrammarASTPath}, {syntaxCalls, GrammarASTCalls},
		} {
			if cond.set&(1<<i) != 0 {
				m[i] |= cond.mask
			}
		}
	}
	return
}()

func syntaxKey(mask uint32) syntaxSet {
	if mask&GrammarASTAll == 0 {
		return 1 << 31
	}
	var k uint
	if mask&GrammarASTSQL != 0 {
		k |= 1
	}
	if mask&GrammarASTMarkup != 0 {
		k |= 2
	}
	if mask&(GrammarASTTemplate|GrammarASTShell) != 0 {
		k |= 4
	}
	if mask&GrammarASTPath != 0 {
		k |= 8
	}
	if mask&GrammarASTCalls != 0 {
		k |= 16
	}
	return 1 << k
}

// Choices contain no input, decoder, spelling, ring, symbol table or
// second token producer. Only non-equivalent continuations split. The
// number of possible successors is bounded independently of field size.
type syntaxChoice struct {
	products syntaxProducts
	measures syntaxMeasures
	set      syntaxSet
	flags    uint32
	status   AnalysisStatus
	ledger   ResourceLedger
}
type syntaxChoices struct {
	primary  syntaxSet
	branches [30]*syntaxChoice
	n        int
}

// Build the closure of the declared grammar groups once. In particular,
// a consumer that always observes calls together with another operation
// never needs the branch containing just that operation. Work is bounded
// by 31 combinations per declaration, not two to the power of its size.
func reachableSyntax(triggers []uint32) syntaxSet {
	choices := syntaxSet(1) << 31
	for _, mask := range triggers {
		group := bits.TrailingZeros32(uint32(syntaxKey(mask)))
		for seen := choices; seen != 0; seen &= seen - 1 {
			k := bits.TrailingZeros32(uint32(seen))
			choices |= 1 << (k | group)
		}
		choices |= 1 << group
	}
	return choices
}

func (q *syntaxChoices) reset(allowed syntaxSet) { q.primary = allowed; q.n = 0 }

func (q *syntaxChoices) slot() *syntaxChoice {
	if q.branches[q.n] == nil {
		q.branches[q.n] = new(syntaxChoice)
	}
	x := q.branches[q.n]
	q.n++
	return x
}

func (q *syntaxChoices) copyFrom(src *syntaxChoices) {
	q.primary = src.primary
	q.n = 0
	for _, v := range src.branches[:src.n] {
		x := q.slot()
		*x = *v
	}
}

// A view fork shares the prefix. Only live operands change provenance.
func (q *syntaxChoices) fork(src *syntaxChoices, view ViewKind) {
	q.copyFrom(src)
	for _, x := range q.branches[:q.n] {
		sr := &x.products.sr
		for j := range sr.stack[:sr.depth] {
			sr.stack[j].val.View = view
		}
		if sr.islandActive {
			sr.curIsland.View = view
		}
	}
}

func (q *syntaxChoices) split(w *Workspace, i int, guard syntaxSet) {
	n := q.n
	if s := q.primary &^ guard; s != 0 {
		l := &w.lanes[i]
		v := q.slot()
		v.products, v.measures = l.syntaxProducts, l.syntaxMeasures
		v.set, v.flags = s, flagsForSet(s)
		v.status, v.ledger = w.Status, w.Ledger
		q.primary &= guard
	}
	for _, a := range q.branches[:n] {
		keep, other := a.set&guard, a.set&^guard
		if keep == 0 || other == 0 {
			continue
		}
		b := q.slot()
		*b = *a
		a.set, a.flags = keep, flagsForSet(keep)
		b.set, b.flags = other, flagsForSet(other)
	}
}

func flagsForSet(s syntaxSet) uint32 {
	return GrammarCustom | GrammarShiftReduce | GrammarLangObservers | GrammarProjection | GrammarCallsAndLiterals |
		GrammarSequences | GrammarApplication | GrammarStringsOnly | syntaxMask[bits.TrailingZeros32(uint32(s))]
}

// Split immediately before a symbol can distinguish a transition.
// Guarding the operand/operator that enters the stack also covers the
// delayed reduction of that operand at a delimiter, barrier or EOF.
func (q *syntaxChoices) advance(w *Workspace, i int, b BoundaryEvidence, a Atom) {
	if i == 0 && w.cfg.DeclaredOnly && w.derived.drv.changed {
		return
	}
	if a.Roles&RoleTagOpen != 0 {
		q.split(w, i, syntaxMarkup)
	}
	if a.Roles&(RoleParenOpen|RoleSquareOpen) != 0 {
		q.split(w, i, syntaxCalls)
	}
	if a.Op == OpDot || a.Op == OpNamespace || a.Op == OpArrow {
		q.split(w, i, syntaxCalls|syntaxPath)
	}
	if a.Roles&RoleTemplateDelim != 0 || a.Op == OpPipe || a.Op == OpRedirect {
		q.split(w, i, syntaxCommand)
	}
	if a.Op == OpDiv || a.Kind == AtomEscape && a.Roles&RolePathSlash != 0 {
		q.split(w, i, syntaxPath)
	}
	if a.Roles&RoleLogicalOp != 0 || a.Kind == AtomKeywordCandidate && b.KindMask&BoundNumIdent != 0 {
		q.split(w, i, syntaxSQL)
	}
	if q.n == 0 {
		return
	}
	status, ledger, mask := w.Status, w.Ledger, w.cfg.ActiveGrammars
	for _, v := range q.branches[:q.n] {
		if v.status.HasOverflow() {
			continue
		}
		w.branch, w.Status, w.Ledger, w.cfg.ActiveGrammars = v, v.status, v.ledger, v.flags
		sr := &v.products.sr
		if sr.islandActive && sr.curIsland.AtomCount < 0xffff {
			sr.curIsland.AtomCount++
		}
		sym, gap := a, b
		w.processAtomAndBoundary(i, &gap, &sym)
		v.status, v.ledger = w.Status, w.Ledger
	}
	w.branch, w.Status, w.Ledger, w.cfg.ActiveGrammars = nil, status, ledger, mask
}

func (w *Workspace) closeChoices(i int, b BoundaryEvidence, reset bool) {
	if w.cursor == nil || w.cursor.choices == nil {
		return
	}
	q := &w.cursor.choices[i]
	if q.n == 0 {
		return
	}
	status, ledger, mask := w.Status, w.Ledger, w.cfg.ActiveGrammars
	for _, v := range q.branches[:q.n] {
		w.branch, w.Status, w.Ledger, w.cfg.ActiveGrammars = v, v.status, v.ledger, v.flags
		w.flushShiftReduceAtBarrier(i, b)
		if reset {
			v.products.sr.reset()
			v.products.calls.cancel()
			v.products.literals.length = 0
			if b.KindMask&BoundDocRegion != 0 {
				v.products.sequences.relation = CompositeAtom{}
				v.products.sequences.witness = callWitness{}
			}
		}
		v.status, v.ledger = w.Status, w.Ledger
	}
	w.branch, w.Status, w.Ledger, w.cfg.ActiveGrammars = nil, status, ledger, mask
}

// selectSyntax only selects sealed summaries. There is no cursor and no
// transition (including EOF) in the consumer's read path.
func (w *Workspace) selectSyntax(choices *[2]syntaxChoices, mask uint32, transport AnalysisStatus, base uint32) {
	w.cfg.ActiveGrammars = mask
	key := syntaxKey(mask)
	w.Status = transport
	if mask&GrammarShiftReduce == 0 && w.Status&structuralLimit != 0 {
		w.Status &^= structuralLimit
		if w.Status == StatusPartial {
			w.Status = 0
		}
	}
	if w.lanes[1].active && w.derived.drv.changed && w.lanes[1].decodedBounds != base {
		w.lanes[1].decodedBounds = base
		for i := range w.DerivedBoundaries() {
			w.lanes[1].retainedBounds[i].KindMask &^= BoundDecodeLayerDelta
		}
	}
	for i := range w.lanes {
		l := &w.lanes[i]
		if !l.active {
			continue
		}
		q := &choices[i]
		if mask&GrammarShiftReduce == 0 {
			l.syntaxProducts = syntaxProducts{}
			l.syntaxMeasures = syntaxMeasures{}
		} else if q.primary&key == 0 {
			for _, c := range q.branches[:q.n] {
				if c.set&key == 0 {
					continue
				}
				l.syntaxProducts, l.syntaxMeasures = c.products, c.measures
				if c.status.HasOverflow() {
					w.Status |= c.status
					w.Status &^= StatusComplete
				}
				break
			}
		}
		if mask&GrammarApplication == 0 {
			l.arguments = ArgumentList{}
			l.application = WordApplication{}
		}
		if mask&GrammarSequences == 0 {
			l.sequences = sequenceState{}
		}
		if mask&GrammarCallsAndLiterals == 0 {
			l.calls = callState{}
			l.literals = literalState{}
			l.method = MemberCall{}
		}
		if mask&GrammarProjection == 0 {
			l.projection = projectionState{}
		}
		if mask&(GrammarStringsOnly|GrammarApplication|GrammarCallsAndLiterals) == 0 {
			l.strings.count = 0
		}
		l.fragMask &^= fragBit(FragAmbiguousFragment)
		if mask&GrammarLangObservers == 0 {
			l.langSummary = LanguageSummary{}
			clear(l.famTrans[:])
		} else {
			l.langSummary = finalizeLanguageSummary(&l.obs, l.totalAtoms)
			if l.langSummary.Ambiguity > 0.72 {
				w.Status |= StatusAmbiguous
				l.fragMask |= fragBit(FragAmbiguousFragment)
			}
		}
	}
	w.finalizeFieldSummary()
}

// The effective spelling of a pre-certified derived field includes the
// prefix before its first transformation. No source is used to rebase
// the existing bounded evidence.
func (w *Workspace) selectEarlyDerived() {
	l := &w.lanes[1]
	view := w.derivedView
	for i := range l.retainedAtoms[:l.retainedAtomN] {
		l.retainedAtoms[i].View = view
	}
	for i := range l.retainedBounds[:l.retainedBoundN] {
		l.retainedBounds[i].View = view
	}
	for i := range l.retainedComps[:l.retainedCompN] {
		l.retainedComps[i].View = view
	}
	for i := range l.islands[:l.islandCount] {
		l.islands[i].View = view
		l.islands[i].Head.View = view
	}
}
