package morpheme

import (
	"math/bits"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
)

// laneState holds all O(1) pre-allocated working buffers for one view lane
// (Lane 0 = Raw primary view, Lane 1 = Incremental derived view).
type laneState struct {
	active      bool
	lexer       laneLexer
	win         fixedWindowState
	sr          shiftReduceState
	obs         langObserverState
	projection  projectionState
	calls       callState
	application WordApplication
	arguments   ArgumentList
	literals    literalState
	strings     stringTable
	lines       lineLayout
	fences      fenceState
	sequences   sequenceState
	method      MemberCall
	text        ragel.PrintableToken

	// Rolling O(1) ring buffers + prefix/salient retained evidence arrays
	atomRing    [AtomRingSize]Atom
	boundRing   [BoundaryRingSize]BoundaryEvidence
	ringHead    uint8
	ringCount   uint8
	totalAtoms  uint32
	totalBounds uint32
	totalComps  uint32
	totalRels   uint32

	retainedAtoms  [MaxRetainedAtoms]Atom
	retainedAtomN  uint16
	retainedBounds [MaxRetainedBounds]BoundaryEvidence
	retainedBoundN uint16
	retainedComps  [MaxRetainedComps]CompositeAtom
	retainedCompN  uint16
	relations      [MaxRelations]SemanticRelation
	relationN      uint16
	islands        [MaxGrammarIslands]GrammarIsland
	islandCount    uint8

	// Bounded 16-slot collision-checked local symbol table
	symbols       [MaxSymbolSlots]SymbolEntry
	symbolCount   uint8
	symbolCursor  uint8
	sealedCount   uint8
	sealedEvicted uint8
	sealedEnd     uint32

	// Incremental O(1) statistical accumulators for fast vector projection
	atomHist        [NumAtomKinds]uint32
	famHist         [NumAtomFamilies]uint32
	famTrans        [NumAtomFamilies][NumAtomFamilies]uint32
	boundBitCounts  [24]uint32
	compHist        [NumCompositeKinds]uint32
	truthHist       [6]uint32
	fragMask        FragmentMask
	lowConfBounds   uint32
	decodedBounds   uint32
	decodedAtoms    uint32
	completeComps   uint32
	partialComps    uint32
	nestedComps     uint32
	exactIdents     uint32
	repeatedIdents  uint32
	maxQuoteDepth   uint8
	maxBracketDepth uint8
	curBracketDepth uint8

	langSummary LanguageSummary
}

// Workspace is a reusable, lock-free, worker-local streaming morpheme analyzer.
// Steady-state calls to Reset() -> FeedChunk() -> Finish() allocate ZERO heap bytes.
type Workspace struct {
	cfg            Config
	Status         AnalysisStatus
	Ledger         ResourceLedger
	finished       bool
	transfer       bool
	committedText  bool
	observeOperand bool
	observeColumns bool
	observeLayout  bool
	overflowOnly   bool
	effectiveOnly  bool
	layout         fieldLayout
	columns        ColumnRecord
	operand        operandObserver

	rawPos     uint32
	curFieldID uint16
	eventsByte uint8

	rawUTF8 utf8StreamState
	derived derivedDecoder

	// Fixed 2 lanes: lanes[0] = Raw byte/UTF-8 view, lanes[1] = Incremental Derived view (lazily forked on first transform trigger!)
	derivedEnabled bool
	derivedForked  bool
	derivedView    ViewKind
	lanes          [MaxActiveViews]laneState
}

// NewWorkspace allocates a reusable worker-local Workspace once.
func NewWorkspace() *Workspace {
	w := &Workspace{}
	w.Reset(DefaultConfig())
	return w
}

// WorkspaceFixedBytes returns the exact compile-time fixed memory footprint of one Workspace.
func WorkspaceFixedBytes() uintptr {
	return unsafe.Sizeof(Workspace{})
}

// Reset prepares the Workspace for a new streaming input in O(1) time with 0 heap allocations.
func (w *Workspace) Reset(cfg Config) {
	if cfg.Budget.MaxInputBytes == 0 {
		cfg.Budget = DefaultBudget()
	}
	w.cfg = cfg
	w.Status = 0
	w.Ledger = ResourceLedger{}
	w.finished = false
	w.transfer, w.committedText = false, false
	w.observeOperand = false
	w.observeColumns = false
	w.observeLayout = false
	w.overflowOnly = false
	w.effectiveOnly = false
	w.rawPos = 0
	w.curFieldID = 0
	w.eventsByte = 0

	w.rawUTF8.reset()
	derivedView := ViewUnicodeFold
	switch cfg.Mode {
	case ModeQuery, ModeForm:
		derivedView = ViewURL
	case ModeJSON:
		derivedView = ViewJSON
	}
	w.derived.reset(cfg.Mode, cfg.HypothesisDecode, cfg.Budget.MaxDecodeBytes)
	w.derived.declaredOnly = cfg.DeclaredOnly

	w.resetLane(0, ViewRaw, 0, true)
	enableDerived := cfg.EnableDerivedView && cfg.Budget.MaxDerivedViews > 0
	wasDerivedDirty := w.derivedForked || w.lanes[1].active
	w.derivedEnabled = enableDerived
	w.derivedForked = false
	w.derivedView = derivedView
	if cfg.PreForkDerived && enableDerived && cfg.DeclaredOnly && cfg.Mode != ModePayload {
		w.derivedForked = true
		w.lanes[0].active = false
		w.resetLane(1, derivedView, 0, true)
	} else if wasDerivedDirty {
		w.resetLane(1, derivedView, 0, false)
	} else {
		w.lanes[1].active = false
		w.lanes[1].lexer.view = derivedView
	}
	w.Ledger.ActiveViews = 1
	if cfg.EnableDerivedView && cfg.Budget.MaxDerivedViews == 0 {
		w.Status |= StatusOverflowViews | StatusPartial
	}
}

func (w *Workspace) isDerivedTriggerByte(b byte) bool {
	if b >= 0x80 || b == '%' || b == '\\' || b == '&' || b == '\b' || b == 0x1b {
		return true
	}
	if b == '+' && (w.cfg.Mode == ModeQuery || w.cfg.Mode == ModeForm) {
		return true
	}
	return false
}

// forkDerivedLaneFromRaw clones Lane 0's live streaming state into Lane 1 right before the
// first transform-triggering byte, avoiding duplicate scanning on pure unencoded ASCII inputs
// while preserving 100% chunk-split determinism.
func (w *Workspace) forkDerivedLaneFromRaw() {
	src := &w.lanes[0]
	dst := &w.lanes[1]
	dst.active = true
	dst.lexer.laneLexerCore = src.lexer.laneLexerCore
	if qn := src.lexer.quoteBufLen; qn > 0 {
		copy(dst.lexer.quoteBuf[:qn], src.lexer.quoteBuf[:qn])
	}
	dst.lexer.view = w.derivedView
	dst.lexer.pendBound.View = w.derivedView

	dst.win.count = src.win.count
	if src.win.count > 0 {
		copy(dst.win.atoms[:src.win.count], src.win.atoms[:src.win.count])
		copy(dst.win.bounds[:src.win.count], src.win.bounds[:src.win.count])
		for i := 0; i < int(dst.win.count) && i < len(dst.win.atoms); i++ {
			dst.win.atoms[i].View = w.derivedView
		}
	}

	dst.sr.depth = src.sr.depth
	dst.sr.openQuotes = src.sr.openQuotes
	dst.sr.openTags = src.sr.openTags
	dst.sr.pendingEdge = src.sr.pendingEdge
	dst.sr.islandActive = src.sr.islandActive
	dst.sr.proseRunAtoms = src.sr.proseRunAtoms
	// The live prefix is identical in both views. Rebind only the active
	// operands, otherwise a transform in the RHS invalidates the LHS.
	for i := uint8(0); i < src.sr.depth; i++ {
		dst.sr.stack[i] = src.sr.stack[i]
		dst.sr.stack[i].val.View = w.derivedView
	}
	if src.sr.islandActive {
		dst.sr.curIsland = src.sr.curIsland
		dst.sr.curIsland.View = w.derivedView
	}

	dst.obs = src.obs

	dst.projection.cur = src.projection.cur
	dst.projection.groupOpen = src.projection.groupOpen
	dst.projection.closedEnd = src.projection.closedEnd
	dst.projection.grouped = src.projection.grouped
	dst.projection.callable = src.projection.callable
	dst.projection.step = src.projection.step
	dst.projection.next = src.projection.next
	dst.projection.count = src.projection.count
	if src.projection.count > 0 {
		copy(dst.projection.slots[:src.projection.count], src.projection.slots[:src.projection.count])
	}

	dst.calls.headStart = src.calls.headStart
	dst.calls.closed = src.calls.closed
	dst.calls.next = src.calls.next
	dst.calls.count = src.calls.count
	if src.calls.pending.headLen != 0 || src.calls.pending.argLen != 0 {
		dst.calls.pending = src.calls.pending
	} else {
		dst.calls.pending.headLen, dst.calls.pending.argLen = 0, 0
	}
	if src.calls.count > 0 {
		copy(dst.calls.calls[:src.calls.count], src.calls.calls[:src.calls.count])
	}

	if src.application.headLen != 0 || src.application.RawEnd != 0 {
		dst.application = src.application
	} else {
		dst.application.headLen, dst.application.RawEnd = 0, 0
	}

	if src.lines.pending || src.lines.invalid || src.lines.count != 0 || src.lines.headLen != 0 || src.lines.section != 0 {
		dst.lines = src.lines
	} else if dst.lines.pending || dst.lines.invalid || dst.lines.count != 0 || dst.lines.headLen != 0 || dst.lines.section != 0 {
		dst.lines = lineLayout{}
	}

	dst.literals.start = src.literals.start
	dst.literals.length = src.literals.length
	dst.literals.next = src.literals.next
	dst.literals.count = src.literals.count
	if src.literals.length != 0 {
		dst.literals.owner = src.literals.owner
	}
	if src.literals.count > 0 {
		copy(dst.literals.bindings[:src.literals.count], src.literals.bindings[:src.literals.count])
	}

	dst.fences = src.fences
	if src.method.methodLen != 0 {
		dst.method = src.method
	} else {
		dst.method.methodLen = 0
	}
	if src.sequences.count != 0 || src.sequences.relation.Kind != CompNone ||
		src.sequences.tail.RawEnd != 0 || src.sequences.filter.RawEnd != 0 ||
		src.sequences.guarded.RawEnd != 0 || src.sequences.witness != (callWitness{}) {
		dst.sequences = src.sequences
	} else {
		dst.sequences.next, dst.sequences.count, dst.sequences.relation = 0, 0, CompositeAtom{}
		dst.sequences.tail.RawEnd, dst.sequences.filter.RawEnd = 0, 0
		dst.sequences.guarded.RawEnd = 0
		dst.sequences.witness = callWitness{}
	}
	if w.transfer {
		dst.text = src.text
	}
	dst.strings.count = src.strings.count
	copy(dst.strings.words[:], src.strings.words[:min(int(src.strings.count), len(src.strings.words))])
	dst.ringHead = src.ringHead
	dst.ringCount = src.ringCount
	if src.ringCount > 0 {
		// An unwrapped ring contains exactly the live prefix. After
		// wrap preserve the physical positions of all live entries.
		n := len(src.atomRing)
		if src.ringHead == src.ringCount {
			n = int(src.ringCount)
		}
		copy(dst.atomRing[:n], src.atomRing[:n])
		copy(dst.boundRing[:n], src.boundRing[:n])
	}
	dst.totalAtoms = src.totalAtoms
	dst.totalBounds = src.totalBounds
	dst.totalComps = src.totalComps
	dst.totalRels = src.totalRels
	dst.retainedAtomN = src.retainedAtomN
	copy(dst.retainedAtoms[:src.retainedAtomN], src.retainedAtoms[:src.retainedAtomN])
	dst.retainedBoundN = src.retainedBoundN
	copy(dst.retainedBounds[:src.retainedBoundN], src.retainedBounds[:src.retainedBoundN])
	dst.retainedCompN = src.retainedCompN
	copy(dst.retainedComps[:src.retainedCompN], src.retainedComps[:src.retainedCompN])
	dst.relationN = src.relationN
	copy(dst.relations[:src.relationN], src.relations[:src.relationN])
	dst.islandCount = src.islandCount
	copy(dst.islands[:src.islandCount], src.islands[:src.islandCount])
	dst.symbolCount = src.symbolCount
	dst.symbolCursor = src.symbolCursor
	copy(dst.symbols[:src.symbolCount], src.symbols[:src.symbolCount])

	if src.totalAtoms != 0 {
		dst.atomHist = src.atomHist
		dst.famHist = src.famHist
		dst.famTrans = src.famTrans
	}
	if src.totalBounds != 0 {
		dst.boundBitCounts = src.boundBitCounts
	}
	if src.totalComps != 0 {
		dst.compHist = src.compHist
		dst.truthHist = src.truthHist
	}
	dst.fragMask = src.fragMask
	dst.lowConfBounds = src.lowConfBounds
	dst.decodedBounds = src.decodedBounds
	dst.decodedAtoms = src.decodedAtoms
	dst.completeComps = src.completeComps
	dst.partialComps = src.partialComps
	dst.nestedComps = src.nestedComps
	dst.exactIdents = src.exactIdents
	dst.repeatedIdents = src.repeatedIdents
	dst.maxQuoteDepth = src.maxQuoteDepth
	dst.maxBracketDepth = src.maxBracketDepth
	dst.curBracketDepth = src.curBracketDepth

	w.derived.drv.outBytes = src.lexer.viewPos
	w.derivedForked = true
	w.Ledger.ActiveViews = 2
}

func (w *Workspace) resetLane(idx int, view ViewKind, fieldID uint16, active bool) {
	ln := &w.lanes[idx]
	ln.active = active
	if ln.projection.step != projOff || ln.projection.groupOpen != 0 || ln.projection.closedEnd != 0 || ln.projection.grouped || ln.projection.callable || ln.projection.cur.RawEnd != 0 {
		ln.projection.cur = Projection{}
		ln.projection.groupOpen, ln.projection.closedEnd = 0, 0
		ln.projection.grouped, ln.projection.callable = false, false
		ln.projection.step = projOff
	}
	ln.projection.next, ln.projection.count = 0, 0
	if ln.calls.pending.headLen != 0 || ln.calls.pending.argLen != 0 || ln.calls.headStart != 0 || ln.calls.closed {
		ln.calls.pending = StatementCall{}
		ln.calls.headStart = 0
		ln.calls.closed = false
	}
	ln.calls.next, ln.calls.count = 0, 0
	if ln.application.headLen != 0 || ln.application.RawEnd != 0 {
		ln.application = WordApplication{}
	}
	ln.arguments.count = 0
	ln.literals.length, ln.literals.next, ln.literals.count = 0, 0, 0
	ln.fences = fenceState{}
	ln.method.methodLen = 0
	ln.sequences.next, ln.sequences.count, ln.sequences.relation = 0, 0, CompositeAtom{}
	ln.sequences.tail.RawEnd, ln.sequences.filter.RawEnd = 0, 0
	ln.sequences.guarded.RawEnd = 0
	ln.sequences.witness = callWitness{}
	ln.strings.count = 0
	if ln.lines.pending || ln.lines.invalid || ln.lines.count != 0 || ln.lines.headLen != 0 || ln.lines.section != 0 {
		ln.lines = lineLayout{}
	}
	// Totals belong to the previous field. Clear every histogram they
	// own before retiring them, even for inactive and overflow-only lanes.
	// Otherwise a check emitting no atoms or composites hides dirty state
	// from the next field. A later fork can copy it to the decoded lane.
	if ln.totalAtoms != 0 {
		ln.atomHist = [NumAtomKinds]uint32{}
		ln.famHist = [NumAtomFamilies]uint32{}
		ln.famTrans = [NumAtomFamilies][NumAtomFamilies]uint32{}
	}
	if ln.totalBounds != 0 {
		ln.boundBitCounts = [24]uint32{}
	}
	if ln.totalComps != 0 {
		ln.compHist = [NumCompositeKinds]uint32{}
		ln.truthHist = [6]uint32{}
	}
	ln.langSummary = LanguageSummary{}
	ln.totalAtoms, ln.totalBounds, ln.totalComps, ln.totalRels = 0, 0, 0, 0
	ln.retainedAtomN, ln.retainedBoundN, ln.retainedCompN = 0, 0, 0
	ln.relationN, ln.islandCount, ln.fragMask = 0, 0, 0
	if !active {
		return
	}
	ln.lexer.reset(view, fieldID)
	ln.win.count = 0
	ln.sr.reset()
	ln.obs = langObserverState{}

	ln.ringHead, ln.ringCount = 0, 0
	ln.symbolCount, ln.symbolCursor = 0, 0
	ln.sealedCount, ln.sealedEvicted, ln.sealedEnd = 0, 0, 0
	ln.lowConfBounds = 0
	ln.decodedBounds = 0
	ln.decodedAtoms = 0
	ln.completeComps = 0
	ln.partialComps = 0
	ln.nestedComps = 0
	ln.exactIdents = 0
	ln.repeatedIdents = 0
	ln.maxQuoteDepth = 0
	ln.maxBracketDepth = 0
	ln.curBracketDepth = 0
}

func (w *Workspace) laneIndex(v ViewKind) int {
	if v == ViewRaw {
		return 0
	}
	return 1
}

func (w *Workspace) lastLaneAtomKind(v ViewKind) AtomKind {
	ln := &w.lanes[w.laneIndex(v)]
	if ln.ringCount == 0 {
		return AtomNone
	}
	last := (int(ln.ringHead) + AtomRingSize - 1) % AtomRingSize
	return ln.atomRing[last].Kind
}

func (w *Workspace) prevAtomIsValueOperand(v ViewKind) bool {
	ln := &w.lanes[w.laneIndex(v)]
	if ln.ringCount == 0 {
		return false
	}
	// If explicit whitespace separated the previous atom from '+'/'-', unary signed literal (-5) is valid after operators/keywords,
	// whereas `a - 5` or `10 - 5` has a value operand immediately preceding!
	last := (int(ln.ringHead) + AtomRingSize - 1) % AtomRingSize
	prev := &ln.atomRing[last]
	// A clause introducer followed by a lexical gap expects a new
	// expression. A continuous hyphenated identifier keeps its infix.
	if prev.Roles&(RoleProjection|RoleFilterClause) != 0 && ln.lexer.pendBound.KindMask&(BoundWhitespace|BoundLineBreak) != 0 {
		return false
	}
	return isValueAtom(prev) || prev.Kind == AtomBracketClose
}

// extendIdentifiers batches the same ASCII continuations accepted by
// feedLaneRune. No continuation can fork the lane or emit an atom.
// A pending escape, active input observer or exhausted budget always
// returns control to the byte path without consuming the next event.
func (w *Workspace) extendIdentifiers(b []byte, tokens *ragel.LexemeCursor) int {
	raw, derived := &w.lanes[0].lexer, &w.lanes[1].lexer
	both := w.lanes[1].active
	n := len(b)
	if limit := w.cfg.Budget.MaxInputBytes; limit != 0 && uint64(n) > uint64(limit-w.rawPos) {
		n = int(limit - w.rawPos)
	}
	if both {
		if !derived.canAppendASCII() || !w.derived.isPassthroughIdle() {
			return 0
		}
		d := &w.derived.drv
		if d.maxBytes != 0 {
			if d.outBytes >= d.maxBytes {
				return 0
			}
			if uint64(n) > uint64(d.maxBytes-d.outBytes) {
				n = int(d.maxBytes - d.outBytes)
			}
		}
	}
	if !both {
		derived = nil
	}
	i := raw.extendASCII(b[:n], w.rawPos, derived, tokens)
	if i == 0 {
		return 0
	}
	k := uint32(i)
	if w.observeLayout {
		activeFieldID := raw.fieldID
		if w.cfg.DeclaredOnly && w.derivedForked {
			activeFieldID = derived.fieldID
		}
		w.layout.observeIdentASCII(b[:i], activeFieldID, w.rawPos)
	}
	w.rawPos += k
	w.Ledger.BytesScanned += k
	w.Ledger.RunesDecoded += k
	w.eventsByte = 0
	raw.viewPos += k
	raw.tokViewEnd, raw.tokRawEnd = raw.viewPos, w.rawPos
	if both {
		w.derived.drv.outBytes += k
		w.Ledger.DerivedBytesDecoded += k
		derived.viewPos += k
		derived.tokViewEnd, derived.tokRawEnd = derived.viewPos, w.rawPos
	}
	return i
}

// DeclaredFieldOverflows checks only the default limits on an isolated
// field, without retaining an analysis for the caller. It uses the same
// stack, transform, EOF and hard field boundary as a full declared scan.
// Route B omits the independent language counters of Hybrid BC.
func (w *Workspace) DeclaredFieldOverflows(field []byte, mode InputMode) bool {
	return w.DeclaredFieldOverflowsSingle(field, mode, false)
}

func (w *Workspace) DeclaredFieldOverflowsSingle(field []byte, mode InputMode, singleView bool) bool {
	if declaredFieldCannotOverflowASCII(field, mode) {
		return false
	}
	return w.DeclaredFieldOverflowsSinglePrechecked(field, mode, singleView)
}

// DeclaredFieldOverflowsSinglePrechecked is DeclaredFieldOverflowsSingle when
// declaredFieldCannotOverflowASCII has already been evaluated by the caller.
func (w *Workspace) DeclaredFieldOverflowsSinglePrechecked(field []byte, mode InputMode, singleView bool) bool {
	return w.DeclaredFieldOverflowsProjected(field, mode, singleView, nil)
}

// DeclaredFieldOverflowsProjected is the exact limit reducer for an
// already activated field. It borrows the same lexical projection as a
// full reduction. The cursor rejects stale storage and unrelated views.
func (w *Workspace) DeclaredFieldOverflowsProjected(field []byte, mode InputMode, singleView bool, words *IdentifierField) bool {
	return w.DeclaredFieldOverflowsWithForm(field, mode, singleView, words, ragel.FormSpelling{})
}

// DeclaredFieldOverflowsWithForm keeps the exact physical positions, EOF
// and overflow semantics while consuming an available one-layer spelling.
func (w *Workspace) DeclaredFieldOverflowsWithForm(field []byte, mode InputMode, singleView bool, words *IdentifierField, form ragel.FormSpelling) bool {
	cfg := DefaultConfig()
	cfg.Mode, cfg.DeclaredOnly, cfg.Route, cfg.StopOnOverflow = mode, true, RouteShiftReduceB, true
	if singleView && mode != ModePayload && len(field) <= int(cfg.Budget.MaxDecodeBytes) {
		cfg.EnableDerivedView = false
	}
	w.Reset(cfg)
	w.overflowOnly = true
	// A complete leading transport escape changes the effective lane
	// before any expression can form on the wire. Subsequent raw atoms
	// do not enter the reducer. Even one atom per byte is well below
	// the default lexical ceiling on a short field.
	if (mode == ModeQuery || mode == ModeForm) && len(field) >= 3 && len(field) < int(cfg.Budget.MaxAtoms) &&
		field[0] == '%' && field[1] >= '2' && field[1] <= '7' && hexVal(field[2]) >= 0 {
		w.derivedForked = true
		w.lanes[0].active = false
		w.resetLane(1, w.derivedView, 0, true)
	}
	w.feedField(field, words, form)
	w.InsertTransportBoundary()
	w.Finish()
	over := w.Status.HasOverflow()
	w.overflowOnly = false
	return over
}

// FeedChunk scans the next physical byte chunk of the input in single-pass streaming order.
// Arbitrary chunk splits (including 1-byte chunks) yield bit-identical morphemes and vectors.
func (w *Workspace) FeedChunk(chunk []byte) {
	w.feedChunk(chunk, nil)
}

func (w *Workspace) feedChunk(chunk []byte, tokens *ragel.LexemeCursor) {
	if w.finished || len(chunk) == 0 {
		return
	}
	w.Ledger.ChunksFed++
	if w.Ledger.ChunksFed > 1 {
		for i := 0; i < MaxActiveViews; i++ {
			if w.lanes[i].active {
				w.lanes[i].lexer.pendBound.KindMask |= BoundPhysicalChunk
				w.lanes[i].lexer.pendBound.Flags |= BoundFlagCrossedChunk
			}
		}
	}

	maxB := w.cfg.Budget.MaxInputBytes
	wire := w.lanes[0].active
	pctSpecial := !w.derived.declaredOnly || w.cfg.Mode == ModeQuery || w.cfg.Mode == ModeForm || (w.cfg.Mode == ModeJSON && w.cfg.HypothesisDecode)
	bsSpecial := !w.derived.declaredOnly || w.cfg.Mode == ModeJSON
	ampSpecial := !w.derived.declaredOnly
	plusSpecial := w.cfg.Mode == ModeQuery || w.cfg.Mode == ModeForm

	for i := 0; i < len(chunk); i++ {
		if (w.overflowOnly || w.cfg.StopOnOverflow) && w.Status.HasOverflow() {
			return
		}
		if maxB > 0 && w.rawPos >= maxB {
			w.Status |= StatusOverflowBytes | StatusPartial | StatusTruncated
			return
		}
		// The derived lane owns the full prefix after the first real
		// transport change. The old wire reducer then receives no new
		// atoms. Reserve the maximum remaining stack flush even though no
		// wire composites were requested. The derived budgets stay live.
		if wire && w.effectiveOnly && w.derived.drv.changed && w.lanes[1].active &&
			w.lanes[0].totalComps+2*MaxExprStackDepth < w.cfg.Budget.MaxComposites {
			w.lanes[0].active = false
			wire = false
		}
		if !w.overflowOnly && w.cfg.StopAfterRetained {
			effIdx := 0
			if w.cfg.DeclaredOnly && w.lanes[1].active && w.derived.drv.changed {
				effIdx = 1
			}
			if w.lanes[effIdx].totalAtoms > MaxRetainedAtoms {
				w.overflowOnly = true
				if effIdx == 1 && wire && (w.cfg.Budget.MaxAtoms == 0 || uint64(w.rawPos)+uint64(len(chunk)-i) < uint64(w.cfg.Budget.MaxAtoms)) {
					w.lanes[0].active = false
					wire = false
				}
			}
		}
		liveOperand := w.observeOperand && !w.operand.bad && !w.operand.closed
		batchIdent := wire && !w.observeColumns && !liveOperand && !w.transfer
		noObserverFast := !w.observeColumns && !liveOperand && !w.transfer
		if !wire && w.lanes[1].active && noObserverFast && (!w.observeLayout || w.layout.invalid) && w.derived.isPassthroughIdle() {
			if n := w.feedDerivedOnlyASCIIFast(chunk[i:], tokens, pctSpecial, bsSpecial, ampSpecial, plusSpecial); n > 0 {
				i += n - 1
				continue
			}
		}
		if wire && !w.observeColumns && !liveOperand && (!w.transfer || !w.lanes[1].active && w.lanes[0].text.Rejected()) &&
			(!w.observeLayout || w.layout.invalid) && w.rawUTF8.bufLen == 0 {
			if !w.lanes[1].active {
				if n := w.feedASCIIFast(chunk[i:], tokens); n > 0 {
					i += n - 1
					continue
				}
			} else if !w.transfer && w.derived.isPassthroughIdle() {
				if n := w.feedDualASCIIFast(chunk[i:], tokens, pctSpecial, bsSpecial, ampSpecial, plusSpecial); n > 0 {
					i += n - 1
					continue
				}
			}
		}
		b := chunk[i]
		if b < 0x80 && batchIdent && w.lanes[0].lexer.canAppendASCII() && w.rawUTF8.bufLen == 0 && asciiIdentByte(b) {
			if n := w.extendIdentifiers(chunk[i:], tokens); n > 0 {
				i += n - 1
				continue
			}
		}
		pos := w.rawPos
		w.rawPos++
		w.Ledger.BytesScanned++
		w.eventsByte = 0

		// Lazily fork Derived Lane right before the first transform-candidate byte!
		if w.derivedEnabled && !w.derivedForked && w.isDerivedTriggerByte(b) {
			w.forkDerivedLaneFromRaw()
		}

		if wire {
			// 1. Primary Raw Lane (fast ASCII direct dispatch; multi-byte via utf8StreamState)
			if b < 0x80 && w.rawUTF8.bufLen == 0 {
				w.Ledger.RunesDecoded++
				ev := runeEvent{r: rune(b), rawStart: pos, rawEnd: pos + 1, validUTF8: true}
				if batchIdent && b >= ' ' {
					if w.observeLayout && !w.layout.invalid && !(w.cfg.DeclaredOnly && w.derivedForked) {
						w.layout.observe(&w.lanes[0].lexer, ev)
					}
					w.feedLaneRune(&w.lanes[0].lexer, ev)
				} else {
					w.feedInput(&w.lanes[0].lexer, ev)
				}
			} else {
				w.rawUTF8.feedByte(b, pos, w.emitRawUTF8Rune)
			}

		}
		// 2. Simultaneous Incremental Derived View Lane (active only once forked!)
		if w.lanes[1].active {
			d := &w.derived
			if b >= ' ' && b < 0x7f &&
				!(pctSpecial && b == '%') && !(bsSpecial && b == '\\') &&
				!(ampSpecial && b == '&') && !(plusSpecial && b == '+') &&
				d.isPassthroughIdle() &&
				(d.drv.maxBytes == 0 || d.drv.outBytes < d.drv.maxBytes) {
				d.drv.outBytes++
				w.Ledger.DerivedBytesDecoded++
				ev := runeEvent{r: rune(b), rawStart: pos, rawEnd: pos + 1, validUTF8: true}
				if noObserverFast {
					if w.observeLayout && !w.layout.invalid && w.cfg.DeclaredOnly && w.derivedForked {
						w.layout.observe(&w.lanes[1].lexer, ev)
					}
					w.feedLaneRune(&w.lanes[1].lexer, ev)
				} else {
					w.feedInput(&w.lanes[1].lexer, ev)
				}
			} else {
				d.feedByte(b, pos, w.emitDerivedRune)
			}
			if d.drv.overflowed {
				w.Status |= StatusOverflowViews | StatusPartial
				w.lanes[1].active = false
			}
		}

		if w.eventsByte > w.Ledger.MaxEventsOnSingleByte {
			w.Ledger.MaxEventsOnSingleByte = w.eventsByte
		}
	}
}

func (w *Workspace) emitRawUTF8Rune(ev runeEvent) {
	w.Ledger.RunesDecoded++
	w.feedInput(&w.lanes[0].lexer, ev)
}

func (w *Workspace) emitDerivedRune(ev runeEvent) {
	w.Ledger.DerivedBytesDecoded++
	if !w.observeColumns && !w.observeOperand && !w.transfer && ev.r >= ' ' {
		if w.observeLayout && !w.layout.invalid && w.cfg.DeclaredOnly && w.derivedForked {
			w.layout.observe(&w.lanes[1].lexer, ev)
		}
		w.feedLaneRune(&w.lanes[1].lexer, ev)
		return
	}
	w.feedInput(&w.lanes[1].lexer, ev)
}

// InsertTransportBoundary injects an impassable Layer-2 TransportBoundary (e.g. between
// two distinct HTTP fields/headers/parameters) and increments FieldID so adjacent fields
// can NEVER syntactically concatenate into a cross-field false structure (Section 5).
func (w *Workspace) InsertTransportBoundary() {
	if w.finished {
		return
	}
	if w.curFieldID == ^uint16(0) {
		w.Status |= StatusOverflowCandidates | StatusPartial
	} else {
		w.curFieldID++
	}
	for i := 0; i < MaxActiveViews; i++ {
		ln := &w.lanes[i]
		if !ln.active {
			if i == 0 && w.curFieldID == 1 {
				ln.sealedEnd = w.rawPos
			}
			continue
		}
		if i == 0 {
			if w.rawUTF8.flushEOF(func(ev runeEvent) {
				w.feedInput(&ln.lexer, ev)
			}) {
				w.Status |= StatusInvalidEncoding | StatusPartial | StatusTruncated
			}
		} else {
			if w.derived.flushEOF(func(ev runeEvent) {
				w.feedInput(&ln.lexer, ev)
			}) {
				w.Status |= StatusPartial | StatusTruncated
			}
			if w.derived.drv.overflowed {
				w.Status |= StatusOverflowViews | StatusPartial
			}
			w.derived.applied |= w.derived.pendingControl
			w.derived.pendingControl = 0
		}
		w.flushInFlightToken(&ln.lexer, ln.lexer.viewPos, w.rawPos)
		if w.cfg.grammarEnabled(GrammarApplication) {
			ln.finishWordApplication()
			ln.finishArguments()
		}
		tb := BoundaryEvidence{
			KindMask:  BoundHTTPField,
			RawStart:  w.rawPos,
			RawEnd:    w.rawPos,
			ViewStart: ln.lexer.viewPos,
			ViewEnd:   ln.lexer.viewPos,
			Flags:     BoundFlagComplete | BoundFlagExplicit | BoundFlagHardBarrier,
			Strength:  StrengthTransport,
			View:      ln.lexer.view,
			FieldID:   w.curFieldID,
		}
		w.recordBoundaryOnly(i, tb)
		w.flushShiftReduceAtBarrier(i, tb)
		// Reset lexical, reducer, symbol, and transition carry. Counters and
		// committed islands survive. No adjacency can jump a transport edge.
		pos := ln.lexer.viewPos
		ln.win.count = 0
		ln.sr.reset()
		ln.ringCount, ln.ringHead, ln.curBracketDepth = 0, 0, 0
		ln.projection.step = projOff
		ln.calls.cancel()
		ln.literals.length = 0
		// A terminal field retains read-only names for its committed
		// structures. The live reducer still starts with no symbols.
		if w.curFieldID == 1 {
			ln.sealedEnd = w.rawPos
			// Only the prefix of the table has been overwritten in a
			// partial rotation. A completely retained field bounds the
			// number of insertions below the cursor wrap point.
			if ln.totalAtoms <= MaxRetainedAtoms && ln.symbolCursor < MaxSymbolSlots {
				ln.sealedCount, ln.sealedEvicted = ln.symbolCount, ln.symbolCursor
			}
		}
		ln.symbolCount, ln.symbolCursor = 0, 0
		ln.sequences.relation = CompositeAtom{}
		ln.sequences.witness = callWitness{}
		ln.fences.unclosed = ln.fences.unclosed || ln.fences.open != 0
		ln.fences.open = 0
		ln.lexer.reset(ln.lexer.view, w.curFieldID)
		ln.lexer.viewPos = pos
		ln.lexer.prevAtomEnd, ln.lexer.prevViewEnd = w.rawPos, pos
		ln.lexer.resetPendingBoundary(w.rawPos, ln.lexer.viewPos)
		ln.lexer.pendBound.KindMask = BoundHTTPField
		ln.lexer.pendBound.Strength = StrengthTransport
		ln.lexer.pendBound.Flags |= BoundFlagHardBarrier
	}
}

// Finish flushes any trailing UTF-8/escape/token carry state at EOF, finalizes
// partial-AST Grammar Islands and multi-language summaries, and computes AnalysisStatus.
func (w *Workspace) Finish() {
	if w.finished {
		return
	}
	w.finished = true

	// Flush Raw UTF-8 carry
	if w.rawUTF8.flushEOF(func(ev runeEvent) {
		w.Ledger.RunesDecoded++
		w.feedInput(&w.lanes[0].lexer, ev)
	}) {
		w.Status |= StatusInvalidEncoding | StatusTruncated | StatusPartial
	}

	// Flush Derived decoder carry
	if w.lanes[1].active {
		if w.derived.flushEOF(func(ev runeEvent) {
			w.Ledger.DerivedBytesDecoded++
			w.feedInput(&w.lanes[1].lexer, ev)
		}) {
			w.Status |= StatusTruncated | StatusPartial
		}
	}

	if w.derived.drv.overflowed {
		w.Status |= StatusOverflowViews | StatusPartial
	}

	// An assignment may finish at the field boundary, without the
	// horizontal separator used by a request-line operand.
	if w.observeOperand && !w.operand.bad && !w.operand.closed &&
		(w.operand.whole || w.operand.pair.active || w.operand.start != 0 && w.operand.end == w.rawPos) {
		w.operand.close()
		w.checkOperandBudget()
	}

	// Finalize each active lane at EOF
	for i := 0; i < MaxActiveViews; i++ {
		ln := &w.lanes[i]
		if !ln.active {
			continue
		}
		wasUnclosedBlockComment := (ln.lexer.mode == lexBlockComment)
		w.flushInFlightToken(&ln.lexer, ln.lexer.viewPos, w.rawPos)
		if w.cfg.grammarEnabled(GrammarApplication) {
			ln.finishWordApplication()
			ln.finishArguments()
		}
		if wasUnclosedBlockComment {
			ln.fragMask |= fragBit(FragMissingTerminator) | fragBit(FragRightOpenFragment)
			w.Status |= StatusPartial
		}
		eofBnd := ln.lexer.pendBound
		eofBnd.KindMask |= BoundEOF
		eofBnd.RawEnd = w.rawPos
		eofBnd.ViewEnd = ln.lexer.viewPos
		w.recordBoundaryOnly(i, eofBnd)
		if w.cfg.grammarEnabled(GrammarShiftReduce) {
			w.flushShiftReduceAtBarrier(i, eofBnd)
		}
		if !w.overflowOnly && w.cfg.grammarEnabled(GrammarLangObservers) {
			ln.langSummary = finalizeLanguageSummary(&ln.obs, ln.totalAtoms)
			if ln.langSummary.Ambiguity > 0.72 {
				w.Status |= StatusAmbiguous
				ln.fragMask |= fragBit(FragAmbiguousFragment)
			}
		}
	}

	// Reconcile Raw vs Derived decode-layer boundary delta!
	if w.lanes[1].active && w.derived.drv.changed {
		if w.lanes[1].totalAtoms != w.lanes[0].totalAtoms || w.lanes[1].totalComps != w.lanes[0].totalComps {
			w.lanes[1].decodedBounds++
			for k := uint16(0); k < w.lanes[1].retainedBoundN; k++ {
				if w.lanes[1].retainedBounds[k].Flags&BoundFlagDecoded != 0 {
					w.lanes[1].retainedBounds[k].KindMask |= BoundDecodeLayerDelta
				}
			}
		}
	}

	if w.Status&(StatusOverflowBytes|StatusOverflowAtoms|StatusOverflowComposites|
		StatusOverflowDepth|StatusOverflowCandidates|StatusOverflowViews|StatusTruncated) == 0 {
		w.Status |= StatusComplete
	}
	if (w.lanes[0].fragMask|w.lanes[1].fragMask)&(fragBit(FragLeftOpenFragment)|fragBit(FragRightOpenFragment)|
		fragBit(FragIncompleteCall)|fragBit(FragMissingOperand)|fragBit(FragMissingTerminator)|fragBit(FragOpenExpression)) != 0 {
		w.Status |= StatusPartial
	}
}

// Scan runs Reset + FeedChunk + Finish in one call for a complete slice.
func (w *Workspace) Scan(input []byte, cfg Config) {
	w.Reset(cfg)
	w.FeedChunk(input)
	w.Finish()
}

// EffectiveTotalAtoms returns the total emitted atom count of the effective view.
func (w *Workspace) EffectiveTotalAtoms() uint32 {
	if w.lanes[1].active && w.derived.drv.changed {
		return w.lanes[1].totalAtoms
	}
	return w.lanes[0].totalAtoms
}

func (w *Workspace) emitLaneAtom(l *laneLexer, atom Atom) {
	laneIdx := w.laneIndex(l.view)
	ln := &w.lanes[laneIdx]

	// Check atom budget ceiling
	if w.cfg.Budget.MaxAtoms > 0 && ln.totalAtoms >= w.cfg.Budget.MaxAtoms {
		w.Status |= StatusOverflowAtoms | StatusPartial
		l.resetPendingBoundary(atom.RawEnd, atom.ViewEnd)
		return
	}

	w.eventsByte++
	bnd := l.pendBound
	if atom.Transform&TransformControl != 0 {
		bnd.KindMask |= BoundControlChar
		bnd.Transform |= atom.Transform
		bnd.Flags |= BoundFlagDecoded | BoundFlagLowersConfidence
	}
	if bnd.KindMask == 0 && bnd.RawStart == bnd.RawEnd {
		bnd.RawStart = l.prevAtomEnd
		bnd.RawEnd = atom.RawStart
		bnd.ViewStart = l.prevViewEnd
		bnd.ViewEnd = atom.ViewStart
	}
	if atom.RawStart == l.prevAtomEnd && l.hasPrevAtom && bnd.EffectiveKindMask() == 0 {
		bnd.Flags |= BoundFlagContinuous | BoundFlagInferred
	}
	newFam := atom.Kind.Family()
	if l.hasPrevAtom && l.prevAtomFam != newFam {
		bnd.KindMask |= BoundTypeChange
	}

	// Update O(1) statistics
	ln.totalAtoms++
	ln.totalBounds++
	if laneIdx == 0 {
		w.Ledger.AtomsEmitted++
		w.Ledger.BoundariesEmitted++
	}

	if atom.Kind == AtomBracketOpen {
		ln.curBracketDepth++
		if ln.curBracketDepth > ln.maxBracketDepth {
			ln.maxBracketDepth = ln.curBracketDepth
		}
	} else if atom.Kind == AtomBracketClose {
		if ln.curBracketDepth > 0 {
			ln.curBracketDepth--
		} else {
			atom.Flags |= AtomFlagExternalClose
		}
	}

	// Store into rolling O(1) ring buffer
	ln.atomRing[ln.ringHead] = atom
	ln.boundRing[ln.ringHead] = bnd
	ln.ringHead = (ln.ringHead + 1) % AtomRingSize
	if ln.ringCount < AtomRingSize {
		ln.ringCount++
	} else if laneIdx == 0 {
		w.Ledger.AtomRingEvictions++
	}

	if !w.overflowOnly {
		ln.atomHist[atom.Kind]++
		ln.famHist[newFam]++
		if l.hasPrevAtom && w.cfg.grammarEnabled(GrammarLangObservers) {
			ln.famTrans[l.prevAtomFam][newFam]++
		}
		if atom.Flags&AtomFlagFromDecoded != 0 {
			ln.decodedAtoms++
		}
		if atom.Flags&AtomFlagRepeatedLocalSym != 0 {
			ln.repeatedIdents++
			if atom.Flags&AtomFlagExactByteVerified != 0 {
				ln.exactIdents++
			}
		}
		if atom.Kind == AtomStringLiteralCandidate || atom.Kind == AtomQuotedSpan || atom.Kind == AtomQuote {
			if ln.maxQuoteDepth == 0 {
				ln.maxQuoteDepth = 1
			}
			if atom.Flags&AtomFlagContainsEscape != 0 && ln.maxQuoteDepth < 2 {
				ln.maxQuoteDepth = 2
			}
		}
		w.recordBoundaryStats(ln, bnd)
		if int(ln.retainedAtomN) < MaxRetainedAtoms {
			ln.retainedAtoms[ln.retainedAtomN] = atom
			ln.retainedAtomN++
		}
		if int(ln.retainedBoundN) < MaxRetainedBounds {
			ln.retainedBounds[ln.retainedBoundN] = bnd
			ln.retainedBoundN++
		}
	}

	// Advance Layer 3 / 4 / 5 / 6 streaming reduction
	if ln.sr.islandActive && ln.sr.curIsland.AtomCount < 0xffff {
		ln.sr.curIsland.AtomCount++
	}
	// The ring and retained prefix already own the original bytes. Pass the
	// local copy by reference so a context-specific operator can be reduced
	// without copying an entire atom across every internal call.
	w.processAtomAndBoundary(laneIdx, &bnd, &atom)

	l.hasPrevAtom = true
	l.prevAtomEnd = atom.RawEnd
	l.prevViewEnd = atom.ViewEnd
	l.prevAtomFam = newFam
	l.resetPendingBoundary(atom.RawEnd, atom.ViewEnd)
}

func (w *Workspace) recordBoundaryOnly(laneIdx int, bnd BoundaryEvidence) {
	ln := &w.lanes[laneIdx]
	ln.totalBounds++
	if laneIdx == 0 {
		w.Ledger.BoundariesEmitted++
	}
	if !w.overflowOnly {
		w.recordBoundaryStats(ln, bnd)
		if int(ln.retainedBoundN) < MaxRetainedBounds {
			ln.retainedBounds[ln.retainedBoundN] = bnd
			ln.retainedBoundN++
		}
	}
}

func (w *Workspace) recordBoundaryStats(ln *laneState, bnd BoundaryEvidence) {
	// Most boundaries carry one or two facts. Iterate just those facts
	// while retaining the vector's existing fixed set of counters.
	const tracked = 1<<len(ln.boundBitCounts) - 1
	for m := uint64(bnd.EffectiveKindMask()) & tracked; m != 0; m &= m - 1 {
		ln.boundBitCounts[bits.TrailingZeros64(m)]++
	}
	if bnd.Flags&BoundFlagLowersConfidence != 0 {
		ln.lowConfBounds++
	}
	if bnd.Flags&BoundFlagDecoded != 0 {
		ln.decodedBounds++
	}
}

func (w *Workspace) recordComposite(laneIdx int, comp CompositeAtom) {
	w.recordBoundComposite(laneIdx, comp, Binding{})
}

func (w *Workspace) recordBoundComposite(laneIdx int, comp CompositeAtom, b Binding) {
	ln := &w.lanes[laneIdx]
	if w.cfg.Budget.MaxComposites > 0 && ln.totalComps >= w.cfg.Budget.MaxComposites {
		w.Status |= StatusOverflowComposites | StatusPartial
		return
	}
	ln.totalComps++
	if w.cfg.grammarEnabled(GrammarSequences) {
		if comp.Kind == CompNumericComparison {
			ln.sequences.relation = comp
			ln.sequences.witness = callWitness{}
		} else if comp.Kind == CompFunctionCall || comp.Kind == CompPredicateFragment {
			ln.sequences.observeCallWitness(comp, b)
		}
	}
	if w.cfg.grammarEnabled(GrammarCallsAndLiterals) {
		if comp.Kind == CompFunctionCall {
			ln.bindMethod(comp)
		}
		ln.calls.reduce(comp)
		ln.literals.closeElement(comp)
	}
	w.Ledger.CompositesReduced++
	ln.compHist[comp.Kind]++
	if int(comp.Truth) < len(ln.truthHist) {
		ln.truthHist[comp.Truth]++
	}
	if comp.Flags&CompFlagComplete != 0 {
		ln.completeComps++
	} else {
		ln.partialComps++
	}
	if comp.Flags&CompFlagCascadedHigherOrd != 0 || comp.Depth > 0 {
		ln.nestedComps++
	}
	ln.fragMask |= fragBit(comp.Frag)

	// Update active Grammar Island salience
	sal := computeCompositeSalience(&comp)
	w.touchIsland(laneIdx, comp.Kind, comp.RawStart, comp.RawEnd, LangProseDoc)
	isl := &ln.sr.curIsland
	if sal >= isl.Salience || isl.Head.Kind == CompNone {
		isl.Salience = sal
		isl.PrimaryComp, isl.Head, isl.Truth, isl.Binding = comp.Kind, comp, comp.Truth, b
		if b.Edge != AtomNone {
			isl.FragMask |= fragBit(FragLeftOpenFragment)
			isl.RawStart = min(isl.RawStart, b.EdgeStart)
			ln.fragMask |= fragBit(FragLeftOpenFragment)
		}
	}
	isl.FragMask |= fragBit(comp.Frag)

	if int(ln.retainedCompN) < MaxRetainedComps {
		ln.retainedComps[ln.retainedCompN] = comp
		ln.retainedCompN++
	}
}

func (w *Workspace) recordRelation(laneIdx int, rel SemanticRelation) {
	ln := &w.lanes[laneIdx]
	ln.totalRels++
	w.Ledger.RelationsProven++
	if int(ln.relationN) < MaxRelations {
		ln.relations[ln.relationN] = rel
		ln.relationN++
	}
}

// PrimaryAtoms returns the retained Layer-1 atoms from the Raw lane (zero copy, valid until next Reset).
func (w *Workspace) PrimaryAtoms() []Atom {
	return w.lanes[0].retainedAtoms[:w.lanes[0].retainedAtomN]
}

// DerivedAtoms returns the retained Layer-1 atoms from the Incremental Derived lane.
func (w *Workspace) DerivedAtoms() []Atom {
	if !w.lanes[1].active {
		return nil
	}
	return w.lanes[1].retainedAtoms[:w.lanes[1].retainedAtomN]
}

// PrimaryBoundaries returns the retained Layer-2 BoundaryEvidence items from the Raw lane.
func (w *Workspace) PrimaryBoundaries() []BoundaryEvidence {
	return w.lanes[0].retainedBounds[:w.lanes[0].retainedBoundN]
}

// DerivedBoundaries returns the retained Layer-2 BoundaryEvidence items from the Derived lane.
func (w *Workspace) DerivedBoundaries() []BoundaryEvidence {
	if !w.lanes[1].active {
		return nil
	}
	return w.lanes[1].retainedBounds[:w.lanes[1].retainedBoundN]
}

// PrimaryComposites returns the retained Layer-3 CompositeAtoms from the Raw lane.
func (w *Workspace) PrimaryComposites() []CompositeAtom {
	return w.lanes[0].retainedComps[:w.lanes[0].retainedCompN]
}

// DerivedComposites returns the retained Layer-3 CompositeAtoms from the Derived lane.
func (w *Workspace) DerivedComposites() []CompositeAtom {
	if !w.lanes[1].active {
		return nil
	}
	return w.lanes[1].retainedComps[:w.lanes[1].retainedCompN]
}

// EffectiveAtomsForCheck returns DerivedAtoms when derived decoding altered the stream,
// otherwise PrimaryAtoms.
func (w *Workspace) EffectiveAtomsForCheck() []Atom {
	if w.lanes[1].active && w.derived.drv.changed {
		return w.DerivedAtoms()
	}
	return w.PrimaryAtoms()
}

// EffectiveComposites returns DerivedComposites when a controlled decoding transformation
// actually altered the stream, otherwise PrimaryComposites.
func (w *Workspace) EffectiveComposites() []CompositeAtom {
	if w.lanes[1].active && w.derived.drv.changed {
		return w.DerivedComposites()
	}
	return w.PrimaryComposites()
}

// EffectiveRelations returns the proven Layer-5 SemanticRelations from the effective view.
func (w *Workspace) EffectiveRelations() []SemanticRelation {
	if w.lanes[1].active && w.derived.drv.changed {
		return w.lanes[1].relations[:w.lanes[1].relationN]
	}
	return w.lanes[0].relations[:w.lanes[0].relationN]
}

// EffectiveIslands returns the retained Top-K Layer-4 Partial-AST GrammarIslands.
func (w *Workspace) EffectiveIslands() []GrammarIsland {
	if w.lanes[1].active && w.derived.drv.changed {
		return w.lanes[1].islands[:w.lanes[1].islandCount]
	}
	return w.lanes[0].islands[:w.lanes[0].islandCount]
}

// EffectiveFragments returns the combined Layer-4 FragmentMask of the effective view.
func (w *Workspace) EffectiveFragments() FragmentMask {
	if w.lanes[1].active && w.derived.drv.changed {
		return w.lanes[0].fragMask | w.lanes[1].fragMask
	}
	return w.lanes[0].fragMask
}

// EffectiveLanguages returns the Layer-6 LanguageSummary of the effective view.
func (w *Workspace) EffectiveLanguages() LanguageSummary {
	if w.lanes[1].active && w.derived.drv.changed {
		return w.lanes[1].langSummary
	}
	return w.lanes[0].langSummary
}

// DeclaredTransportOnly reports that a complete, single field changed
// only through the enclosing transport's decoding. A trailing control
// that produces no rune is still a transformation. The byte distribution
// of the spelling need not resemble the distribution of the value.
func (w *Workspace) DeclaredTransportOnly() bool {
	if !w.finished || !w.cfg.DeclaredOnly || !w.DerivedChanged() || w.Status.IsIncomplete() ||
		w.Status&StatusInvalidEncoding != 0 || w.curFieldID > 1 || w.curFieldID == 1 && w.lanes[0].sealedEnd != w.rawPos {
		return false
	}
	t := w.derived.applied | w.derived.pendingControl
	switch w.cfg.Mode {
	case ModeQuery, ModeForm:
		return t != 0 && t & ^(TransformURLPercent|TransformFormPlus) == 0
	case ModeJSON:
		return t == TransformJSONEscape
	}
	return false
}

// DerivedChanged reports whether controlled decoding / compatibility folding altered the stream.
func (w *Workspace) DerivedChanged() bool {
	return w.lanes[1].active && w.derived.drv.changed
}
