package morpheme

// A line-leading delimiter run is undecided until the third marker.
// Hold at most two events, so a single inline quote or unary operator
// follows exactly its ordinary lexer path. Run length is independent
// of input chunking.
type fenceRun struct {
	first, second    runeEvent
	start, count     uint32
	trailing, replay bool
}
type fenceState struct {
	open           rune
	width          uint32
	seen, unclosed bool
}

// DocumentFences reports whether the selected view contains fenced
// regions and whether every opened region has a matching terminator.
func (w *Workspace) DocumentFences() (seen, balanced bool) {
	ln := &w.lanes[0]
	if w.DerivedChanged() {
		ln = &w.lanes[1]
	}
	return ln.fences.seen, !ln.fences.unclosed && ln.fences.open == 0
}

func (w *Workspace) continueFence(l *laneLexer, ev runeEvent) bool {
	run := &l.fence
	if !run.trailing && ev.r == run.first.r {
		if run.count == 1 {
			run.second = ev
		}
		run.count++
		l.viewPos++
		return true
	}
	if l.inFenceRegion && run.count >= 3 && (ev.r == ' ' || ev.r == '\t') {
		run.trailing = true
		l.viewPos++
		return true
	}
	w.finishFence(l, ev.rawStart, ev.r == '\r' || ev.r == '\n')
	return false
}

func (w *Workspace) finishFence(l *laneLexer, end uint32, lineEnd bool) {
	run := l.fence
	l.mode = lexIdle
	if run.count < 3 {
		l.fence.replay = true
		l.viewPos = run.start
		w.feedLaneRune(l, run.first)
		if run.count == 2 {
			w.feedLaneRune(l, run.second)
		}
		l.fence.replay = false
		return
	}
	idx := w.laneIndex(l.view)
	ln := &w.lanes[idx]
	// Only close the same kind of fence, at least as long as the
	// opener, with no non-whitespace text after the run.
	if ln.fences.open != 0 && (!lineEnd || run.first.r != ln.fences.open || run.count < ln.fences.width) {
		l.pendBound.KindMask |= BoundDocRegion
		return
	}
	w.closeChoices(idx, BoundaryEvidence{KindMask: BoundDocRegion, Strength: StrengthStructural, RawStart: run.first.rawStart, RawEnd: end, ViewStart: run.start, ViewEnd: l.viewPos, View: l.view, FieldID: l.fieldID}, true)
	w.flushShiftReduceAtBarrier(idx, BoundaryEvidence{KindMask: BoundDocRegion, Strength: StrengthStructural, RawStart: run.first.rawStart, RawEnd: end, ViewStart: run.start, ViewEnd: l.viewPos, View: l.view, FieldID: l.fieldID})
	ln.win.count = 0
	ln.sr.reset()
	ln.projection.step = projOff
	ln.calls.cancel()
	ln.sequences.relation = CompositeAtom{}
	ln.sequences.witness = callWitness{}
	ln.literals.length = 0
	ln.ringCount, ln.ringHead, ln.curBracketDepth = 0, 0, 0
	ln.symbolCount, ln.symbolCursor = 0, 0
	ln.fences.seen = true
	if ln.fences.open == 0 {
		ln.fences.open, ln.fences.width = run.first.r, run.count
	} else {
		ln.fences.open = 0
	}
	l.inFenceRegion = ln.fences.open != 0
	l.hasPrevAtom = false
	l.templateScopes = 0
	l.scopeID = 0
	l.prevAtomEnd, l.prevViewEnd = end, l.viewPos
	l.resetPendingBoundary(end, l.viewPos)
	l.pendBound.KindMask = BoundDocRegion
	l.pendBound.Strength = StrengthStructural
	l.pendBound.RawStart, l.pendBound.ViewStart = run.first.rawStart, run.start
}
