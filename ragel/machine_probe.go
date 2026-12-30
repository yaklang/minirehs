package ragel

import "math/bits"

const (
	probeInNoFork      uint8 = 1 << 0
	probeFinalExit     uint8 = 1 << 1
	probeNotPlainIdent uint8 = 1 << 2
	probeNotFastIdent  uint8 = 1 << 3
	probeNotDigit      uint8 = 1 << 4
	probeNotAlpha      uint8 = 1 << 5
	probeHasWordDelim  uint8 = 1 << 6
	probeHasRollupZero uint8 = 1 << 7
)

type edgeProbe struct {
	attr        [256]uint8
	span        *spanProgram
	prog        *GrammarPlan
	guard       *ASCIIClassifier
	active      Projection
	derivedView GrammarView
	identTotals uint8
	lookahead   uint8
	hasRules    bool
	loopID      uint16
}

func isFinalExitEdge(exit *machineEdge, role Role) bool {
	if exit.take != 0 {
		return false
	}
	for i := range exit.ops {
		o := &exit.ops[i]
		if o.require != 0 || o.exclude != 0 || o.class != 0 {
			return false
		}
		switch o.kind {
		case opMark, opForget, opReport:
			continue
		case opEmit, opLink:
			return Role(o.arg) == role
		case opFlush:
			return true
		default:
			return false
		}
	}
	return false
}

func (p *MachinePlan) compileProbes(ports []FlowPort, routes *[flowParts]flowRoute) {
	visited := make([]bool, len(p.edges))
	for i := range p.edges {
		p.edges[i].probe = nil
	}
	for sIdx := 1; sIdx < len(p.rows); sIdx++ {
		row := &p.rows[sIdx]
		for _, id := range row.table {
			e := &p.edges[id]
			if e.take == 0 || int(e.next) != sIdx || visited[id] {
				continue
			}
			visited[id] = true
			role := e.take
			k := p.program(role)
			if k == nil || k.surface == nil || k.lex.combined == nil || k.framing || k.selection != nil || len(k.triggers) != 0 {
				continue
			}
			active := k.start.forRole(role)
			dec := active & grammarDecoders
			if bits.OnesCount8(uint8(dec)) > 1 {
				continue
			}
			var derivedView GrammarView
			switch dec {
			case ProjectPercent:
				derivedView = PercentView
			case ProjectForm:
				derivedView = FormView
			case ProjectJSON:
				derivedView = JSONView
			}
			var gd *ASCIIClassifier
			if int(role) < len(p.guards) {
				gd = p.guards[role]
			}
			var wp *WordPlan
			var rp *RollupPlan
			if k.terminal != nil {
				wp, rp = k.terminal.word, k.terminal.rollup
			}
			if routes != nil && int(role) < len(ports) && ports[role].Role == role {
				rt := &routes[ports[role].Part]
				if rt.word != nil {
					wp = rt.word
				}
				if rt.rollup != nil {
					rp = rt.rollup
				}
			}
			t := k.surface
			identTotals := t.Totals['a']
			if e.span != nil {
				identTotals = e.span.totals
			}
			pr := &edgeProbe{
				span:        e.span,
				prog:        k,
				guard:       gd,
				active:      active,
				derivedView: derivedView,
				identTotals: identTotals,
				lookahead:   entryWindow,
				hasRules:    len(k.rules) != 0,
				loopID:      id,
			}
			for c := 0; c < 256; c++ {
				b := byte(c)
				if row.table[c] != id {
					if isFinalExitEdge(&p.edges[row.table[c]], role) {
						pr.attr[c] = probeFinalExit
					}
					continue
				}
				noFork := true
				switch dec {
				case ProjectPercent:
					noFork = b != '%'
				case ProjectForm:
					noFork = b != '%' && b != '+'
				case ProjectJSON:
					noFork = b >= 32 && b < 128 && b != '\\' && b != '"'
				}
				if !noFork {
					continue
				}
				a := probeInNoFork
				plainIdent := c < 128 && t.plain[c] && b != t.Escape
				if !plainIdent {
					a |= probeNotPlainIdent | probeNotFastIdent | probeNotDigit | probeNotAlpha
				} else {
					if t.Counted[c] || syntaxWindowTable[c] != 0 || t.Totals[c] != identTotals {
						a |= probeNotFastIdent
					}
					if b < '0' || b > '9' {
						a |= probeNotDigit
					}
					if !isAlphaASCII(b) {
						a |= probeNotAlpha
					}
				}
				if wp != nil && wp.alphabet[c].id() == 0 {
					a |= probeHasWordDelim
				}
				if rp != nil && rp.symbols[c].class == 0 {
					a |= probeHasRollupZero
				}
				pr.attr[c] = a
			}
			e.probe = pr
		}
	}
	for idx := 1; idx < len(p.edges); idx++ {
		e := &p.edges[idx]
		if e.take == 0 || e.probe != nil || int(e.next) >= len(p.rows) {
			continue
		}
		target := e.next
		row := &p.rows[target]
		var found *edgeProbe
		var foundID uint16
		ambiguous := false
		for _, lid := range row.table {
			le := &p.edges[lid]
			if le.take == e.take && le.next == target && le.probe != nil {
				if foundID != 0 && foundID != lid {
					ambiguous = true
					break
				}
				foundID = lid
				found = le.probe
			}
		}
		if !ambiguous && found != nil {
			e.probe = found
		}
	}
}

// One bounded block is enough to disambiguate the largest compact
// rollup (64) and one succeeding symbol. Even on an arbitrarily long
// field, the prefix producer never materializes or revisits the field.
const entryWindow = 65

func (c *MachineCursor) tryProbeEntry(edge *machineEdge, rem []byte, first byte, bounded bool) int {
	maxScan := len(rem)
	if bounded {
		if c.remaining <= 1 {
			return 0
		}
		if c.remaining-1 < maxScan {
			maxScan = c.remaining - 1
		}
	}
	if maxScan < 1 {
		return 0
	}
	pr := edge.probe
	a0 := pr.attr[first]
	if a0&probeInNoFork == 0 {
		return 0
	}
	probeCap := min(maxScan, entryWindow)
	if int(pr.lookahead) < probeCap {
		probeCap = int(pr.lookahead)
	}
	remSub := rem[:probeCap]
	summary := a0
	orBytes := first
	var exitAttr uint8
	var exitByte byte
	k := 1
	for k < len(remSub) {
		ch := remSub[k]
		a := pr.attr[ch]
		if a&probeInNoFork == 0 {
			exitByte = ch
			exitAttr = a
			break
		}
		orBytes |= ch
		summary |= a
		k++
	}
	if k == probeCap && k < maxScan {
		exitByte = rem[k]
		exitAttr = pr.attr[exitByte]
	}
	knownFinal := k < maxScan && exitAttr&probeFinalExit != 0
	forceWide := false
	if k < probeCap && !knownFinal && pr.derivedView != RawView && pr.loopID != 0 && k < maxScan && maxScan >= entryWindow {
		row := &c.plan.rows[edge.next]
		id := pr.loopID
		if row.table[rem[k]] == id {
			maxCheck := maxScan
			if maxCheck > 195 {
				maxCheck = 195
			}
			if pr.derivedView != JSONView {
				pcts := 0
				for j := k; j < maxCheck; j++ {
					ch := rem[j]
					if row.table[ch] != id {
						break
					}
					if ch == '%' {
						pcts++
					}
					if (j+1)-2*pcts >= entryWindow {
						forceWide = true
						break
					}
				}
			} else {
				plain := k
				for j := k; j < maxCheck; j++ {
					ch := rem[j]
					if row.table[ch] != id || ch < 32 || ch >= 128 || ch == '"' || ch == '\\' {
						break
					}
					plain++
					if plain >= entryWindow {
						forceWide = true
						break
					}
				}
			}
		}
	}
	c.state = edge.next
	s := &c.stream
	s.plan = pr.prog
	s.beginProbed(edge.take, c.pos, pr)
	if c.flow != nil {
		c.flow.open(s, edge.take, c.pos)
		c.flow.field.id.Scope = c.nesting.scope()
	}
	c.consumeProbedNewField(pr, rem[:k:k], summary, orBytes < 128, knownFinal, forceWide, exitByte)
	c.pos += k
	if knownFinal && (!bounded || k+1 < c.remaining) {
		exitEdge := &c.plan.edges[c.plan.rows[c.state].table[exitByte]]
		if exitEdge.fastKind == edgeFastCommit && (exitEdge.fastRole == 0 || exitEdge.fastRole == edge.take) {
			c.state = exitEdge.fastNext
			c.flags = (c.flags &^ exitEdge.fastForget) | exitEdge.fastMark
			c.status |= exitEdge.fastReport
			var cb byte
			if exitEdge.fastLink {
				cb = exitByte
			}
			c.commit(exitEdge.fastRole, exitEdge.fastLink, cb)
			n := k + 1
			for n < maxScan {
				ne := &c.plan.edges[c.plan.rows[c.state].table[rem[n]]]
				if ne.fastKind != edgeFastNop {
					break
				}
				c.state = ne.fastNext
				c.flags = (c.flags &^ ne.fastForget) | ne.fastMark
				c.status |= ne.fastReport
				n++
			}
			c.pos += n - k
			return n
		}
	}
	return k
}

func (c *MachineCursor) consumeProbedNewField(pr *edgeProbe, chunk []byte, summary uint8, asciiOnly, knownFinal, forceWide bool, exitByte byte) {
	k := len(chunk)
	pos := c.pos
	s := &c.stream
	x := s.listeners
	f := c.flow
	fActive := f
	if fActive != nil && fActive.group.List == nil && fActive.port.Properties == nil {
		fActive = nil
	}
	if s.emitting() || s.guard != nil || s.sequence != nil ||
		(s.joined && k > s.plan.limits.DerivedBytes-s.stats.DerivedBytes) ||
		(x != nil && (x.actions.plan != nil || x.grams.plan != nil || x.stride.p != nil)) {
		for i, b := range chunk {
			if fActive != nil {
				fActive.put(b, pos+i, c.gap)
			}
			s.acceptByte(b)
		}
		s.stats.RawBytes += k
		return
	}

	var term *flowFold
	var roll *rollupState
	if x != nil {
		term = &x.raw
		roll = term.roll
	} else if s.terminalActive {
		term = &s.raw.terminal
		roll = &s.raw.aggregate
	}

	// Up-front boundary & algebraic pruning on Phrase, ExactWords, Forms, and Rollup.
	b0 := chunk[0]
	if term != nil {
		if fp := term.phrase; fp != nil && !fp.stopped && fp.plan.dead0[b0] {
			fp.cursor.n = 1
			fp.stopped = true
		}
		if ex := term.exact; ex != nil && term.node != 0 {
			if k > ex.max || (knownFinal && ex.lengths&(uint64(1)<<(uint(k)&63)) == 0) {
				term.node = 0
			}
		}
		if fm := term.forms; fm != nil && term.state != 0 && fm.maxLenLimit > 0 && k >= fm.maxLenLimit {
			term.state = 0
		}
	}
	if roll != nil && roll.plan != nil {
		if k > roll.plan.limit {
			if !roll.plan.wideEntropy {
				roll.plan = nil
				roll.out.Width = k
			} else {
				roll.histogram = true
				clear(roll.wide[:])
			}
		} else if forceWide && roll.plan.wideEntropy && s.plan.limits.DerivedBytes-s.stats.DerivedBytes > roll.plan.limit {
			roll.histogram = true
			clear(roll.wide[:])
		} else if knownFinal && summary&probeHasRollupZero == 0 {
			roll.completeKnownSlice(chunk, asciiOnly)
		}
	}

	// Path P1: Entire prefix/field is plain ASCII identifier ([A-Za-z0-9_]) or pure digits ([0-9]+).
	if summary&probeNotPlainIdent == 0 && (b0 < '0' || b0 > '9' || summary&probeNotDigit == 0 || s.plan.expr == nil) {
		c.consumePlainIdentPrefix(pr, chunk, pos, summary, knownFinal, exitByte, fActive, term, roll)
		return
	}

	// Path P2: Mixed non-forking in-edge slice (no row.table re-checks, no fork checks).
	wideReady := roll != nil && (roll.histogram || roll.finalized) && pr.span != nil && (fActive == nil || fActive.linkedTail != nil && fActive.source.plainTail && !c.gap)
	var wp *wideProgram
	if wideReady {
		wp = pr.span.wide
		if s.joined {
			wp = pr.span.joinedWide
		}
		if wp == nil {
			wideReady = false
		}
	}
	for i := 0; i < k; {
		b := chunk[i]
		if wideReady && (fActive == nil || i >= 1) && k-i >= 4 &&
			(term == nil || ((term.phrase == nil || term.phrase.stopped) && (term.exact == nil || term.node == 0))) {
			if m, _ := s.longRaw(pr.span, wp, chunk[i:], b, pos+i, fActive, c.gap); m != 0 {
				i += m
				continue
			}
		}
		if a := pr.span; a != nil && i+1 < k && a.sym[b] != 0 && a.sym[chunk[i+1]] != 0 {
			if !s.raw.haveIdent && (s.joined || s.field.Derived.View == RawView) && s.raw.quote == 0 && !s.raw.expr.number.active && !s.raw.surfaceState.pending && !s.raw.surfaceState.line && !s.raw.surfaceState.block && !s.raw.surfaceState.infix && s.raw.surfaceState.utf8 == 0 && !s.raw.escape && !s.raw.expr.pending && (b < '0' || b > '9' || s.field.Raw.Expr.State == Unsubscribed) {
				s.raw.right = 0
				if s.field.Active&(ProjectGroups|ProjectIslands) != 0 {
					if s.field.Active&ProjectIslands != 0 {
						s.raw.candidate = grammarHead{valid: b < '0' || b > '9'}
					}
					s.raw.identStart, s.raw.identRaw = s.field.Raw.Bytes, pos+i
					s.raw.haveIdent = true
				}
			}
			if s.raw.haveIdent || s.raw.quote != 0 || s.raw.expr.number.active && b-'0' <= 9 {
				if m, _ := s.symbolSpan(a, chunk[i:], b, pos+i, fActive, c.gap); m != 0 {
					i += m
					continue
				}
			}
		}
		if fActive != nil {
			fActive.put(b, pos+i, c.gap)
		}
		s.field.RawEnd = pos + i + 1
		if x != nil {
			x.raw.put(b)
		}
		hasNext := i+1 < k
		var nextB byte
		if hasNext {
			nextB = chunk[i+1]
		}
		if s.joined {
			s.stats.JoinedBytes++
			s.stats.DerivedBytes++
			s.raw.consumeLookahead(s, &s.field.Raw, b, pos+i, pos+i+1, hasNext, nextB)
			if s.field.Derived.View == JSONView && (b >= 128 || s.json.remaining != 0) {
				s.json.rawUTF(jsonSink{stream: s}, b)
			}
		} else {
			if s.escape.n != 0 {
				s.escape.digit = int8(unhexByte(b))
			}
			s.raw.consumeLookahead(s, &s.field.Raw, b, pos+i, pos+i+1, hasNext, nextB)
			if s.field.Derived.View != RawView && !s.derived.stopped {
				if s.field.Derived.View == JSONView {
					s.json.step(jsonSink{stream: s}, b, pos+i)
				} else {
					s.derive(b, pos+i, pos+i+1)
				}
			}
		}
		s.stats.RawBytes++
		i++
	}
}

func (c *MachineCursor) consumePlainIdentPrefix(pr *edgeProbe, chunk []byte, pos int, summary uint8, knownFinal bool, exitByte byte, fActive *flowRuntime, term *flowFold, roll *rollupState) {
	k := len(chunk)
	s := &c.stream
	l := &s.raw
	v := &s.field.Raw
	st := &l.surfaceState
	t := s.plan.surface

	// 1. Single-pass fused loop: 128-bit ASCII mask + Surface + Rollup + Morphology + WordPlan + jointLex.
	var mask0, mask1 uint64
	var surfFlags uint16
	j := s.plan.lex.combined
	var acState uint16
	lastOutput := -1
	wideRoll := roll != nil && roll.histogram
	stepRoll := roll != nil && roll.plan != nil && !roll.histogram && !roll.finalized
	needShapeLoop := summary&probeNotAlpha != 0 && summary&probeNotDigit != 0
	var kind byte
	var atoms int
	var bd uint32

	var wFast *WordPlan
	var wBase, wPrev int
	var wTags, wHits, wInitial, wAt byte
	if term != nil && term.word != nil && summary&probeHasWordDelim == 0 {
		wFast = term.word
	}

	if summary&probeNotFastIdent == 0 {
		prevHi := uint64(chunk[0] >> 6)
		atoms = 1
		var numIdent uint64
		jNext := j.next
		jAlpha := &j.alpha
		tFlags := &t.Flags
		if !wideRoll && !stepRoll {
			for i, b := range chunk {
				bit := uint64(1) << (b & 63)
				hi := uint64(b >> 6)
				mask0 |= bit & (hi - 1)
				mask1 |= bit & -hi
				surfFlags |= tFlags[b]
				atoms += int(hi ^ prevHi)
				numIdent |= (^prevHi) & hi
				prevHi = hi
				if wFast != nil {
					fw := wFast.fast[b]
					wTags |= fw.tags
					h := wFast.out[wBase+int(fw.code)]
					wHits |= h
					if wAt < 3 {
						wAt++
						if wAt == 3 {
							wInitial = h
						}
					}
					wBase = wPrev + int(fw.s1)
					wPrev = int(fw.s2)
				}
				q := jNext[int(acState)+int(jAlpha[b])]
				acState = q & 32767
				if q >= 32768 {
					lastOutput = i
					l.prevIdent = ^(^uint64(0) << uint(i))
					l.right = 0
					seen := v.Words
					if s.field.Active&ProjectIslands != 0 {
						seen = 0
					}
					direct := l.wordState.matchOutputs(&s.plan.lex, i, true, seen, j.hits[acState>>(j.shift&15)])
					if direct != 0 {
						v.Bytes = i + 1
						l.accept(s, v, direct, pos+i+1)
						if i < k-1 && v.Words&t.Interior != 0 {
							st.priorMarker = true
						}
					}
				}
			}
		} else {
			for i, b := range chunk {
				bit := uint64(1) << (b & 63)
				hi := uint64(b >> 6)
				mask0 |= bit & (hi - 1)
				mask1 |= bit & -hi
				surfFlags |= tFlags[b]
				atoms += int(hi ^ prevHi)
				numIdent |= (^prevHi) & hi
				prevHi = hi
				if wFast != nil {
					fw := wFast.fast[b]
					wTags |= fw.tags
					h := wFast.out[wBase+int(fw.code)]
					wHits |= h
					if wAt < 3 {
						wAt++
						if wAt == 3 {
							wInitial = h
						}
					}
					wBase = wPrev + int(fw.s1)
					wPrev = int(fw.s2)
				}
				if wideRoll {
					roll.wide[b]++
				} else {
					roll.put(b)
				}
				q := jNext[int(acState)+int(jAlpha[b])]
				acState = q & 32767
				if q >= 32768 {
					lastOutput = i
					l.prevIdent = ^(^uint64(0) << uint(i))
					l.right = 0
					seen := v.Words
					if s.field.Active&ProjectIslands != 0 {
						seen = 0
					}
					direct := l.wordState.matchOutputs(&s.plan.lex, i, true, seen, j.hits[acState>>(j.shift&15)])
					if direct != 0 {
						v.Bytes = i + 1
						l.accept(s, v, direct, pos+i+1)
						if i < k-1 && v.Words&t.Interior != 0 {
							st.priorMarker = true
						}
					}
				}
			}
		}
		kind = byte(1 + prevHi)
		if atoms > 1 {
			bd |= MorphBoundTypeChange
		}
		if numIdent != 0 {
			bd |= MorphBoundNumIdent
		}
		v.Mask[0], v.Mask[1] = mask0, mask1
		v.Surface.Flags |= surfFlags
		for u := pr.identTotals; u != 0; u &= u - 1 {
			v.Surface.Totals[bits.TrailingZeros8(u)] += uint32(k)
		}
		if t.Syntax && k >= 32 {
			for blk := 31; blk < k; blk += 32 {
				if blk >= 63 {
					st.window.consider(blk + 1)
				}
				st.window.prev, st.window.cur = st.window.cur, 0
			}
		}
	} else {
		var count, distinct int
		for i, b := range chunk {
			bit := uint64(1) << (b & 63)
			hi := uint64(b >> 6)
			m0 := bit & (hi - 1)
			m1 := bit & -hi
			seen := (mask0&m0)|(mask1&m1) != 0
			mask0 |= m0
			mask1 |= m1
			op := &s.plan.laneOps[b]
			surfFlags |= op.surfFlags
			if op.counted {
				count++
				if !seen {
					distinct++
				}
			}
			if t.Syntax {
				st.window.cur += op.win
				if i&31 == 31 {
					if i >= 63 {
						st.window.consider(i + 1)
					}
					st.window.prev, st.window.cur = st.window.cur, 0
				}
			}
			if op.total0 >= 0 {
				v.Surface.Totals[op.total0]++
				if op.total1 >= 0 {
					v.Surface.Totals[op.total1]++
					for tm := op.totalsMore; tm != 0; tm &= tm - 1 {
						v.Surface.Totals[bits.TrailingZeros8(tm)]++
					}
				}
			}
			if needShapeLoop {
				step := shapeStep[kind&31][b]
				kind = step.kind
				bd |= step.bound
				atoms += int(step.add)
			}
			if wFast != nil {
				fw := wFast.fast[b]
				wTags |= fw.tags
				h := wFast.out[wBase+int(fw.code)]
				wHits |= h
				if wAt < 3 {
					wAt++
					if wAt == 3 {
						wInitial = h
					}
				}
				wBase = wPrev + int(fw.s1)
				wPrev = int(fw.s2)
			}
			if wideRoll {
				roll.wide[b]++
			} else if stepRoll {
				roll.put(b)
			}
			q := j.next[int(acState)+int(op.lexAlpha)]
			acState = q & 32767
			if q >= 32768 {
				lastOutput = i
				l.prevIdent = ^(^uint64(0) << uint(i))
				l.right = 0
				seenWords := v.Words
				if s.field.Active&ProjectIslands != 0 {
					seenWords = 0
				}
				direct := l.wordState.matchOutputs(&s.plan.lex, i, true, seenWords, j.hits[acState>>(j.shift&15)])
				if direct != 0 {
					v.Bytes = i + 1
					l.accept(s, v, direct, pos+i+1)
					if i < k-1 && v.Words&t.Interior != 0 {
						st.priorMarker = true
					}
				}
			}
		}
		v.Mask[0], v.Mask[1] = mask0, mask1
		v.Surface.Flags |= surfFlags
		v.Surface.Count += count
		v.Surface.Distinct += distinct
	}
	if wideRoll {
		roll.out.Width += k
	}

	// 2. Closed-form Morphology (Atoms / Boundaries / lastKind).
	switch {
	case summary&probeNotAlpha == 0:
		v.Atoms = 1
		l.lastKind = 2
	case summary&probeNotDigit == 0:
		v.Atoms = 1
		l.lastKind = 1
	default:
		v.Atoms = atoms
		v.Boundaries |= bd
		l.lastKind = kind
	}

	// 3. Closed-form Islands & Expression state.
	b0 := chunk[0]
	if b0 < '0' || b0 > '9' {
		if s.field.Active&(ProjectGroups|ProjectIslands) != 0 {
			l.haveIdent = true
			l.identStart, l.identRaw = 0, pos
			if s.field.Active&ProjectIslands != 0 {
				l.candidate = grammarHead{valid: true}
				// If a whole-prefix WordBoundary already matched at index k-1 or earlier:
				// Note: WordBoundary matches stay in l.right until a non-ident or finish() calls l.accept!
			}
		}
	} else if summary&probeNotDigit == 0 {
		if v.Expr.State != Unsubscribed {
			if knownFinal {
				v.Expr.Numbers = 1
				v.Expr.MaxWidth = k
			} else {
				l.expr.number.start(GrammarSpan{pos, pos + k, 0, k}, b0, false)
				for i := 1; i < k; i++ {
					l.expr.number.append(10, int64(chunk[i]-'0'))
				}
			}
		} else if s.field.Active&(ProjectGroups|ProjectIslands) != 0 {
			l.haveIdent = true
			l.identStart, l.identRaw = 0, pos
			if s.field.Active&ProjectIslands != 0 {
				l.candidate = grammarHead{valid: false}
			}
		}
	} else if s.field.Active&(ProjectGroups|ProjectIslands) != 0 {
		// s.plan.expr == nil and starts with digit
		l.haveIdent = true
		l.identStart, l.identRaw = 0, pos
		if s.field.Active&ProjectIslands != 0 {
			l.candidate = grammarHead{valid: false}
		}
	}

	// 4. Flow / Terminal projections (Phrase, ExactWords, Distribution, Forms with selfMask O(1) pruning, WordPlan).
	if term != nil {
		if fp := term.phrase; fp != nil && !fp.stopped {
			for i := 0; i < k; i++ {
				if !fp.Put(chunk[i]) {
					fp.stopped = true
					break
				}
			}
		}
		if ex := term.exact; ex != nil && term.node != 0 {
			node := term.node
			ew := ex.width
			for i := 0; i < k; i++ {
				node = ex.next[int(node)*ew+int(ex.class[chunk[i]])]
				if node == 0 {
					break
				}
			}
			term.node = node
		}
		if d := term.dist; d != nil {
			for i := 0; i < k; i++ {
				d.Put(chunk[i])
			}
		}
		if fm := term.forms; fm != nil && term.state != 0 {
			term.state = fm.advanceSpanOff(term.state, chunk, mask0, mask1)
		}
		if w := term.word; w != nil {
			if wFast != nil {
				term.run.base, term.run.prev = wBase, wPrev
				term.run.span.Tags, term.run.span.Hits = wTags, wHits
				term.at, term.initial = wAt, wInitial
			} else {
				savedForms := term.forms
				term.forms = nil
				for i := 0; i < k; i++ {
					term.projectWord(chunk[i])
				}
				term.forms = savedForms
			}
		}
	}

	// 5. List / Properties listener (with linked value selfMask & limit pruning).
	if fActive != nil {
		if fActive.linkedTail != nil && fActive.source.plainTail && !c.gap {
			scan := &fActive.pair.pair
			baseAt := pos - fActive.start
			scan.linkedValue(fActive.linkedTail, b0, baseAt)
			if k > 1 {
				if !scan.object && scan.literal == 0 && scan.event.ValueID == 0 {
					scan.event.End = baseAt + k
					scan.right = false
					if scan.forms {
						spec := fActive.linkedTail.fields
						if spec.limit != 0 && k > spec.limit {
							scan.forms = false
							scan.event.Value = ListValue{}
						} else {
							tail := chunk[1:]
							if scan.formState != 0 {
								scan.formState = spec.forms.advanceSpanOff(scan.formState, tail, mask0, mask1)
							}
							if h := spec.contains; h != nil && scan.words.seen&h.last == 0 {
								wAct, wSeen := scan.words.active, scan.words.seen
								for _, b := range tail {
									wAct = (wAct<<1 | h.begin) & h.byteStep[b]
									wSeen |= wAct
								}
								scan.words.active, scan.words.seen = wAct, wSeen
							}
							if scan.marks.next < k {
								for i := 1; i < k; i++ {
									if i == scan.marks.next {
										scan.marks.consume(spec.windows, chunk[i])
										if scan.marks.next >= k {
											break
										}
									}
								}
							}
						}
					}
				} else {
					for i := 1; i < k; i++ {
						scan.linkedValue(fActive.linkedTail, chunk[i], baseAt+i)
					}
				}
			}
		} else if fActive.group.List != nil && fActive.linkedTail == nil && fActive.source.plainKey && !c.gap {
			knownAssign := knownFinal && fActive.pair.grammar.members == nil && fActive.pair.grammar.fields.table[exitByte]&listAssign != 0
			fActive.acceptPlainKeySliceAssign(chunk, pos, knownAssign)
		} else if fActive.group.List == nil && fActive.port.Properties != nil {
			fActive.acceptPlainPropKeySlice(chunk, pos)
		} else {
			for i := 0; i < k; i++ {
				fActive.put(chunk[i], pos+i, c.gap)
			}
		}
	}

	// 6. Commit lane & stream counters.
	l.ac[0] = acState
	l.prevIdent = ^(^uint64(0) << uint(k))
	if lastOutput != k-1 {
		l.right, l.suffix = 0, 0
	}
	if k >= 2 {
		st.previous = chunk[k-2]
	} else {
		st.previous = 0
	}
	l.last = chunk[k-1]
	v.Bytes = k
	v.Surface.Trimmed = k
	s.field.RawEnd = pos + k
	s.stats.RawBytes += k
	s.stats.MatcherSteps += k
	if s.joined {
		s.stats.JoinedBytes += k
		s.stats.DerivedBytes += k
	}
}

func (c *MachineCursor) consumeDelimitedMiss(edge *machineEdge, row *machineRow, id uint16, rem []byte, first byte, bounded bool) int {
	d, p := &c.delim, c.plan.delim
	if p == nil || d.bad || !d.sealed || !d.miss || d.leading || d.held != 0 || d.role != edge.delim {
		return 0
	}
	s := &c.stream
	if !s.active || s.field.Role != edge.delim || s.field.RawEnd != c.pos {
		return 0
	}
	maxScan := len(rem)
	if bounded {
		if c.remaining <= 1 {
			return 0
		}
		if c.remaining-1 < maxScan {
			maxScan = c.remaining - 1
		}
	}
	if maxScan < 2 {
		return 0
	}
	lineEnd := p.LineEnd
	beforeEnd := p.BeforeEnd
	hasBefore := beforeEnd != 0
	// A rejected delimiter candidate may extend to the end of a
	// transport unit. Commit at most one window per iteration; an
	// unbounded prescan of the remaining bytes is never required.
	var head [entryWindow]byte
	if first == lineEnd || hasBefore && first == beforeEnd {
		return 0
	}
	head[0] = first
	limit := 1
	for limit < min(maxScan, len(head)) {
		ch := rem[limit]
		if ch == lineEnd || hasBefore && ch == beforeEnd || row.table[ch] != id {
			break
		}
		head[limit] = ch
		limit++
	}
	if limit < 2 {
		return 0
	}
	sub := head[:limit:limit]
	f := c.flow
	if f != nil && f.group.List == nil && f.port.Properties == nil {
		f = nil
	}
	a := edge.delimSpan
	if edge.delimWidth != 0 && s.field.Raw.Bytes == 1 && limit >= int(edge.delimWidth) && !s.emitting() && s.sequence == nil {
		var roll *rollupState
		if s.terminalActive {
			roll = &s.raw.aggregate
		} else if x := s.listeners; x != nil {
			roll = x.raw.roll
		}
		if roll != nil && roll.plan != nil && !roll.finalized && roll.plan.wideEntropy && roll.plan.limit == int(edge.delimWidth) && roll.out.Width == 1 &&
			(!s.joined || int(edge.delimWidth) <= s.plan.limits.DerivedBytes-s.stats.DerivedBytes) {
			okWide := true
			if s.joined {
				view := s.field.Derived.View
				for j := 0; j < int(edge.delimWidth); j++ {
					ch := sub[j]
					if view != JSONView && ch == '%' || view == FormView && ch == '+' || view == JSONView && (ch < 32 || ch >= 128 || ch == '"' || ch == '\\') {
						okWide = false
						break
					}
				}
			}
			if okWide {
				roll.histogram = true
				clear(roll.wide[:])
				roll.wide[byte(roll.history)] = 1
			}
		}
	}
	for i := 0; i < limit; {
		ch := sub[i]
		if a != nil && s.field.Raw.Bytes > int(edge.delimWidth) && limit-i >= 8 && (f == nil || f.linkedTail != nil && f.source.plainTail && !c.gap) {
			wp := a.wide
			if s.joined {
				wp = a.joinedWide
			}
			if wp != nil {
				if m, _ := s.longRaw(a, wp, sub[i:], ch, c.pos, f, c.gap); m != 0 {
					i += m
					c.pos += m
					continue
				}
			}
		}
		if a != nil && (s.raw.haveIdent || s.raw.quote != 0 || s.raw.expr.number.active && ch-'0' <= 9) && a.sym[ch] != 0 && i+1 < limit && a.sym[sub[i+1]] != 0 {
			if m, _ := s.symbolSpan(a, sub[i:], ch, c.pos, f, c.gap); m != 0 {
				i += m
				c.pos += m
				continue
			}
		}
		if f != nil {
			f.put(ch, c.pos, c.gap)
		}
		s.acceptByte(ch)
		s.stats.RawBytes++
		c.pos++
		i++
	}
	return limit
}
