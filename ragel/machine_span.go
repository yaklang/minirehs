package ragel

import "math/bits"

// A span advances one Take edge only. The compiler intersects the row and
// every active lexer effect. The table is empty for delimiters, counted
// punctuation, decoder introducers, and every syntax-changing symbol.
type spanProgram struct {
	universal          bool
	wide               *wideProgram
	joinedWide         *wideProgram
	forms              *ASCIIClassifier
	symMask0, symMask1 uint64
	sym                [256]uint32
	totals             uint8
	word               *WordPlan
}

func (p *MachinePlan) compileSpans() {
	var tables int
	var programs [128]*spanProgram
	visited := make([]bool, len(p.edges))
	for i := 1; i < len(p.rows); i++ {
		row := &p.rows[i]
		for _, id := range row.table {
			e := &p.edges[id]
			role := e.take
			isDelim := false
			if role == 0 && e.delim != 0 && p.delim != nil {
				role = e.delim
				isDelim = true
			}
			if role == 0 || int(e.next) != i || visited[id] {
				continue
			}
			visited[id] = true
			k := p.program(role)
			if k.terminal != nil && k.terminal.rollup != nil && k.terminal.rollup.wideEntropy && k.selection == nil && len(k.triggers) == 0 {
				if isDelim {
					e.delimWidth = uint8(k.terminal.rollup.limit)
				} else {
					e.width = uint8(k.terminal.rollup.limit)
				}
			}
			if !isDelim && k == p.fields && k.framing && k.surface == nil && k.terminal == nil && k.lex.ac[0] == nil && k.lex.ac[1] != nil && k.lex.ac[1].rowShift == 0 && len(k.lex.ac[1].fastTrans) != 0 && k.lex.modes[WordBoundary] == 0 && len(k.triggers) == 0 && k.start.forRole(role) == 0 {
				e.lexical = true
				var padID uint16
				ambiguousPad := false
				for _, pid := range row.table {
					if pid == id {
						continue
					}
					pe := &p.edges[pid]
					if pe.take == 0 && pe.delim == 0 && int(pe.next) == i && len(pe.ops) == 1 {
						o := &pe.ops[0]
						if o.kind == opPad && Role(o.arg) == role && o.require == 0 && o.exclude == 0 && o.class == 0 {
							if padID != 0 && padID != pid {
								ambiguousPad = true
								break
							}
							padID = pid
						}
					}
				}
				if !ambiguousPad {
					e.lexPadID = padID
				}
				continue
			}
			if tables >= len(programs) || k.surface == nil || k.lex.combined == nil || k.framing || k.selection != nil {
				continue
			}
			var delim *compiledDelimiter
			if isDelim {
				delim = p.delim
			}
			if compiled := compileSymbolRun(k, row, id, true, delim); compiled != nil {
				a := *compiled
				// A decoder subscription is fixed before the first symbol.
				// It cannot transition back to an untransformed role.
				dec := k.start.forRole(role) & grammarDecoders
				if dec == 0 {
					compileWide(&a, k, row, id, 0)
					if isDelim {
						a.universal = false
						if a.wide != nil {
							a.wide.disable(p.delim.LineEnd)
							if p.delim.BeforeEnd != 0 {
								a.wide.disable(p.delim.BeforeEnd)
							}
						}
					}
				} else if bits.OnesCount8(uint8(dec)) == 1 {
					compileWide(&a, k, row, id, dec)
					if isDelim && a.joinedWide != nil {
						a.joinedWide.disable(p.delim.LineEnd)
						if p.delim.BeforeEnd != 0 {
							a.joinedWide.disable(p.delim.BeforeEnd)
						}
					}
				}
				var matched *spanProgram
				for _, q := range programs[:tables] {
					if a.wide != nil && q.wide != nil && *a.wide == *q.wide {
						a.wide = q.wide
					}
					if a.joinedWide != nil && q.joinedWide != nil && *a.joinedWide == *q.joinedWide {
						a.joinedWide = q.joinedWide
					}
					if *q == a {
						matched = q
						break
					}
				}
				if matched == nil {
					copy := a
					matched = &copy
					programs[tables] = &copy
					tables++
				}
				if isDelim {
					e.delimSpan = matched
				} else {
					e.span = matched
				}
			}
		}
	}
	for idx := 1; idx < len(p.edges); idx++ {
		e := &p.edges[idx]
		if e.take == 0 || int(e.next) >= len(p.rows) || (int(e.take) < len(p.guards) && p.guards[e.take] != nil) {
			continue
		}
		target := e.next
		row := &p.rows[target]
		var foundID uint16
		ambiguous := false
		for _, lid := range row.table {
			le := &p.edges[lid]
			if le.take == e.take && le.next == target && le.lexical {
				if foundID != 0 && foundID != lid {
					ambiguous = true
					break
				}
				foundID = lid
			}
		}
		if !ambiguous && foundID != 0 {
			e.lexLoopID = foundID
		}
	}
	for idx := 1; idx < len(p.edges); idx++ {
		p.edges[idx].compileFast()
	}
	p.compileProbes(nil, nil)
}

// Advance an already-open identifier or quotation. No pending lexer action,
// observer callback or nonidentity spelling may be crossed.
func (s *GrammarStream) symbolSpan(a *spanProgram, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	return s.runSymbols(a, src, b, pos, f, gap, nil, nil, 0)
}
func (s *GrammarStream) runSymbols(a *spanProgram, src []byte, b byte, pos int, f *flowRuntime, gap bool, member *listScan, spec *listActions, offset int) (int, byte) {
	l := &s.raw
	st := &l.surfaceState
	number := &l.expr.number
	decimal := number.active
	if decimal && (l.haveIdent || l.quote != 0 || b-'0' > 9 || number.hex || number.exp || !s.joined && s.field.Derived.View != RawView) {
		return 0, b
	}
	if s.guard != nil || s.sequence != nil || s.emitting() || st.pending || st.line || st.block || st.infix || (st.utf8 != 0 && st.utf8 != 12) || l.escape || l.expr.pending || s.escape.n != 0 || s.json.remaining != 0 {
		return 0, b
	}
	if !s.joined && s.field.Derived.View != RawView {
		if member != nil {
			return 0, b
		}
		return s.pairedSymbols(a, src, b, pos, f, gap)
	}
	capBytes := len(src)
	if s.joined {
		left := s.plan.limits.DerivedBytes - s.stats.DerivedBytes
		if left < 1 {
			return 0, b
		}
		if left < len(src) {
			capBytes = left
		}
	}
	var term *flowFold
	var roll *rollupState
	var rawAct *flowField
	if x := s.listeners; x != nil {
		if x.grams.plan != nil || x.stride.p != nil {
			return 0, b
		}
		if x.actions.plan != nil && (x.effective == nil || s.field.Derived.View == RawView || s.joined) {
			probeCap := capBytes
			if probeCap > 64 {
				probeCap = 64
			}
			lim := x.fastActionPrefix(src[:probeCap], pos, true)
			if lim == 0 {
				return 0, b
			}
			capBytes = lim
			rawAct = x
		}
		term = &x.raw
	} else if s.terminalActive {
		term = &l.terminal
		roll = &l.aggregate
	}
	// Fold the terminal and shape automata into the same dispatch
	// word. A live spelling or distribution still needs its own actions.
	// A linked member without a live spelling, assignment or
	// object transition has only two automata and a positional filter.
	// Commit its right edge once at the end of the span.
	if f != nil && f.linkedTail != nil && f.source.plainTail && !gap {
		scan := &f.pair.pair
		offset = pos - f.start - scan.event.Equal - 1
		if offset > 0 && !scan.object && scan.literal == 0 && scan.event.ValueID == 0 {
			member = scan
			if scan.forms {
				spec = f.linkedTail.fields
			}
			f = nil
		}
	}
	var specFlat []uint16
	var specAlpha *[256]byte
	if spec != nil && spec.forms != nil {
		specFlat = spec.forms.flat
		specAlpha = &spec.forms.alpha
	}
	var fast *flowFold
	var fastFlat []uint16
	var fastAlpha *[256]byte
	var prevCode, base int
	var tags, hits, at, initial byte
	var fs, stepFS uint16
	keepFS := false
	w := a.word
	canFast := term != nil && w != nil && w == term.word && term.dist == nil && term.forms != nil
	if canFast && (term.exact == nil || term.node == 0) && (term.phrase == nil || term.phrase.stopped) {
		fast, term = term, nil
		fastFlat = fast.forms.flat
		fastAlpha = &fast.forms.alpha
		base, prevCode = fast.run.base, fast.run.prev
		tags, hits, at, initial = fast.run.span.Tags, fast.run.span.Hits, fast.at, fast.initial
		fs = fast.state
		stepFS = fs
		if stepFS != 0 && fastFlat != nil {
			id := uint16((uint64(stepFS) * fast.forms.magic) >> 32)
			if (a.symMask0&^fast.forms.selfMask[id][0])|(a.symMask1&^fast.forms.selfMask[id][1]) == 0 {
				keepFS = true
				stepFS = 0
			}
		}
		if fast.roll != nil {
			roll = fast.roll
		}
	}
	var wide *rollupState
	if roll != nil && roll.histogram {
		wide, roll = roll, nil
	}
	v := &s.field.Raw
	j := s.plan.lex.combined
	i := v.Bytes
	n := 0
	kind := l.lastKind
	prev, last := st.previous, l.last
	var flags uint16
	var atoms int
	var bd uint32
	var mask0, mask1 uint64
	prior := v.Words
	// Within a verified span each symbol contributes a one to the
	// lexical history. Only an output edge can consult the history.
	lastOutput := -1
	start := l.prevIdent
	state := l.ac[0]
	upgradeBreak := false
	for {
		u := a.sym[b]
		if u == 0 || decimal && b-'0' > 9 {
			break
		}
		if decimal {
			number.append(10, int64(b-'0'))
		}
		if f != nil {
			f.put(b, pos+n, gap)
		} else if spec != nil {
			at := offset + n
			if spec.limit != 0 && at >= spec.limit {
				member.forms = false
				member.event.Value = ListValue{}
				spec = nil
			} else {
				if member.formState != 0 {
					if specFlat != nil {
						member.formState = specFlat[int(member.formState)+int(specAlpha[b])]
					} else {
						member.formState = spec.forms.next[member.formState][b]
					}
				}
				if h := spec.contains; h != nil {
					member.words.step(h, b)
				}
				if at == member.marks.next {
					member.marks.consume(spec.windows, b)
				}
			}
		}
		if fast != nil {
			fw := w.fast[b]
			tags |= fw.tags
			hit := w.out[base+int(fw.code)]
			hits |= hit
			if at < 3 {
				at++
				if at == 3 {
					initial = hit
				}
			}
			base = prevCode + int(fw.s1)
			prevCode = int(fw.s2)
			if stepFS != 0 {
				if fastFlat != nil {
					stepFS = fastFlat[int(stepFS)+int(fastAlpha[b])]
				} else {
					stepFS = fast.forms.next[stepFS][b]
				}
			}
		} else if term != nil {
			term.put(b)
			if canFast && (term.exact == nil || term.node == 0) && (term.phrase == nil || term.phrase.stopped) {
				upgradeBreak = true
			}
		}
		if wide != nil {
			wide.wide[b]++
		} else if roll != nil && roll.plan != nil && !roll.finalized {
			roll.put(b)
		}
		step := shapeStep[kind&31][b]
		kind = step.kind
		bd |= step.bound
		atoms += int(step.add)
		bit := uint64(1) << (b & 63)
		hi := uint64(b >> 6)
		mask0 |= bit & (hi - 1)
		mask1 |= bit & -hi
		flags |= uint16(u)
		prev, last = last, b
		q := j.next[int(state)+int(j.alpha[b])]
		state = q & 32767
		if q >= 32768 {
			prior = v.Words
			lastOutput = n
			l.prevIdent = ^(^start << uint(n))
			l.right = 0
			seen := v.Words
			if s.field.Active&ProjectIslands != 0 {
				seen = 0
			}
			direct := l.wordState.matchOutputs(&s.plan.lex, i+n, true, seen, j.hits[state>>(j.shift&15)])
			if direct != 0 {
				v.Bytes = i + n + 1
				l.accept(s, v, direct, pos+n+1)
			}
		}
		n++
		if n == len(src) {
			break
		}
		b = src[n]
		if n == capBytes || upgradeBreak {
			break
		}
	}
	if !keepFS {
		fs = stepFS
	}
	if member != nil && n > 0 {
		member.event.End = member.event.Equal + 1 + offset + n
		member.right = false
	}
	if decimal {
		number.span.End, number.span.RawEnd = i+n, pos+n
		if number.point {
			number.frac += n
		}
	}
	if wide != nil {
		wide.out.Width += n
	}
	if fast != nil {
		fast.run.base, fast.run.prev = base, prevCode
		fast.run.span.Tags, fast.run.span.Hits, fast.at, fast.initial = tags, hits, at, initial
		fast.state = fs
	}
	l.ac[0] = state
	l.prevIdent = ^(^start << uint(n))
	if lastOutput != n-1 {
		prior = v.Words
		l.right, l.suffix = 0, 0
	}
	l.lastKind = kind
	st.previous = prev
	if l.quote == 0 {
		st.maybeLine = false
	}
	l.last = last
	v.Bytes = i + n
	v.Atoms += atoms
	v.Boundaries |= bd
	v.Mask[0] |= mask0
	v.Mask[1] |= mask1
	v.Surface.Flags |= flags
	v.Surface.Trimmed = v.Bytes - st.leading
	for u := a.totals; u != 0; u &= u - 1 {
		v.Surface.Totals[bits.TrailingZeros8(u)] += uint32(n)
	}
	t := s.plan.surface
	if prior&t.Interior != 0 {
		st.priorMarker = true
	}
	if t.Syntax {
		for k := i | 31; k < v.Bytes; k += 32 {
			if k >= 63 {
				st.window.consider(k + 1)
			}
			st.window.prev, st.window.cur = st.window.cur, 0
		}
	}
	if rawAct != nil && n > 0 {
		rawAct.commitFastActionSlice(src[:n], pos, true)
	}
	s.field.RawEnd += n
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	if s.joined {
		s.stats.JoinedBytes += n
		s.stats.DerivedBytes += n
	}
	if n < len(src) {
		b = src[n]
	}
	return n, b
}

// A dispatch lexicon with no boundary queries needs no history of the
// identifier alphabet. The caller has already committed the field begin.
func (s *GrammarStream) lexicalSpan(src []byte, row *machineRow, id, padID uint16, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	if s.guard != nil || s.sequence != nil || s.emitting() {
		return 0, b
	}
	var listener *flowFold
	var rawAct *flowField
	capBytes := len(src)
	if x := s.listeners; x != nil {
		if x.grams.plan != nil || x.stride.p != nil {
			return 0, b
		}
		if x.actions.plan != nil && (x.effective == nil || s.field.Derived.View == RawView || s.joined) {
			probeCap := len(src)
			if probeCap > 64 {
				probeCap = 64
			}
			lim := x.fastActionPrefix(src[:probeCap], pos, true)
			if lim == 0 {
				return 0, b
			}
			capBytes = lim
			rawAct = x
		}
		r := &x.raw
		if r.word != nil || r.phrase != nil || r.dist != nil || r.roll != nil || r.exact != nil || r.forms != nil {
			listener = r
		}
	}
	origSrc := src
	src = src[:capBytes]
	var propPlan *PropertyPlan
	var kOff, kNode, lastStopNode uint16
	var hasStopUpdate bool
	var nameEnd, relBase int
	if f != nil && f.group.List == nil && f.port.Properties != nil {
		if p := f.port.Properties.plan; len(p.keyFlat) != 0 {
			propPlan = p
			kNode = f.key.node
			kOff = uint16(int(kNode) * p.keys.width)
			nameEnd = f.property.NameEnd
			relBase = pos - f.start
		}
	}

	l, v := &s.raw, &s.field.Raw
	lex := &s.plan.lex
	matcher := lex.ac[1]
	fTrans := matcher.fastTrans
	mAlpha := &matcher.alpha
	rTab := &row.table
	ac, kind31 := l.ac[1], l.lastKind&31
	n := 0
	var delta int
	var bounds uint32
	var mask [4]uint64
	var suffix uint64
	lastMatchAt := -1
	words := v.Words
	var newWords uint64
	baseBytes := v.Bytes

	if propPlan == nil && f == nil && listener == nil {
		for {
			step := shapeStep[kind31][b]
			kind31 = step.slot
			delta += int(step.add)
			bounds |= step.bound
			mask[b>>6] |= uint64(1) << (b & 63)
			next := fTrans[int(ac)|int(mAlpha[b])]
			ac = next & 32767
			if next >= 32768 {
				hits := matcher.output[ac>>(matcher.outputShift&15)][0]
				direct := l.wordState.matchOutputs(lex, baseBytes+n, false, words, hits)
				suffix = l.suffix
				lastMatchAt = n
				if direct != 0 {
					words |= direct
					newWords |= direct
				}
			}
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if nextID := rTab[b]; nextID != id {
				if padID == 0 || nextID != padID {
					break
				}
				m := n + 1
				maxPad := n + 8
				if len(src) < maxPad {
					maxPad = len(src)
				}
				for m < maxPad && rTab[src[m]] == padID {
					m++
				}
				if m >= len(src) || rTab[src[m]] != id {
					break
				}
			}
		}
	} else if propPlan != nil && listener == nil && padID == 0 {
		kSym := &propPlan.keySym
		kFlat := propPlan.keyFlat
		kWidth := propPlan.keys.width
		for {
			ks := kSym[b]
			if ks < 256 {
				if kOff != 0 {
					u := kFlat[int(kOff)+int(ks)]
					kOff = uint16(u)
					kNode = uint16(u >> 16)
				}
				lastStopNode = kNode
				hasStopUpdate = true
				nameEnd = relBase + n + 1
			} else {
				f.key.node = kNode
				if hasStopUpdate {
					f.key.stop = propPlan.keys.out[lastStopNode]
					hasStopUpdate = false
				}
				f.property.NameEnd = nameEnd
				f.key.step(propPlan, &f.property, b, relBase+n, ks&propKeyTrim != 0)
				kNode = f.key.node
				kOff = uint16(int(kNode) * kWidth)
				nameEnd = f.property.NameEnd
			}
			step := shapeStep[kind31][b]
			kind31 = step.slot
			delta += int(step.add)
			bounds |= step.bound
			mask[b>>6] |= uint64(1) << (b & 63)
			next := fTrans[int(ac)|int(mAlpha[b])]
			ac = next & 32767
			if next >= 32768 {
				hits := matcher.output[ac>>(matcher.outputShift&15)][0]
				direct := l.wordState.matchOutputs(lex, baseBytes+n, false, words, hits)
				suffix = l.suffix
				lastMatchAt = n
				if direct != 0 {
					words |= direct
					newWords |= direct
				}
			}
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if rTab[b] != id {
				break
			}
		}
		f.key.node = kNode
		if hasStopUpdate {
			f.key.stop = propPlan.keys.out[lastStopNode]
		}
		f.property.NameEnd = nameEnd
	} else {
		for {
			if propPlan != nil {
				ks := propPlan.keySym[b]
				if ks < 256 {
					if kOff != 0 {
						u := propPlan.keyFlat[int(kOff)+int(ks)]
						kOff = uint16(u)
						kNode = uint16(u >> 16)
					}
					lastStopNode = kNode
					hasStopUpdate = true
					nameEnd = relBase + n + 1
				} else {
					f.key.node = kNode
					if hasStopUpdate {
						f.key.stop = propPlan.keys.out[lastStopNode]
						hasStopUpdate = false
					}
					f.property.NameEnd = nameEnd
					f.key.step(propPlan, &f.property, b, relBase+n, ks&propKeyTrim != 0)
					kNode = f.key.node
					kOff = uint16(int(kNode) * propPlan.keys.width)
					nameEnd = f.property.NameEnd
				}
			} else if f != nil {
				f.put(b, pos+n, gap)
			}
			if listener != nil {
				listener.put(b)
			}
			step := shapeStep[kind31][b]
			kind31 = step.slot
			delta += int(step.add)
			bounds |= step.bound
			mask[b>>6] |= uint64(1) << (b & 63)
			next := fTrans[int(ac)|int(mAlpha[b])]
			ac = next & 32767
			if next >= 32768 {
				hits := matcher.output[ac>>(matcher.outputShift&15)][0]
				direct := l.wordState.matchOutputs(lex, baseBytes+n, false, words, hits)
				suffix = l.suffix
				lastMatchAt = n
				if direct != 0 {
					words |= direct
					newWords |= direct
				}
			}
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if nextID := rTab[b]; nextID != id {
				if padID == 0 || nextID != padID {
					break
				}
				m := n + 1
				maxPad := n + 8
				if len(src) < maxPad {
					maxPad = len(src)
				}
				for m < maxPad && rTab[src[m]] == padID {
					m++
				}
				if m >= len(src) || rTab[src[m]] != id {
					break
				}
			}
		}
		if propPlan != nil {
			f.key.node = kNode
			if hasStopUpdate {
				f.key.stop = propPlan.keys.out[lastStopNode]
			}
			f.property.NameEnd = nameEnd
		}
	}
	v.Mask[0] |= mask[0]
	v.Mask[1] |= mask[1]
	v.Mask[2] |= mask[2]
	v.Mask[3] |= mask[3]
	if newWords != 0 {
		v.Words = words
		v.Classes |= lex.classify(newWords)
	}
	if lastMatchAt != n-1 {
		suffix = 0
	}
	v.Bytes = baseBytes + n
	v.Atoms += delta
	v.Boundaries |= bounds
	l.ac[1], l.lastKind, l.last, l.suffix = ac, morphKindRaw[src[n-1]], src[n-1], suffix
	if rawAct != nil && n > 0 {
		rawAct.commitFastActionSlice(src[:n], pos, true)
	}
	s.stats.FramingSteps += n
	s.stats.RawBytes += n
	s.field.RawEnd += n
	if n < len(origSrc) {
		b = origSrc[n]
	}
	return n, b
}

// surfaceOnlySpan scans a contiguous raw Surface-only bulk span (no lexicon,
// no terminal rollup, no islands/groups, no derived view) in one branch-lean
// loop with bulk action/selection ingestion.
func (s *GrammarStream) surfaceOnlySpan(row *machineRow, id uint16, src []byte, b byte, pos int) (int, byte) {
	x := s.listeners
	hasAct := false
	hasEff := false
	const (
		actNone = iota
		actPerByte
		actFastDeferred
		actPlainSelection
		actSelectionOverflow
	)
	actMode := actNone
	capN := len(src)
	universal := row.universal && row.table[0] == id
	if x != nil {
		if x.grams.plan != nil || x.stride.p != nil {
			return 0, b
		}
		if x.raw.word != nil || x.raw.forms != nil || x.raw.roll != nil || x.raw.exact != nil || x.raw.phrase != nil || x.raw.dist != nil {
			return 0, b
		}
		if x.effective != nil {
			if x.effective.nextPhysical != pos {
				return 0, b
			}
			hasEff = true
		}
		hasAct = x.actions.plan != nil
		if hasAct {
			if x.actions.deferred && !x.selActive && x.actions.status == 0 && x.actions.plan.selection != nil &&
				s.plan.surfaceNative != nil && s.field.Raw.Expr.State == Unsubscribed && s.escape.n != 2 {
				sel := x.actions.plan.selection
				budget := x.actions.plan.max - len(x.actions.raw)
				limit := sel.Minimum
				if sel.sample != nil && sel.sample.limit < limit {
					limit = sel.sample.limit
				}
				if rem := limit - 1 - len(x.actions.raw); rem < budget {
					budget = rem
				}
				if budget > len(src) {
					budget = len(src)
				}
				if budget >= 48 {
					if n := s.runSurfaceOnlyNativeDeferred(row, id, universal, src[:budget], x); n > 0 {
						if n < len(src) {
							b = src[n]
						}
						if hasEff {
							x.effective.nextPhysical = pos + n
						}
						s.field.RawEnd = pos + n
						s.stats.RawBytes += n
						return n, b
					}
				}
			}
			if lim := x.fastActionPrefix(src, pos, true); lim > 0 {
				actMode = actFastDeferred
				capN = lim
			} else if x.selActive && x.selection != nil {
				if x.actions.status != 0 && x.selection.plan != nil && x.selection.plan.source == nil {
					actMode = actSelectionOverflow
				} else if s.plan.surfaceNative != nil && s.field.Raw.Expr.State == Unsubscribed && s.escape.n != 2 {
					if budget := x.selection.plainSliceBudget(&x.actions, len(src)); budget >= 48 {
						if n := s.runSurfaceOnlyNativeWithRun(row, id, universal, src[:budget], x.selection); n > 0 {
							if n < len(src) {
								b = src[n]
							}
							if hasEff {
								x.effective.nextPhysical = pos + n
							}
							x.selection.sampler.putSlice(&x.actions, src[:n])
							s.field.RawEnd = pos + n
							s.stats.RawBytes += n
							return n, b
						}
					}
					if lim := x.selection.plainSliceLimit(&x.actions, src); lim > 0 {
						actMode = actPlainSelection
						capN = lim
					} else {
						actMode = actPerByte
						if capN > 32 {
							capN = 32
						}
					}
				} else if lim := x.selection.plainSliceLimit(&x.actions, src); lim > 0 {
					actMode = actPlainSelection
					capN = lim
				} else {
					actMode = actPerByte
					if capN > 32 {
						capN = 32
					}
				}
			} else if !x.selActive && x.actions.plan.selection != nil {
				actMode = actPerByte
				capN = 1
			} else if x.actions.status != 0 {
				actMode = actSelectionOverflow
			} else {
				actMode = actPerByte
			}
		}
	}
	t := s.plan.surface
	ops := &s.plan.laneOps
	l := &s.raw
	v := &s.field.Raw
	st := &l.surfaceState
	syntax := t.Syntax
	n := 0
	if actMode != actPerByte && capN >= 48 && v.Expr.State == Unsubscribed && s.escape.n != 2 && s.plan.surfaceNative != nil {
		n = s.runSurfaceOnlyNative(row, id, universal, src[:capN])
		if n > 0 {
			if n < len(src) {
				b = src[n]
			}
			switch actMode {
			case actFastDeferred:
				x.commitFastActionSlice(src[:n], pos, true)
			case actPlainSelection:
				if hasEff {
					x.effective.nextPhysical = pos + n
				}
				x.selection.submitPlainSlice(x, src[:n])
			case actSelectionOverflow:
				if hasEff {
					x.effective.nextPhysical = pos + n
				}
				if x.selActive && x.selection != nil {
					x.selection.runs.at += n
				}
				x.actions.dropped += n
			}
			s.field.RawEnd = pos + n
			s.stats.RawBytes += n
			return n, b
		}
	}
	if universal && actMode != actPerByte {
		m0, m1, m2, m3 := v.Mask[0], v.Mask[1], v.Mask[2], v.Mask[3]
		atoms := v.Atoms
		bounds := v.Boundaries
		lastKind := l.lastKind
		last := l.last
		flags := v.Surface.Flags
		trimmed := v.Surface.Trimmed
		leading := st.leading
		count := v.Surface.Count
		distinct := v.Surface.Distinct
		totals := &v.Surface.Totals
		i := v.Bytes
		for n < capN {
			if !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending && !l.expr.number.active && s.escape.n != 2 {
				winCur := st.window.cur
				seen := st.seen
				prev := st.previous
				fastStart := n
				for n < capN {
					b = src[n]
					op := &ops[b]
					if op.kind == laneSlow {
						break
					}
					bit := uint64(1) << (b & 63)
					if b < 128 {
						if b < 64 {
							seen = m0&bit != 0
							m0 |= bit
						} else {
							seen = m1&bit != 0
							m1 |= bit
						}
					} else if b < 192 {
						seen = m2&bit != 0
						m2 |= bit
					} else {
						seen = m3&bit != 0
						m3 |= bit
					}
					step := shapeStep[lastKind&31][b]
					atoms += int(step.add)
					bounds |= step.bound
					lastKind = step.kind
					prev = last
					flags |= op.surfFlags
					if syntax {
						winCur += op.win
						if i&31 == 31 {
							if i >= 63 {
								st.window.cur = winCur
								st.window.consider(i + 1)
							}
							st.window.prev = winCur
							winCur = 0
						}
					}
					if op.total0 >= 0 {
						totals[op.total0]++
						if op.total1 >= 0 {
							totals[op.total1]++
							for m := op.totalsMore; m != 0; m &= m - 1 {
								totals[bits.TrailingZeros8(m)]++
							}
						}
					}
					if op.trim {
						if trimmed == 0 {
							leading++
						}
					} else {
						trimmed = i + 1 - leading
					}
					if op.counted {
						count++
						if !seen {
							distinct++
						}
					}
					i++
					last = b
					n++
				}
				if n > fastStart {
					st.seen = seen
					st.previous = prev
					st.window.cur = winCur
					if l.quote == 0 {
						st.maybeLine = false
					}
				}
				if n >= capN {
					break
				}
			}
			// Slow byte: flush hoisted state before calling l.structure.
			b = src[n]
			bit := uint64(1) << (b & 63)
			var seen bool
			if b < 128 {
				if b < 64 {
					seen = m0&bit != 0
					m0 |= bit
				} else {
					seen = m1&bit != 0
					m1 |= bit
				}
			} else if b < 192 {
				seen = m2&bit != 0
				m2 |= bit
			} else {
				seen = m3&bit != 0
				m3 |= bit
			}
			step := shapeStep[lastKind&31][b]
			atoms += int(step.add)
			bounds |= step.bound
			lastKind = step.kind
			v.Mask[0], v.Mask[1], v.Mask[2], v.Mask[3] = m0, m1, m2, m3
			v.Atoms, v.Boundaries, l.lastKind, l.last = atoms, bounds, lastKind, last
			v.Surface.Flags, v.Surface.Trimmed, st.leading = flags, trimmed, leading
			v.Surface.Count, v.Surface.Distinct = count, distinct
			v.Bytes = i
			st.seen = seen
			l.structure(s, v, b, pos+n, pos+n+1)
			flags, trimmed, leading = v.Surface.Flags, v.Surface.Trimmed, st.leading
			count, distinct = v.Surface.Count, v.Surface.Distinct
			i++
			last = b
			n++
		}
		v.Mask[0], v.Mask[1], v.Mask[2], v.Mask[3] = m0, m1, m2, m3
		v.Atoms, v.Boundaries, l.lastKind, l.last = atoms, bounds, lastKind, last
		v.Surface.Flags, v.Surface.Trimmed, st.leading = flags, trimmed, leading
		v.Surface.Count, v.Surface.Distinct = count, distinct
		v.Bytes = i
	} else {
		for n < capN {
			b = src[n]
			if !universal && row.table[b] != id {
				break
			}
			if actMode == actPerByte {
				s.field.RawEnd = pos + n
				if hasEff {
					x.effective.nextPhysical = pos + n + 1
				}
				x.putActionByte(b)
			}
			i := v.Bytes
			bit := uint64(1) << (b & 63)
			mask := &v.Mask[b>>6]
			seen := *mask&bit != 0
			st.seen = seen
			*mask |= bit
			step := shapeStep[l.lastKind&31][b]
			v.Atoms += int(step.add)
			v.Boundaries |= step.bound
			l.lastKind = step.kind
			op := &ops[b]
			if op.kind != laneSlow && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending && !l.expr.number.active && s.escape.n != 2 {
				st.previous = l.last
				v.Surface.Flags |= op.surfFlags
				if syntax {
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
						for m := op.totalsMore; m != 0; m &= m - 1 {
							v.Surface.Totals[bits.TrailingZeros8(m)]++
						}
					}
				}
				if op.trim {
					if v.Surface.Trimmed == 0 {
						st.leading++
					}
				} else {
					v.Surface.Trimmed = i + 1 - st.leading
				}
				if op.counted {
					v.Surface.Count++
					if !seen {
						v.Surface.Distinct++
					}
				}
				if l.quote == 0 {
					st.maybeLine = false
				}
			} else {
				l.structure(s, v, b, pos+n, pos+n+1)
			}
			v.Bytes = i + 1
			l.last = b
			n++
		}
	}
	if n > 0 {
		switch actMode {
		case actFastDeferred:
			x.commitFastActionSlice(src[:n], pos, true)
		case actPlainSelection:
			if hasEff {
				x.effective.nextPhysical = pos + n
			}
			x.selection.submitPlainSlice(x, src[:n])
		case actSelectionOverflow:
			if hasEff {
				x.effective.nextPhysical = pos + n
			}
			if x.selActive && x.selection != nil {
				x.selection.runs.at += n
			}
			x.actions.dropped += n
		}
		s.field.RawEnd = pos + n
		s.stats.RawBytes += n
	}
	if n < len(src) {
		b = src[n]
	}
	return n, b
}

// surfaceWordsSpan scans a contiguous raw Surface+Words span (no terminal
// rollup, no islands/groups, no derived view) in one tight loop.
func (s *GrammarStream) surfaceWordsSpan(row *machineRow, id uint16, src []byte, b byte, pos int) (int, byte) {
	x := s.listeners
	hasAct := false
	hasEff := false
	fastAct := false
	capN := len(src)
	if x != nil {
		if x.grams.plan != nil || x.stride.p != nil {
			return 0, b
		}
		if x.raw.word != nil || x.raw.forms != nil || x.raw.roll != nil || x.raw.exact != nil || x.raw.phrase != nil || x.raw.dist != nil {
			return 0, b
		}
		if x.effective != nil {
			if x.effective.nextPhysical != pos {
				return 0, b
			}
			hasEff = true
		}
		hasAct = x.actions.plan != nil
		if hasAct {
			probeCap := len(src)
			if !row.universal {
				if sel := x.actions.plan.selection; sel != nil {
					if rem := sel.Runs.keep - x.selRun; rem > 0 {
						if probeCap > rem {
							probeCap = rem
						}
					} else if probeCap > 64 {
						probeCap = 64
					}
				} else if probeCap > 120 {
					probeCap = 120
				}
			}
			if lim := x.fastActionPrefix(src[:probeCap], pos, true); lim > 0 {
				fastAct = true
				capN = lim
			}
		}
	}
	t := s.plan.surface
	ops := &s.plan.laneOps
	lex := &s.plan.lex
	j := lex.combined
	l := &s.raw
	v := &s.field.Raw
	st := &l.surfaceState
	syntax := t.Syntax
	n := 0
	for n < capN {
		b = src[n]
		if row.table[b] != id {
			break
		}
		if hasAct && !fastAct {
			s.field.RawEnd = pos + n
			if hasEff {
				x.effective.nextPhysical = pos + n + 1
			}
			x.putActionByte(b)
		}
		i := v.Bytes
		op := &ops[b]
		if l.right != 0 {
			if !op.ident {
				l.accept(s, v, l.right, pos+n)
			}
			l.right = 0
		}
		bit := uint64(1) << (b & 63)
		mask := &v.Mask[b>>6]
		seen := *mask&bit != 0
		st.seen = seen
		*mask |= bit
		step := shapeStep[l.lastKind&31][b]
		v.Atoms += int(step.add)
		v.Boundaries |= step.bound
		l.lastKind = step.kind
		if op.kind != laneSlow && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending && !l.expr.number.active && s.escape.n != 2 {
			st.previous = l.last
			v.Surface.Flags |= op.surfFlags
			if syntax {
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
					for m := op.totalsMore; m != 0; m &= m - 1 {
						v.Surface.Totals[bits.TrailingZeros8(m)]++
					}
				}
			}
			if op.trim {
				if v.Surface.Trimmed == 0 {
					st.leading++
				}
			} else {
				v.Surface.Trimmed = i + 1 - st.leading
			}
			if op.counted {
				v.Surface.Count++
				if !seen {
					v.Surface.Distinct++
				}
			}
			if v.Words&t.Interior != 0 {
				st.priorMarker = true
			}
			if l.quote == 0 {
				st.maybeLine = false
			}
		} else {
			l.structure(s, v, b, pos+n, pos+n+1)
		}
		q := j.next[int(l.ac[0])+int(op.lexAlpha)]
		l.ac[0] = q & 32767
		var hits, direct uint64
		if q >= 32768 {
			hits = j.hits[(q&32767)>>(j.shift&15)]
		}
		if hits == 0 {
			l.suffix = 0
			l.pushIdent(op.ident)
		} else {
			direct = l.wordState.matchOutputs(lex, i, op.ident, v.Words, hits)
		}
		v.Bytes = i + 1
		if direct != 0 {
			l.accept(s, v, direct, pos+n+1)
		}
		l.last = b
		n++
	}
	if n > 0 {
		if fastAct {
			x.commitFastActionSlice(src[:n], pos, true)
		}
		s.field.RawEnd = pos + n
		s.stats.RawBytes += n
		if s.plan.framing {
			s.stats.FramingSteps += n
		} else {
			s.stats.MatcherSteps += n
		}
	}
	if n < len(src) {
		b = src[n]
	}
	return n, b
}

// Verify in place without copying into a stack buffer. If the slice reaches
// the compact width, promote directly to histogram mode. Either way, consume
// the proved in-edge non-forking prefix once without re-testing row.table.
func (c *MachineCursor) proveWidth(e *machineEdge, row *machineRow, id uint16, src []byte, b byte, f *flowRuntime) (int, byte) {
	s := &c.stream
	if !s.joined && s.field.Derived.View != RawView && !s.derived.stopped && e.span != nil {
		return 0, b
	}
	if s.sequence != nil || s.emitting() || s.joined && int(e.width) > s.plan.limits.DerivedBytes-s.stats.DerivedBytes {
		return 0, b
	}
	var roll *rollupState
	if s.terminalActive {
		roll = &s.raw.aggregate
	} else if x := s.listeners; x != nil {
		roll = x.raw.roll
	}
	if roll == nil || roll.plan == nil || roll.finalized || !roll.plan.wideEntropy || roll.plan.limit != int(e.width) || roll.out.Width != 1 {
		return 0, b
	}
	var head [entryWindow]byte
	limit := int(e.width)
	if limit >= len(head) {
		return 0, b
	}
	n := 0
	if pr := e.probe; pr != nil {
		capN := len(src)
		if limit < capN {
			capN = limit
		}
		for n < capN && pr.attr[b]&probeInNoFork != 0 {
			head[n] = b
			n++
			if n == len(src) {
				break
			}
			b = src[n]
		}
	} else {
		view := RawView
		if s.joined {
			view = s.field.Derived.View
		}
		for n < limit && row.table[b] == id {
			if view != RawView && (view != JSONView && b == '%' || view == FormView && b == '+' || view == JSONView && (b < 32 || b == '"' || b == 92)) {
				break
			}
			head[n] = b
			n++
			if n == len(src) {
				break
			}
			b = src[n]
		}
	}
	if n == limit {
		roll.histogram = true
		clear(roll.wide[:])
		roll.wide[byte(roll.history)] = 1
	}
	src = head[:n:n]
	for i := 0; i < n; {
		t := src[i]
		if a := e.span; a != nil && (s.raw.haveIdent || s.raw.quote != 0 || s.raw.expr.number.active && t-'0' <= 9) && a.sym[t] != 0 && i+1 < n && a.sym[src[i+1]] != 0 {
			if m, _ := s.symbolSpan(a, src[i:n], t, c.pos, f, c.gap); m != 0 {
				i += m
				c.pos += m
				continue
			}
		}
		if f != nil {
			f.put(t, c.pos, c.gap)
		}
		s.acceptByte(t)
		s.stats.RawBytes++
		c.pos++
		i++
	}
	return n, b
}

// An ordinary field, a delimited span and an inactive terminal projection
// share exactly the same admissible symbol alphabet. A delimiter may remove
// columns, never add them. Inactive output lanes own no terminal tables.
func compileSymbolRun(k *GrammarPlan, row *machineRow, id uint16, subscribe bool, delim *compiledDelimiter) *spanProgram {
	if k.surface == nil || k.lex.combined == nil || k.framing {
		return nil
	}
	t := k.surface
	var counts [256]uint8
	var totals uint8
	var best uint8
	for b, q := range row.table {
		if q != id || !t.plain[b] || t.Counted[b] || b == int(t.Escape) || syntaxWindowTable[b] != 0 {
			continue
		}
		if delim != nil && (byte(b) == delim.LineEnd || delim.BeforeEnd != 0 && byte(b) == delim.BeforeEnd) {
			continue
		}
		c := t.Totals[b]
		counts[c]++
		if counts[c] > best {
			best = counts[c]
			totals = c
		}
	}
	if best >= 8 {
		var a spanProgram
		a.totals = totals
		if subscribe && k.terminal != nil {
			a.word = k.terminal.word
			a.forms = k.terminal.forms
		}
		for b, q := range row.table {
			if delim != nil && (byte(b) == delim.LineEnd || delim.BeforeEnd != 0 && byte(b) == delim.BeforeEnd) {
				continue
			}
			if q == id && t.plain[b] && !t.Counted[b] && b != int(t.Escape) && syntaxWindowTable[b] == 0 && t.Totals[b] == a.totals {
				a.sym[b] = 1<<22 | uint32(t.Flags[b])
				if b < 64 {
					a.symMask0 |= uint64(1) << (uint(b) & 63)
				} else if b < 128 {
					a.symMask1 |= uint64(1) << (uint(b) & 63)
				}
				if a.word != nil {
					entry := a.word.alphabet[b]
					if entry.id() == 0 {
						a.word = nil
					} else {
						a.sym[b] |= uint32(entry.id())<<16 | uint32(entry.tags())<<24
					}
				}
			}
		}

		return &a
	}
	return nil
}
