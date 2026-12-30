package ragel

import "math/bits"

// A span advances one Take edge only. The compiler intersects the row and
// every active lexer effect. The table is empty for delimiters, counted
// punctuation, decoder introducers, and every syntax-changing symbol.
type spanProgram struct {
	universal bool
	wide      *wideProgram
	sym       [256]uint32
	totals    uint8
	word      *WordPlan
}

func (p *MachinePlan) compileSpans() {
	var tables int
	var programs [128]*spanProgram
	visited := make([]bool, len(p.edges))
	for i := 1; i < len(p.rows); i++ {
		row := &p.rows[i]
		for _, id := range row.table {
			e := &p.edges[id]
			if e.take == 0 || int(e.next) != i || visited[id] {
				continue
			}
			visited[id] = true
			k := p.program(e.take)
			if k.terminal != nil && k.terminal.rollup != nil && k.terminal.rollup.wideEntropy && k.selection == nil && len(k.triggers) == 0 {
				e.width = uint8(k.terminal.rollup.limit)
			}
			if k == p.fields && k.framing && k.surface == nil && k.terminal == nil && k.lex.ac[0] == nil && k.lex.ac[1] != nil && k.lex.ac[1].rowShift == 0 && len(k.lex.ac[1].fastTrans) != 0 && k.lex.modes[WordBoundary] == 0 && len(k.triggers) == 0 && k.start.forRole(e.take) == 0 {
				e.lexical = true
				continue
			}
			if tables >= len(programs) || k.surface == nil || k.lex.combined == nil || k.framing || k.selection != nil {
				continue
			}
			t := k.surface
			var counts [256]uint8
			var totals uint8
			var best uint8
			for b, q := range row.table {
				if q != id || !t.plain[b] || t.Counted[b] || b == int(t.Escape) || syntaxWindowTable[b] != 0 {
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
				if k.terminal != nil {
					a.word = k.terminal.word
				}
				for b, q := range row.table {
					if q == id && t.plain[b] && !t.Counted[b] && b != int(t.Escape) && syntaxWindowTable[b] == 0 && t.Totals[b] == a.totals {
						a.sym[b] = 1<<22 | uint32(t.Flags[b])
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
				// A decoder subscription is fixed before the first symbol.
				// It cannot transition back to an untransformed role.
				if k.start.forRole(e.take)&grammarDecoders == 0 {
					compileWide(&a, k, row, id)
				}
				for _, q := range programs[:tables] {
					if a.wide != nil && q.wide != nil && *a.wide == *q.wide {
						a.wide = q.wide
					}
					if *q == a {
						e.span = q
						break
					}
				}
				if e.span == nil {
					copy := a
					e.span = &copy
					programs[tables] = &copy
					tables++
				}
			}
		}
	}
}

// Advance an already-open identifier or quotation. No pending lexer action,
// observer callback or nonidentity spelling may be crossed.
func (s *GrammarStream) symbolSpan(a *spanProgram, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	l := &s.raw
	st := &l.surfaceState
	number := &l.expr.number
	decimal := number.active
	if decimal && (l.haveIdent || l.quote != 0 || b-'0' > 9 || number.hex || number.exp || !s.joined && s.field.Derived.View != RawView) {
		return 0, b
	}
	if s.guard != nil || s.sequence != nil || s.emitting() || st.pending || st.line || st.block || st.infix || st.utf8 != 0 || l.escape || l.expr.pending || s.escape.n != 0 || s.json.remaining != 0 {
		return 0, b
	}
	if !s.joined && s.field.Derived.View != RawView {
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
	if x := s.listeners; x != nil {
		if x.actions.plan != nil || x.grams.plan != nil || x.stride.p != nil {
			return 0, b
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
	var member *listScan
	var spec *listActions
	var offset int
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
	var fast *flowFold
	var prevCode, base int
	var tags, hits, at, initial byte
	var fs uint16
	w := a.word
	if term != nil && w != nil && w == term.word && (term.exact == nil || term.node == 0) && term.dist == nil && (term.phrase == nil || term.phrase.stopped) && term.forms != nil {
		fast, term = term, nil
		base, prevCode = fast.run.base, fast.run.prev
		tags, hits, at, initial = fast.run.span.Tags, fast.run.span.Hits, fast.at, fast.initial
		fs = fast.state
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
	prior := v.Words
	// Within a verified span each symbol contributes a one to the
	// lexical history. Only an output edge can consult the history.
	lastOutput := -1
	start := l.prevIdent
	state := l.ac[0]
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
					member.formState = spec.forms.next[member.formState][b]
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
			code := int((u >> 16) & 63)
			tags |= byte(u >> 24)
			hit := w.out[base+code]
			hits |= hit
			if at < 3 {
				at++
				if at == 3 {
					initial = hit
				}
			}
			base = (prevCode + code) * w.stride
			prevCode = code * w.stride
			if fs != 0 {
				fs = fast.forms.next[fs][b]
			}
		} else if term != nil {
			term.put(b)
		}
		if wide != nil {
			wide.wide[b]++
		} else if roll != nil && roll.plan != nil {
			roll.put(b)
		}
		step := shapeStep[kind&31][b]
		kind = step.kind
		bd |= step.bound
		atoms += int(step.add)
		v.Mask[b>>6] |= uint64(1) << (b & 63)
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
		if n == capBytes {
			break
		}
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
	s.field.RawEnd += n
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	if s.joined {
		s.stats.JoinedBytes += n
		s.stats.DerivedBytes += n
	}
	return n, b
}

// A dispatch lexicon with no boundary queries needs no history of the
// identifier alphabet. The caller has already committed the field begin.
func (s *GrammarStream) lexicalSpan(src []byte, row *machineRow, id uint16, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	if s.guard != nil || s.sequence != nil || s.emitting() {
		return 0, b
	}
	var listener *flowFold
	if x := s.listeners; x != nil {
		if x.actions.plan != nil || x.grams.plan != nil || x.stride.p != nil {
			return 0, b
		}
		r := &x.raw
		if r.word != nil || r.phrase != nil || r.dist != nil || r.roll != nil || r.exact != nil || r.forms != nil {
			listener = r
		}
	}
	l, v := &s.raw, &s.field.Raw
	lex := &s.plan.lex
	matcher := lex.ac[1]
	ac, kind := l.ac[1], l.lastKind
	n := 0
	var delta int
	var bounds uint32
	var suffix uint64
	last := l.last
	for {
		if f != nil {
			f.put(b, pos+n, gap)
		}
		if listener != nil {
			listener.put(b)
		}
		last = b
		step := shapeStep[kind&31][b]
		delta += int(step.add)
		bounds |= step.bound
		kind = step.kind
		v.Mask[b>>6] |= uint64(1) << (b & 63)
		next := matcher.fastTrans[int(ac)|int(matcher.alpha[b])]
		ac = next & 32767
		suffix = 0
		if next >= 32768 {
			hits := matcher.output[ac>>(matcher.outputShift&15)][0]
			direct := l.wordState.matchOutputs(lex, v.Bytes+n, false, v.Words, hits)
			suffix = l.suffix
			if direct != 0 {
				v.Words |= direct
				v.Classes |= lex.classify(direct)
			}
		}
		n++
		if n == len(src) {
			break
		}
		b = src[n]
		if row.table[b] != id {
			break
		}
	}
	v.Bytes += n
	v.Atoms += delta
	v.Boundaries |= bounds
	l.ac[1], l.lastKind, l.last, l.suffix = ac, kind, last, suffix
	s.stats.FramingSteps += n
	s.stats.RawBytes += n
	s.field.RawEnd += n
	return n, b
}

// A private bounded register queue keeps the input read cursor monotone.
// Stop at the first change of edge or spelling. If this loop proves that
// every possible submission exceeds the compact width, the short sketch,
// split counters and windows cannot be observed. Entropy remains exact.
func (c *MachineCursor) proveWidth(e *machineEdge, row *machineRow, id uint16, src []byte, b byte, f *flowRuntime) (int, byte) {
	s := &c.stream
	if s.sequence != nil || s.emitting() || s.joined && int(e.width) > s.plan.limits.DerivedBytes-s.stats.DerivedBytes {
		return 0, b
	}
	var roll *rollupState
	if s.terminalActive {
		roll = &s.raw.aggregate
	} else if x := s.listeners; x != nil {
		roll = x.raw.roll
	}
	if roll == nil || roll.plan == nil || !roll.plan.wideEntropy || roll.plan.limit != int(e.width) || roll.out.Width != 1 {
		return 0, b
	}
	var future [64]byte
	view := RawView
	if s.joined {
		view = s.field.Derived.View
	}
	n := 0
	for n < int(e.width) && row.table[b] == id {
		if view != RawView && (view != JSONView && b == '%' || view == FormView && b == '+' || view == JSONView && (b < 32 || b == '"' || b == 92)) {
			break
		}
		future[n] = b
		n++
		if n == len(src) {
			break
		}
		b = src[n]
	}
	if n == int(e.width) {
		roll.histogram = true
		clear(roll.wide[:])
		roll.wide[byte(roll.history)] = 1
	}
	for i := 0; i < n; {
		t := future[i]
		if a := e.span; a != nil && (s.raw.haveIdent || s.raw.quote != 0 || s.raw.expr.number.active && t-'0' <= 9) && a.sym[t] != 0 && n-i >= 3 {
			if m, _ := s.symbolSpan(a, future[i:n], t, c.pos, f, c.gap); m != 0 {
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
