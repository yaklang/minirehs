package ragel

import "math/bits"

func (s *GrammarStream) deadRetireRollup() bool {
	if x := s.listeners; x != nil {
		return x.raw.retireDead && x.raw.roll != nil && (x.raw.roll.histogram || x.raw.roll.plan == nil)
	}
	return s.terminalActive && s.raw.terminal.retireDead && (s.raw.aggregate.histogram || s.raw.aggregate.plan == nil)
}

// foldDeadActions is the retired-terminal counterpart to foldWideActions.
// Once a RetireOnDead terminal rollup has exited its alphabet or width,
// histogram, forms, and whole-word updates are provably unobservable, so
// the single pass maintains only deferred action bytes, surface facts,
// lexical words, and any active expression state.
func (s *GrammarStream) foldDeadActions(a *spanProgram, row *wideProgram, d wideActionWindow, src []byte, b byte, pos int) (int, byte) {
	l, v, x := &s.raw, &s.field.Raw, d.field
	st, t := &l.surfaceState, s.plan.surface
	hist := &x.raw.roll.wide
	j := s.plan.lex.combined
	jNext := j.next
	state := l.ac[0]

	last, change := d.last, -d.run
	if len(x.actions.raw) == 0 && d.live == nil {
		change = 0
	}
	islands := s.field.Active&ProjectIslands != 0
	activeProj := s.field.Active
	var simple int
	var surfFlags uint16
	n, end := 0, len(d.dst)
	fence := 0
	for n < end {
		op := &row.ops[b]
		if !op.in {
			break
		}
		if n >= fence {
			if b != last || d.skip[b] {
				fence = n + min(end-n, d.keep)
			} else {
				if n-change >= d.keep {
					break
				}
				fence = n + min(end-n, d.keep-(n-change))
			}
		}
		decimal := l.expr.number.active
		if op.fastIdent && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending &&
			(!decimal && (l.quote != 0 || l.haveIdent || b-'0' > 9 || v.Expr.State == Unsubscribed) ||
				decimal && l.quote == 0 && !l.haveIdent && b-'0' <= 9 && !l.expr.number.hex && !l.expr.number.exp) {
			l.right = 0
			if l.quote == 0 {
				st.maybeLine = false
				if !decimal && !l.haveIdent && activeProj&projectStruct != 0 {
					if islands || activeProj&ProjectExpression != 0 {
						l.candidate = grammarHead{valid: b-'0' > 9}
					}
					l.identStart, l.identRaw, l.haveIdent = v.Bytes, pos+n, true
				}
			}
			mc := wideMatchCtx{runStart: n, runStartBytes: v.Bytes, pos: pos, lastOutput: -1, startHist: l.prevIdent, prior: v.Words}
			var mask0, mask1 uint64
			d0 := shapeStep[l.lastKind&31][b]
			startKind := int(b >> 6)
			previous := startKind
			var transitions int
			penultimate := l.last
			for n < fence && op.fastIdent {
				if b != last {
					change = n
				}
				penultimate, last = last, b
				hist[b]++
				if decimal {
					l.expr.number.append(10, int64(b-'0'))
				}
				surfFlags |= op.surfFlags
				h := int(b >> 6)
				transitions += previous ^ h
				previous = h
				mask := uint64(1) << (b & 63)
				hi := uint64(h)
				mask0 |= mask & (hi - 1)
				mask1 |= mask & -hi
				q := jNext[int(state)+int(op.alpha)]
				state = q & 32767
				if q >= 32768 {
					s.longRawMatch(&mc, state, n)
				}
				n++
				if n >= fence {
					if n < len(src) {
						b = src[n]
					}
					break
				}
				b = src[n]
				op = &row.ops[b]
				if decimal && b-'0' > 9 {
					break
				}
			}
			count := n - mc.runStart
			if count == 1 {
				penultimate = l.last
			}
			st.previous, l.last = penultimate, last
			l.lastKind = byte(previous + 1)
			if decimal {
				l.expr.number.span.End, l.expr.number.span.RawEnd = mc.runStartBytes+count, pos+n
				if l.expr.number.point {
					l.expr.number.frac += count
				}
			}
			l.prevIdent = ^(^mc.startHist << uint(count))
			if mc.lastOutput != count-1 {
				mc.prior = v.Words
				l.right, l.suffix = 0, 0
			}
			if mc.prior&t.Interior != 0 {
				st.priorMarker = true
			}
			v.Mask[0] |= mask0
			v.Mask[1] |= mask1
			v.Boundaries |= d0.bound
			if transitions > 0 {
				v.Boundaries |= MorphBoundTypeChange
			}
			if transitions > startKind {
				v.Boundaries |= MorphBoundNumIdent
			}
			v.Atoms += int(d0.add) + transitions
			v.Bytes = mc.runStartBytes + count
			v.Surface.Trimmed = v.Bytes - st.leading
			if t.Syntax {
				for k := mc.runStartBytes | 31; k < v.Bytes; k += 32 {
					if k >= 63 {
						st.window.consider(k + 1)
					}
					st.window.prev, st.window.cur = st.window.cur, 0
				}
			}
			simple += count
			continue
		}

		if b != last {
			change = n
		}
		last = b
		if b == d.toggle && n-change+1 == d.threshold {
			if d.live == nil {
				x.selMarks = append(x.selMarks, len(x.actions.raw)+change)
			} else {
				rs := &d.live.sampler
				rs.markers = append(rs.markers, rs.n+change)
			}
		}
		if d.suffix {
			rs := &d.live.sampler
			if c := rs.plan.classes[b]; c != 0 {
				idx := len(rs.suffix) + n
				rs.edges[idx>>6][c-1] |= 1 << uint(idx&63)
			}
		}
		hist[b]++
		q := jNext[int(state)+int(op.alpha)]
		state = q & 32767
		i := v.Bytes
		ident := op.ident
		if l.right != 0 {
			if !ident {
				l.accept(s, v, l.right, pos+n)
			}
			l.right = 0
		}
		m := &v.Mask[b>>6]
		bit := uint64(1) << (b & 63)
		st.seen = *m&bit != 0
		*m |= bit
		ds := shapeStep[l.lastKind&31][b]
		l.lastKind = ds.kind
		v.Atoms += int(ds.add)
		v.Boundaries |= ds.bound
		l.structure(s, v, b, pos+n, pos+n+1)
		if q >= 32768 {
			seen := v.Words
			if islands {
				seen = 0
			}
			direct := l.wordState.matchOutputs(&s.plan.lex, i, ident, seen, j.hits[state>>(j.shift&15)])
			v.Bytes++
			if direct != 0 {
				l.accept(s, v, direct, pos+n+1)
			}
		} else {
			l.suffix = 0
			l.pushIdent(ident)
			v.Bytes++
		}
		l.last = b
		n++
		if n < len(src) {
			b = src[n]
		}
	}
	if n == 0 {
		if d.suffix {
			rs := &d.live.sampler
			rs.edges = rs.edges[:(len(rs.suffix)+63)>>6]
		}
		return 0, b
	}
	copy(d.dst[:n], src[:n])
	v.Surface.Flags |= surfFlags
	for left := a.totals; left != 0; left &= left - 1 {
		v.Surface.Totals[bits.TrailingZeros8(left)] += uint32(simple)
	}
	l.ac[0] = state
	x.raw.roll.out.Width += n
	if d.live != nil {
		d.finishLive(n, last, n-change)
	} else {
		x.selLast, x.selRun = last, n-change
		x.actions.raw = x.actions.raw[:len(x.actions.raw)+n]
	}
	if x.effective != nil {
		x.effective.nextPhysical = pos + n
	}
	s.field.RawEnd = pos + n
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	if s.joined {
		s.stats.JoinedBytes += n
		s.stats.DerivedBytes += n
	}
	return n, b
}

// longRawDeadTerminal handles retired-terminal spans when foldDeadActions
// is unavailable (e.g. active member list tail, selection overflow, or
// bounded rawAct slice). Zero histogram, forms, or word-plan updates.
func (s *GrammarStream) longRawDeadTerminal(
	a *spanProgram, row *wideProgram, src []byte, b byte, pos int,
	hist *rollupState, f *flowRuntime, member *listScan, spec *listActions,
	memberBaseOffset int, rawAct *flowField, selected *effectiveColumn,
) (int, byte) {
	l, v := &s.raw, &s.field.Raw
	histWide := &hist.wide
	j := s.plan.lex.combined
	jNext := j.next
	state := l.ac[0]
	t := s.plan.surface
	st := &l.surfaceState
	activeProj := s.field.Active
	islands := activeProj&ProjectIslands != 0
	var identRunTotal int
	var fastSurfFlags uint16
	capBytes := len(src)
	n := 0

	for n < capBytes {
		op := &row.ops[b]
		if !op.in {
			break
		}
		decimal := l.expr.number.active
		if op.fastIdent && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending &&
			(!decimal && (l.quote != 0 || l.haveIdent || b < '0' || b > '9' || v.Expr.State == Unsubscribed) ||
				decimal && l.quote == 0 && !l.haveIdent && b-'0' <= 9 && !l.expr.number.hex && !l.expr.number.exp) {
			l.right = 0
			if !decimal && l.quote == 0 {
				if !l.haveIdent && activeProj&projectStruct != 0 {
					if islands || activeProj&ProjectExpression != 0 {
						l.candidate = grammarHead{valid: b < '0' || b > '9'}
					}
					l.identStart, l.identRaw = v.Bytes, pos+n
					l.haveIdent = true
				}
				st.maybeLine = false
			} else if decimal {
				st.maybeLine = false
			}
			mc := wideMatchCtx{runStart: n, runStartBytes: v.Bytes, pos: pos, lastOutput: -1, startHist: l.prevIdent, prior: v.Words}
			var mask0, mask1 uint64
			d0 := shapeStep[l.lastKind&31][b]
			startKind := int(b >> 6)
			previous := startKind
			var transitions int
			penultimate := l.last
			last := l.last
			for n < capBytes && op.fastIdent {
				if decimal && b-'0' > 9 {
					break
				}
				if member != nil && member.forms {
					member.linkedValue(f.linkedTail, b, pos-f.start+n)
				}
				penultimate, last = last, b
				histWide[b]++
				if decimal {
					l.expr.number.append(10, int64(b-'0'))
				}
				fastSurfFlags |= op.surfFlags
				h := int(b >> 6)
				transitions += previous ^ h
				previous = h
				mask := uint64(1) << (b & 63)
				hi := uint64(h)
				mask0 |= mask & (hi - 1)
				mask1 |= mask & -hi
				q := jNext[int(state)+int(op.alpha)]
				state = q & 32767
				if q >= 32768 {
					s.longRawMatch(&mc, state, n)
				}
				if selected != nil {
					selected.selectSymbol(b)
				}
				n++
				if n == capBytes {
					break
				}
				b = src[n]
				op = &row.ops[b]
			}
			count := n - mc.runStart
			if count == 1 {
				penultimate = l.last
			}
			st.previous, l.last = penultimate, last
			l.lastKind = byte(previous + 1)
			if decimal {
				l.expr.number.span.End, l.expr.number.span.RawEnd = mc.runStartBytes+count, pos+n
				if l.expr.number.point {
					l.expr.number.frac += count
				}
			}
			l.prevIdent = ^(^mc.startHist << uint(count))
			if mc.lastOutput != count-1 {
				mc.prior = v.Words
				l.right, l.suffix = 0, 0
			}
			if mc.prior&t.Interior != 0 {
				st.priorMarker = true
			}
			v.Mask[0] |= mask0
			v.Mask[1] |= mask1
			v.Boundaries |= d0.bound
			if transitions > 0 {
				v.Boundaries |= MorphBoundTypeChange
			}
			if transitions > startKind {
				v.Boundaries |= MorphBoundNumIdent
			}
			v.Atoms += int(d0.add) + transitions
			v.Bytes = mc.runStartBytes + count
			v.Surface.Trimmed = v.Bytes - st.leading
			if t.Syntax {
				for k := mc.runStartBytes | 31; k < v.Bytes; k += 32 {
					if k >= 63 {
						st.window.consider(k + 1)
					}
					st.window.prev, st.window.cur = st.window.cur, 0
				}
			}
			identRunTotal += count
			if member != nil && !member.forms {
				member.event.End = pos - f.start + n
				member.right = false
			}
			continue
		}

		if member != nil {
			member.linkedValue(f.linkedTail, b, pos-f.start+n)
		}
		histWide[b]++
		i := v.Bytes
		ident := op.ident
		if l.right != 0 {
			if !ident {
				l.accept(s, v, l.right, pos+n)
			}
			l.right = 0
		}
		m := &v.Mask[b>>6]
		bit := uint64(1) << (b & 63)
		st.seen = *m&bit != 0
		*m |= bit
		ds := shapeStep[l.lastKind&31][b]
		l.lastKind = ds.kind
		v.Atoms += int(ds.add)
		v.Boundaries |= ds.bound
		l.structure(s, v, b, pos+n, pos+n+1)
		q := jNext[int(state)+int(op.alpha)]
		state = q & 32767
		if q >= 32768 {
			seen := v.Words
			if islands {
				seen = 0
			}
			direct := l.wordState.matchOutputs(&s.plan.lex, i, ident, seen, j.hits[state>>(j.shift&15)])
			v.Bytes++
			if direct != 0 {
				l.accept(s, v, direct, pos+n+1)
			}
		} else {
			l.suffix = 0
			l.pushIdent(ident)
			v.Bytes++
		}
		l.last = b
		if selected != nil {
			selected.selectSymbol(b)
		}
		n++
		if n < capBytes {
			b = src[n]
		}
	}
	if identRunTotal != 0 {
		v.Surface.Flags |= fastSurfFlags
		for u := a.totals; u != 0; u &= u - 1 {
			v.Surface.Totals[bits.TrailingZeros8(u)] += uint32(identRunTotal)
		}
	}
	hist.out.Width += n
	l.ac[0] = state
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
	return n, b
}
