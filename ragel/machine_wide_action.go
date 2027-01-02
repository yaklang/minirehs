package ragel

import "math/bits"

// The destination is clipped at a physical activation boundary. The
// remaining dynamic fence is the first excessive equal-byte run. This
// fence is advanced from the last observed change, not by peeking ahead
// in the input. A different take edge never becomes part of this field.
type wideActionWindow struct {
	dst       []byte
	field     *flowField
	keep      int
	skip      *[256]bool
	live      *actionSelection
	suffix    bool
	threshold int
	toggle    byte
	last      byte
	run       int
}

func bindWideActions(x *flowField, row *wideProgram, pos, n int) (col wideActionWindow) {
	a := &x.actions
	sel := a.plan.selection
	if sel == nil || !a.deferred || x.selActive || x.selCount || a.status != 0 || x.effective != nil && x.effective.nextPhysical != pos || (x.selThreshold > 0 && row.dense[x.selToggle] != 0) {
		return
	}
	off := len(a.raw)
	limit := min(a.plan.max, sel.Minimum-1)
	if sel.sample != nil {
		limit = min(limit, sel.sample.limit-1)
	}
	n = min(n, limit-off)
	if n < 4 {
		return
	}
	col.dst = a.raw[off : off+n]
	col.field = x
	col.threshold, col.toggle = x.selThreshold, x.selToggle
	col.last, col.run = x.selLast, x.selRun
	col.keep = sel.Runs.keep
	col.skip = &sel.Runs.skip
	return
}

// One driver for the no-fork part of a wide field. The field, word,
// grammar, and selection states all stop immediately before a fence.
// Hot and exceptional transitions use the same residual and word tail.
func (s *GrammarStream) foldWideActions(a *spanProgram, row *wideProgram, d wideActionWindow, off uint16, src []byte, b byte, pos int) (int, byte) {
	l, v, x := &s.raw, &s.field.Raw, d.field
	st, t := &l.surfaceState, s.plan.surface
	r := &x.raw
	hist := &r.roll.wide
	fs, flat := r.state, r.forms.flat
	p := a.product
	at, first, hits, follow, tags := r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags

	last, change := d.last, -d.run
	if len(x.actions.raw) == 0 && d.live == nil {
		change = 0
	}
	islands := s.field.Active&ProjectIslands != 0
	var simple int
	var orBits uint64
	n, end := 0, len(d.dst)
	fence := 0
	for n < end {
		if !row.ops[b].in {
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
		op := row.dense[b]
		decimal := l.expr.number.active
		if op != 0 && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending &&
			(!decimal && (l.quote != 0 || l.haveIdent || b-'0' > 9 || v.Expr.State == Unsubscribed) ||
				decimal && l.quote == 0 && !l.haveIdent && b-'0' <= 9 && !l.expr.number.hex && !l.expr.number.exp) {
			l.right = 0
			if l.quote == 0 {
				st.maybeLine = false
				if !decimal && !l.haveIdent && s.field.Active&(ProjectGroups|ProjectIslands) != 0 {
					if islands {
						l.candidate = grammarHead{valid: b-'0' > 9}
					}
					l.identStart, l.identRaw, l.haveIdent = v.Bytes, pos+n, true
				}
			}
			mc := wideMatchCtx{runStart: n, runStartBytes: v.Bytes, pos: pos, lastOutput: -1, startHist: l.prevIdent, prior: v.Words}
			initialAt := n + 2 - int(at)
			var mask0, mask1 uint64
			// The compiled dense alphabet contains only alpha and digit.
			// After the entry edge every kind change adds one atom. A
			// digit-to-alpha edge occurs at the first switch when starting
			// with a digit and at the second when starting with an alpha.
			d0 := shapeStep[l.lastKind&31][b]
			startKind := int(b >> 6)
			previous := startKind
			var transitions int
			penultimate := l.last
			// A pair can be committed together only inside the current
			// selector interval. Both lexical outputs keep their original
			// byte offsets, including a right boundary at the pair seam.
			for !decimal && n+1 < fence {
				b1 := src[n+1]
				op1 := row.dense[b1]
				if op1 == 0 {
					break
				}
				q0 := p.steps[int(off)+int(byte(op))]
				q1 := p.steps[int(uint16(q0))+int(byte(op1))]
				off = uint16(q1)
				orBits |= op | op1
				if b != last {
					change = n
				}
				if b1 != b {
					change = n + 1
				}
				penultimate, last = b, b1
				d.dst[n], d.dst[n+1] = b, b1
				hist[b]++
				hist[b1]++
				if fs != 0 {
					fs = flat[int(fs)+int(byte(op>>40))]
					fs = flat[int(fs)+int(byte(op1>>40))]
				}
				h, h1 := int(b>>6), int(b1>>6)
				transitions += (previous ^ h) + (h ^ h1)
				previous = h1
				m0, m1 := uint64(1)<<(b&63), uint64(1)<<(b1&63)
				mask0 |= m0&(uint64(h)-1) | m1&(uint64(h1)-1)
				mask1 |= m0&-uint64(h) | m1&-uint64(h1)
				if (q0|q1)>>16 != 0 {
					hits |= byte((q0 | q1) >> 16)
					if n == initialAt {
						first = byte(q0 >> 16)
					} else if n+1 == initialAt {
						first = byte(q1 >> 16)
					}
					if q0 >= 1<<31 {
						s.longRawMatch(&mc, p.restore(uint16(q0)), n)
					}
					if q1 >= 1<<31 {
						s.longRawMatch(&mc, p.restore(off), n+1)
					}
				}
				n += 2
				if n >= fence {
					if n < len(src) {
						b = src[n]
					}
					break
				}
				b = src[n]
				op = row.dense[b]
				if op == 0 {
					break
				}
			}
			for n < fence && op != 0 {
				if b != last {
					change = n
				}
				penultimate, last = last, b
				d.dst[n] = b
				hist[b]++
				q := p.steps[int(off)+int(byte(op))]
				off = uint16(q)
				if decimal {
					l.expr.number.append(10, int64(b-'0'))
				}

				if fs != 0 {
					fs = flat[int(fs)+int(byte(op>>40))]
				}
				orBits |= op
				h := int(b >> 6)
				transitions += previous ^ h
				previous = h
				mask := uint64(1) << (b & 63)
				hi := uint64(h)
				mask0 |= mask & (hi - 1)
				mask1 |= mask & -hi
				if q>>16 != 0 {
					hits |= byte(q >> 16)
					if n == initialAt {
						first = byte(q >> 16)
					}
					if q >= 1<<31 {
						s.longRawMatch(&mc, p.restore(off), n)
					}
				}
				n++
				if n >= fence {
					if n < len(src) {
						b = src[n]
					}
					break
				}
				b = src[n]
				op = row.dense[b]
				if op == 0 || decimal && b-'0' > 9 {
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
			at = byte(min(3, int(at)+count))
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
				i := len(rs.suffix) + n
				rs.edges[i>>6][c-1] |= 1 << uint(i&63)
			}
		}
		d.dst[n] = b
		hist[b]++
		q := p.steps[int(off)+int(p.alphabet[b])]
		off = uint16(q)
		o := &row.ops[b]
		if o.code != 0 {
			hits |= byte(q >> 16)
			tags |= o.tags

			if at < 3 {
				at++
				if at == 3 {
					first = byte(q >> 16)
				}
			}
		} else {
			r.whole = false
			if o.follow {
				follow |= first
			}
			at, first = 0, 0
		}
		if fs != 0 {
			fs = flat[int(fs)+int(o.formsAlpha)]
		}
		s.foldProductSymbol(p, q, b, pos+n)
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
	v.Surface.Flags |= uint16(orBits >> 16)
	for left := a.totals; left != 0; left &= left - 1 {
		v.Surface.Totals[bits.TrailingZeros8(left)] += uint32(simple)
	}
	l.ac[0] = p.restore(off)

	r.state = fs
	r.at, r.initial, r.run.span.Hits, r.followed, r.run.span.Tags = at, first, hits, follow, tags|byte(orBits>>32)
	restoreWordTail(r, l)
	r.roll.out.Width += n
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

func (s *GrammarStream) foldProductSymbol(p *spanProduct, cell uint32, b byte, start int) {
	l, v := &s.raw, &s.field.Raw
	i := v.Bytes
	ident := s.plan.laneOps[b].ident
	if l.right != 0 {
		if !ident {
			l.accept(s, v, l.right, start)
		}
		l.right = 0
	}
	m := &v.Mask[b>>6]
	bit := uint64(1) << (b & 63)
	l.surfaceState.seen = *m&bit != 0
	*m |= bit
	d := shapeStep[l.lastKind&31][b]
	l.lastKind = d.kind
	v.Atoms += int(d.add)
	v.Boundaries |= d.bound
	l.structure(s, v, b, start, start+1)
	if cell >= 1<<31 {
		seen := v.Words
		if s.field.Active&ProjectIslands != 0 {
			seen = 0
		}
		j := s.plan.lex.combined
		direct := l.wordState.matchOutputs(&s.plan.lex, i, ident, seen, j.hits[p.restore(uint16(cell))>>(j.shift&15)])
		v.Bytes++
		if direct != 0 {
			l.accept(s, v, direct, start+1)
		}
	} else {
		l.suffix = 0
		l.pushIdent(ident)
		v.Bytes++
	}
	l.last = b
}
