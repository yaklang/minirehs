package ragel

import "math/bits"

func isPlainPostForkByte(view GrammarView, b byte) bool {
	if view == JSONView {
		return b >= 32 && b < 128 && b != '\\' && b != '"'
	}
	return b != '%' && (view != FormView || b != '+')
}

func isPostForkTrigger(view GrammarView, b byte) bool {
	if view == JSONView {
		return b == '\\'
	}
	return b == '%' || (view == FormView && b == '+')
}

func promoteRollupO1(r *rollupState) {
	if r.out.Width == 0 || !r.compactInit {
		clear(r.wide[:])
	} else {
		r.promote()
	}
	r.histogram = true
}

func countGuaranteedPostFork(view GrammarView, row *machineRow, id uint16, src []byte, escapeN byte, maxRaw, needDer int) (rawK, derK int) {
	capN := len(src)
	if maxRaw < capN {
		capN = maxRaw
	}
	if capN > 195 {
		capN = 195
	}
	if view != JSONView {
		escPenalty := 0
		if escapeN != 0 {
			escPenalty = 2
		}
		pcts := 0
		for rawK < capN {
			ch := src[rawK]
			if row.table[ch] != id {
				break
			}
			rawK++
			if ch == '%' {
				pcts++
			}
		}
		if needDer > 0 {
			derK = (rawK - escPenalty) - 2*pcts
			if derK < 0 {
				derK = 0
			}
		}
		return rawK, derK
	}
	for rawK < capN && row.table[src[rawK]] == id {
		rawK++
	}
	if needDer <= 0 || rawK == 0 || escapeN != 0 {
		return rawK, 0
	}
	for i := 0; i < rawK && derK < needDer; {
		ch := src[i]
		if ch >= 32 && ch < 128 && ch != '\\' && ch != '"' {
			i++
			derK++
		} else if ch == '\\' && i+1 < rawK && jsonSimpleEscapes[src[i+1]] != 0 {
			i += 2
			derK++
		} else {
			break
		}
	}
	return rawK, derK
}

func stepPostForkFold(r *flowFold, b byte) {
	if (r.phrase != nil && !r.phrase.stopped) || (r.exact != nil && r.node != 0) || r.dist != nil {
		r.put(b)
		return
	}
	if roll := r.roll; roll != nil {
		if roll.histogram {
			roll.wide[b]++
			roll.out.Width++
		} else if roll.plan != nil && !roll.finalized {
			roll.put(b)
		}
	}
	if w := r.word; w != nil {
		fw := w.fast[b]
		if fw.code != 0 {
			hit := w.out[r.run.base+int(fw.code)]
			r.run.span.Hits |= hit
			r.run.span.Tags |= fw.tags
			r.run.base = r.run.prev + int(fw.s1)
			r.run.prev = int(fw.s2)
			if r.at < 3 {
				r.at++
				if r.at == 3 {
					r.initial = hit
				}
			}
		} else {
			r.whole = false
			if w.followedBy[b>>6]&(1<<(b&63)) != 0 {
				r.followed |= r.initial
			}
			r.at, r.initial = 0, 0
			r.run.base, r.run.prev = 0, 0
		}
	}
	if fm := r.forms; fm != nil && r.state != 0 {
		if fm.flat != nil {
			r.state = fm.flat[int(r.state)+int(fm.alpha[b])]
		} else {
			r.state = fm.next[r.state][b]
		}
	}
}

func stepPostForkFoldPair(tr, td *flowFold, b byte) {
	stepPostForkFoldPairRoll(tr, td, tr.roll, td.roll, b)
}

func stepPostForkFoldPairRoll(tr, td *flowFold, hr, hd *rollupState, b byte) {
	if (tr.phrase != nil && !tr.phrase.stopped) || (tr.exact != nil && tr.node != 0) || tr.dist != nil ||
		(td.phrase != nil && !td.phrase.stopped) || (td.exact != nil && td.node != 0) || td.dist != nil ||
		tr.word != td.word || tr.forms != td.forms {
		stepPostForkFold(tr, b)
		stepPostForkFold(td, b)
		return
	}
	if hr != nil {
		if hr.histogram {
			hr.wide[b]++
			hr.out.Width++
		} else if hr.plan != nil && !hr.finalized {
			hr.put(b)
		}
	}
	if hd != nil {
		if hd.histogram {
			hd.wide[b]++
			hd.out.Width++
		} else if hd.plan != nil && !hd.finalized {
			hd.put(b)
		}
	}
	if w := tr.word; w != nil {
		fw := w.fast[b]
		if fw.code != 0 {
			c := int(fw.code)
			s1, s2 := int(fw.s1), int(fw.s2)
			hR := w.out[tr.run.base+c]
			hD := hR
			if td.run.base != tr.run.base {
				hD = w.out[td.run.base+c]
			}
			tr.run.span.Hits |= hR
			tr.run.span.Tags |= fw.tags
			tr.run.base, tr.run.prev = tr.run.prev+s1, s2
			if tr.at < 3 {
				tr.at++
				if tr.at == 3 {
					tr.initial = hR
				}
			}
			td.run.span.Hits |= hD
			td.run.span.Tags |= fw.tags
			td.run.base, td.run.prev = td.run.prev+s1, s2
			if td.at < 3 {
				td.at++
				if td.at == 3 {
					td.initial = hD
				}
			}
		} else {
			tr.whole = false
			td.whole = false
			if w.followedBy[b>>6]&(1<<(b&63)) != 0 {
				tr.followed |= tr.initial
				td.followed |= td.initial
			}
			tr.at, tr.initial, tr.run.base, tr.run.prev = 0, 0, 0, 0
			td.at, td.initial, td.run.base, td.run.prev = 0, 0, 0, 0
		}
	}
	if fm := tr.forms; fm != nil && (tr.state|td.state) != 0 {
		if fm.flat != nil {
			fa := int(fm.alpha[b])
			if tr.state != 0 {
				tr.state = fm.flat[int(tr.state)+fa]
			}
			if td.state != 0 {
				td.state = fm.flat[int(td.state)+fa]
			}
		} else {
			if tr.state != 0 {
				tr.state = fm.next[tr.state][b]
			}
			if td.state != 0 {
				td.state = fm.next[td.state][b]
			}
		}
	}
}

func stepPostForkFoldPct(r *flowFold, b1, b2 byte) {
	stepPostForkFoldPctRoll(r, r.roll, b1, b2)
}

func stepPostForkFoldPctRoll(r *flowFold, roll *rollupState, b1, b2 byte) {
	if (r.phrase != nil && !r.phrase.stopped) || (r.exact != nil && r.node != 0) || r.dist != nil {
		r.put('%')
		r.put(b1)
		r.put(b2)
		return
	}
	if roll != nil {
		if roll.histogram {
			roll.wide['%']++
			roll.wide[b1]++
			roll.wide[b2]++
			roll.out.Width += 3
		} else if roll.plan != nil && !roll.finalized {
			roll.put('%')
			roll.put(b1)
			roll.put(b2)
		}
	}
	if w := r.word; w != nil {
		a, b := w.fast[b1], w.fast[b2]
		if w.fast['%'].code != 0 || a.code == 0 || b.code == 0 {
			// projectWord also advances the forms DFA. It owns all
			// three transitions in the nonstandard alphabet case.
			r.projectWord('%')
			r.projectWord(b1)
			r.projectWord(b2)
			return
		}
		r.whole = false
		if w.followedBy[0]&(1<<'%') != 0 {
			r.followed |= r.initial
		}
		// A delimiter resets the word. These two symbols seed the
		// history for the next trigram but cannot be one themselves.
		r.run.span.Tags |= a.tags | b.tags
		r.run.base = int(a.s2) + int(b.s1)
		r.run.prev = int(b.s2)
		r.at, r.initial = 2, 0
	}
	if fm := r.forms; fm != nil && r.state != 0 {
		if fm.flat != nil {
			s := fm.flat[int(r.state)+int(fm.alpha['%'])]
			if s != 0 {
				s = fm.flat[int(s)+int(fm.alpha[b1])]
				if s != 0 {
					s = fm.flat[int(s)+int(fm.alpha[b2])]
				}
			}
			r.state = s
		} else {
			s := fm.next[r.state]['%']
			if s != 0 {
				s = fm.next[s][b1]
				if s != 0 {
					s = fm.next[s][b2]
				}
			}
			r.state = s
		}
	}
}

func (l *grammarLane) stepPostForkRawPct(s *GrammarStream, v *ViewFacts, b1, b2 byte, p0 int) bool {
	st := &l.surfaceState
	op0 := &s.plan.laneOps['%']
	op1 := &s.plan.laneOps[b1]
	op2 := &s.plan.laneOps[b2]
	if op0.trim || op1.trim || op2.trim || op1.kind == laneSlow || op2.kind == laneSlow {
		return false
	}
	utf8Ready := st.utf8 == 0 || st.utf8 == 12
	inQuote := l.quote != 0 && op0.fastInQuote && op1.fastInQuote && op2.fastInQuote && !st.line && !st.block && !st.infix && !l.escape && utf8Ready
	cleanUnquoted := false
	if !inQuote {
		cleanUnquoted = l.quote == 0 && !st.pending && !st.line && !st.block && !st.infix && utf8Ready && !l.escape &&
			!l.expr.pending && op0.lookaheadPercent &&
			v.Expr.State != Unsubscribed && s.field.Active&(ProjectGroups|ProjectIslands) != 0 &&
			s.plan.expr.ops['%'].before.code == 0
		if !cleanUnquoted {
			return false
		}
	}
	j := s.plan.lex.combined
	q0 := j.next[int(l.ac[0])+int(op0.lexAlpha)]
	q1 := j.next[int(q0&32767)+int(op1.lexAlpha)]
	q2 := j.next[int(q1&32767)+int(op2.lexAlpha)]
	if (q0 | q1 | q2) >= 32768 {
		return false
	}

	if l.right != 0 {
		l.accept(s, v, l.right, p0)
		l.right = 0
	}
	i := v.Bytes
	const bit0 = uint64(1) << '%'
	seen0 := v.Mask[0]&bit0 != 0
	v.Mask[0] |= bit0
	bit1 := uint64(1) << (b1 & 63)
	m1 := &v.Mask[b1>>6]
	seen1 := *m1&bit1 != 0
	*m1 |= bit1
	bit2 := uint64(1) << (b2 & 63)
	m2 := &v.Mask[b2>>6]
	seen2 := *m2&bit2 != 0
	*m2 |= bit2
	st.seen = seen2

	s0 := shapeStep[l.lastKind&31]['%']
	s1 := shapeStep[s0.kind&31][b1]
	s2 := shapeStep[s1.kind&31][b2]
	v.Atoms += int(s0.add) + int(s1.add) + int(s2.add)
	v.Boundaries |= s0.bound | s1.bound | s2.bound
	l.lastKind = s2.kind

	t := s.plan.surface
	v.Surface.Flags |= op0.surfFlags | op1.surfFlags | op2.surfFlags
	if t.Syntax {
		if i&31 <= 28 {
			st.window.cur += op0.win + op1.win + op2.win
		} else {
			wins := [3]uint64{op0.win, op1.win, op2.win}
			for k := 0; k < 3; k++ {
				ik := i + k
				st.window.cur += wins[k]
				if ik&31 == 31 {
					if ik >= 63 {
						st.window.consider(ik + 1)
					}
					st.window.prev, st.window.cur = st.window.cur, 0
				}
			}
		}
	}
	if op0.total0 >= 0 {
		v.Surface.Totals[op0.total0]++
		if op0.total1 >= 0 {
			v.Surface.Totals[op0.total1]++
			for m := op0.totalsMore; m != 0; m &= m - 1 {
				v.Surface.Totals[bits.TrailingZeros8(m)]++
			}
		}
	}
	if op1.total0 >= 0 {
		v.Surface.Totals[op1.total0]++
		if op1.total1 >= 0 {
			v.Surface.Totals[op1.total1]++
			for m := op1.totalsMore; m != 0; m &= m - 1 {
				v.Surface.Totals[bits.TrailingZeros8(m)]++
			}
		}
	}
	if op2.total0 >= 0 {
		v.Surface.Totals[op2.total0]++
		if op2.total1 >= 0 {
			v.Surface.Totals[op2.total1]++
			for m := op2.totalsMore; m != 0; m &= m - 1 {
				v.Surface.Totals[bits.TrailingZeros8(m)]++
			}
		}
	}
	v.Surface.Trimmed = i + 3 - st.leading
	if op0.counted {
		v.Surface.Count++
		if !seen0 {
			v.Surface.Distinct++
		}
	}
	if op1.counted {
		v.Surface.Count++
		if !seen1 {
			v.Surface.Distinct++
		}
	}
	if op2.counted {
		v.Surface.Count++
		if !seen2 {
			v.Surface.Distinct++
		}
	}
	if v.Words&t.Interior != 0 {
		st.priorMarker = true
	}
	if cleanUnquoted {
		st.maybeLine = false
		if l.expr.number.active {
			l.expr.endNumber(s, v)
		}
		if l.haveIdent {
			l.endIdentifier(s, v, p0)
			l.haveIdent = false
		}
		l.candidate.valid = false
		unbound := l.expr.value.kind == 0
		if op0.hasExprOp {
			l.expr.operation(s, v, s.plan.expr.ops['%'].opChoices, GrammarSpan{p0, p0 + 1, i, i + 1})
		} else if l.expr.top != 0 {
			l.expr.boundary(s, v)
		} else {
			l.expr.value = exprOperand{}
			l.expr.gap = 0
		}
		if !unbound {
			start := 1
			if b1 <= '9' {
				// The alphabet for an exponent or base prefix belongs
				// to this expression plan, including non-default letters.
				l.expr.number.start(GrammarSpan{p0 + 1, p0 + 2, i + 1, i + 2}, b1, false)
				if l.expr.number.take(s.plan.expr, b2, GrammarSpan{p0 + 2, p0 + 3, i + 2, i + 3}) {
					start = 0
				} else {
					l.expr.endNumber(s, v)
					start = 2
				}
			}
			if start != 0 {
				if s.field.Active&ProjectIslands != 0 {
					l.candidate = grammarHead{valid: true}
				}
				l.identStart, l.identRaw = i+start, p0+start
				l.haveIdent = true
			}
		}
	}
	st.previous = b1
	l.last = b2
	l.ac[0] = q2
	l.suffix = 0
	l.prevIdent = (l.prevIdent << 3) | 3
	v.Bytes = i + 3
	s.field.RawEnd = p0 + 3
	s.stats.MatcherSteps += 3
	return true
}

func stepPostForkTermAgg(term *flowFold, agg *rollupState, b byte) {
	term.projectWord(b)
	if agg.histogram {
		agg.wide[b]++
		agg.out.Width++
	} else if agg.plan != nil && !agg.finalized {
		agg.put(b)
	}
}

func stepPostForkFlow1(f *flowRuntime, b byte, pos int, gap bool) {
	if f.linkedTail != nil && f.source.plainTail && !gap {
		scan := &f.pair.pair
		at := pos - f.start
		i := at - scan.event.Equal - 1
		if i > 0 && !scan.object && scan.literal == 0 && scan.event.ValueID == 0 {
			p := f.linkedTail.fields
			code := p.table[b]
			if code&listTrim == 0 {
				scan.event.End = at + 1
				scan.right = code&listQuote != 0
			}
			if !scan.forms {
				return
			}
			if b >= 128 || p.limit != 0 && i >= p.limit {
				scan.forms = false
				scan.event.Value = ListValue{}
				return
			}
			if scan.formState != 0 {
				if p.forms.flat != nil {
					scan.formState = p.forms.flat[int(scan.formState)+int(p.forms.alpha[b])]
				} else {
					scan.formState = p.forms.next[scan.formState][b]
				}
			}
			if i == scan.marks.next {
				scan.marks.consume(p.windows, b)
			}
			if p.contains != nil {
				scan.words.step(p.contains, b)
			}
			return
		}
	}
	f.put(b, pos, gap)
}

const (
	pfEscNone uint8 = iota
	pfEscOpen
	pfEscClose
)

func (l *grammarLane) stepPostForkLane(s *GrammarStream, v *ViewFacts, b byte, start, end int, hasNext bool, nextB byte, escMode uint8) {
	op := &s.plan.laneOps[b]
	ident := op.ident
	if l.right != 0 {
		if !ident {
			l.accept(s, v, l.right, start)
		}
		l.right = 0
	}
	i := v.Bytes
	bit := uint64(1) << (b & 63)
	mask := &v.Mask[b>>6]
	seen := *mask&bit != 0
	st := &l.surfaceState
	st.seen = seen
	*mask |= bit
	step := shapeStep[l.lastKind&31][b]
	v.Atoms += int(step.add)
	v.Boundaries |= step.bound
	l.lastKind = step.kind

	t := s.plan.surface
	fastKind := op.kind
	if fastKind == lanePlainArg {
		if l.expr.top == 0 {
			fastKind = lanePlainPunct
		} else {
			fastKind = laneSlow
		}
	}
	inCleanQuote := l.quote != 0 && op.fastInQuote && !st.line && !st.block && !st.infix && !l.escape && (st.utf8 == 0 || st.utf8 == 12)
	cleanUnquoted := l.quote == 0 && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending
	isEscCloseCancel := escMode == pfEscClose && s.escape.unbound && v.Expr.State != Unsubscribed && cleanUnquoted
	numContinue := false
	numEnded := false
	if !inCleanQuote && !isEscCloseCancel && cleanUnquoted && l.expr.number.active {
		if !l.expr.number.hex && !l.expr.number.exp && b-'0' <= 9 {
			numContinue = true
		} else if fastKind == lanePlainSpace || (fastKind == lanePlainPunct && b != '.' && b != '+' && b != '-') {
			numEnded = true
		} else if fastKind == laneSlow && hasNext && op.lookaheadPunct && b != '.' && b != '+' && b != '-' && s.plan.noTwoByteToken(b, nextB, l.last) {
			fastKind = lanePlainPunct
			numEnded = true
		}
	}
	isEscOpenFast := false
	if !inCleanQuote && !isEscCloseCancel && !numContinue && !numEnded && fastKind == laneSlow && cleanUnquoted && !l.expr.number.active {
		if escMode == pfEscOpen && op.lookaheadPercent {
			isEscOpenFast = true
			fastKind = lanePlainPunct
		} else if hasNext && op.lookaheadPunct && s.plan.noTwoByteToken(b, nextB, l.last) {
			fastKind = lanePlainPunct
		}
	}
	if inCleanQuote || isEscCloseCancel || numContinue || numEnded || (fastKind != laneSlow && cleanUnquoted && !l.expr.number.active) {
		st.previous = l.last
		v.Surface.Flags |= op.surfFlags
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
		if isEscCloseCancel {
			st.maybeLine = false
			l.expr.number.active = false
			l.haveIdent = false
			l.candidate.valid = false
		} else if numContinue {
			st.maybeLine = false
			num := &l.expr.number
			num.append(10, int64(b-'0'))
			if num.point {
				num.frac++
			}
			num.span.End, num.span.RawEnd = i+1, end
		} else if l.quote == 0 {
			st.maybeLine = false
			if numEnded {
				l.expr.endNumber(s, v)
			}
			active := s.field.Active
			switch fastKind {
			case lanePlainAlpha:
				if !l.haveIdent && active&(ProjectGroups|ProjectIslands) != 0 {
					if active&ProjectIslands != 0 {
						l.candidate = grammarHead{valid: true}
					}
					l.identStart, l.identRaw = i, start
					l.haveIdent = true
				}
			case lanePlainDigit:
				if !l.haveIdent {
					if v.Expr.State != Unsubscribed {
						l.expr.number.start(GrammarSpan{start, end, i, i + 1}, b, false)
						l.candidate.valid = false
					} else if active&(ProjectGroups|ProjectIslands) != 0 {
						if active&ProjectIslands != 0 {
							l.candidate = grammarHead{valid: false}
						}
						l.identStart, l.identRaw = i, start
						l.haveIdent = true
					}
				}
			case lanePlainSpace:
				if active&(ProjectGroups|ProjectIslands) != 0 {
					if l.haveIdent && (v.Expr.State != Unsubscribed || active&ProjectIslands != 0) {
						l.endIdentifier(s, v, start)
					}
					l.haveIdent = false
					if v.Expr.State != Unsubscribed {
						l.expr.addGap(s, v, op.exprGap, end-start != 1)
					}
					if active&ProjectIslands != 0 && l.candidate.valid {
						if op.islandGap != 0 {
							l.candidate.gaps |= op.islandGap
						} else {
							l.candidate.valid = false
						}
					}
				}
			case lanePlainPunct:
				if active&(ProjectGroups|ProjectIslands) != 0 {
					if l.haveIdent && (v.Expr.State != Unsubscribed || active&ProjectIslands != 0) {
						l.endIdentifier(s, v, start)
					}
					l.haveIdent = false
					l.candidate.valid = false
					if v.Expr.State != Unsubscribed {
						if isEscOpenFast {
							o := &s.plan.expr.ops['%']
							s.escape.unbound = l.expr.value.kind == 0 && o.before.code == 0
						}
						if op.hasExprOp {
							l.expr.operation(s, v, s.plan.expr.ops[b].opChoices, GrammarSpan{start, end, i, i + 1})
						} else if l.expr.top != 0 {
							l.expr.boundary(s, v)
						} else {
							l.expr.value = exprOperand{}
							l.expr.gap = 0
						}
					}
				}
			}
		}
	} else {
		l.structure(s, v, b, start, end)
	}

	s.stats.MatcherSteps++
	j := s.plan.lex.combined
	q := j.next[int(l.ac[0])+int(op.lexAlpha)]
	l.ac[0] = q & 32767
	if q < 32768 {
		l.suffix = 0
		l.pushIdent(ident)
		v.Bytes = i + 1
	} else {
		seenWords := v.Words
		if s.field.Active&ProjectIslands != 0 {
			seenWords = 0
		}
		direct := l.wordState.matchOutputs(&s.plan.lex, i, ident, seenWords, j.hits[(q&32767)>>(j.shift&15)])
		v.Bytes = i + 1
		if direct != 0 {
			l.accept(s, v, direct, end)
		}
	}
	l.last = b
}

//go:noinline
func (s *GrammarStream) postForkInitRollup(view GrammarView, row *machineRow, id uint16, src []byte, remBudget int, hr, hd *rollupState) (tr, td *flowFold, outHR, outHD *rollupState) {
	if s.joined {
		wantR, wantD := false, false
		if !s.json.pending() && hr != nil && !hr.histogram && hr.plan != nil && !hr.finalized && hr.plan.wideEntropy {
			needR := hr.plan.limit + 1 - hr.out.Width
			needD := needR
			if needD > remBudget {
				needD = 0
			}
			maxScan := needR
			if needD > 0 && needD*3 > maxScan {
				maxScan = needD * 3
			}
			rawK, derK := countGuaranteedPostFork(view, row, id, src, 0, maxScan, needD)
			wantR = hr.out.Width+rawK > hr.plan.limit
			wantD = wantR && needD > 0 && hr.out.Width+derK > hr.plan.limit
			if wantD {
				promoteRollupO1(hr)
			}
		}
		s.joined = false
		if s.listeners != nil {
			s.listeners.fork()
			tr, td = &s.listeners.raw, &s.listeners.decoded
			hr, hd = tr.roll, td.roll
		}
		s.raw.forkTo(&s.derived, s)
		s.aliasRaw(view)
		if wantR && !wantD && hr != nil && !hr.histogram {
			promoteRollupO1(hr)
		}
		return tr, td, hr, hd
	}
	if !s.json.pending() {
		checkR := hr != nil && !hr.histogram && hr.plan != nil && !hr.finalized && hr.plan.wideEntropy
		checkD := hd != nil && !hd.histogram && hd.plan != nil && !hd.finalized && hd.plan.wideEntropy && remBudget > hd.plan.limit-hd.out.Width
		if checkR || checkD {
			maxScan := 0
			if checkR {
				needR := hr.plan.limit + 1 - hr.out.Width
				if needR > maxScan {
					maxScan = needR
				}
			}
			needD := 0
			if checkD {
				needD = hd.plan.limit + 1 - hd.out.Width
				if needD*3 > maxScan {
					maxScan = needD * 3
				}
			}
			rawK, derK := countGuaranteedPostFork(view, row, id, src, s.escape.n, maxScan, needD)
			if checkR && hr.out.Width+rawK > hr.plan.limit {
				promoteRollupO1(hr)
			}
			if checkD && hd.out.Width+derK > hd.plan.limit {
				promoteRollupO1(hd)
			}
		}
	}
	return nil, nil, hr, hd
}

//go:noinline
func (s *GrammarStream) postForkSlowPct(tr *flowFold, hr *rollupState, hasListeners, termAgg bool, b1, b2 byte, h1, h2 int, p0 int, has3 bool, b3 byte) {
	s.field.RawEnd = p0 + 1
	if hasListeners {
		stepPostForkFold(tr, '%')
	} else if termAgg {
		stepPostForkTermAgg(&s.raw.terminal, hr, '%')
	}
	s.raw.stepPostForkLane(s, &s.field.Raw, '%', p0, p0+1, true, b1, pfEscOpen)
	s.escape.start = p0
	s.escape.n = 1

	s.field.RawEnd = p0 + 2
	if hasListeners {
		stepPostForkFold(tr, b1)
	} else if termAgg {
		stepPostForkTermAgg(&s.raw.terminal, hr, b1)
	}
	s.escape.digit = int8(h1)
	s.raw.stepPostForkLane(s, &s.field.Raw, b1, p0+1, p0+2, true, b2, pfEscNone)
	s.escape.first, s.escape.firstAt, s.escape.high = b1, p0+1, byte(h1)<<4
	s.escape.n = 2

	s.field.RawEnd = p0 + 3
	if hasListeners {
		stepPostForkFold(tr, b2)
	} else if termAgg {
		stepPostForkTermAgg(&s.raw.terminal, hr, b2)
	}
	s.escape.digit = int8(h2)
	s.raw.stepPostForkLane(s, &s.field.Raw, b2, p0+2, p0+3, has3, b3, pfEscClose)
	s.escape.n = 0
}

//go:noinline
func (s *GrammarStream) postForkPlus(view GrammarView, row *machineRow, id uint16, src []byte, n, pos, limit int, f *flowRuntime, gap bool, hasListeners, termAgg bool, tr, td *flowFold, hr, hd *rollupState) {
	p0 := pos + n
	if f != nil {
		stepPostForkFlow1(f, '+', p0, gap)
	}
	s.field.RawEnd = p0 + 1
	if hasListeners {
		stepPostForkFold(tr, '+')
	} else if termAgg {
		stepPostForkTermAgg(&s.raw.terminal, hr, '+')
	}
	has1 := n+1 < len(src) && row.table[src[n+1]] == id
	var b1 byte
	if has1 {
		b1 = src[n+1]
	}
	s.raw.stepPostForkLane(s, &s.field.Raw, '+', p0, p0+1, has1, b1, pfEscNone)
	s.field.Derived.Boundaries |= MorphBoundDecodeDelta
	s.stats.DerivedBytes++
	if hasListeners {
		if x := s.listeners; x != nil && x.effective != nil {
			x.effective.submit(' ', p0, p0+1)
		}
		stepPostForkFold(td, ' ')
	} else if termAgg {
		stepPostForkTermAgg(&s.derived.terminal, hd, ' ')
	}
	has1Der := has1 && isPlainPostForkByte(view, b1) && s.stats.DerivedBytes < limit
	s.derived.stepPostForkLane(s, &s.field.Derived, ' ', p0, p0+1, has1Der, b1, pfEscNone)
	s.stats.RawBytes++
}

//go:noinline
func (s *GrammarStream) postForkJSONEsc(view GrammarView, row *machineRow, id uint16, src []byte, n, pos, limit int, c, val byte, f *flowRuntime, gap bool, hasListeners, termAgg bool, tr, td *flowFold, hr, hd *rollupState) {
	p0 := pos + n
	if f != nil {
		stepPostForkFlow1(f, '\\', p0, gap)
		stepPostForkFlow1(f, c, p0+1, gap)
	}
	s.field.RawEnd = p0 + 1
	if hasListeners {
		stepPostForkFold(tr, '\\')
	} else if termAgg {
		stepPostForkTermAgg(&s.raw.terminal, hr, '\\')
	}
	s.raw.stepPostForkLane(s, &s.field.Raw, '\\', p0, p0+1, true, c, pfEscNone)

	s.field.RawEnd = p0 + 2
	if hasListeners {
		stepPostForkFold(tr, c)
	} else if termAgg {
		stepPostForkTermAgg(&s.raw.terminal, hr, c)
	}
	has2 := n+2 < len(src) && row.table[src[n+2]] == id
	var b2 byte
	if has2 {
		b2 = src[n+2]
	}
	s.raw.stepPostForkLane(s, &s.field.Raw, c, p0+1, p0+2, has2, b2, pfEscNone)

	s.field.Derived.Boundaries |= MorphBoundDecodeDelta | MorphBoundEncEscape
	s.stats.DerivedBytes++
	if hasListeners {
		if x := s.listeners; x != nil && x.effective != nil {
			x.effective.submit(val, p0, p0+2)
		}
		stepPostForkFold(td, val)
	} else if termAgg {
		stepPostForkTermAgg(&s.derived.terminal, hd, val)
	}
	has2Der := has2 && isPlainPostForkByte(view, b2) && s.stats.DerivedBytes < limit
	s.derived.stepPostForkLane(s, &s.field.Derived, val, p0, p0+2, has2Der, b2, pfEscNone)
	s.stats.RawBytes += 2
}

// postForkSpan keeps a forked field (PercentView, FormView, or JSONView) inside
// a single dual-lane loop across [A-Za-z0-9]+ runs, valid %HH / + / \x escapes,
// and 1:1 ASCII punctuation without bouncing back to MachineCursor.Feed.
func (s *GrammarStream) postForkSpan(a *spanProgram, row *machineRow, id uint16, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	view := s.field.Derived.View
	if s.guard != nil || s.sequence != nil || s.emitting() || s.plan.surface == nil || s.plan.lex.combined == nil || s.plan.selection != nil || view == RawView || s.derived.stopped || s.gramDecoderActive() {
		return 0, b
	}
	if s.joined && !isPostForkTrigger(view, b) {
		return 0, b
	}
	var tr, td *flowFold
	var hr, hd *rollupState
	hasListeners := false
	termAgg := false
	hasEff := false
	if x := s.listeners; x != nil {
		if x.grams.plan != nil || x.stride.p != nil || (x.actions.plan != nil && x.effective == nil) {
			return 0, b
		}
		hasEff = x.effective != nil
		hasListeners = true
		tr, td = &x.raw, &x.decoded
		hr, hd = tr.roll, td.roll
	} else if s.terminalActive {
		termAgg = true
		hr, hd = &s.raw.aggregate, &s.derived.aggregate
	}

	limit := s.plan.limits.DerivedBytes
	remBudget := limit - s.stats.DerivedBytes

	if s.joined || (!s.json.pending() && ((hr != nil && !hr.histogram && hr.plan != nil && !hr.finalized && hr.plan.wideEntropy) || (hd != nil && !hd.histogram && hd.plan != nil && !hd.finalized && hd.plan.wideEntropy))) {
		ntr, ntd, nhr, nhd := s.postForkInitRollup(view, row, id, src, remBudget, hr, hd)
		if ntr != nil {
			tr, td = ntr, ntd
		}
		hr, hd = nhr, nhd
	}

	n := 0
	for n < len(src) && !s.derived.stopped {
		if s.escape.n != 0 || s.json.pending() {
			if f != nil {
				stepPostForkFlow1(f, b, pos+n, gap)
			}
			s.acceptByte(b)
			s.stats.RawBytes++
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if row.table[b] != id {
				break
			}
			continue
		}

		if a.sym[b] != 0 && n+1 < len(src) && a.sym[src[n+1]] != 0 {
			if k, nextB := s.pairedSymbols(a, src[n:], b, pos+n, f, gap); k != 0 {
				n += k
				if n == len(src) {
					break
				}
				b = nextB
				if row.table[b] != id {
					break
				}
				continue
			}
		}

		if view != JSONView && b == '%' && n+2 < len(src) && s.stats.DerivedBytes < limit {
			b1, b2 := src[n+1], src[n+2]
			if row.table[b1] == id && row.table[b2] == id {
				h1, h2 := unhexByte(b1), unhexByte(b2)
				if h1 >= 0 && h2 >= 0 {
					p0 := pos + n
					if f != nil {
						if f.linkedTail != nil && f.source.plainTail && !gap {
							scan := &f.pair.pair
							at := p0 - f.start
							i := at - scan.event.Equal - 1
							if i > 0 && !scan.object && scan.literal == 0 && scan.event.ValueID == 0 {
								p := f.linkedTail.fields
								if (p.table['%']|p.table[b1]|p.table[b2])&(listTrim|listQuote) == 0 {
									scan.event.End = at + 3
									scan.right = false
									if scan.forms {
										if p.limit != 0 && i+2 >= p.limit {
											scan.forms = false
											scan.event.Value = ListValue{}
										} else {
											if fs := scan.formState; fs != 0 {
												if p.forms.flat != nil {
													fs = p.forms.flat[int(fs)+int(p.forms.alpha['%'])]
													if fs != 0 {
														fs = p.forms.flat[int(fs)+int(p.forms.alpha[b1])]
														if fs != 0 {
															fs = p.forms.flat[int(fs)+int(p.forms.alpha[b2])]
														}
													}
												} else {
													fs = p.forms.next[fs]['%']
													if fs != 0 {
														fs = p.forms.next[fs][b1]
														if fs != 0 {
															fs = p.forms.next[fs][b2]
														}
													}
												}
												scan.formState = fs
											}
											if scan.marks.next <= i+2 {
												if i == scan.marks.next {
													scan.marks.consume(p.windows, '%')
												}
												if i+1 == scan.marks.next {
													scan.marks.consume(p.windows, b1)
												}
												if i+2 == scan.marks.next {
													scan.marks.consume(p.windows, b2)
												}
											}
											if h := p.contains; h != nil && scan.words.seen&h.last == 0 {
												act := (scan.words.active<<1 | h.begin) & h.byteStep['%']
												seen := scan.words.seen | act
												act = (act<<1 | h.begin) & h.byteStep[b1]
												seen |= act
												act = (act<<1 | h.begin) & h.byteStep[b2]
												scan.words.active = act
												scan.words.seen = seen | act
											}
										}
									}
								} else {
									stepPostForkFlow1(f, '%', p0, gap)
									stepPostForkFlow1(f, b1, p0+1, gap)
									stepPostForkFlow1(f, b2, p0+2, gap)
								}
							} else {
								stepPostForkFlow1(f, '%', p0, gap)
								stepPostForkFlow1(f, b1, p0+1, gap)
								stepPostForkFlow1(f, b2, p0+2, gap)
							}
						} else {
							stepPostForkFlow1(f, '%', p0, gap)
							stepPostForkFlow1(f, b1, p0+1, gap)
							stepPostForkFlow1(f, b2, p0+2, gap)
						}
					}
					has3 := n+3 < len(src) && row.table[src[n+3]] == id
					var b3 byte
					if has3 {
						b3 = src[n+3]
					}
					if (hasListeners || termAgg) && s.raw.stepPostForkRawPct(s, &s.field.Raw, b1, b2, p0) {
						if hasListeners {
							stepPostForkFoldPctRoll(tr, tr.roll, b1, b2)
						} else {
							stepPostForkFoldPctRoll(&s.raw.terminal, hr, b1, b2)
						}
					} else {
						s.postForkSlowPct(tr, hr, hasListeners, termAgg, b1, b2, h1, h2, p0, has3, b3)
					}

					decB := byte(h1<<4 | h2)
					s.field.Derived.Boundaries |= MorphBoundDecodeDelta | MorphBoundEncEscape
					s.stats.DerivedBytes++
					if hasListeners {
						if hasEff {
							s.listeners.effective.submit(decB, p0, p0+3)
						}
						stepPostForkFold(td, decB)
					} else if termAgg {
						stepPostForkTermAgg(&s.derived.terminal, hd, decB)
					}
					has3Der := has3 && isPlainPostForkByte(view, b3) && s.stats.DerivedBytes < limit
					s.derived.stepPostForkLane(s, &s.field.Derived, decB, p0, p0+3, has3Der, b3, pfEscNone)
					s.stats.RawBytes += 3
					n += 3
					if n == len(src) {
						break
					}
					b = src[n]
					if row.table[b] != id {
						break
					}
					continue
				}
			}
		}

		if view == FormView && b == '+' && s.stats.DerivedBytes < limit {
			s.postForkPlus(view, row, id, src, n, pos, limit, f, gap, hasListeners, termAgg, tr, td, hr, hd)
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if row.table[b] != id {
				break
			}
			continue
		}

		if view == JSONView && b == '\\' && n+1 < len(src) && s.stats.DerivedBytes < limit {
			c := src[n+1]
			val := jsonSimpleEscapes[c]
			if row.table[c] == id && val != 0 {
				s.postForkJSONEsc(view, row, id, src, n, pos, limit, c, val, f, gap, hasListeners, termAgg, tr, td, hr, hd)
				n += 2
				if n == len(src) {
					break
				}
				b = src[n]
				if row.table[b] != id {
					break
				}
				continue
			}
		}

		if isPlainPostForkByte(view, b) && s.stats.DerivedBytes < limit {
			p0 := pos + n
			if f != nil {
				stepPostForkFlow1(f, b, p0, gap)
			}
			s.field.RawEnd = p0 + 1
			if hasListeners {
				stepPostForkFoldPairRoll(tr, td, tr.roll, td.roll, b)
			} else if termAgg {
				stepPostForkFoldPairRoll(&s.raw.terminal, &s.derived.terminal, hr, hd, b)
			}
			has1 := n+1 < len(src) && row.table[src[n+1]] == id
			var b1 byte
			if has1 {
				b1 = src[n+1]
			}
			s.raw.stepPostForkLane(s, &s.field.Raw, b, p0, p0+1, has1, b1, pfEscNone)
			s.stats.DerivedBytes++
			if hasEff {
				s.listeners.effective.submit(b, p0, p0+1)
			}
			has1Der := has1 && isPlainPostForkByte(view, b1) && s.stats.DerivedBytes < limit
			s.derived.stepPostForkLane(s, &s.field.Derived, b, p0, p0+1, has1Der, b1, pfEscNone)
			s.stats.RawBytes++
			n++
			if n == len(src) {
				break
			}
			b = src[n]
			if row.table[b] != id {
				break
			}
			continue
		}

		// Malformed escape, \uXXXX, UTF-8, or budget boundary: step via acceptByte.
		if f != nil {
			stepPostForkFlow1(f, b, pos+n, gap)
		}
		s.acceptByte(b)
		s.stats.RawBytes++
		n++
		if n == len(src) {
			break
		}
		b = src[n]
		if row.table[b] != id {
			break
		}
	}
	return n, b
}

// After a spelling fork, advance both raw and derived lanes in lockstep
// across non-forking identifier/quoted spans. Supports diverged lastKind
// right after an escape, auto-attaching identifier state on byte 0, 3-byte
// WordPlan convergence to a single lookup per byte, and selfMask Forms skipping.
func (s *GrammarStream) pairedSymbols(a *spanProgram, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	l, d := &s.raw, &s.derived
	sr, m := &l.surfaceState, &d.surfaceState
	if a.word == nil || d.stopped || a.sym[b] == 0 ||
		l.escape || d.escape ||
		l.expr.pending || d.expr.pending ||
		sr.pending || sr.line || sr.block || sr.infix || (sr.utf8 != 0 && sr.utf8 != 12) ||
		m.pending || m.line || m.block || m.infix || (m.utf8 != 0 && m.utf8 != 12) ||
		s.json.pending() {
		return 0, b
	}
	v, u := &s.field.Raw, &s.field.Derived
	decR := l.expr.number.active
	decD := d.expr.number.active
	startDecR, startDecD := false, false
	if decR {
		if l.quote != 0 || l.haveIdent || l.expr.number.hex || l.expr.number.exp || b-'0' > 9 {
			return 0, b
		}
	} else if !l.haveIdent && l.quote == 0 && b >= '0' && b <= '9' && v.Expr.State != Unsubscribed {
		if len(src) < 2 || src[1]-'0' > 9 {
			return 0, b
		}
		startDecR = true
	}
	if decD {
		if d.quote != 0 || d.haveIdent || d.expr.number.hex || d.expr.number.exp || b-'0' > 9 {
			return 0, b
		}
	} else if !d.haveIdent && d.quote == 0 && b >= '0' && b <= '9' && u.Expr.State != Unsubscribed {
		if len(src) < 2 || src[1]-'0' > 9 {
			return 0, b
		}
		startDecD = true
	}
	decimalOnly := decR || decD || startDecR || startDecD
	active := s.field.Active
	if !decR && !startDecR && !l.haveIdent && l.quote == 0 {
		l.right = 0
		if active&(ProjectGroups|ProjectIslands) != 0 {
			if active&ProjectIslands != 0 {
				l.candidate = grammarHead{valid: b < '0' || b > '9'}
			}
			l.identStart, l.identRaw = v.Bytes, pos
			l.haveIdent = true
		}
		sr.maybeLine = false
	}
	if !decD && !startDecD && !d.haveIdent && d.quote == 0 {
		d.right = 0
		if active&(ProjectGroups|ProjectIslands) != 0 {
			if active&ProjectIslands != 0 {
				d.candidate = grammarHead{valid: b < '0' || b > '9'}
			}
			d.identStart, d.identRaw = u.Bytes, pos
			d.haveIdent = true
		}
		m.maybeLine = false
	}

	tr, td := &l.terminal, &d.terminal
	hr, hd := &l.aggregate, &d.aggregate
	var rawAct *flowField
	capSpan := len(src)
	if remaining := s.plan.limits.DerivedBytes - s.stats.DerivedBytes; remaining < 1 {
		return 0, b
	} else if remaining < capSpan {
		capSpan = remaining
	}
	if x := s.listeners; x != nil {
		if x.grams.plan != nil || x.stride.p != nil || (x.actions.plan != nil && x.effective == nil) {
			return 0, b
		}
		if x.actions.plan != nil {
			probeCap := capSpan
			if probeCap > 64 {
				probeCap = 64
			}
			lim := x.fastActionPrefix(src[:probeCap], pos, true)
			if lim == 0 {
				return 0, b
			}
			capSpan = lim
			rawAct = x
		}
		tr, td = &x.raw, &x.decoded
		hr, hd = tr.roll, td.roll
	} else if !s.terminalActive {
		return 0, b
	}
	if hr == nil || hd == nil || tr.word != a.word || td.word != a.word ||
		tr.forms == nil || td.forms == nil || tr.forms != td.forms ||
		tr.dist != nil || td.dist != nil ||
		tr.exact != nil && tr.node != 0 || td.exact != nil && td.node != 0 ||
		tr.phrase != nil && !tr.phrase.stopped || td.phrase != nil && !td.phrase.stopped {
		return 0, b
	}

	var member *listScan
	var spec *listActions
	var specFlat []uint16
	var specAlpha *[256]byte
	var memberOffset int
	if f != nil && f.linkedTail != nil && f.source.plainTail && !gap {
		scan := &f.pair.pair
		memberOffset = pos - f.start - scan.event.Equal - 1
		if memberOffset > 0 && !scan.object && scan.literal == 0 && scan.event.ValueID == 0 {
			member = scan
			if scan.forms {
				spec = f.linkedTail.fields
				if spec.forms != nil {
					specFlat = spec.forms.flat
					specAlpha = &spec.forms.alpha
				}
			}
			f = nil
		}
	}

	w, j := a.word, s.plan.lex.combined
	acR, acD := l.ac[0], d.ac[0]
	fsR, fsD := tr.state, td.state
	forms := tr.forms
	formsFlat := forms.flat
	formsAlpha := &forms.alpha
	stepFSR, stepFSD := fsR, fsD
	keepFSR, keepFSD := false, false
	if formsFlat != nil {
		if stepFSR != 0 {
			fid := uint16((uint64(stepFSR) * forms.magic) >> 32)
			if (a.symMask0&^forms.selfMask[fid][0])|(a.symMask1&^forms.selfMask[fid][1]) == 0 {
				keepFSR = true
				stepFSR = 0
			}
		}
		if stepFSD != 0 {
			fid := uint16((uint64(stepFSD) * forms.magic) >> 32)
			if (a.symMask0&^forms.selfMask[fid][0])|(a.symMask1&^forms.selfMask[fid][1]) == 0 {
				keepFSD = true
				stepFSD = 0
			}
		}
	}
	keepMemFS := false
	if spec != nil && specFlat != nil && member.formState != 0 {
		fid := uint16((uint64(member.formState) * spec.forms.magic) >> 32)
		if (a.symMask0&^spec.forms.selfMask[fid][0])|(a.symMask1&^spec.forms.selfMask[fid][1]) == 0 {
			keepMemFS = true
		}
	}
	wideR, wideD := hr.histogram, hd.histogram
	bothWide := wideR && wideD
	baseR, prevR := tr.run.base, tr.run.prev
	baseD, prevD := td.run.base, td.run.prev
	atR, initR, hitsR := tr.at, tr.initial, tr.run.span.Hits
	atD, initD, hitsD := td.at, td.initial, td.run.span.Hits
	var spanHits, tags byte
	var atomsR, atomsD, atomsCommon int
	var shapeR, shapeD, shapeCommon uint32
	var kind byte
	var flags uint16
	var mask0, mask1 uint64
	n := 0
	prior, last := l.last, l.last

	// 1. Peel up to 3 bytes until lastKind and WordPlan 2-byte trigram states converge across both lanes.
	// A dictionary output may interrupt this prefix before the two
	// histories agree. In that case the next symbol belongs to the
	// caller, and each spelling must keep its own trigram state.
	converged := false
	for {
		if n > 0 && atR >= 3 && atD >= 3 && prevR == prevD && baseR == baseD {
			converged = true
			break
		}
		op := a.sym[b]
		if op == 0 || (decimalOnly && b-'0' > 9) {
			break
		}
		alpha := int(j.alpha[b])
		nextR := j.next[int(acR)+alpha]
		nextD := nextR
		if acD != acR {
			nextD = j.next[int(acD)+alpha]
		}
		if (nextR | nextD) >= 32768 {
			break
		}
		acR, acD = nextR, nextD
		if decimalOnly {
			if n == 0 {
				if startDecR {
					l.expr.number.start(GrammarSpan{pos, pos + 1, v.Bytes, v.Bytes + 1}, b, false)
					l.candidate.valid = false
					sr.maybeLine = false
					decR = true
				} else if decR {
					l.expr.number.append(10, int64(b-'0'))
					sr.maybeLine = false
				}
				if startDecD {
					d.expr.number.start(GrammarSpan{pos, pos + 1, u.Bytes, u.Bytes + 1}, b, false)
					d.candidate.valid = false
					m.maybeLine = false
					decD = true
				} else if decD {
					d.expr.number.append(10, int64(b-'0'))
					m.maybeLine = false
				}
			} else {
				if decR {
					l.expr.number.append(10, int64(b-'0'))
				}
				if decD {
					d.expr.number.append(10, int64(b-'0'))
				}
			}
		}

		if f != nil {
			f.put(b, pos+n, gap)
		} else if spec != nil {
			mAt := memberOffset + n
			if spec.limit != 0 && mAt >= spec.limit {
				member.forms = false
				member.event.Value = ListValue{}
				spec = nil
			} else {
				if member.formState != 0 && !keepMemFS {
					if specFlat != nil {
						member.formState = specFlat[int(member.formState)+int(specAlpha[b])]
					} else {
						member.formState = spec.forms.next[member.formState][b]
					}
				}
				if h := spec.contains; h != nil {
					member.words.step(h, b)
				}
				if mAt == member.marks.next {
					member.marks.consume(spec.windows, b)
				}
			}
		}

		if bothWide {
			hr.wide[b]++
			hd.wide[b]++
		} else {
			if wideR {
				hr.wide[b]++
			} else {
				hr.put(b)
			}
			if wideD {
				hd.wide[b]++
			} else {
				hd.put(b)
			}
		}

		fw := w.fast[b]
		tags |= fw.tags
		c := int(fw.code)
		hR := w.out[baseR+c]
		hitsR |= hR
		if atR < 3 {
			atR++
			if atR == 3 {
				initR = hR
			}
		}
		baseR, prevR = prevR+int(fw.s1), int(fw.s2)

		hD := w.out[baseD+c]
		hitsD |= hD
		if atD < 3 {
			atD++
			if atD == 3 {
				initD = hD
			}
		}
		baseD, prevD = prevD+int(fw.s1), int(fw.s2)

		if (stepFSR | stepFSD) != 0 {
			if formsFlat != nil {
				fa := int(formsAlpha[b])
				if stepFSR != 0 {
					stepFSR = formsFlat[int(stepFSR)+fa]
				}
				if stepFSD != 0 {
					stepFSD = formsFlat[int(stepFSD)+fa]
				}
			} else {
				if stepFSR != 0 {
					stepFSR = forms.next[stepFSR][b]
				}
				if stepFSD != 0 {
					stepFSD = forms.next[stepFSD][b]
				}
			}
		}

		if n == 0 {
			dR := shapeStep[l.lastKind&31][b]
			dD := shapeStep[d.lastKind&31][b]
			atomsR, shapeR = int(dR.add), dR.bound
			atomsD, shapeD = int(dD.add), dD.bound
			kind = dR.kind
		} else {
			delta := shapeStep[kind&31][b]
			kind = delta.kind
			shapeCommon |= delta.bound
			atomsCommon += int(delta.add)
		}

		flags |= uint16(op)
		bit := uint64(1) << (b & 63)
		hi := uint64(b >> 6)
		mask0 |= bit & (hi - 1)
		mask1 |= bit & -hi
		prior, last = last, b
		n++
		if n == capSpan {
			if n < len(src) {
				b = src[n]
			}
			break
		}
		b = src[n]
	}

	// 2. Converged fast loop: single WordPlan lookup, zero-load morphology, selfMask Forms skip.
	if converged && a.sym[b] != 0 && (!decimalOnly || b-'0' <= 9) {
		if formsFlat != nil {
			if stepFSR != 0 {
				fid := uint16((uint64(stepFSR) * forms.magic) >> 32)
				if (a.symMask0&^forms.selfMask[fid][0])|(a.symMask1&^forms.selfMask[fid][1]) == 0 {
					fsR = stepFSR
					keepFSR = true
					stepFSR = 0
				}
			}
			if stepFSD != 0 {
				fid := uint16((uint64(stepFSD) * forms.magic) >> 32)
				if (a.symMask0&^forms.selfMask[fid][0])|(a.symMask1&^forms.selfMask[fid][1]) == 0 {
					fsD = stepFSD
					keepFSD = true
					stepFSD = 0
				}
			}
		}
		atomCommon0 := atomsCommon
		prevHi := uint64(kind - 1)
		var numIdent uint64
		if bothWide && f == nil && spec == nil && (stepFSR|stepFSD) == 0 && !decimalOnly {
			jNext := j.next
			jAlpha := &j.alpha
			wFast := &w.fast
			wOut := w.out
			sym := &a.sym
			hrWide := &hr.wide
			hdWide := &hd.wide
			for {
				op := sym[b]
				if op == 0 {
					break
				}
				alpha := int(jAlpha[b])
				nextR := jNext[int(acR)+alpha]
				nextD := nextR
				if acD != acR {
					nextD = jNext[int(acD)+alpha]
				}
				if (nextR | nextD) >= 32768 {
					break
				}
				acR, acD = nextR, nextD
				hrWide[b]++
				hdWide[b]++
				fw := wFast[b]
				tags |= fw.tags
				spanHits |= wOut[baseR+int(fw.code)]
				baseR, prevR = prevR+int(fw.s1), int(fw.s2)
				flags |= uint16(op)
				bit := uint64(1) << (b & 63)
				hi := uint64(b >> 6)
				atomsCommon += int(hi ^ prevHi)
				numIdent |= (^prevHi) & hi
				prevHi = hi
				mask0 |= bit & (hi - 1)
				mask1 |= bit & -hi
				n++
				if n == capSpan {
					if n < len(src) {
						b = src[n]
					}
					break
				}
				b = src[n]
			}
			last = src[n-1]
			if n >= 2 {
				prior = src[n-2]
			}
		} else {
			for {
				op := a.sym[b]
				if op == 0 || (decimalOnly && b-'0' > 9) {
					break
				}
				alpha := int(j.alpha[b])
				nextR := j.next[int(acR)+alpha]
				nextD := nextR
				if acD != acR {
					nextD = j.next[int(acD)+alpha]
				}
				if (nextR | nextD) >= 32768 {
					break
				}
				acR, acD = nextR, nextD
				if decimalOnly {
					if decR {
						l.expr.number.append(10, int64(b-'0'))
					}
					if decD {
						d.expr.number.append(10, int64(b-'0'))
					}
				}

				if f != nil {
					f.put(b, pos+n, gap)
				} else if spec != nil {
					mAt := memberOffset + n
					if spec.limit != 0 && mAt >= spec.limit {
						member.forms = false
						member.event.Value = ListValue{}
						spec = nil
					} else {
						if member.formState != 0 && !keepMemFS {
							if specFlat != nil {
								member.formState = specFlat[int(member.formState)+int(specAlpha[b])]
							} else {
								member.formState = spec.forms.next[member.formState][b]
							}
						}
						if h := spec.contains; h != nil {
							member.words.step(h, b)
						}
						if mAt == member.marks.next {
							member.marks.consume(spec.windows, b)
						}
					}
				}

				if bothWide {
					hr.wide[b]++
					hd.wide[b]++
				} else {
					if wideR {
						hr.wide[b]++
					} else {
						hr.put(b)
					}
					if wideD {
						hd.wide[b]++
					} else {
						hd.put(b)
					}
				}

				fw := w.fast[b]
				tags |= fw.tags
				spanHits |= w.out[baseR+int(fw.code)]
				baseR, prevR = prevR+int(fw.s1), int(fw.s2)

				if (stepFSR | stepFSD) != 0 {
					if formsFlat != nil {
						fa := int(formsAlpha[b])
						if stepFSR != 0 {
							stepFSR = formsFlat[int(stepFSR)+fa]
						}
						if stepFSD != 0 {
							stepFSD = formsFlat[int(stepFSD)+fa]
						}
					} else {
						if stepFSR != 0 {
							stepFSR = forms.next[stepFSR][b]
						}
						if stepFSD != 0 {
							stepFSD = forms.next[stepFSD][b]
						}
					}
				}

				flags |= uint16(op)
				bit := uint64(1) << (b & 63)
				hi := uint64(b >> 6)
				atomsCommon += int(hi ^ prevHi)
				numIdent |= (^prevHi) & hi
				prevHi = hi
				mask0 |= bit & (hi - 1)
				mask1 |= bit & -hi
				prior, last = last, b
				n++
				if n == capSpan {
					if n < len(src) {
						b = src[n]
					}
					break
				}
				b = src[n]
			}
		}
		kind = byte(1 + prevHi)
		if atomsCommon > atomCommon0 {
			shapeCommon |= MorphBoundTypeChange
		}
		if numIdent != 0 {
			shapeCommon |= MorphBoundNumIdent
		}
		baseD, prevD = baseR, prevR
	}

	if n == 0 {
		return 0, b
	}
	if decimalOnly {
		if decR {
			l.expr.number.span.End, l.expr.number.span.RawEnd = v.Bytes+n, pos+n
			if !startDecR && l.expr.number.point {
				l.expr.number.frac += n
			}
		}
		if decD {
			d.expr.number.span.End, d.expr.number.span.RawEnd = u.Bytes+n, pos+n
			if !startDecD && d.expr.number.point {
				d.expr.number.frac += n
			}
		}
	}
	v.Mask[0] |= mask0
	v.Mask[1] |= mask1
	u.Mask[0] |= mask0
	u.Mask[1] |= mask1
	if member != nil {
		member.event.End = member.event.Equal + 1 + memberOffset + n
		member.right = false
	}
	if n == 1 {
		m.previous = d.last
	} else {
		m.previous = prior
	}
	sr.previous = prior

	if !keepFSR {
		fsR = stepFSR
	}
	if !keepFSD {
		fsD = stepFSD
	}
	tr.state, td.state = fsR, fsD
	tr.run.span.Tags |= tags
	td.run.span.Tags |= tags
	tr.run.span.Hits = hitsR | spanHits
	td.run.span.Hits = hitsD | spanHits
	tr.at, tr.initial = atR, initR
	td.at, td.initial = atD, initD
	tr.run.base, tr.run.prev = baseR, prevR
	td.run.base, td.run.prev = baseD, prevD
	if wideR {
		hr.out.Width += n
	}
	if wideD {
		hd.out.Width += n
	}

	t := s.plan.surface
	for lane := 0; lane < 2; lane++ {
		ac := acR
		laneAtoms := atomsR + atomsCommon
		laneShape := shapeR | shapeCommon
		if lane == 1 {
			l, v, ac = d, u, acD
			laneAtoms = atomsD + atomsCommon
			laneShape = shapeD | shapeCommon
		}
		l.last, l.lastKind, l.ac[0] = last, kind, ac
		l.prevIdent = ^(^l.prevIdent << uint(n))
		l.suffix, l.right = 0, 0
		i := v.Bytes
		v.Bytes += n
		v.Atoms += laneAtoms
		v.Boundaries |= laneShape
		st := &l.surfaceState
		if l.quote == 0 {
			st.maybeLine = false
		}
		v.Surface.Flags |= flags
		v.Surface.Trimmed = v.Bytes - st.leading
		for q := a.totals; q != 0; q &= q - 1 {
			v.Surface.Totals[bits.TrailingZeros8(q)] += uint32(n)
		}
		if v.Words&t.Interior != 0 {
			st.priorMarker = true
		}
		if t.Syntax {
			for q := i | 31; q < v.Bytes; q += 32 {
				if q >= 63 {
					st.window.consider(q + 1)
				}
				st.window.prev, st.window.cur = st.window.cur, 0
			}
		}
	}
	if rawAct != nil && n > 0 {
		rawAct.commitFastActionSlice(src[:n], pos, true)
	}
	s.field.RawEnd += n
	s.stats.RawBytes += n
	s.stats.DerivedBytes += n
	s.stats.MatcherSteps += n * 2
	if n < len(src) {
		b = src[n]
	}
	return n, b
}
