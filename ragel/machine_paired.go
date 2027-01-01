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
		} else if roll.plan != nil {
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
		} else if hr.plan != nil {
			hr.put(b)
		}
	}
	if hd != nil {
		if hd.histogram {
			hd.wide[b]++
			hd.out.Width++
		} else if hd.plan != nil {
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
		} else if roll.plan != nil {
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
			v.Expr.State != Unsubscribed && s.field.Active&projectStruct != 0 &&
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

	// A validated escape begins with punctuation, followed by two
	// ASCII hex symbols. Only the digit/letter transition inside the
	// pair varies. The percent always creates its own atom, and the
	// first hex digit always changes kind. Neither nibble scores in
	// the syntax window, even when the triple straddles a block.
	k1, k2 := b1>>6, b2>>6
	v.Atoms += 2 + int(k1^k2)
	v.Boundaries |= morphASCIIBound['%'] | MorphBoundTypeChange | uint32(k2&^k1)*MorphBoundNumIdent
	l.lastKind = morphKindDigit + k2
	t := s.plan.surface
	v.Surface.Flags |= op0.surfFlags | op1.surfFlags | op2.surfFlags
	if t.Syntax {
		st.window.cur += op0.win
		if i&31 >= 29 {
			if end := (i | 31) + 1; end >= 64 {
				st.window.consider(end)
			}
			st.window.prev, st.window.cur = st.window.cur, 0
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
		if !unbound && op0.hasExprOp {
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
				if b2 <= '9' {
					// The two validated decimal digits cannot overflow.
					num := &l.expr.number
					num.value, num.digits = int64(b1-'0')*10+int64(b2-'0'), 2
					num.span.RawEnd, num.span.End = p0+3, i+3
					start = 0
				} else if l.expr.number.take(s.plan.expr, b2, GrammarSpan{p0 + 2, p0 + 3, i + 2, i + 3}) {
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
	} else if agg.plan != nil {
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
				if !l.haveIdent && active&projectStruct != 0 {
					if active&(ProjectIslands|ProjectExpression) != 0 {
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
					} else if active&projectStruct != 0 {
						if active&(ProjectIslands|ProjectExpression) != 0 {
							l.candidate = grammarHead{valid: false}
						}
						l.identStart, l.identRaw = i, start
						l.haveIdent = true
					}
				}
			case lanePlainSpace:
				if active&projectStruct != 0 {
					if l.haveIdent && (v.Expr.State != Unsubscribed || active&ProjectIslands != 0) {
						l.endIdentifier(s, v, start)
					}
					l.haveIdent = false
					if v.Expr.State != Unsubscribed {
						l.expr.addGap(s, v, op.exprGap, end-start != 1)
					}
					if active&(ProjectIslands|ProjectExpression) != 0 && l.candidate.valid {
						if op.islandGap != 0 {
							l.candidate.gaps |= op.islandGap
						} else {
							l.candidate.valid = false
						}
					}
				}
			case lanePlainPunct:
				if active&projectStruct != 0 {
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
func (s *GrammarStream) postForkInitRollup(view GrammarView, row *machineRow, id uint16, src []byte, remBudget int, hr, hd *rollupState, effOnly bool) (tr, td *flowFold, outHR, outHD *rollupState) {
	if s.joined {
		wantR, wantD := false, false
		if !s.json.pending() && hr != nil && !hr.histogram && hr.plan != nil && hr.plan.wideEntropy {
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
			wantR = !effOnly && hr.out.Width+rawK > hr.plan.limit
			wantD = needD > 0 && hr.out.Width+derK > hr.plan.limit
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
		checkR := !effOnly && hr != nil && !hr.histogram && hr.plan != nil && hr.plan.wideEntropy
		checkD := hd != nil && !hd.histogram && hd.plan != nil && hd.plan.wideEntropy && remBudget > hd.plan.limit-hd.out.Width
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
func (s *GrammarStream) postForkPlus(view GrammarView, row *machineRow, id uint16, src []byte, n, pos, limit int, f *flowRuntime, gap bool, hasListeners, termAgg, effOnly bool, tr, td *flowFold, hr, hd *rollupState) {
	p0 := pos + n
	if f != nil {
		stepPostForkFlow1(f, '+', p0, gap)
	}
	s.field.RawEnd = p0 + 1
	has1 := n+1 < len(src) && row.table[src[n+1]] == id
	var b1 byte
	if has1 {
		b1 = src[n+1]
	}
	if effOnly {
		s.field.Raw.Bytes++
	} else {
		if hasListeners {
			stepPostForkFold(tr, '+')
		} else if termAgg {
			stepPostForkTermAgg(&s.raw.terminal, hr, '+')
		}
		s.raw.stepPostForkLane(s, &s.field.Raw, '+', p0, p0+1, has1, b1, pfEscNone)
	}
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
func (s *GrammarStream) postForkJSONEsc(view GrammarView, row *machineRow, id uint16, src []byte, n, pos, limit int, c, val byte, f *flowRuntime, gap bool, hasListeners, termAgg, effOnly bool, tr, td *flowFold, hr, hd *rollupState) {
	p0 := pos + n
	if f != nil {
		stepPostForkFlow1(f, '\\', p0, gap)
		stepPostForkFlow1(f, c, p0+1, gap)
	}
	has2 := n+2 < len(src) && row.table[src[n+2]] == id
	var b2 byte
	if has2 {
		b2 = src[n+2]
	}
	if effOnly {
		s.field.RawEnd = p0 + 2
		s.field.Raw.Bytes += 2
	} else {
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
		s.raw.stepPostForkLane(s, &s.field.Raw, c, p0+1, p0+2, has2, b2, pfEscNone)
	}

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
	effOnly := false
	if x := s.listeners; x != nil {
		if x.grams.plan != nil || x.stride.p != nil || (x.actions.plan != nil && x.effective == nil) {
			return 0, b
		}
		hasEff = x.effective != nil
		effOnly = x.effectiveOnly
		hasListeners = true
		tr, td = &x.raw, &x.decoded
		hr, hd = tr.roll, td.roll
	} else if s.terminalActive {
		termAgg = true
		hr, hd = &s.raw.aggregate, &s.derived.aggregate
	}

	limit := s.plan.limits.DerivedBytes
	remBudget := limit - s.stats.DerivedBytes

	if s.joined || (!s.json.pending() && ((!effOnly && hr != nil && !hr.histogram && hr.plan != nil && hr.plan.wideEntropy) || (hd != nil && !hd.histogram && hd.plan != nil && hd.plan.wideEntropy))) {
		ntr, ntd, nhr, nhd := s.postForkInitRollup(view, row, id, src, remBudget, hr, hd, effOnly)
		if ntr != nil {
			tr, td = ntr, ntd
		}
		hr, hd = nhr, nhd
	}

	pair := s.pairedFolds(a)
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

		if pair.raw != nil && a.sym[b] != 0 && n+1 < len(src) && a.sym[src[n+1]] != 0 {
			var k int
			var nextB byte
			if effOnly {
				k, nextB = s.derivedOnlyRun(a, &pair, src[n:], b, pos+n, f, gap)
			} else {
				k, nextB = s.pairedRun(a, &pair, src[n:], b, pos+n, f, gap)
			}
			if k != 0 {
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
					if effOnly {
						s.field.Raw.Bytes += 3
						s.field.RawEnd = p0 + 3
					} else if (hasListeners || termAgg) && s.raw.stepPostForkRawPct(s, &s.field.Raw, b1, b2, p0) {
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
			s.postForkPlus(view, row, id, src, n, pos, limit, f, gap, hasListeners, termAgg, effOnly, tr, td, hr, hd)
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
				s.postForkJSONEsc(view, row, id, src, n, pos, limit, c, val, f, gap, hasListeners, termAgg, effOnly, tr, td, hr, hd)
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
			// Commit the effective symbol before its histogram step, as
			// on split escapes and the scalar path.
			if hasEff {
				s.listeners.effective.submit(b, p0, p0+1)
			}
			has1 := n+1 < len(src) && row.table[src[n+1]] == id
			var b1 byte
			if has1 {
				b1 = src[n+1]
			}
			if effOnly {
				s.field.Raw.Bytes++
				stepPostForkFold(td, b)
			} else {
				if hasListeners {
					stepPostForkFoldPairRoll(tr, td, tr.roll, td.roll, b)
				} else if termAgg {
					stepPostForkFoldPairRoll(&s.raw.terminal, &s.derived.terminal, hr, hd, b)
				}
				s.raw.stepPostForkLane(s, &s.field.Raw, b, p0, p0+1, has1, b1, pfEscNone)
			}
			s.stats.DerivedBytes++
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

// A self-loop on the entire span alphabet is invariant even when a
// dictionary output ends the span early. An absorbing state needs no work.
func (a *spanProgram) pairedSelf(forms *ASCIIClassifier, state uint16) bool {
	if state == 0 {
		return true
	}
	if forms.flat == nil {
		return false
	}
	mask := forms.selfMask[forms.stateID(state)]
	return (a.symMask0&^mask[0])|(a.symMask1&^mask[1]) == 0
}

// pairedNumber advances a lane that still has a numeric operand.
// Identifier letters may also be exponent or radix markers. Only the
// declared number machine decides when the identifier can actually start.
func (l *grammarLane) pairedNumber(s *GrammarStream, v *ViewFacts, b byte, raw, at int) bool {
	num := &l.expr.number
	if !num.active {
		num.start(GrammarSpan{raw, raw + 1, at, at + 1}, b, false)
		l.candidate.valid = false
		return true
	}
	if num.take(s.plan.expr, b, GrammarSpan{raw, raw + 1, at, at + 1}) {
		return true
	}
	l.expr.endNumber(s, v)
	if s.field.Active&ProjectIslands != 0 {
		l.candidate = grammarHead{valid: true}
	}
	l.identStart, l.identRaw, l.haveIdent = at, raw, true
	return false
}

// Bind invariant observers once per self-loop, after the decoder fork.
// Numeric, exact and phrase cursors remain independent and live. Only
// the terminal alphabet and the addresses of the current folds are fixed.
type pairedFolds struct {
	raw, derived    *flowFold
	hr, hd          *rollupState
	act             *flowField
	maxAction, keep int
	dynamic         bool
}

func (s *GrammarStream) pairedFolds(a *spanProgram) pairedFolds {
	tr, td := &s.raw.terminal, &s.derived.terminal
	hr, hd := &s.raw.aggregate, &s.derived.aggregate
	var pair pairedFolds
	if x := s.listeners; x != nil {
		if x.grams.plan != nil || x.stride.p != nil {
			return pairedFolds{}
		}
		if actions := x.actions.plan; actions != nil {
			if x.effective == nil || !x.actions.deferred || x.actions.status != 0 {
				return pairedFolds{}
			}
			pair.act = x
			pair.maxAction = min(actions.max, cap(x.actions.raw))
			if sel := actions.selection; sel != nil {
				pair.keep = sel.Runs.keep
				pair.maxAction = min(pair.maxAction, sel.Minimum-1)
				if sel.sample != nil {
					pair.maxAction = min(pair.maxAction, sel.sample.limit-1)
				}
			}
		}
		tr, td = &x.raw, &x.decoded
		hr, hd = tr.roll, td.roll
	} else if !s.terminalActive {
		return pairedFolds{}
	}
	if a.word == nil || hr == nil || hd == nil || tr.word != a.word || td.word != a.word ||
		tr.forms == nil || tr.forms != td.forms || tr.dist != nil || td.dist != nil {
		return pairedFolds{}
	}
	pair.raw, pair.derived, pair.hr, pair.hd = tr, td, hr, hd
	pair.dynamic = tr.exact != nil || td.exact != nil || tr.phrase != nil || td.phrase != nil
	return pair
}

func (s *GrammarStream) pairedSymbols(a *spanProgram, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	pair := s.pairedFolds(a)
	if pair.raw == nil || s.derived.stopped || s.json.pending() || a.sym[b] == 0 {
		return 0, b
	}
	if s.listeners != nil && s.listeners.effectiveOnly {
		return s.derivedOnlyRun(a, &pair, src, b, pos, f, gap)
	}
	return s.pairedRun(a, &pair, src, b, pos, f, gap)
}

// Advance the two spellings on one cursor. Output edges are owned by
// stepPostForkLane. A successful span has no pending output, so its
// first byte resolves the two independent incoming shape histories.
func (s *GrammarStream) pairedRun(a *spanProgram, pair *pairedFolds, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	l, d := &s.raw, &s.derived
	sr, m := &l.surfaceState, &d.surfaceState
	if l.escape || d.escape ||
		l.expr.pending || d.expr.pending ||
		sr.pending || sr.line || sr.block || sr.infix || (sr.utf8 != 0 && sr.utf8 != 12) ||
		m.pending || m.line || m.block || m.infix || (m.utf8 != 0 && m.utf8 != 12) {
		return 0, b
	}
	v, u := &s.field.Raw, &s.field.Derived
	digit := b-'0' <= 9
	decR := v.Expr.State != Unsubscribed && l.quote == 0 && !l.haveIdent && (digit || l.expr.number.active)
	decD := u.Expr.State != Unsubscribed && d.quote == 0 && !d.haveIdent && (digit || d.expr.number.active)
	tr, td, hr, hd := pair.raw, pair.derived, pair.hr, pair.hd
	if pair.dynamic {
		if tr.exact != nil && tr.node != 0 || td.exact != nil && td.node != 0 ||
			tr.phrase != nil && !tr.phrase.stopped || td.phrase != nil && !td.phrase.stopped {
			return 0, b
		}
		pair.dynamic = false
	}
	capSpan := min(len(src), s.plan.limits.DerivedBytes-s.stats.DerivedBytes)
	if capSpan <= 0 {
		return 0, b
	}
	var action []byte
	var carry int
	var selected *effectiveColumn
	rawAct := pair.act
	if rawAct != nil && rawAct.selActive {
		selected = rawAct.liveSelector(pos)
		if selected == nil {
			return 0, b
		}
		rawAct = nil
	}
	if rawAct != nil {
		x := rawAct
		if !x.actions.deferred || x.actions.status != 0 || x.effective.nextPhysical != pos || x.selCount || (x.selThreshold != 0 && a.sym[x.selToggle] != 0) {
			return 0, b
		}
		used := len(x.actions.raw)
		capSpan = min(capSpan, pair.maxAction-used)
		// A run wholly inside this span cannot exceed Keep. A run
		// continuing the preceding spelling has only its remaining
		// allowance, unless that symbol is excluded from selection.
		if keep := pair.keep; keep != 0 {
			if used != 0 && x.selLast == b {
				carry = x.selRun
				if !x.actions.plan.selection.Runs.skip[b] {
					keep -= carry
				}
			}
			capSpan = min(capSpan, keep)
		}
		if capSpan <= 0 {
			return 0, b
		}
		action = x.actions.raw[used : used+capSpan]
	}

	var member *listScan
	var spec *listActions
	var memberOffset int
	if f != nil && f.linkedTail != nil && f.source.plainTail && !gap {
		scan := &f.pair.pair
		memberOffset = pos - f.start - scan.event.Equal - 1
		if memberOffset > 0 && !scan.object && scan.literal == 0 && scan.event.ValueID == 0 {
			member = scan
			if scan.forms {
				spec = f.linkedTail.fields
			}
			f = nil
		}
	}
	w, j := a.word, s.plan.lex.combined
	acR, acD := l.ac[0], d.ac[0]
	forms := tr.forms
	stepR, stepD := !a.pairedSelf(forms, tr.state), !a.pairedSelf(forms, td.state)
	stepMember := spec != nil && !a.pairedSelf(spec.forms, member.formState)
	wide := hr.histogram && hd.histogram
	base, prev := tr.run.base, tr.run.prev
	var tagsFlags uint32
	var commonHits byte
	var mask0, mask1 uint64
	// compileSymbolRun admits only ASCII letters and digits. Their
	// high bit in the ASCII alphabet is the kind minus one. The two
	// incoming edges can differ, but all internal edges are shared.
	first := b
	prevHi := uint64(b >> 6)
	changes, n := 0, 0
	prior, last := b, b
	run := carry
	for {
		op := a.sym[b]
		if op == 0 {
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

		if n == 0 && s.field.Active&projectStruct != 0 {
			if !decR && !l.haveIdent && l.quote == 0 {
				if s.field.Active&(ProjectIslands|ProjectExpression) != 0 {
					l.candidate = grammarHead{valid: !digit}
				}
				l.identStart, l.identRaw, l.haveIdent = v.Bytes, pos, true
			}
			if !decD && !d.haveIdent && d.quote == 0 {
				if s.field.Active&(ProjectIslands|ProjectExpression) != 0 {
					d.candidate = grammarHead{valid: !digit}
				}
				d.identStart, d.identRaw, d.haveIdent = u.Bytes, pos, true
			}
		}
		if decR {
			if number := &l.expr.number; b-'0' <= 9 && number.active && !number.hex && !number.exp {
				number.append(10, int64(b-'0'))
				if number.point {
					number.frac++
				}
				number.span.End, number.span.RawEnd = v.Bytes+n+1, pos+n+1
			} else {
				decR = l.pairedNumber(s, v, b, pos+n, v.Bytes+n)
			}
		}
		if decD {
			if number := &d.expr.number; b-'0' <= 9 && number.active && !number.hex && !number.exp {
				number.append(10, int64(b-'0'))
				if number.point {
					number.frac++
				}
				number.span.End, number.span.RawEnd = u.Bytes+n+1, pos+n+1
			} else {
				decD = d.pairedNumber(s, u, b, pos+n, u.Bytes+n)
			}
		}
		if f != nil {
			f.put(b, pos+n, gap)
		} else if spec != nil {
			at := memberOffset + n
			if spec.limit != 0 && at >= spec.limit {
				member.forms = false
				member.event.Value = ListValue{}
				spec = nil
			} else {
				if stepMember {
					member.formState = spec.forms.stepOff(member.formState, b)
				}
				if h := spec.contains; h != nil {
					member.words.step(h, b)
				}
				if at == member.marks.next {
					member.marks.consume(spec.windows, b)
				}
			}
		}
		if wide {
			hr.wide[b]++
			hd.wide[b]++
		} else {
			hr.put(b)
			hd.put(b)
		}
		if stepR {
			tr.state = forms.stepOff(tr.state, b)
		}
		if stepD {
			td.state = forms.stepOff(td.state, b)
		}
		fw := w.fast[b]
		hit := w.out[base+int(fw.code)]
		base, prev = prev+int(fw.s1), int(fw.s2)
		if n < 2 {
			// Only the first two trigrams can depend on the spelling
			// before the run. Do not publish a common history on a
			// one-symbol exit, including an AC output on symbol two.
			hdHit := w.out[td.run.base+int(fw.code)]
			td.run.base, td.run.prev = td.run.prev+int(fw.s1), int(fw.s2)
			tr.run.span.Hits |= hit
			td.run.span.Hits |= hdHit
			if tr.at == 2-byte(n) {
				tr.initial = hit
			}
			if td.at == 2-byte(n) {
				td.initial = hdHit
			}
		} else {
			commonHits |= hit
			if n == 2 {
				if tr.at == 0 {
					tr.initial = hit
				}
				if td.at == 0 {
					td.initial = hit
				}
			}
		}
		bit := uint64(1) << (b & 63)
		hi := uint64(b >> 6)
		changes += int(prevHi ^ hi)
		prevHi = hi
		mask0 |= bit & (hi - 1)
		mask1 |= bit & -hi
		tagsFlags |= op
		if rawAct != nil {
			action[n] = b
			if b != last {
				run = 0
			}
			run++
		}
		prior, last = last, b
		if selected != nil {
			selected.selectSymbol(b)
		}
		n++
		if n == capSpan {
			break
		}
		b = src[n]
		// The first three letters have committed both initial trigrams.
		// Only share the matcher once the independent AC states agree.
		if n == 3 && wide && f == nil && !decR && !decD && acR == acD &&
			!stepR && !stepD && !stepMember && a.sym[b] != 0 {
			var contains *listContains
			if spec != nil {
				offset := memberOffset + n
				if spec.limit != 0 {
					if offset >= spec.limit {
						continue
					}
					capSpan = min(capSpan, spec.limit-memberOffset)
				}
				if member.marks.next == offset {
					continue
				}
				if member.marks.next > offset {
					capSpan = min(capSpan, member.marks.next-memberOffset)
				}
				contains = spec.contains
			}
			fast, out, next := &w.fast, w.out, j.next
			histR, histD := &hr.wide, &hd.wide
			for {
				op := a.sym[b]
				if op == 0 {
					break
				}
				state := next[int(acR)+int(j.alpha[b])]
				if state >= 32768 {
					break
				}
				acR = state
				histR[b]++
				histD[b]++
				fw := fast[b]
				commonHits |= out[base+int(fw.code)]
				base, prev = prev+int(fw.s1), int(fw.s2)
				tagsFlags |= op
				bit := uint64(1) << (b & 63)
				hi := uint64(b >> 6)
				mask0 |= bit & (hi - 1)
				mask1 |= bit & -hi
				changes += int(prevHi ^ hi)
				prevHi = hi
				if contains != nil {
					member.words.step(contains, b)
				}
				if action != nil {
					action[n] = b
					if b != last {
						run = 0
					}
					run++
				}
				prior, last = last, b
				if selected != nil {
					selected.selectSymbol(b)
				}
				n++
				if n == capSpan {
					break
				}
				b = src[n]
			}
			acD = acR
			break
		}
	}

	if n == 0 {
		return 0, b
	}
	if wide {
		hr.out.Width += n
		hd.out.Width += n
	}
	tr.run.base, tr.run.prev = base, prev
	if n >= 2 {
		td.run.base, td.run.prev = base, prev
	}
	tr.at = byte(min(3, int(tr.at)+n))
	td.at = byte(min(3, int(td.at)+n))
	tr.run.span.Hits |= commonHits
	td.run.span.Hits |= commonHits
	tr.run.span.Tags |= byte(tagsFlags >> 24)
	td.run.span.Tags |= byte(tagsFlags >> 24)
	v.Mask[0] |= mask0
	v.Mask[1] |= mask1
	u.Mask[0] |= mask0
	u.Mask[1] |= mask1
	if member != nil {
		member.event.End = member.event.Equal + 1 + memberOffset + n
		member.right = false
	}
	if n == 1 {
		sr.previous, m.previous = l.last, d.last
	} else {
		sr.previous, m.previous = prior, prior
	}

	// A digit-to-letter edge exists on the first switch for a digit
	// head, or on the second switch for a letter head. No separate
	// per-symbol predicate or lookbehind is needed.
	var shape uint32
	if changes != 0 {
		shape = MorphBoundTypeChange
		if digit || changes > 1 {
			shape |= MorphBoundNumIdent
		}
	}
	firstR := shapeStep[l.lastKind&31][first]
	firstD := shapeStep[d.lastKind&31][first]
	kind := morphKindDigit + byte(prevHi)
	l.last, l.lastKind, l.ac[0] = last, kind, acR
	d.last, d.lastKind, d.ac[0] = last, kind, acD
	l.prevIdent = ^(^l.prevIdent << uint(n))
	d.prevIdent = ^(^d.prevIdent << uint(n))
	l.suffix, l.right, d.suffix, d.right = 0, 0, 0, 0
	v.Bytes += n
	u.Bytes += n
	v.Atoms += int(firstR.add) + changes
	u.Atoms += int(firstD.add) + changes
	v.Boundaries |= firstR.bound | shape
	u.Boundaries |= firstD.bound | shape
	if l.quote == 0 {
		sr.maybeLine = false
	}
	if d.quote == 0 {
		m.maybeLine = false
	}
	v.Surface.Flags |= uint16(tagsFlags)
	u.Surface.Flags |= uint16(tagsFlags)
	v.Surface.Trimmed = v.Bytes - sr.leading
	u.Surface.Trimmed = u.Bytes - m.leading
	for q := a.totals; q != 0; q &= q - 1 {
		idx := bits.TrailingZeros8(q)
		v.Surface.Totals[idx] += uint32(n)
		u.Surface.Totals[idx] += uint32(n)
	}
	t := s.plan.surface
	if v.Words&t.Interior != 0 {
		sr.priorMarker = true
	}
	if u.Words&t.Interior != 0 {
		m.priorMarker = true
	}
	if t.Syntax {
		if (v.Bytes-n)|31 < v.Bytes {
			sr.window.pairedAdvance(v.Bytes-n, v.Bytes)
		}
		if (u.Bytes-n)|31 < u.Bytes {
			m.window.pairedAdvance(u.Bytes-n, u.Bytes)
		}
	}
	if rawAct != nil {
		rawAct.effective.nextPhysical = pos + n
		rawAct.actions.raw = rawAct.actions.raw[:len(rawAct.actions.raw)+n]
		if rawAct.actions.plan.selection != nil {
			rawAct.selLast, rawAct.selRun = last, run
		}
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

// The compiler excluded scoring characters. The windows still rotate
// independently because transport escapes displace their boundaries.
func (w *syntaxWindowAccum) pairedAdvance(start, end int) {
	for at := start | 31; at < end; at += 32 {
		if at >= 63 {
			w.consider(at + 1)
		}
		w.prev, w.cur = w.cur, 0
	}
}
