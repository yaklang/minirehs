package ragel

import "math/bits"

// Only used after the entry edge has proved there is no sampler switch,
// transport discontinuity or action capacity boundary in this span. The
// prefix may be followed by a decoder fork, so preserve the open run and
// every sampling mark. The initial action column of a field is empty.
type probeActionColumn struct {
	dst  []byte
	hist *frequencyTable
	last byte
	run  int
	sel  *flowField
}

func openProbeActions(x *flowField, n int) (a probeActionColumn) {
	if x == nil || x.actions.plan == nil {
		return
	}
	a.dst = x.actions.raw[:n]
	if x.actions.plan.selection != nil {
		a.sel = x
		if x.selCount {
			a.hist = &x.rolls[0].wide
		}
	}
	return
}

func (a *probeActionColumn) selectByte(i int, b byte) {
	if a.hist != nil {
		a.hist[b]++
	}
	if b == a.last {
		a.run++
	} else {
		a.last, a.run = b, 1
	}
	if a.run == a.sel.selThreshold && b == a.sel.selToggle {
		a.sel.selMarks = append(a.sel.selMarks, i+1-a.run)
	}
}

func (a *probeActionColumn) commit(x *flowField, end int) {
	if a.dst == nil {
		return
	}
	x.actions.raw = a.dst
	if a.sel != nil {
		x.selLast, x.selRun = a.last, a.run
	}
	if x.effective != nil {
		x.effective.nextPhysical = end
	}
}

// The whole span is in the identifier alphabet of the current lexer.
// A decoder, grammar event or source switch is still handled at the first
// excluded symbol. Do not infer an EOF from the end of a transport chunk.
func (c *MachineCursor) consumePlainIdentPrefix(pr *edgeProbe, chunk []byte, pos int, summary uint8, knownFinal bool, f *flowRuntime, term *flowFold, roll *rollupState) {
	s := &c.stream
	l, v := &s.raw, &s.field.Raw
	st, t := &l.surfaceState, s.plan.surface
	lex := &s.plan.lex
	j := lex.combined
	n := len(chunk)
	first := chunk[0]
	islands := s.field.Active&ProjectIslands != 0
	number := first-'0' <= 9 && summary&probeNotDigit == 0 && v.Expr.State != Unsubscribed
	if number {
		if knownFinal {
			v.Expr.Numbers, v.Expr.MaxWidth = 1, n
		} else {
			l.expr.number.start(GrammarSpan{pos, pos + n, 0, n}, first, false)
		}
	} else if s.field.Active&projectStruct != 0 {
		l.haveIdent = true
		l.identStart, l.identRaw = 0, pos
		if islands || s.field.Active&ProjectExpression != 0 {
			l.candidate = grammarHead{valid: first-'0' > 9}
		}
	}
	action := openProbeActions(s.listeners, n)
	var w *WordPlan
	var phrase *flowPhrase
	var exact *ExactWords
	var forms *ASCIIClassifier
	var dist *DistributionReader
	var node, fs uint16
	if term != nil {
		w, phrase, exact, forms, dist = term.word, term.phrase, term.exact, term.forms, term.dist
		node, fs = term.node, term.state
		if phrase != nil && phrase.stopped {
			phrase = nil
		}
	}
	var wide *frequencyTable
	if roll != nil {
		if roll.histogram {
			wide = &roll.wide
		} else if roll.plan == nil {
			roll = nil
		}
	}
	// After all literal/object alternatives and form subscriptions are
	// exhausted a plain value only advances its physical right edge.
	var tail *listScan
	if f != nil && f.linkedTail != nil && f.source.plainTail && !c.gap {
		tail = &f.pair.pair
	}
	var mask [2]uint64
	var flags, ac uint16
	var atoms int
	var bounds uint32
	var kind, last byte
	var base, prev int
	var tags, hits, initial byte
	fast := summary&probeNotFastIdent == 0
	plainWord := summary&probeHasWordDelim == 0
	lastOutput := -1
	for i, b := range chunk {
		if action.dst != nil {
			action.dst[i] = b
			if action.sel != nil {
				action.selectByte(i, b)
			}
		}
		if f != nil {
			f.put(b, pos+i, c.gap)
			if tail != nil && !tail.object && tail.literal == 0 && tail.event.ValueID == 0 && !tail.forms {
				if i+1 < n {
					tail.event.End, tail.right = pos-f.start+n, false
				}
				f = nil
			}
		}
		if phrase != nil && !phrase.Put(b) {
			phrase.stopped = true
			phrase = nil
		}
		if exact != nil && node != 0 {
			node = exact.next[int(node)*exact.width+int(exact.class[b])]
		}
		if dist != nil {
			dist.Put(b)
		}
		if wide != nil {
			wide[b]++
		} else if roll != nil {
			roll.put(b)
		}
		if number && !knownFinal && i != 0 {
			l.expr.number.append(10, int64(b-'0'))
		}
		if w != nil && !plainWord {
			term.projectWord(b)
		} else {
			if forms != nil && fs != 0 {
				fs = forms.stepOff(fs, b)
			}
			if w != nil {
				op := w.fast[b]
				hit := w.out[base+int(op.code)]
				hits |= hit
				tags |= op.tags
				if i == 2 {
					initial = hit
				}
				base, prev = prev+int(op.s1), int(op.s2)
			}
		}
		index, bit := (b>>6)&1, uint64(1)<<(b&63)
		if !fast {
			if t.Counted[b] {
				v.Surface.Count++
				if mask[index]&bit == 0 {
					v.Surface.Distinct++
				}
			}
			for u := t.Totals[b]; u != 0; u &= u - 1 {
				v.Surface.Totals[bits.TrailingZeros8(u)]++
			}
			if t.Syntax {
				st.window.push(i, b)
			}
		}
		mask[index] |= bit
		flags |= t.Flags[b]
		d := shapeStep[kind&31][b]
		kind = d.kind
		atoms += int(d.add)
		bounds |= d.bound
		q := j.next[int(ac)+int(j.alpha[b])]
		ac = q & 32767
		if q >= 32768 {
			lastOutput = i
			l.prevIdent = ^(^uint64(0) << uint(i))
			l.right = 0
			seen := v.Words
			if islands {
				seen = 0
			}
			direct := l.wordState.matchOutputs(lex, i, true, seen, j.hits[ac>>(j.shift&15)])
			if direct != 0 {
				v.Bytes = i + 1
				l.accept(s, v, direct, pos+i+1)
				if i+1 < n && v.Words&t.Interior != 0 {
					st.priorMarker = true
				}
			}
		}
		st.previous, last = last, b
	}
	if fast {
		for u := pr.identTotals; u != 0; u &= u - 1 {
			v.Surface.Totals[bits.TrailingZeros8(u)] = uint32(n)
		}
		if t.Syntax && n >= 64 {
			st.window.consider(64)
		}
	}
	if term != nil {
		term.node = node
		if plainWord || w == nil {
			term.state = fs
		}
		if w != nil && plainWord {
			term.run.base, term.run.prev = base, prev
			term.run.span.Tags, term.run.span.Hits = tags, hits
			term.at, term.initial = byte(min(n, 3)), initial
		}
	}
	if wide != nil {
		roll.out.Width += n
	}
	l.ac[0], l.last, l.lastKind = ac, last, kind
	l.prevIdent = ^(^uint64(0) << uint(n))
	if lastOutput != n-1 {
		l.right, l.suffix = 0, 0
	}
	v.Mask[0], v.Mask[1] = mask[0], mask[1]
	v.Surface.Flags, v.Surface.Trimmed = flags, n
	v.Atoms, v.Boundaries, v.Bytes = atoms, bounds, n
	action.commit(s.listeners, pos+n)
	s.field.RawEnd = pos + n
	s.stats.RawBytes += n
	s.stats.MatcherSteps += n
	if s.joined {
		s.stats.JoinedBytes += n
		s.stats.DerivedBytes += n
	}
}
