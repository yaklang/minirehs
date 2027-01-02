package ragel

import "math/bits"

// derivedOnlyRun is the EffectiveOnly counterpart to pairedRun. After a
// derived view forks from the wire spelling, the subscriber observes only
// the derived view's lexical, surface, and terminal facts (retaining only
// Raw.Bytes and RawEnd), eliminating all post-fork raw-lane work.
func (s *GrammarStream) derivedOnlyRun(a *spanProgram, pair *pairedFolds, src []byte, b byte, pos int, f *flowRuntime, gap bool) (int, byte) {
	d := &s.derived
	m := &d.surfaceState
	if d.escape || d.expr.pending ||
		m.pending || m.line || m.block || m.infix || (m.utf8 != 0 && m.utf8 != 12) {
		return 0, b
	}
	u := &s.field.Derived
	digit := b-'0' <= 9
	decD := u.Expr.State != Unsubscribed && d.quote == 0 && !d.haveIdent && (digit || d.expr.number.active)
	td, hd := pair.derived, pair.hd
	if pair.dynamic {
		if td.exact != nil && td.node != 0 || td.phrase != nil && !td.phrase.stopped {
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
	jNext := j.next
	acD := d.ac[0]
	wide := hd.histogram
	deadTerm := td.retireDead && (wide || hd.plan == nil)
	forms := td.forms
	stepD := !deadTerm && !a.pairedSelf(forms, td.state)
	stepMember := spec != nil && !a.pairedSelf(spec.forms, member.formState)
	base, prev := td.run.base, td.run.prev
	var tagsFlags uint32
	var hits byte
	var mask0, mask1 uint64
	first := b
	prevHi := uint64(b >> 6)
	changes, n := 0, 0
	prior, last := b, b
	run := carry

	if deadTerm && wide && f == nil && spec == nil && !decD {
		// Tight derived-only dead-terminal loop: zero raw lane, zero forms,
		// zero word-plan, zero compact rollup.
		histD := &hd.wide
		for {
			op := a.sym[b]
			if op == 0 {
				break
			}
			nextD := jNext[int(acD)+int(j.alpha[b])]
			if nextD >= 32768 {
				break
			}
			acD = nextD
			if n == 0 && s.field.Active&projectStruct != 0 && !d.haveIdent && d.quote == 0 {
				if s.field.Active&(ProjectIslands|ProjectExpression) != 0 {
					d.candidate = grammarHead{valid: !digit}
				}
				d.identStart, d.identRaw, d.haveIdent = u.Bytes, pos, true
			}
			histD[b]++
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
		}
	} else {
		for {
			op := a.sym[b]
			if op == 0 {
				break
			}
			nextD := jNext[int(acD)+int(j.alpha[b])]
			if nextD >= 32768 {
				break
			}
			acD = nextD
			if n == 0 && s.field.Active&projectStruct != 0 && !decD && !d.haveIdent && d.quote == 0 {
				if s.field.Active&(ProjectIslands|ProjectExpression) != 0 {
					d.candidate = grammarHead{valid: !digit}
				}
				d.identStart, d.identRaw, d.haveIdent = u.Bytes, pos, true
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
				hd.wide[b]++
			} else {
				hd.put(b)
			}
			if !deadTerm {
				if stepD {
					td.state = forms.stepOff(td.state, b)
				}
				fw := w.fast[b]
				hit := w.out[base+int(fw.code)]
				base, prev = prev+int(fw.s1), int(fw.s2)
				hits |= hit
				if td.at == 2-byte(n) {
					td.initial = hit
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
		}
	}

	if n == 0 {
		return 0, b
	}
	if wide {
		hd.out.Width += n
	}
	if !deadTerm {
		td.run.base, td.run.prev = base, prev
		td.at = byte(min(3, int(td.at)+n))
		td.run.span.Hits |= hits
		td.run.span.Tags |= byte(tagsFlags >> 24)
	}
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

	var shape uint32
	if changes != 0 {
		shape = MorphBoundTypeChange
		if digit || changes > 1 {
			shape |= MorphBoundNumIdent
		}
	}
	firstD := shapeStep[d.lastKind&31][first]
	kind := morphKindDigit + byte(prevHi)
	d.last, d.lastKind, d.ac[0] = last, kind, acD
	d.prevIdent = ^(^d.prevIdent << uint(n))
	d.suffix, d.right = 0, 0
	s.field.Raw.Bytes += n
	u.Bytes += n
	u.Atoms += int(firstD.add) + changes
	u.Boundaries |= firstD.bound | shape
	if d.quote == 0 {
		m.maybeLine = false
	}
	u.Surface.Flags |= uint16(tagsFlags)
	u.Surface.Trimmed = u.Bytes - m.leading
	for q := a.totals; q != 0; q &= q - 1 {
		u.Surface.Totals[bits.TrailingZeros8(q)] += uint32(n)
	}
	t := s.plan.surface
	if u.Words&t.Interior != 0 {
		m.priorMarker = true
	}
	if t.Syntax && (u.Bytes-n)|31 < u.Bytes {
		m.window.pairedAdvance(u.Bytes-n, u.Bytes)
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
	s.stats.MatcherSteps += n
	if n < len(src) {
		b = src[n]
	}
	return n, b
}
