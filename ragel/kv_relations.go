package ragel

import "bytes"

// Tokens are offsets into a bounded equality bank. No match uses a
// fingerprint as proof of equality, or borrows a slice of the message.
// Spelling, numeric state and classifications advance at the same event.
type kvSlot struct {
	start, base, end, after int
	first, last             int
	alias                   [32]byte
	value                   kvValue
	sub                     uint8
}

type kvEntry struct {
	name                kvName
	start, keyEnd, base int
	role                uint64
	sub                 uint8
	mapped, rawBase     bool
	rawQ                uint16
	rawN                int
	inValue             bool
}
type kvAssignment struct {
	used        int
	value       kvValueState
	nested      int
	nestedEqual bool
}
type kvBank struct {
	slots       [kvEntryLimit]kvSlot
	fold, exact [kvListLimit]byte
}

func (b *kvBank) alias(x, y *kvSlot) bool {
	n := x.end - x.start
	if n == y.end-y.start {
		return n >= 2 && n <= len(x.alias) && x.alias == y.alias
	}
	return x.first != 0 && y.first != 0 && bytes.Equal(
		b.fold[x.start+x.first-1:x.start+x.last],
		b.fold[y.start+y.first-1:y.start+y.last])
}
func (r *KVListReader) commitEntry() {
	e, s, f := &r.cur.entry, &r.cur.value, &r.cur.facts
	if !e.inValue || e.keyEnd == e.start || int(f.Count) == len(r.bank.slots) {
		return
	}
	v := s.value.result(r.plan, s.used-e.keyEnd)
	role := e.role
	if v.negative {
		f.HasNegInt = true
		f.NegIntRoleMask |= role
	}
	if s.nestedEqual {
		f.HasNestedSepInValue = true
		f.FromEscaped = true
	}
	for _, rule := range r.plan.entries {
		if rule.KeyRole != 0 && rule.KeyRole&role == 0 || rule.ValClassA != 0 && rule.ValClassA&v.class == 0 {
			continue
		}
		if !rule.RequireAfterSemi {
			f.RuleHits |= 1 << rule.OutBit
		} else if f.Count != 0 {
			r.cur.semi |= 1 << rule.OutBit
		}
	}
	b := &r.bank
	y := &b.slots[f.Count]
	*y = kvSlot{start: e.start, base: e.base, end: e.keyEnd, after: s.used,
		first: e.name.first, last: e.name.last, alias: e.name.alias, value: v, sub: e.sub}
	for j := 0; j < int(f.Count); j++ {
		x := &b.slots[j]
		if !bytes.Equal(b.fold[x.start:x.base], b.fold[y.start:y.base]) {
			if b.alias(x, y) && !bytes.Equal(b.exact[x.end:x.after], b.exact[y.end:y.after]) {
				f.HasNormalizedKeyCollision = true
			}
			continue
		}
		if !bytes.Equal(b.fold[x.base:x.end], b.fold[y.base:y.end]) {
			if x.sub == 1 && y.sub == 3 || x.sub == 3 && y.sub == 1 {
				f.HasMixedSubscript = true
			}
			continue
		}
		f.HasDuplicateKey = true
		f.DupRoleMask |= role
		if v.validInt && x.value.validInt && !x.value.negative && x.value.integer != v.integer {
			f.HasDupIntDiff = true
			f.DupIntDiffRoleMask |= role
		}
		if role != 0 {
			distinct := !bytes.Equal(b.fold[x.end:x.after], b.fold[y.end:y.after])
			hits, semi := r.plan.relationsFor(role, x.value, v, distinct, e.sub != 0)
			f.RuleHits |= hits
			r.cur.semi |= semi
		}
	}
	f.Count++
}

// The comma grammar classifies the original name up to the first
// subscript. Fork the anchored state at the first non-identity unit.
func (e *kvEntry) rawKey(t *ExactWords, b byte, n, width int, plus bool, digits [2]byte) {
	if !e.mapped {
		e.mapped, e.rawQ, e.rawN, e.rawBase = true, e.name.state, n, e.name.open > 1
		if n == 0 {
			e.rawQ = 1
		}
	}
	if !e.rawBase && b == '[' && width == 1 && e.rawN > 0 {
		e.rawBase = true
	}
	e.rawN += width
	if e.rawBase || e.rawN > 64 || e.rawQ == 0 {
		return
	}
	if width == 3 {
		e.rawQ = t.next[int(e.rawQ)*t.width+int(t.class['%'])]
		e.rawQ = t.next[int(e.rawQ)*t.width+int(t.class[digits[0]])]
		b = digits[1]
	} else if plus {
		b = '+'
	}
	e.rawQ = t.next[int(e.rawQ)*t.width+int(t.class[b])]
}

func (r *KVListReader) assignment(b byte, width int, plus bool) {
	e, s, f := &r.cur.entry, &r.cur.value, &r.cur.facts
	if width == 1 {
		switch b {
		case '&', ';':
			if b == '&' {
				f.HasAmp = true
			} else {
				f.HasSemi = true
			}
			r.commitEntry()
			*e = kvEntry{start: s.used}
			*s = kvAssignment{used: s.used}
			return
		case ',':
			f.HasComma = true
		}
	}
	if int(f.Count) == len(r.bank.slots) {
		if b == '=' && width == 1 {
			if e.rawN != 0 && !e.inValue {
				r.cur.excess = true
			}
			e.inValue = true
		}
		e.rawN++
		return
	}
	n := s.used
	if !e.inValue {
		if b == '=' && width == 1 {
			base, sub, role := e.name.classify(r.plan, n-e.start)
			e.keyEnd, e.base, e.sub, e.role, e.inValue = n, e.start+base, sub, role, true
			if !f.HasAmp && !f.HasSemi && r.plan.comma {
				if e.mapped {
					if e.rawN <= 64 {
						r.cur.commaRole = r.plan.role(r.plan.keys.out[e.rawQ])
					}
				} else if n-e.start <= 64 {
					r.cur.commaRole = role
				}
			}
			return
		}
		if r.plan.comma && !f.HasAmp && !f.HasSemi && (e.mapped || width != 1 || plus) {
			e.rawKey(r.plan.keys, b, n-e.start, width, plus, r.digits)
		}
		e.name.push(r.plan, b, n-e.start)
	} else {
		if r.cur.commaRole != 0 && !f.HasAmp && !f.HasSemi {
			r.commaUnit(b, plus, width)
		}
		s.value.push(r.plan, b, n-e.keyEnd)
		if s.nested == 0 && b == '&' {
			s.nested = 1
		} else if s.nested > 0 {
			k := e.start + s.nested - 1
			if b == '=' {
				s.nestedEqual = k == e.base
				s.nested = -1
			} else if k >= e.base || asciiLowerLUT[b] != r.bank.fold[k] {
				s.nested = -1
			} else {
				s.nested++
			}
		}
	}
	r.bank.fold[n], r.bank.exact[n] = asciiLowerLUT[b], b
	s.used++
}

// A comma comparison is a choice between decoded and verbatim component
// text at a declared length boundary. The two summaries only diverge at a
// transformed unit. A long candidate need not retain its second operand.
type kvComma struct {
	left                   kvValue
	tail                   kvValueState
	i, j                   int
	split, different, dead bool
}

func (s *kvComma) push(p *KVListPlan, b byte, bank *[kvListLimit]byte) {
	if s.dead {
		return
	}
	if b == ',' {
		if s.i == 0 || s.split {
			s.dead = true
			return
		}
		s.split = true
		s.left = s.tail.result(p, s.i)
		s.tail = kvValueState{}
		return
	}
	if !s.split {
		s.tail.push(p, b, s.i)
		bank[s.i] = asciiLowerLUT[b]
		s.i++
	} else {
		s.tail.push(p, b, s.j)
		if s.j >= s.i || bank[s.j] != asciiLowerLUT[b] {
			s.different = true
		}
		s.j++
	}
}
func (r *KVListReader) commaUnit(b byte, plus bool, width int) {
	s := &r.cur.comma
	if !s.fork && (plus || width != 1) {
		s.raw = s.decoded
		copy(r.commaKeys[1][:s.raw.i], r.commaKeys[0][:s.raw.i])
		s.fork = true
	}
	s.n += width
	if !s.fork || s.n <= kvCommaLimit {
		s.decoded.push(r.plan, b, &r.commaKeys[0])
	}
	if !s.fork {
		return
	}
	raw := &r.commaKeys[1]
	switch {
	case width == 3:
		s.raw.push(r.plan, '%', raw)
		s.raw.push(r.plan, r.digits[0], raw)
		s.raw.push(r.plan, r.digits[1], raw)
	case plus:
		s.raw.push(r.plan, '+', raw)
	default:
		s.raw.push(r.plan, b, raw)
	}
}
func (r *KVListReader) commaBits() uint64 {
	s := &r.cur.comma
	v := &s.decoded
	if s.n > kvCommaLimit && s.fork {
		v = &s.raw
	}
	if !v.split || v.dead {
		return 0
	}
	m, _ := r.plan.relationsFor(r.cur.commaRole, v.left, v.tail.result(r.plan, v.j), v.different || v.i != v.j, true)
	return m
}
