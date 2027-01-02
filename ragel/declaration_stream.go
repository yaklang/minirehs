package ragel

import "math/bits"

const (
	declKey byte = iota
	declValue
	declEqual
	declDead
)

type declarationStream struct {
	rows          [maxDeclarationPlans]declarationRow
	active, fresh uint8
	pending       byte
	held, held2   *scopeSymbols
}

type declarationRow struct {
	out                                 DeclarationFacts
	phase                               byte
	after, strong, partial              bool
	prefix, key, value                  trimmedClass
	headDone, dash, eqBlank, paddedHead bool
	firstN                              uint8
	keyBits                             uint64
	masks                               [4]uint64
	conflicts                           *declarationEvidence
}

// Conflict subscribers retain only first occurrences of classified values.
// Subsequent values compare one incoming byte at a time with the committed
// representative. No hash or unvalidated fingerprint can decide equality.
type declarationEvidence struct {
	store      []byte
	used, seen int
	refs       [16]struct {
		key    uint64
		off, n int
	}
	at, write          int
	unequal, committed bool
}

func (w *declarationEvidence) begin(k uint64, want uint64) {
	w.at, w.write = -1, 0
	w.unequal, w.committed = false, false
	if k&want == 0 {
		return
	}
	for j := 0; j < w.seen; j++ {
		if w.refs[j].key == k {
			w.at = j
			return
		}
	}
	if w.seen < len(w.refs) {
		w.at = -2
	}
}
func (w *declarationEvidence) push(b byte, width int, blank bool) {
	if width == 0 || w.at == -1 {
		return
	}
	if w.at == -2 {
		w.store[w.used+width-1] = b
		w.write = width
	} else {
		ref := &w.refs[w.at]
		if width > ref.n || w.store[ref.off+width-1] != b {
			w.unequal = true
		}
		if !blank {
			w.committed = w.unequal
		}
	}
}
func (w *declarationEvidence) end(k uint64, n int) bool {
	different := w.at >= 0 && (w.committed || n != w.refs[w.at].n)
	if w.seen < len(w.refs) {
		dst := &w.refs[w.seen]
		dst.key = 0
		if w.at == -2 {
			dst.key, dst.off, dst.n = k, w.used, n
			w.used += n
		}
		w.seen++
	}
	w.write = 0
	return different
}

func (s *declarationStream) init(d *declarationProgram) {
	for i, p := range d.plans {
		if p != nil && p.spec.ConflictKeys != 0 {
			s.rows[i].conflicts = &declarationEvidence{store: make([]byte, p.spec.Block.MaxBytes)}
		}
	}
}
func (s *declarationStream) start(d *declarationProgram) {
	s.pending = 0
	s.active, s.fresh = d.lines, d.lines
	for i := uint8(0); i < d.size; i++ {
		r := &s.rows[i]
		if e := r.conflicts; e != nil {
			e.used, e.seen, e.write = 0, 0, 0
		}
		*r = declarationRow{conflicts: r.conflicts, headDone: !d.plans[i].probe}
	}
}
func (s *declarationStream) fork(d *declarationProgram, src *declarationStream) {
	s.active, s.fresh, s.pending = src.active, src.fresh, src.pending
	s.held, s.held2 = src.held, src.held2
	for i := uint8(0); i < d.size; i++ {
		r := &s.rows[i]
		ev := r.conflicts
		*r = src.rows[i]
		if ev != nil {
			store := ev.store
			*ev = *r.conflicts
			ev.store = store
			n := ev.used + ev.write
			copy(ev.store[:n], r.conflicts.store[:n])
			r.conflicts = ev
		}
	}
}
func (s *declarationStream) accept(d *declarationProgram, b byte, m *scopeSymbols, at int) {
	if s.pending != 0 {
		v := s.pending
		s.pending = 0
		switch v {
		case '\r':
			if b == '\n' {
				s.separator(d, true, false, false)
				return
			}
			s.byte(d, '\r', s.held, at-1)
		case 0xe2:
			if b == 0x80 {
				s.pending = 0x80
				s.held2 = m
				return
			}
			s.byte(d, 0xe2, s.held, at-1)
		case 0x80:
			if b == 0xa8 || b == 0xa9 {
				s.separator(d, false, true, false)
				return
			}
			s.byte(d, 0xe2, s.held, at-2)
			s.byte(d, 0x80, s.held2, at-1)
		}
	}
	switch b {
	case '\r', 0xe2:
		s.pending = b
		s.held = m
	case '\n':
		s.separator(d, false, false, false)
	default:
		s.byte(d, b, m, at)
	}
}
func (s *declarationStream) byte(d *declarationProgram, b byte, m *scopeSymbols, at int) {
	active := s.active
	if b == ';' && d.semis != 0 {
		s.separator(d, false, false, true)
		active &^= d.semis
	}
	// A single compiled dispatch for the first non-blank symbol
	// drops every unreachable key DFA. A first-token observer may
	// remain live even when no declared key can match.
	if wait := s.fresh & active; wait != 0 {
		if scopeSpace(b) {
			active &^= wait
		} else {
			s.fresh &^= wait
			dead := wait &^ (d.schedule[b] | d.probe)
			s.active &^= dead
			active &^= dead
		}
	}
	// First-line punctuation is independent of whether a key recognizer
	// is still active. It needs only the two wake symbols.
	if b == ':' || b == '=' {
		for bit := d.probe; bit != 0; bit &= bit - 1 {
			r := &s.rows[bits.TrailingZeros8(bit)]
			if !r.after {
				if b == ':' {
					r.out.FirstColon = true
				} else {
					r.out.FirstEqual = true
				}
			}
		}
	}
	for active != 0 {
		k := bits.TrailingZeros8(active)
		active &= active - 1
		r, p := &s.rows[k], d.plans[k]
		if at >= p.spec.Block.MaxBytes {
			r.partial = true
			s.active &^= 1 << k
			continue
		}
		if !r.headDone {
			r.first(p, b)
		}
		if r.phase != declDead {
			r.consume(p, &d.refs[k], b, m)
		}
		if r.phase == declDead && r.headDone {
			s.active &^= 1 << k
		}
	}
}
func (s *declarationStream) separator(d *declarationProgram, crlf, uni, semi bool) {
	mask := d.lines
	if semi {
		mask = d.semis
	}
	for z := mask; z != 0; z &= z - 1 {
		j := bits.TrailingZeros8(z)
		r := &s.rows[j]
		if crlf {
			r.out.HasCRLF = true
		}
		if uni {
			r.out.HasUnicodeLineSep = true
		}
		r.headDone = true
	}
	d.forMasks(s, mask, crlf || uni)
	s.active |= mask
	s.fresh |= mask
}
func (s *declarationStream) finish(d *declarationProgram, n int) {
	if s.pending == 0x80 {
		s.byte(d, 0xe2, s.held, n-2)
		s.byte(d, 0x80, s.held2, n-1)
	} else if s.pending != 0 {
		s.byte(d, s.pending, s.held, n-1)
	}
	for i := uint8(0); i < d.size; i++ {
		s.rows[i].end(d.plans[i])
	}
}

func (r *declarationRow) first(p *DeclarationPlan, b byte) {
	if r.firstN == 0 && scopeSpace(b) {
		return
	}
	if r.firstN == 0 {
		r.dash = b == '-'
	}
	if r.firstN == 1 {
		r.out.FirstDoubleDash = r.dash && b == '-'
	}
	if r.firstN < 2 {
		r.firstN++
	}
	if r.paddedHead {
		if !scopeSpace(b) {
			r.headDone = true
			r.out.FirstClass = 0
		}
		return
	}
	if b == ' ' || b == '\t' || b == ':' || b == '=' || b == '/' {
		// A vertical separator before the delimiter is only trimmed
		// when the whole remainder of the line is blank.
		if r.prefix.end != r.prefix.width {
			if scopeSpace(b) {
				r.paddedHead = true
				return
			}
			r.out.FirstClass = 0
		}
		r.headDone = true
		return
	}
	if c := p.spec.Block.LinePrefixClass; c != nil {
		r.prefix.push(c, b)
		r.out.FirstClass = r.prefix.bits(c, 32)
		if r.firstN == 2 && r.prefix.cur == 0 && r.prefix.last == 0 {
			r.headDone = true
		}
	} else if r.firstN == 2 {
		r.headDone = true
	}
}
func (r *declarationRow) consume(p *DeclarationPlan, refs *[4]uint8, b byte, m *scopeSymbols) {
	d := &p.spec.Block
	if r.phase == declKey {
		if r.key.width == 0 && scopeSpace(b) {
			return
		}
		space := d.Delim == ' ' && (b == ' ' || b == '\t')
		fallback := d.AllowEqFallback && b == '='
		if !space && !fallback && b != d.Delim {
			r.key.push(d.KeyClassifier, b)
			if r.key.end > 48 || r.key.cur == 0 && r.key.last == 0 {
				r.phase = declDead
			}
			return
		}
		k := r.key.bits(d.KeyClassifier, 48)
		if space && r.key.end != r.key.width {
			k = 0
		}
		if r.strong && k&p.spec.StrongKeys != 0 {
			r.out.StrongKey = true
		}
		r.keyBits = k &^ p.spec.StrongKeys
		if r.keyBits == 0 || !p.anyValue {
			r.phase = declDead
			return
		}
		r.phase = declValue
		if fallback {
			r.phase = declEqual
		}
		r.value = trimmedClass{}
		r.eqBlank = false
		r.masks = [4]uint64{}
		if r.conflicts != nil {
			r.conflicts.begin(r.keyBits, p.spec.ConflictKeys)
		}
		return
	}
	if r.phase == declEqual {
		if b == ' ' || b == '\t' {
			r.eqBlank = true
		}
		if r.eqBlank && !scopeSpace(b) {
			r.phase = declDead
			return
		}
	}
	r.value.push(d.ValClassifier, b)
	if m != nil {
		for j, k := range refs {
			if k != 0 && m.width[k] != 0 && int(m.width[k]) <= r.value.width {
				r.masks[j] = 1
			}
		}
	}
	if r.conflicts != nil {
		r.conflicts.push(b, r.value.width, scopeSpace(b))
	}
}
func (r *declarationRow) end(p *DeclarationPlan) {
	if r.phase != declValue && r.phase != declEqual {
		return
	}
	d := &p.spec.Block
	if d.Delim == ' ' && r.phase == declValue && r.value.end == 0 {
		return
	}
	r.out.MatchedPairBits |= declarationBits(d, r.keyBits, r.value.bits(d.ValClassifier, 64), r.value.end > 0, r.after, r.strong, r.masks)
	if r.conflicts != nil && r.conflicts.end(r.keyBits, r.value.end) {
		r.out.ConflictBits |= r.keyBits
	}
}
