package ragel

// A trimmed token remembers the accepting state at the last non-space
// boundary. Even an arbitrarily long run of intervening blanks takes
// constant space. Leading and trailing blanks never require replay.
type trimmedClass struct {
	width, end int
	cur, last  uint16
}

func scopeSpace(b byte) bool { return b == ' ' || b >= 9 && b <= 13 }
func (c *trimmedClass) push(p *ASCIIClassifier, b byte) {
	blank := scopeSpace(b)
	if c.width == 0 {
		if blank {
			return
		}
		c.cur = 1
	}
	if p != nil && c.cur != 0 {
		c.cur = p.next[c.cur][b]
	}
	c.width++
	if !blank {
		c.last, c.end = c.cur, c.width
	}
}
func (c *trimmedClass) bits(p *ASCIIClassifier, limit int) uint64 {
	if c.end == 0 || c.end > limit || p == nil || c.last == 0 {
		return 0
	}
	return p.output[c.last]
}

// Inline declarations use the same bounded key/value products as free
// declarations. No slice of the attribute value is retained.
type inlineClauses struct {
	k, v                 trimmedClass
	value, after, strong bool
	pending              byte
	hits                 uint64
}

func (s *inlineClauses) push(d *DeclBlockSpec, b byte) {
	// A multi-byte separator is recognized before it can change the
	// state of a key or value. Mismatches commit at most two bytes.
	if s.pending != 0 {
		x := s.pending
		s.pending = 0
		switch x {
		case '\r':
			if b == '\n' {
				s.commit(d, true)
				return
			}
			s.put(d, '\r')
		case 0xe2:
			if b == 0x80 {
				s.pending = 0x80
				return
			}
			s.put(d, 0xe2)
		case 0x80:
			if b == 0xa8 || b == 0xa9 {
				s.commit(d, true)
				return
			}
			s.put(d, 0xe2)
			s.put(d, 0x80)
		}
	}
	switch {
	case b == '\r' || b == 0xe2:
		s.pending = b
	case b == '\n' || d.SplitSemicolon && b == ';':
		s.commit(d, false)
	default:
		s.put(d, b)
	}
}
func (s *inlineClauses) put(d *DeclBlockSpec, b byte) {
	if s.value {
		s.v.push(d.ValClassifier, b)
	} else if b == d.Delim {
		s.value = true
	} else {
		s.k.push(d.KeyClassifier, b)
	}
}
func (s *inlineClauses) commit(d *DeclBlockSpec, strong bool) {
	if s.value && s.k.end > 0 && s.k.end <= 48 {
		k, v := s.k.bits(d.KeyClassifier, 48), s.v.bits(d.ValClassifier, 64)
		s.hits |= declarationBits(d, k, v, s.v.end != 0, s.after, s.strong, [4]uint64{})
	}
	*s = inlineClauses{hits: s.hits, after: true, strong: strong}
}
func declarationBits(d *DeclBlockSpec, k, v uint64, nonempty, after, strong bool, mask [4]uint64) (bits uint64) {
	for _, r := range d.PairRules {
		if r.RequireAfterLine && !after || r.RequireStrongSep && !strong ||
			r.KeyBits != 0 && k&r.KeyBits == 0 || r.ValBits != 0 && v&r.ValBits == 0 ||
			r.RejectValBits != 0 && (!nonempty || v&r.RejectValBits != 0) {
			continue
		}
		if i := r.ValMaskIdx; i >= 0 && int(i) < len(d.ValMasks) && d.ValMasks[i] != nil {
			if mask[i] == 0 || r.ValMaskBits != 0 && mask[i]&r.ValMaskBits == 0 {
				continue
			}
		}
		bits |= 1 << r.OutBit
	}
	return
}
func (s *inlineClauses) finish(d *DeclBlockSpec) uint64 {
	if s.pending == 0x80 {
		s.put(d, 0xe2)
	}
	if s.pending != 0 {
		s.put(d, s.pending)
	}
	s.commit(d, false)
	return s.hits
}
