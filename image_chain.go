package minirehs

import "slices"

// The primary index keeps its historical order. Store only selected factors
// (packed images share the existing string dictionary) and their proven
// bounds. Rebuilding the integer routing tables requires no syntax analysis.
func appendImageChains(b []byte, t *packedStringWriter, c *chainIndex) []byte {
	b = putU32(b, uint32(len(c.plans)))
	for _, p := range c.plans {
		b = putI32(b, p.pattern)
		count := p.count
		if p.prefix {
			count |= 0x80
		}
		b = append(b, p.split, count)
		for _, v := range []int32{p.minGap, p.maxGap, p.head, p.tail} {
			b = putI32(b, v)
		}
		for _, id := range c.slots[p.start:][:p.count] {
			b = t.str(b, c.literals[id])
		}
	}
	return b
}

func readImageChains(r *imageReader, d *mvsDB) ([]chainSpec, error) {
	n := r.count(24) // 22 fixed bytes and at least two string references.
	if n > d.n {
		return nil, ErrCorruptImage
	}
	out := make([]chainSpec, 0, n)
	prev := -1
	for i := 0; i < n; i++ {
		s := chainSpec{pattern: int(r.i32())}
		split, count := int(r.u8()), int(r.u8())
		s.prefix = count&0x80 != 0
		count &^= 0x80
		s.minGap, s.maxGap, s.head, s.tail = r.i32(), r.i32(), r.i32(), r.i32()
		if s.pattern <= prev || s.pattern >= d.n || split < 1 || split >= count || count > 66 || !d.hasLiterals[s.pattern] ||
			s.minGap < 0 || s.minGap > litWindowCap || s.maxGap < -1 || s.maxGap > litWindowCap || s.maxGap >= 0 && s.maxGap < s.minGap ||
			s.prefix && s.head != 0 || s.head < -1 || s.head > litWindowCap || s.tail < -1 || s.tail > litWindowCap {
			return nil, ErrCorruptImage
		}
		for j := 0; j < count; j++ {
			lit := r.str()
			if lit == "" || asciiLowerString(lit) != lit {
				return nil, ErrCorruptImage
			}
			k := 0
			if j >= split {
				k = 1
			}
			if slices.Contains(s.factors[k], lit) {
				return nil, ErrCorruptImage
			}
			s.factors[k] = append(s.factors[k], lit)
		}
		primary := d.all[s.pattern].literals
		if !(sameFactor(primary, s.factors[0]) && len(s.factors[1]) <= 2 || sameFactor(primary, s.factors[1]) && len(s.factors[0]) <= 2) {
			return nil, ErrCorruptImage
		}
		out = append(out, s)
		prev = s.pattern
	}
	return out, r.err
}
