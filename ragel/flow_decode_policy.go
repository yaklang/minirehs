package ragel

// The interpretation of an unframed plus depends on later symbols in
// the same bounded decoding view. Commit up to the first ambiguous
// plus, then hold that lane until a space rules it out or the view
// closes. Neither a temporary chunk boundary nor a different field
// can resolve the choice. No search of the pending suffix is needed.
type flowDecodePolicy struct {
	probe, target, hits        int
	prev                       uint16
	hasHex, plus, space, short bool
}

func (d *flowDecodePolicy) put(r *intervalReader, b byte, n int) {
	if d.short {
		return
	}
	if n <= d.probe {
		if r.limits.escapes[b] {
			d.hits++
		}
		if n == d.probe {
			d.short = d.hits >= d.target
		}
	}
	if d.space {
		return
	}
	switch b {
	case ' ':
		d.space = true
	case '+':
		d.plus = true
	}
	if !d.hasHex {
		if byte(d.prev>>8) == '%' && isHexByte(byte(d.prev)) && isHexByte(b) {
			d.hasHex = true
		}
		d.prev = d.prev<<8 | uint16(b)
	}
}
func (d *flowDecodePolicy) limit(cap int) int {
	if d.short {
		return d.probe
	}
	return cap
}
func (d *flowDecodePolicy) ready(n, cap int) bool {
	if n < d.probe {
		return false
	}
	end := d.limit(cap)
	return n >= end || n >= 512 && (!d.plus || d.space)
}

// ReducedLimit records which decode budget this committed interval used.
func (a FlowActions) ReducedLimit() bool { return a.Status() == 0 && a.state.decode.short }

// A closed root column does not use the interval-specific budget probe.
// Its grammar has already recorded the alphabet. Absence of a marker
// rules out its production, but presence alone never decides a match.
// A reduced spelling may omit symbols and a decoder may select a prefix,
// so positive facts are not inherited from the parent in those cases.
func (a *flowActionReader) closedDecisions(v *ViewFacts, end int) {
	short := end >= 10 && end < 512
	decode := true
	if v != nil && v.Status == 0 && v.Transform == 0 && v.Bytes == len(a.raw) && v.Bytes > 0 &&
		(v.Mask[0]|v.Mask[1]|v.Mask[2]|v.Mask[3]) != 0 {
		// Only a percent triplet and an unframed plus can interact. A
		// space anywhere in the complete decode span excludes conversion.
		if end == v.Bytes && !v.containsByte('%') {
			a.decode.space = v.containsByte(' ')
			a.decode.plus = v.containsByte('+')
			decode = a.decode.space && a.decode.plus
			if decode {
				a.decode.space, a.decode.plus = false, false
			}
		}
		if short {
			guarded := v.containsByte(';') || v.containsByte('|') || v.containsByte('&') || v.containsByte('{')
			short = v.containsByte('\\') || guarded && (v.containsByte('"') || v.containsByte('\''))
		}
	}
	if short || decode {
		for i, b := range a.raw[:end] {
			if short {
				a.short.push(b, i+1)
			}
			if decode {
				a.decode.put(a.local, b, i+1)
				if a.decode.space {
					if !short {
						break
					}
					decode = false
				}
			}
		}
	}
}
