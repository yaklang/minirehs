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
