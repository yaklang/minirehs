package ragel

// rawPairs describes one-byte root transitions for a raw-only AC
// machine. A clear bit guarantees step(root[x], y) == root[y] with
// no output and no whitespace or quote/bracket update. Colliding low
// six bits conservatively route both successors through the dispatcher.
type rawPairs struct {
	root [256]uint16
	mask [256]uint64
	hot  [256]byte
}

func newRawPairs(a *acDFA) *rawPairs {
	p := new(rawPairs)
	for b, c := range a.alphaMap {
		v := a.trans16[c]
		p.root[b] = v & 0x7fff
		if v >= 0x8000 || trimWSLUT[b] || morphByteLUT[b] >= 3 {
			p.hot[b] = 1
		}
	}
	var special uint64
	for b, hot := range p.hot {
		if hot != 0 {
			special |= 1 << (b & 63)
		}
	}
	for x, s := range p.root {
		p.mask[x] = special
		if s == 0 {
			continue
		}
		for y, c := range a.alphaMap {
			if a.trans16[int(s)<<a.alphaShift|int(c)] != p.root[y] {
				p.mask[x] |= uint64(1) << (byte(y) & 63)
			}
		}
	}
	return p
}
