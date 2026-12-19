package ragel

// rawPairs describes one-byte root transitions for a raw-only AC
// machine. A clear bit guarantees step(root[x], y) == root[y] with
// no output and no whitespace or quote/bracket update. Fold the AC input
// classes instead of raw bytes. Collisions can only add dispatches.
type rawPairs struct {
	root [256]uint16
	mask [256]uint64
	bit  [256]uint64
}

func newRawPairs(a *acDFA) *rawPairs {
	p := new(rawPairs)
	// Reserve bit zero for unconditional dispatch. All other symbols
	// selecting the same AC column are equivalent here. An oversized
	// alphabet may share bits, conservatively checking both successors.
	for b, c := range a.alphaMap {
		v := a.trans16[c]
		p.root[b] = v & 0x7fff
		p.bit[b] = 1
		if v < 0x8000 && !trimWSLUT[b] && morphByteLUT[b] < 3 {
			p.bit[b] <<= 1 + uint(c)%63
		}
	}
	for x, s := range p.root {
		p.mask[x] = 1
		if s == 0 {
			continue
		}
		for y, c := range a.alphaMap {
			if a.trans16[int(s)<<a.alphaShift|int(c)] != p.root[y] {
				p.mask[x] |= p.bit[y]
			}
		}
	}
	return p
}
