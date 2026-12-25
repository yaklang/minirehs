package ragel

// rawPairs describes one-byte root transitions for a raw-only AC
// machine. A clear bit guarantees step(root[x], y) == root[y] with
// no output and no whitespace or quote/bracket update. Fold the AC input
// classes instead of raw bytes. Collisions can only add dispatches.
type rawPairs struct {
	flagStop *[256]uint64
	flags    *rawFlagPairs
	root     [256]uint16
	mask     [256]uint64
	bit      [256]uint64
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
			if a.trans16[int(s)*a.stride+int(c)] != p.root[y] {
				p.mask[x] |= p.bit[y]
			}
		}
	}
	return p
}

// A flags-only consumer can omit trim, brace and quote observations if
// the compiler proves no binding can read them. Keep the original AC
// and Glushkov actions, including case checks and ordered guards.
func (p *Program) compileRawFlags() *[256]uint64 {
	m := &p.machines[0]
	if m.onEOF != nil || p.numChains != 0 || p.numSlots != 0 || p.numRegs != 0 {
		return nil
	}
	for _, group := range m.localPatBinds {
		for i := range group {
			b := &group[i]
			if (len(b.actions) != 0 && !b.flagTest) || len(b.slots) != 0 ||
				b.gOp != gateNone || b.captureEnd != 0 || b.restartDFA != 0 || b.primaryCat != 0 ||
				b.entryStart != b.entryEnd || b.advanceStart != b.advanceEnd {
				return nil
			}
		}
	}
	// After root[x], a clear bit proves the next transition has the
	// same destination as root[y] with no output. If more than 64 input
	// classes share the table, collisions only add ordinary transitions.
	a, pairs := &m.ac, p.rawPairs
	var stop [256]uint64
	for x, state := range pairs.root {
		row := a.trans16[int(state)*a.stride:]
		for y, class := range a.alphaMap {
			if row[class] != pairs.root[y] {
				stop[x] |= 1 << (class & 63)
			}
		}
	}
	return &stop
}

// Each entry carries a default successor (low 16 bits) and a bit in
// stop (high 16 bits). A clear bit proves that *both* transitions from
// the incoming row are silent and finish at the default successor.
type rawFlagPairs struct {
	entry [64 * 64]uint32
	stop  []uint64
}

func newRawFlagPairs(a *acDFA) *rawFlagPairs {
	n, stride := a.numStates, a.stride
	// Keep the small-program path cheap. Limit extra storage to a
	// 16 KiB table plus 32 KiB of masks and bound compilation work.
	if stride < 1 || stride > 64 || n > 4096 || n*stride < 8192 || n*stride*stride > 1<<22 {
		return nil
	}
	p := &rawFlagPairs{stop: make([]uint64, n)}
	t := a.trans16
	for x := 0; x < stride; x++ {
		root := int(t[x]&0x7fff) * stride
		for y := 0; y < stride; y++ {
			next := t[root+y] & 0x7fff
			// Bit zero means no exceptions. Group common prefix rows
			// by the first exception and fold later ones by byte pair.
			// Aliases only cause extra single-byte dispatches.
			var bit uint32
			for from := 0; from < n; from++ {
				mid := t[from*stride+x]
				if mid < 0x8000 && t[int(mid)*stride+y] == next {
					continue
				}
				if bit == 0 {
					bit = uint32(from + 1)
					if bit > 31 {
						bit = 32 + uint32((x*11+y)&31)
					}
				}
				p.stop[from] |= uint64(1) << bit
			}
			p.entry[x<<6|y] = bit<<16 | uint32(next)
		}
	}
	return p
}

// ScanRawFlags scans one batch of up to eight independent raw inputs
// with zero initial context. A nil input is an absent lane. Other lanes
// (including empty slices) count as submitted regions. On success, dst
// is replaced with the complete flag set for each input, zero for absent
// lanes. No input is retained.
//
// Call this on an idle scanner without syntax observers. It returns
// false without scanning or changing dst if the program needs general
// actions or the batch is invalid. Use Begin/Push/Finish in that case.
func (s *RegionScanner) ScanRawFlags(inputs [][]byte, dst [][FlagWords]uint64) (RegionStats, bool) {
	if s == nil {
		return RegionStats{}, false
	}
	p := s.program
	if p == nil || p.rawPairs == nil || p.rawPairs.flagStop == nil ||
		s.visit != nil || s.syntax.active() || len(inputs) > len(s.data) || len(inputs) != len(dst) {
		return RegionStats{}, false
	}
	sc := s.lanes[0]
	// A selector disabled between messages may still have a live observer
	// in the lane. Never initialize it outside a regular region visit.
	if sc != nil && sc.rawTrack.grammar != nil && sc.rawTrack.grammar.opts.Languages != 0 {
		return RegionStats{}, false
	}
	if sc == nil {
		var err error
		sc, err = p.newScratch(true)
		if err != nil {
			return RegionStats{}, false
		}
		s.lanes[0] = sc
	}
	var stats RegionStats
	for i, data := range inputs {
		if data == nil {
			dst[i] = [FlagWords]uint64{}
			continue
		}
		stats.Seen++
		stats.Bytes += len(data)
		p.scanRawFlags(data, sc)
		dst[i] = sc.rawTrack.flags
	}
	sc.actx.raw, sc.actx.trackBuf = nil, nil
	stats.Scanned = stats.Seen
	if stats.Seen != 0 {
		stats.Batches = 1
	}
	return stats, true
}

func (p *Program) scanRawFlags(data []byte, sc *Scratch) {
	m, tr := &p.machines[0], &sc.rawTrack
	a, pairs := &m.ac, p.rawPairs
	trans, stride, stop := a.trans16, a.stride, pairs.flagStop
	tr.trackKind = TrackRaw
	tr.reset(0, 0, 0, p, 0)
	fp := pairs.flags
	state := 0
	for i := 0; i < len(data); i++ {
		if len(tr.runners) != 0 {
			tr.acState = state
			p.stepTrackByteSlow(sc, tr, TrackRaw, data, data, i, 0)
			state = tr.acState
			continue
		}
		if fp != nil {
			for end := len(data) - 2; i <= end; {
				k := int(a.alphaMap[data[i]])<<6 | int(a.alphaMap[data[i+1]])
				e := fp.entry[k&4095]
				if fp.stop[state]>>((e>>16)&63)&1 != 0 {
					break
				}
				state = int(uint16(e))
				i += 2
			}
			// On an exception, dispatch the first byte normally. It
			// can change state or wake a runner before the second byte.
			if i == len(data) {
				break
			}
		}
		b := data[i]
		next := trans[state*stride+int(a.alphaMap[b])]
		state = int(next & 0x7fff)
		if next >= 0x8000 {
			tr.acState = state
			var zw uint8
			var have bool
			p.fireACOutputs(sc, tr, TrackRaw, data, data, m, i, &zw, &have)
			if len(tr.runners) != 0 {
				continue
			}
		}
		// Only a root-equivalent state can use the pair proof. An output
		// may have woken a runner, which needs every successive byte.
		if fp == nil && uint16(state) == pairs.root[b] {
			for i+1 < len(data) && stop[b]&(uint64(1)<<(a.alphaMap[data[i+1]]&63)) == 0 {
				i++
				b = data[i]
			}
			state = int(pairs.root[b])
		}
	}
	tr.acState = state
}
