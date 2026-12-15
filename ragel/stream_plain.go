package ragel

// An effect-free prefix can update the two automata in registers.
// The low byte is the starter class. The other two bytes encode the
// compressed AC and product alphabets. Only bytes passing every filter
// can advance without the full event dispatcher.
const (
	plainAC      = 8
	plainProduct = 16
	plainCase    = 24
	plainB64     = 1 << 26
	plainStop    = 1 << 27
)

// Compile the case where the first product has retired and the second
// is still active. Programs with per-byte actions or machine jumps use
// the ordered dispatcher throughout.
func (p *Program) compilePlain() {
	if len(p.machines) != 1 || len(p.prodDFAs) < 2 {
		return
	}
	cm := &p.machines[MachineMain]
	if cm.ac.use32 || cm.onAnyByte != nil {
		return
	}
	t := new([256]uint32)
	for j := range t {
		b := byte(j)
		mask := uint32(cm.starterPairs.first[b]) |
			uint32(cm.ac.alphaMap[b])<<plainAC |
			uint32(p.prodDFAs[1].alphaMap[b])<<plainProduct
		if b >= 128 || b == '\r' || b == '\n' || escapeCandLUT[b] || morphByteLUT[b] > 2 {
			mask |= plainStop
		} else {
			mask |= uint32(morphByteLUT[b]) << plainCase
			if b64BodyLUT[b] {
				mask |= plainB64
			}
		}
		t[b] = mask
	}
	p.plain = t
}

// A byte that can produce a match, change the fence or decode mode,
// or retire a product must go through the usual ordered step. Never
// cross a window or process the final byte without its EOF filter.
func (p *Program) plainPrefix(data []byte, start int, dst []byte, sc *Scratch, lv *scanLoopVars, roles *[256]byte, syntax, decode bool) int {
	end := start + min(len(data)-1-start, len(dst))
	if decode {
		if start >= lv.decLimit {
			decode = false
		} else {
			end = min(end, lv.decLimit)
		}
	}
	if lv.nextWinEnd >= start {
		end = min(end, lv.nextWinEnd)
	}
	if end-start < 6 {
		return start
	}
	tr := &sc.rawTrack
	cm := &p.machines[MachineMain]
	prod := &p.prodDFAs[1]
	ac, ps := tr.acState, tr.prodStates[1]
	props := p.plain
	i := start
	for ; i < end; i++ {
		b := data[i]
		info := props[b]
		if info&(plainStop|uint32(cm.starterPairs.second[data[i+1]])) != 0 {
			break
		}
		a := cm.ac.trans16[ac<<cm.ac.alphaShift|int(byte(info>>plainAC))]
		v := prod.trans[int(ps)<<prod.alphaShift|int(byte(info>>plainProduct))]
		if a >= 0x8000 || v >= 0x80000000 || uint16(v) == prod.deadState {
			break
		}
		ac, ps = int(a), uint16(v)
		dst[i-start] = b
		lv.rawTrimAcc.step(i, b)
		if syntax {
			lv.syntax.push(i, b)
		}
		sc.rawFreq[b]++
		sc.Stats.RawByteMask[b>>6] |= uint64(1) << (b & 63)
		if roles != nil {
			lv.observeRole(&sc.Stats, i, int(roles[b]))
		}
		lv.observeAdjacent(data, i, b)
		lv.observeCase(uint8(info>>plainCase) & 3)
		if !decode {
			continue
		}
		bt := &sc.b64State
		if bt.jwtActive || bt.jwtPos != 0 || bt.curPad != 0 || (info&plainB64 != 0) != (bt.curStart >= 0) ||
			b == 'e' && lv.decLimit-i > 2 && data[i+1] == 'y' && data[i+2] == 'J' {
			bt.step(b, i, (tr.ctx&CtxCodeFenceMask) != 0)
		}
		switch b {
		case ' ':
			sc.sd.seenSpace = true
		case '+':
			sc.sd.seenPlus = true
		}
	}
	if i > start {
		tr.acState, tr.prodStates[1] = ac, ps
		tr.dfaStartedMask = 0
	}
	return i
}

// Shared by the event-free and general loops. Folding each statistic
// online keeps every committed prefix available at a callback.
func (lv *scanLoopVars) observeRole(stats *StreamStats, i, role int) {
	if i < lv.half {
		stats.HeadRoles[role]++
	} else {
		stats.TailRoles[role]++
	}
	if lv.prevRole >= 0 {
		stats.Trans[lv.prevRole*6+role]++
		if role != lv.prevRole {
			lv.tokenSwitches++
		}
	}
	lv.prevRole = role
}

func (lv *scanLoopVars) observeAdjacent(data []byte, i int, b byte) {
	if i > 0 && b == data[i-1] {
		lv.repeatAdj++
	}
	if i >= 2 && (i >= 3 && b == data[i-3] || b == data[i-2] && (b == '/' || b == '.')) {
		lv.periodicAdj++
	}
}

func (lv *scanLoopVars) observeCase(mb uint8) {
	if mb != 0 && lv.prevCase != 0 {
		lv.alphaAdj++
		if mb != lv.prevCase {
			lv.caseFlips++
		}
	}
	lv.prevCase = mb
}
