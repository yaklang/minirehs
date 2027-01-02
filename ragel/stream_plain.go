package ragel

import (
	"encoding/binary"
	"math/bits"
	"runtime"
)

// Use packed counters only on the architecture where the complete
// pipeline benefits. The byte-at-a-time path remains the reference.
const packedPlainStats = runtime.GOARCH == "arm64"

// An effect-free prefix can update the automata in registers.
// The low byte is the starter class. The other two bytes encode the
// compressed AC and product alphabets. Only bytes passing every filter
// can advance without the full event dispatcher.
const (
	plainAC      = 8
	plainProduct = 16
	plainCase    = 24
	plainB64     = 1 << 26
	plainStop    = 1 << 27
	plainLead    = 1 << 28
	plainLine    = 1 << 29
)

// Most long spans have only the second product active, so keep
// its alphabet in the byte table. Per-byte actions and machine
// jumps still require the ordered dispatcher throughout.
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
		if decodeLead[b] != 0 {
			mask |= plainLead
		}
		if b == '\r' || b == '\n' {
			mask |= plainLine
		}
		t[b] = mask
	}
	p.plain = t
}

// A byte that can produce a match, change the fence or decode mode,
// or retire a product must go through the usual ordered step. Leave the
// last byte to the EOF filter.
func (p *Program) plainPrefix(data []byte, start int, dst []byte, sc *Scratch, lv *scanLoopVars, roles *[256]byte, syntax, decode bool) int {
	end := start + min(len(data)-1-start, len(dst))
	if decode {
		if start >= lv.decLimit {
			decode = false
		} else {
			end = min(end, lv.decLimit)
		}
	}
	// Bound a forked run before any queue drain, which can wake the
	// decoded track and fire an action. A prior escape may already
	// have consumed the first raw bytes of this run.
	stop := uint32(plainStop)
	fork := decode && sc.sd.forked
	if fork {
		stop |= plainLead
		q := &sc.sd.q1
		room := min(decodeLookahead-1-(q.tail-q.head), len(q.data)-4-q.tail)
		if room <= 0 || sc.sd.s0NextIdx < start {
			return start
		}
		end = min(end, sc.sd.s0NextIdx+room)
	}
	if end-start < 6 {
		return start
	}
	tr := &sc.rawTrack
	i := p.advancePlain(data, start, end, stop, tr, dst)
	if i == start {
		return start
	}
	props := p.plain
	for j, b := range dst[:i-start] {
		i := start + j
		info := props[b]
		lv.rawTrimAcc.step(i, b)
		if syntax {
			lv.syntax.push(i, b)
		}
		sc.rawFreq[b]++
		sc.Stats.RawByteMask[b>>6] |= uint64(1) << (b & 63)
		if roles != nil {
			lv.observeRole(&sc.Stats, i, int(roles[b]))
		}
		if !packedPlainStats {
			lv.observeAdjacent(data, i, b)
			lv.observeCase(uint8(info>>plainCase) & 3)
		}
		if !decode {
			continue
		}
		bt := &sc.b64State
		if bt.pfxActive || bt.pfxPos != 0 || bt.curPad != 0 || (info&plainB64 != 0) != (bt.curStart >= 0) ||
			(bt.pfxLen == 3 && b == bt.pfx[0] && lv.decLimit-i > 2 && data[i+1] == bt.pfx[1] && data[i+2] == bt.pfx[2]) {
			bt.step(b, i, (tr.ctx&CtxCodeFenceMask) != 0)
		}
		switch b {
		case ' ':
			if !fork {
				sc.sd.seenSpace = true
			}
		case '+':
			// A plus in an active decoder did not pass plainLead.
			sc.sd.seenPlus = true
		}
	}

	if fork && i > sc.sd.s0NextIdx {
		sc.sd.queuePlain(dst[sc.sd.s0NextIdx-start : i-start])
	}
	if packedPlainStats {
		// The caller requires start >= 3. The scratch block contains only
		// committed ASCII bytes and cannot have triggered a callback.
		prev := uint64(data[start-3]) | uint64(data[start-2])<<8 | uint64(data[start-1])<<16
		lv.plainAdjacent(prev, dst[:i-start])
	}
	// This prefix has no callbacks or content observer. Retire exactly
	// the windows ending in the committed interval, before the next event.
	for lv.nextWinEnd >= start && lv.nextWinEnd < i {
		end := lv.nextWinEnd
		sc.Stats.observeWindowEntropy(computeWin24EntropyBuf(data[end-23:end+1], &sc.win24Freq))
		lv.nextWinEnd += lv.winStep
	}
	return i
}

// advancePlain commits transitions without actions. Retire products on
// the same byte as the scalar loop, only after all machines accept it.
// The raw track also captures the span for its statistics and sketch.
func (p *Program) advancePlain(data []byte, start, end int, stop uint32, tr *trackRuntime, dst []byte) int {
	cm := &p.machines[MachineMain]
	left, right := &p.prodDFAs[0], &p.prodDFAs[1]
	active := tr.activeProdMask
	ac, a0, a1 := tr.acState, tr.prodStates[0], tr.prodStates[1]
	props := p.plain
	i := start
	for ; i < end; i++ {
		b := data[i]
		info := props[b]
		if info&(stop|uint32(cm.starterPairs.second[data[i+1]])) != 0 {
			break
		}
		a := cm.ac.trans16[ac*cm.ac.stride+int(byte(info>>plainAC))]
		if a >= 0x8000 {
			break
		}
		activeNext := active
		next0, next1 := a0, a1
		if active&1 != 0 {
			v := left.trans[int(a0)<<left.alphaShift|int(left.alphaMap[b])]
			if v >= 0x80000000 {
				break
			}
			next0 = uint16(v)
			if next0 == left.deadState {
				activeNext &^= 1
			}
		}
		if active&2 != 0 {
			v := right.trans[int(a1)<<right.alphaShift|int(byte(info>>plainProduct))]
			if v >= 0x80000000 {
				break
			}
			next1 = uint16(v)
			if next1 == right.deadState {
				activeNext &^= 2
			}
		}
		ac, a0, a1, active = int(a), next0, next1, activeNext
		if dst != nil {
			dst[i-start] = b
		}
	}
	if i > start {
		tr.acState, tr.prodStates[0], tr.prodStates[1] = ac, a0, a1
		tr.dfaStartedMask = 0
		tr.activeProdMask = active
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
		// Two roles in [0,5] differ iff their three-bit XOR is nonzero.
		lv.tokenSwitches += ((role ^ lv.prevRole) + 7) >> 3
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
	// Nonletters, lowercase and uppercase are 0, 1 and 2. The four
	// possible products are 0, 1, 2 and 4. Only 2 changes case.
	pair := int(mb * lv.prevCase)
	lv.alphaAdj += (pair + 7) >> 3
	lv.caseFlips += (pair >> 1) & 1
	lv.prevCase = mb
}

const (
	plainOnes = uint64(0x0101010101010101)
	plainLow  = plainOnes * 0x7f
	plainHigh = ^plainLow
)

// Set bit 7 exactly in the byte lanes equal to zero. Clearing bit 7
// before adding prevents carries between lanes, including when the
// history immediately before an ASCII prefix contains high bytes.
func plainZeroBytes(x uint64) uint64 {
	return ^(((x & plainLow) + plainLow) | x) & plainHigh
}

// prev holds the preceding three bytes, oldest in the low byte. Each
// equality contributes at most one bit even when periods 2 and 3 agree.
func (lv *scanLoopVars) plainAdjacent(prev uint64, src []byte) {
	var lastAlpha, lastLower uint64
	if lv.prevCase != 0 {
		lastAlpha = 0x80
	}
	if lv.prevCase == 1 {
		lastLower = 0x80
	}
	for ; len(src) >= 8; src = src[8:] {
		w := binary.LittleEndian.Uint64(src)
		p1, p2, p3 := w<<8|prev>>16, w<<16|prev>>8, w<<24|prev
		prev = w >> 40
		lv.repeatAdj += bits.OnesCount64(plainZeroBytes(w ^ p1))
		dotSlash := plainZeroBytes((w &^ plainOnes) ^ ('.' * plainOnes))
		lv.periodicAdj += bits.OnesCount64(plainZeroBytes(w^p3) | (dotSlash & plainZeroBytes(w^p2)))

		// Each input is below 128. Bias the folded byte to test the
		// lower and upper bounds of [a,z] without crossing a byte lane.
		folded := w | (plainOnes * 32)
		alpha := ((folded + plainOnes*(128-'a')) &^ (folded + plainOnes*(128-'z'-1))) & plainHigh
		lower := (w << 2) & plainHigh
		adjacent := alpha & (alpha<<8 | lastAlpha)
		lv.alphaAdj += bits.OnesCount64(adjacent)
		lv.caseFlips += bits.OnesCount64(adjacent & (lower ^ (lower<<8 | lastLower)))
		lastAlpha, lastLower = alpha>>56, lower>>56
		lv.prevCase = morphByteLUT[byte(w>>56)]
	}
	for _, b := range src {
		if b == byte(prev>>16) {
			lv.repeatAdj++
		}
		if b == byte(prev) || b == byte(prev>>8) && (b == '/' || b == '.') {
			lv.periodicAdj++
		}
		prev = (prev >> 8) | uint64(b)<<16
		lv.observeCase(morphByteLUT[b])
	}
}

// queuePlain receives committed ASCII literals only, with room already
// reserved before the next drain. Folding a letter cannot introduce an escape.
func (sd *streamDecoder) queuePlain(src []byte) {
	q := &sd.q1
	j, pos, age := q.tail, sd.s0NextIdx, sd.s0.tagOpenAge
	for _, b := range src {
		if b >= 'A' && b <= 'Z' {
			sd.urlHasUpper = true
		}
		c := asciiLowerLUT[b]
		q.data[j] = c
		q.rawFrom[j], q.rawTo[j] = int32(pos), int32(pos+1)
		sd.q1ByteMask[c>>6] |= uint64(1) << (c & 63)
		age = updateTagAge(age, c)
		pos++
		j++
	}
	sd.q1Len += len(src)
	q.tail, sd.s0NextIdx, sd.s0.tagOpenAge = j, pos, age
	sd.s0.inCSSHexRun = false
}
