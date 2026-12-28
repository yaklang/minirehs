package ragel

import (
	"bytes"
	"math/bits"
)

// FastASCIIScratch holds reusable per-worker buffers and sparse automaton
// state for TryScanHTTPFieldASCIIWithScratch so single-pass fast-path scans
// execute with zero heap allocations and zero bulk memclr overhead.
type FastASCIIScratch struct {
	NormBuf       [regionLogLimit]byte
	B64Buf        [512]byte
	PackedKeys    [regionLogLimit / 4]uint32
	Stats         StreamStats
	RawFlags      [FlagWords]uint64
	DecFlags      [FlagWords]uint64
	B64Flags      [FlagWords]uint64
	RawRegs       [MaxRegs]int32
	DecRegs       [MaxRegs]int32
	DirtyRawFlags uint32
	DirtyDecFlags uint32
	DirtyB64Flags uint32
	RawRegsDirty  bool
	DecRegsDirty  bool
	RawCatMask    uint32
	DecCatMask    uint32
	Entropy       float64

	runners    [fastMaxRunners]glushkovRunner
	prodStates [MaxParallelDFAs]uint16
	dfaStates  [MaxParallelDFAs]uint16
	freq       [128]uint16
}

func (fs *FastASCIIScratch) clearRawFlags() {
	for m := fs.DirtyRawFlags; m != 0; m &= m - 1 {
		fs.RawFlags[bits.TrailingZeros32(m)] = 0
	}
	fs.DirtyRawFlags = 0
}

func (fs *FastASCIIScratch) clearDecFlags() {
	for m := fs.DirtyDecFlags; m != 0; m &= m - 1 {
		fs.DecFlags[bits.TrailingZeros32(m)] = 0
	}
	fs.DirtyDecFlags = 0
}

func (fs *FastASCIIScratch) clearB64Flags() {
	for m := fs.DirtyB64Flags; m != 0; m &= m - 1 {
		fs.B64Flags[bits.TrailingZeros32(m)] = 0
	}
	fs.DirtyB64Flags = 0
}

func evalGuardsFastPureASCII(guards []guardSpec, trackMask uint8, flags *[FlagWords]uint64, regs *[MaxRegs]int32, buf []byte, mFrom, mTo int) (matched, supported bool) {
	for i := 0; i < len(guards); i++ {
		g := &guards[i]
		switch g.kind {
		case guardLineStart:
			if !isAtLineStartBuf(buf, mFrom) {
				return false, true
			}
		case guardNewlineStart, guardExactLineStart:
			// Single-line input (no '\n' or '\r').
			if mFrom > 0 {
				return false, true
			}
		case guardPrevNot:
			if mFrom > 0 && buf[mFrom-1] == g.argByte {
				return false, true
			}
		case guardNextNot:
			if mTo < len(buf) && buf[mTo] == g.argByte {
				return false, true
			}
		case guardNotEntitySemicolon:
			if !evalGuardNotEntitySemicolon(buf, mFrom) {
				return false, true
			}
		case guardPrevInSet:
			if mFrom <= 0 {
				return false, true
			}
			pb := buf[mFrom-1]
			if (g.argMask[pb>>6] & (uint64(1) << (pb & 63))) == 0 {
				return false, true
			}
		case guardNextInSet:
			if mTo >= len(buf) {
				return false, true
			}
			nb := buf[mTo]
			if (g.argMask[nb>>6] & (uint64(1) << (nb & 63))) == 0 {
				return false, true
			}
		case guardPrevBoundary:
			if mFrom > 0 {
				pb := buf[mFrom-1]
				if (g.argMask[pb>>6] & (uint64(1) << (pb & 63))) == 0 {
					return false, true
				}
			}
		case guardNextBoundary:
			if mTo < len(buf) {
				nb := buf[mTo]
				if (g.argMask[nb>>6] & (uint64(1) << (nb & 63))) == 0 {
					return false, true
				}
			}
		case guardMinRemaining:
			if len(buf)-mTo < int(g.argLimit) {
				return false, true
			}
		case guardOffsetBelowReg:
			limit := g.argLimit
			if int(g.argReg) < MaxRegs && regs[g.argReg] != 0 {
				limit = regs[g.argReg]
			}
			if mFrom >= int(limit) {
				return false, true
			}
		case guardTrack:
			if (g.argByte & trackMask) == 0 {
				return false, true
			}
		case guardNotInFence:
			// Fast path never enters code fences (any gate op aborts immediately).
		case guardFlagClear:
			f := FlagID(g.argReg)
			if f>>6 < FlagWords && (flags[f>>6]&(uint64(1)<<(f&63))) != 0 {
				return false, true
			}
		case guardFlagSet:
			f := FlagID(g.argReg)
			if f>>6 >= FlagWords || (flags[f>>6]&(uint64(1)<<(f&63))) == 0 {
				return false, true
			}
		case guardAtEnd:
			if mTo != len(buf) {
				return false, true
			}
		case guardMaxEnd:
			if mTo > int(g.argLimit) {
				return false, true
			}
		case guardAtEndOrOffset:
			if mTo != min(len(buf), int(g.argLimit)) {
				return false, true
			}
		case guardTagAttribute:
			if !inTagAttribute(buf, mFrom, mTo, int(g.argLimit), int(g.argByte), int(g.argReg)) {
				return false, true
			}
		case guardPrevTrimInSet:
			if mFrom < int(g.argLimit) {
				break
			}
			k := mFrom
			minK := max(0, mFrom-40)
			for k > minK && (buf[k-1] == ' ' || buf[k-1] == '\t') {
				k--
			}
			if k == 0 {
				if g.argByte == 0 {
					return false, true
				}
				break
			}
			pb := buf[k-1]
			if (g.argMask[pb>>6] & (uint64(1) << (pb & 63))) == 0 {
				return false, true
			}
		default:
			return false, false
		}
	}
	return true, true
}

func fastEnterOrRestartDFA(
	p *Program,
	id uint16,
	restart bool,
	activeDFA, dfaEnteredMask, dfaStartedMask *uint64,
	dfaStates *[MaxParallelDFAs]uint16,
) bool {
	if int(id) >= MaxParallelDFAs || int(id) >= len(p.dfaToStandalone) || p.dfaToStandalone[id] < 0 {
		return false
	}
	bit := uint64(1) << id
	if restart || (*activeDFA&bit) == 0 {
		*activeDFA |= bit
		*dfaEnteredMask |= bit
		*dfaStartedMask |= bit
		dfaStates[id] = 0
	}
	return true
}

func applyFastPureTrieOutputs(
	p *Program,
	trie *pureTrieDFA,
	trackMask uint8,
	state uint16,
	startIdx int,
	isExactSOI bool,
	rejectFlags *[FlagWords]uint64,
	outFlags *[FlagWords]uint64,
	dirtyFlags *uint32,
	pendingExact *[PendingFlagWords]uint64,
	hasPendingTrim *bool,
	activeDFA, dfaEnteredMask, dfaStartedMask *uint64,
	dfaStates *[MaxParallelDFAs]uint16,
) bool {
	os := trie.outStart[state]
	oe := trie.outEnd[state]
	for oi := os; oi < oe; oi++ {
		ent := &trie.outFlat[oi]
		if (ent.trackMask & trackMask) == 0 {
			continue
		}
		if ent.afterBreak && startIdx == 0 {
			continue
		}
		if ent.enterDFA != 0 {
			if !fastEnterOrRestartDFA(p, uint16(ent.enterDFA-1), false, activeDFA, dfaEnteredMask, dfaStartedMask, dfaStates) {
				return false
			}
			continue
		}
		if ent.fn != nil {
			return false
		}
		if isExactSOI && ent.exactTrim {
			w := ent.exactBit >> 6
			if int(w) < PendingFlagWords {
				pendingExact[w] |= uint64(1) << (ent.exactBit & 63)
				*hasPendingTrim = true
			}
			continue
		}
		if ent.hasFlag {
			f := ent.flag
			if w := f >> 6; w < FlagWords {
				bit := uint64(1) << (f & 63)
				if rejectFlags != nil && (rejectFlags[w]&bit) != 0 {
					return false
				}
				outFlags[w] |= bit
				*dirtyFlags |= uint32(1) << w
			}
		}
	}
	return true
}

func applyFastPureDFAEffects(
	p *Program,
	effects []compiledDFAEffect,
	rejectFlags *[FlagWords]uint64,
	outFlags *[FlagWords]uint64,
	dirtyFlags *uint32,
	regs *[MaxRegs]int32,
	regsDirty *bool,
	parked *bool,
	activeDFA, dfaEnteredMask, dfaStartedMask *uint64,
	dfaStates *[MaxParallelDFAs]uint16,
) bool {
	for ei := 0; ei < len(effects); ei++ {
		eff := effects[ei]
		switch eff.op {
		case dfaEffNone:
		case dfaEffSetFlag:
			if int(eff.id) < MaxFlags {
				w := eff.id >> 6
				bit := uint64(1) << (eff.id & 63)
				if rejectFlags != nil && (rejectFlags[w]&bit) != 0 {
					return false
				}
				outFlags[w] |= bit
				*dirtyFlags |= uint32(1) << w
			}
		case dfaEffClearFlag:
			if int(eff.id) < MaxFlags {
				outFlags[eff.id>>6] &^= uint64(1) << (eff.id & 63)
			}
		case dfaEffSetReg:
			if int(eff.id) < MaxRegs {
				regs[eff.id] = eff.val
				*regsDirty = true
			}
		case dfaEffAddReg:
			if int(eff.id) < MaxRegs {
				regs[eff.id] += eff.val
				*regsDirty = true
			}
		case dfaEffSetRegMax:
			if int(eff.id) < MaxRegs && eff.val > regs[eff.id] {
				regs[eff.id] = eff.val
				*regsDirty = true
			}
		case dfaEffPark:
			if parked == nil {
				return false
			}
			*parked = true
		case dfaEffEnterDFA:
			if activeDFA == nil || !fastEnterOrRestartDFA(p, eff.id, false, activeDFA, dfaEnteredMask, dfaStartedMask, dfaStates) {
				return false
			}
		case dfaEffRestartDFA:
			if activeDFA == nil || !fastEnterOrRestartDFA(p, eff.id, true, activeDFA, dfaEnteredMask, dfaStartedMask, dfaStates) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

const fastMaxRunners = 8

func fireFastPureLocalPattern(
	p *Program,
	cm *compiledMachine,
	trackMask uint8,
	localPatIdx uint16,
	mFrom, mTo int,
	data []byte,
	rejectFlags *[FlagWords]uint64,
	outFlags *[FlagWords]uint64,
	dirtyFlags *uint32,
	regs *[MaxRegs]int32,
	regsDirty *bool,
	outCatMask *uint32,
	activeDFA, dfaEnteredMask, dfaStartedMask *uint64,
	dfaStates *[MaxParallelDFAs]uint16,
) bool {
	binds := cm.localPatBinds[localPatIdx]
	for bi := 0; bi < len(binds); bi++ {
		bd := &binds[bi]
		if len(bd.guards) > 0 {
			matched, supported := evalGuardsFastPureASCII(bd.guards, trackMask, outFlags, regs, data, mFrom, mTo)
			if !supported {
				return false
			}
			if !matched {
				continue
			}
		}
		// Because every binding with entryStart != entryEnd aborts immediately,
		// zero chains can ever enter step 0 during a fast-path scan; therefore any
		// advanceStart != advanceEnd (step k >= 1) is provably a 100% no-op.
		if bd.captureEnd != 0 && bd.restartDFA == 0 && bd.entryStart == bd.entryEnd {
			r := bd.captureEnd - 1
			if int(r) < MaxRegs && regs[r] == 0 && mTo > 0 && mTo <= 0x7fffffff {
				regs[r] = int32(mTo)
				*regsDirty = true
				if bd.primaryCat > 0 && outCatMask != nil {
					*outCatMask |= uint32(1) << (bd.primaryCat - 1)
				}
				continue
			}
			return false
		}
		if bd.restartDFA != 0 && bd.entryStart == bd.entryEnd {
			if !fastEnterOrRestartDFA(p, uint16(bd.restartDFA-1), true, activeDFA, dfaEnteredMask, dfaStartedMask, dfaStates) {
				return false
			}
			if bd.primaryCat > 0 && outCatMask != nil {
				*outCatMask |= uint32(1) << (bd.primaryCat - 1)
			}
			continue
		}
		if bd.flagTest && bd.flagTestFn != nil && bd.entryStart == bd.entryEnd {
			if bd.flagTestFn(data, mFrom, mTo) {
				f := bd.flagTestID
				if w := f >> 6; w < FlagWords {
					bit := uint64(1) << (f & 63)
					if rejectFlags != nil && (rejectFlags[w]&bit) != 0 {
						return false
					}
					outFlags[w] |= bit
					*dirtyFlags |= uint32(1) << w
				}
			}
			if bd.primaryCat > 0 && outCatMask != nil {
				*outCatMask |= uint32(1) << (bd.primaryCat - 1)
			}
			continue
		}
		if len(bd.actions) > 0 || len(bd.slots) > 0 || bd.gOp != gateNone ||
			bd.restartDFA != 0 || bd.entryStart != bd.entryEnd {
			return false
		}
		if bd.primaryCat > 0 && outCatMask != nil {
			*outCatMask |= uint32(1) << (bd.primaryCat - 1)
		}
		for _, f := range bd.flags {
			if w := f >> 6; w < FlagWords {
				bit := uint64(1) << (f & 63)
				if rejectFlags != nil && (rejectFlags[w]&bit) != 0 {
					return false
				}
				outFlags[w] |= bit
				*dirtyFlags |= uint32(1) << w
			}
		}
	}
	return true
}

func spawnFastGlushkovRunner(
	runners *[fastMaxRunners]glushkovRunner,
	nRun *int,
	gIdx uint16,
	nword uint8,
	start int32,
	state [8]uint64,
) bool {
	sameG := 0
	oldestSameIdx := -1
	cur := *nRun
	for i := 0; i < cur; i++ {
		r := &runners[i]
		if r.gIdx == gIdx {
			if r.start == start {
				for w := 0; w < int(nword); w++ {
					r.state[w] |= state[w]
				}
				return true
			}
			if oldestSameIdx < 0 {
				oldestSameIdx = i
			}
			sameG++
		}
	}
	if sameG >= maxSameRunners && oldestSameIdx >= 0 {
		r := &runners[oldestSameIdx]
		for w := 0; w < int(nword); w++ {
			r.state[w] |= state[w]
		}
		return true
	}
	if cur >= fastMaxRunners {
		return false
	}
	runners[cur] = glushkovRunner{
		gIdx:  gIdx,
		nword: nword,
		start: start,
		state: state,
	}
	*nRun = cur + 1
	return true
}

func stepFastGlushkovByte(
	p *Program,
	cm *compiledMachine,
	trackMask uint8,
	b byte,
	i int,
	data []byte,
	runners *[fastMaxRunners]glushkovRunner,
	nRun *int,
	preZW, postZW *uint8,
	hasPreZW, hasPostZW *bool,
	rejectFlags *[FlagWords]uint64,
	outFlags *[FlagWords]uint64,
	dirtyFlags *uint32,
	regs *[MaxRegs]int32,
	regsDirty *bool,
	outCatMask *uint32,
	activeDFA, dfaEnteredMask, dfaStartedMask *uint64,
	dfaStates *[MaxParallelDFAs]uint16,
) bool {
	cur := *nRun
	if cur > 0 {
		writeIdx := 0
		for ri := 0; ri < cur; ri++ {
			r := runners[ri]
			gp := &cm.glushkovs[r.gIdx]
			accepted := false
			alive := false

			if gp.single && !gp.hasZW {
				prev := r.state[0]
				next := (prev << 1) & gp.chainTarget1
				exc := prev & gp.excMask1
				for exc != 0 {
					bit := bits.TrailingZeros64(exc)
					exc &= exc - 1
					next |= gp.excFollow1[bit]
				}
				next &= gp.reach1[b]
				if next != 0 {
					alive = true
					r.state[0] = next
					accepted = (next & gp.lastAny1) != 0
				}
			} else if !gp.hasZW {
				nw := gp.nword
				var next [8]uint64
				var carry uint64
				for w := 0; w < nw; w++ {
					next[w] = ((r.state[w] << 1) | carry) & gp.chainTgt[w]
					carry = r.state[w] >> 63
				}
				for w := 0; w < nw; w++ {
					exc := r.state[w] & gp.excMask[w]
					for exc != 0 {
						bit := bits.TrailingZeros64(exc)
						exc &= exc - 1
						pos := w*64 + bit
						for ww := 0; ww < nw; ww++ {
							next[ww] |= gp.excFlw[pos][ww]
						}
					}
				}
				base := int(b) * nw
				var anyNonZero uint64
				for w := 0; w < nw; w++ {
					next[w] &= gp.reachFlat[base+w]
					anyNonZero |= next[w]
				}
				if anyNonZero != 0 {
					alive = true
					r.state = next
					for w := 0; w < nw; w++ {
						if (next[w] & gp.lastAny[w]) != 0 {
							accepted = true
							break
						}
					}
				}
			} else {
				if !*hasPreZW {
					*preZW = computeZWFlags(data, i)
					*hasPreZW = true
				}
				nw := gp.nword
				var next [8]uint64
				var carry uint64
				for w := 0; w < nw; w++ {
					next[w] = ((r.state[w] << 1) | carry) & gp.chainTgt[w]
					carry = r.state[w] >> 63
				}
				for w := 0; w < nw; w++ {
					exc := r.state[w] & gp.excMask[w]
					for exc != 0 {
						bit := bits.TrailingZeros64(exc)
						exc &= exc - 1
						pos := w*64 + bit
						for ww := 0; ww < nw; ww++ {
							next[ww] |= gp.excFlw[pos][ww]
						}
					}
					mAll := r.state[w]
					for mAll != 0 {
						bit := bits.TrailingZeros64(mAll)
						mAll &= mAll - 1
						pos := w*64 + bit
						if pos < len(gp.condFollow) {
							for _, cf := range gp.condFollow[pos] {
								if (*preZW & cf.reqMask) == cf.reqMask {
									for ww := 0; ww < nw; ww++ {
										next[ww] |= cf.bits[ww]
									}
								}
							}
						}
					}
				}
				var anyNonZero uint64
				if gp.single {
					next[0] &= gp.reach1[b]
					anyNonZero = next[0]
				} else {
					base := int(b) * nw
					for w := 0; w < nw; w++ {
						next[w] &= gp.reachFlat[base+w]
						anyNonZero |= next[w]
					}
				}
				if anyNonZero != 0 {
					alive = true
					r.state = next
					for w := 0; w < nw; w++ {
						if (next[w] & gp.lastAny[w]) != 0 {
							accepted = true
							break
						}
					}
					if !accepted && len(gp.condAccept) > 0 {
						if !*hasPostZW {
							*postZW = computeZWFlags(data, i+1)
							*hasPostZW = true
						}
						for _, ca := range gp.condAccept {
							if (*postZW & ca.reqMask) == ca.reqMask {
								for w := 0; w < nw; w++ {
									if (next[w] & ca.bits[w]) != 0 {
										accepted = true
										break
									}
								}
								if accepted {
									break
								}
							}
						}
					}
				}
			}

			if alive && !accepted {
				if ri == 0 && cur > 1 && !gp.hasZW && sameRunnerState(runners[:cur], &r) {
					writeIdx = cur
					break
				}
				runners[writeIdx] = r
				writeIdx++
			}
			if accepted {
				if !fireFastPureLocalPattern(p, cm, trackMask, gp.localPat, int(r.start), i+1, data, rejectFlags, outFlags, dirtyFlags, regs, regsDirty, outCatMask, activeDFA, dfaEnteredMask, dfaStartedMask, dfaStates) {
					return false
				}
			}
		}
		*nRun = writeIdx
	}

	if (cm.starterMask[b>>6] & (uint64(1) << (b & 63))) != 0 {
		stList := cm.starters[b]
		for si := 0; si < len(stList); si++ {
			st := &stList[si]
			if !st.canAccept1 {
				if i+1 >= len(data) {
					continue
				}
				bn := data[i+1]
				if (st.nextValid[bn>>6] & (uint64(1) << (bn & 63))) == 0 {
					continue
				}
			}
			gp := &cm.glushkovs[st.gIdx]
			var init [8]uint64
			nw := gp.nword
			if !st.hasZW {
				if gp.single {
					init[0] = st.initBits[0] & gp.reach1[b]
				} else {
					base := int(b) * nw
					for w := 0; w < nw; w++ {
						init[w] = gp.first[w] & gp.reachFlat[base+w]
					}
				}
			} else {
				if !*hasPreZW {
					*preZW = computeZWFlags(data, i)
					*hasPreZW = true
				}
				for w := 0; w < nw; w++ {
					init[w] = gp.first[w]
				}
				for _, cf := range gp.condFirst {
					if (*preZW & cf.reqMask) == cf.reqMask {
						for w := 0; w < nw; w++ {
							init[w] |= cf.bits[w]
						}
					}
				}
				if gp.single {
					init[0] &= gp.reach1[b]
				} else {
					base := int(b) * nw
					for w := 0; w < nw; w++ {
						init[w] &= gp.reachFlat[base+w]
					}
				}
			}

			var anyNZ uint64
			var accepted bool
			for w := 0; w < nw; w++ {
				anyNZ |= init[w]
				if (init[w] & gp.lastAny[w]) != 0 {
					accepted = true
				}
			}
			if anyNZ == 0 {
				continue
			}
			if !accepted && gp.hasZW && len(gp.condAccept) > 0 {
				if !*hasPostZW {
					*postZW = computeZWFlags(data, i+1)
					*hasPostZW = true
				}
				for _, ca := range gp.condAccept {
					if (*postZW & ca.reqMask) == ca.reqMask {
						for w := 0; w < nw; w++ {
							if (init[w] & ca.bits[w]) != 0 {
								accepted = true
								break
							}
						}
						if accepted {
							break
						}
					}
				}
			}
			if !accepted {
				if !spawnFastGlushkovRunner(runners, nRun, st.gIdx, uint8(nw), int32(i), init) {
					return false
				}
			} else if !fireFastPureLocalPattern(p, cm, trackMask, gp.localPat, i, i+1, data, rejectFlags, outFlags, dirtyFlags, regs, regsDirty, outCatMask, activeDFA, dfaEnteredMask, dfaStartedMask, dfaStates) {
				return false
			}
		}
	}
	return true
}

func stepFastPureACOutputs(
	p *Program,
	cm *compiledMachine,
	trackMask uint8,
	ac int,
	i int,
	data []byte,
	runners *[fastMaxRunners]glushkovRunner,
	nRun *int,
	postZW *uint8,
	hasPostZW *bool,
	rejectFlags *[FlagWords]uint64,
	outFlags *[FlagWords]uint64,
	dirtyFlags *uint32,
	regs *[MaxRegs]int32,
	regsDirty *bool,
	outCatMask *uint32,
	pendingSuffix *[PendingFlagWords]uint64,
	hasPendingTrim *bool,
	activeDFA, dfaEnteredMask, dfaStartedMask *uint64,
	dfaStates *[MaxParallelDFAs]uint16,
) bool {
	os := cm.ac.outStart[ac]
	oe := cm.ac.outEnd[ac]
	for oi := os; oi < oe; oi++ {
		ent := &cm.ac.outFlat[oi]
		mFrom := i + 1 - int(ent.litLen)
		if mFrom < 0 {
			continue
		}
		if ent.caseExact && !bytes.Equal(data[mFrom:i+1], ent.rawBytes) {
			continue
		}
		if ent.isTrimSuffix {
			w := ent.suffixBit >> 6
			if int(w) < PendingFlagWords {
				pendingSuffix[w] |= uint64(1) << (ent.suffixBit & 63)
				*hasPendingTrim = true
			}
			continue
		}
		if ent.isGlushkov {
			if ent.hasPreClass {
				width := ent.prefixWidth(cm, data[:mFrom])
				if width == 0 {
					continue
				}
				mFrom -= width
			}
			if ent.leadZW != 0 {
				if (computeZWFlags(data, mFrom) & ent.leadZW) != ent.leadZW {
					continue
				}
			}
			gp := &cm.glushkovs[ent.targetIdx]
			acc := ent.instantAccept
			if !acc && ent.hasCondAccept {
				if !*hasPostZW {
					*postZW = computeZWFlags(data, i+1)
					*hasPostZW = true
				}
				for _, ca := range gp.condAccept {
					if (*postZW & ca.reqMask) == ca.reqMask {
						for w := 0; w < int(ent.nword); w++ {
							if (ent.initWords[w] & ca.bits[w]) != 0 {
								acc = true
								break
							}
						}
						if acc {
							break
						}
					}
				}
			}
			if acc {
				if !fireFastPureLocalPattern(p, cm, trackMask, gp.localPat, mFrom, i+1, data, rejectFlags, outFlags, dirtyFlags, regs, regsDirty, outCatMask, activeDFA, dfaEnteredMask, dfaStartedMask, dfaStates) {
					return false
				}
			} else if ent.canContinue {
				if !spawnFastGlushkovRunner(runners, nRun, ent.targetIdx, ent.nword, int32(mFrom), ent.initWords) {
					return false
				}
			}
			continue
		}
		if !fireFastPureLocalPattern(p, cm, trackMask, ent.targetIdx, mFrom, i+1, data, rejectFlags, outFlags, dirtyFlags, regs, regsDirty, outCatMask, activeDFA, dfaEnteredMask, dfaStartedMask, dfaStates) {
			return false
		}
	}
	return true
}

func commitFastPureEOFFlags(
	p *Program,
	cm *compiledMachine,
	prodStates *[MaxParallelDFAs]uint16,
	dfaStates *[MaxParallelDFAs]uint16,
	dfaEnteredMask uint64,
	regs *[MaxRegs]int32,
	regsDirty *bool,
	pendingExact *[PendingFlagWords]uint64,
	pendingSuffix *[PendingFlagWords]uint64,
	hasPendingTrim bool,
	rejectFlags *[FlagWords]uint64,
	outFlags *[FlagWords]uint64,
	dirtyFlags *uint32,
) bool {
	if hasPendingTrim {
		for w := 0; w < PendingFlagWords; w++ {
			if pm := pendingExact[w]; pm != 0 && len(cm.exactFlagMap) > 0 {
				for pm != 0 {
					bit := bits.TrailingZeros64(pm)
					pm &= pm - 1
					if idx := w*64 + bit; idx < len(cm.exactFlagMap) {
						f := cm.exactFlagMap[idx]
						if fw := f >> 6; fw < FlagWords {
							fbit := uint64(1) << (f & 63)
							if rejectFlags != nil && (rejectFlags[fw]&fbit) != 0 {
								return false
							}
							outFlags[fw] |= fbit
							*dirtyFlags |= uint32(1) << fw
						}
					}
				}
			}
			if sm := pendingSuffix[w]; sm != 0 && len(cm.suffixFlagMap) > 0 {
				for sm != 0 {
					bit := bits.TrailingZeros64(sm)
					sm &= sm - 1
					if idx := w*64 + bit; idx < len(cm.suffixFlagMap) {
						f := cm.suffixFlagMap[idx]
						if fw := f >> 6; fw < FlagWords {
							fbit := uint64(1) << (f & 63)
							if rejectFlags != nil && (rejectFlags[fw]&fbit) != 0 {
								return false
							}
							outFlags[fw] |= fbit
							*dirtyFlags |= uint32(1) << fw
						}
					}
				}
			}
		}
	}

	numProds := len(p.prodDFAs)
	for pi := 0; pi < numProds; pi++ {
		prod := &p.prodDFAs[pi]
		ps := prodStates[pi]
		if prod.hasEOF && int(ps) < len(prod.eofStart) {
			es, ee := prod.eofStart[ps], prod.eofEnd[ps]
			if es < ee {
				if !applyFastPureDFAEffects(p, prod.effects[es:ee], rejectFlags, outFlags, dirtyFlags, regs, regsDirty, nil, nil, nil, nil, dfaStates) {
					return false
				}
			}
		}
	}

	eofDFAs := dfaEnteredMask & p.standaloneEOFMask
	for eofDFAs != 0 {
		di := bits.TrailingZeros64(eofDFAs)
		eofDFAs &= eofDFAs - 1
		si := p.dfaToStandalone[di]
		if si < 0 || int(si) >= len(p.standaloneDFAs) {
			return false
		}
		sd := &p.standaloneDFAs[si]
		ps := dfaStates[di]
		if ps != uint16(DeadDFAState) && int(ps) < len(sd.eofStart) {
			es, ee := sd.eofStart[ps], sd.eofEnd[ps]
			if es < ee {
				var parked bool
				if !applyFastPureDFAEffects(p, sd.effects[es:ee], rejectFlags, outFlags, dirtyFlags, regs, regsDirty, &parked, nil, nil, nil, dfaStates) {
					return false
				}
			}
		}
	}
	return true
}

func (p *Program) tryFastTrackFlagsWithScratch(
	data []byte,
	trackMask uint8,
	requirePrintableASCII bool,
	checkEscapes bool,
	jsonString bool,
	rejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	outFlags *[FlagWords]uint64,
	dirtyFlags *uint32,
	regs *[MaxRegs]int32,
	regsDirty *bool,
	outCatMask *uint32,
	runners *[fastMaxRunners]glushkovRunner,
	prodStates *[MaxParallelDFAs]uint16,
	dfaStates *[MaxParallelDFAs]uint16,
) bool {
	if outCatMask != nil {
		*outCatMask = 0
	}
	n := len(data)
	if p == nil || len(p.machines) == 0 || len(p.prodDFAs) > MaxParallelDFAs ||
		(p.subAutoStartMask&^skipSubMask&^p.subEOFOnlyMask) != 0 {
		return false
	}
	cm := &p.machines[MachineMain]
	if cm.onAnyByte != nil || cm.onEOF != nil {
		return false
	}
	numProds := len(p.prodDFAs)
	for pi := 0; pi < numProds; pi++ {
		prodStates[pi] = 0
	}
	autoStart := p.fastStartMask(trackMask)
	for m := autoStart; m != 0; m &= m - 1 {
		dfaStates[bits.TrailingZeros64(m)] = 0
	}
	nRun := 0
	var pendingExact, pendingSuffix [PendingFlagWords]uint64
	if n == 0 {
		return commitFastPureEOFFlags(p, cm, prodStates, dfaStates, autoStart, regs, regsDirty, &pendingExact, &pendingSuffix, false, rejectFlags, outFlags, dirtyFlags)
	}

	rawSOI := uint16(DeadDFAState)
	if cm.rawSOITrie.enabled && (cm.rawSOITrie.trackMask&trackMask) != 0 {
		rawSOI = 0
	}
	trimSOI := uint16(DeadDFAState)
	inLeadTrim := false
	trimStart := 0
	if cm.trimSOITrie.enabled && (cm.trimSOITrie.trackMask&trackMask) != 0 {
		trimSOI = 0
		inLeadTrim = true
	}
	solStrict := uint16(DeadDFAState)
	if cm.solStrictTrie.enabled && (cm.solStrictTrie.soiTrackMask&trackMask) != 0 {
		solStrict = 0
	}
	solIndent := uint16(DeadDFAState)
	inLineIndent := false
	solIndentStart := 0
	if cm.solIndentTrie.enabled && (cm.solIndentTrie.trackMask&trackMask) != 0 {
		solIndent = 0
		inLineIndent = true
	}

	var activeProd uint64
	if numProds == 64 {
		activeProd = ^uint64(0)
	} else if numProds > 0 {
		activeProd = (uint64(1) << numProds) - 1
	}
	var prod0, prod1 *compiledProductDFA
	if numProds == 2 {
		prod0, prod1 = &p.prodDFAs[0], &p.prodDFAs[1]
	}
	activeDFA := autoStart
	dfaEnteredMask := autoStart
	hasPendingTrim := false
	standaloneDFAs := p.standaloneDFAs
	dfaMap := &p.dfaToStandalone

	ac := 0
	stride := cm.ac.stride
	use32 := cm.ac.use32
	trans16 := cm.ac.trans16
	trans32 := cm.ac.trans32
	alphaMap := &cm.ac.alphaMap

	for i := 0; i < n; i++ {
		if i > 0 && i < n-1 && !use32 && prod1 != nil && nRun == 0 && (activeDFA&(activeDFA-1)) == 0 &&
			!hasPendingTrim && !inLeadTrim && !inLineIndent &&
			(rawSOI&trimSOI&solStrict&solIndent) == uint16(DeadDFAState) {
			stFirst := &cm.starterPairs.first
			stSecond := &cm.starterPairs.second
			p0Trans, p0Map, p0Shift, p0Dead := prod0.trans, &prod0.alphaMap, prod0.alphaShift, prod0.deadState
			p1Trans, p1Map, p1Shift, p1Dead := prod1.trans, &prod1.alphaMap, prod1.alphaShift, prod1.deadState
			ps0, ps1 := prodStates[0], prodStates[1]
			var hasSD bool
			dfaIdx := -1
			var sdTrans []uint32
			var sdMap *[256]uint8
			var sdShift uint8
			var ds uint16
			if activeDFA != 0 {
				dfaIdx = bits.TrailingZeros64(activeDFA)
				si := dfaMap[dfaIdx]
				if si >= 0 && int(si) < len(standaloneDFAs) {
					sd := &standaloneDFAs[si]
					hasSD = true
					sdTrans, sdMap, sdShift = sd.trans, &sd.alphaMap, sd.alphaShift
					ds = dfaStates[dfaIdx]
				}
			}
			if activeDFA == 0 || hasSD {
				for i < n-1 {
					cb := data[i]
					if requirePrintableASCII {
						if cb < 0x20 || cb >= 0x7f {
							return false
						}
					} else if cb == '\n' || cb == '\r' {
						return false
					}
					if (checkEscapes && escapeCandLUT[cb]) || (stFirst[cb]&stSecond[data[i+1]]) != 0 {
						break
					}
					nxt := trans16[ac*stride+int(alphaMap[cb])]
					if nxt >= 0x8000 {
						break
					}
					var vd uint32
					if hasSD {
						vd = sdTrans[(int(ds)<<sdShift)|int(sdMap[cb])]
						if (vd & 0x80000000) != 0 {
							break
						}
					}
					switch activeProd {
					case 3:
						v0 := p0Trans[(int(ps0)<<p0Shift)|int(p0Map[cb])]
						v1 := p1Trans[(int(ps1)<<p1Shift)|int(p1Map[cb])]
						if ((v0 | v1) & 0x80000000) != 0 {
							goto exitSteady
						}
						ps0, ps1 = uint16(v0), uint16(v1)
						if ps0 == p0Dead {
							activeProd &^= 1
						}
						if ps1 == p1Dead {
							activeProd &^= 2
						}
					case 2:
						v1 := p1Trans[(int(ps1)<<p1Shift)|int(p1Map[cb])]
						if (v1 & 0x80000000) != 0 {
							goto exitSteady
						}
						ps1 = uint16(v1)
						if ps1 == p1Dead {
							activeProd = 0
						}
					case 1:
						v0 := p0Trans[(int(ps0)<<p0Shift)|int(p0Map[cb])]
						if (v0 & 0x80000000) != 0 {
							goto exitSteady
						}
						ps0 = uint16(v0)
						if ps0 == p0Dead {
							activeProd = 0
						}
					}
					if hasSD {
						ds = uint16(vd)
						if ds == uint16(DeadDFAState) {
							activeDFA = 0
							hasSD = false
						}
					}
					ac = int(nxt)
					i++
				}
			exitSteady:
				prodStates[0], prodStates[1] = ps0, ps1
				if dfaIdx >= 0 && (activeDFA != 0 || ds == uint16(DeadDFAState)) {
					dfaStates[dfaIdx] = ds
				}
			}
		}
		b := data[i]
		if requirePrintableASCII {
			if b < 0x20 || b >= 0x7f {
				return false
			}
		} else if b == '\n' || b == '\r' {
			return false
		}
		if checkEscapes && escapeCandLUT[b] {
			if (jsonString && b == '\\' && i+1 < n && (data[i+1] == '"' || data[i+1] == '/')) ||
				hasEscapeTriggerAt(data, i, n) {
				return false
			}
		}
		if hasPendingTrim && !trimWSLUT[b] {
			pendingExact = [PendingFlagWords]uint64{}
			pendingSuffix = [PendingFlagWords]uint64{}
			hasPendingTrim = false
		}

		preDFAMask := activeDFA
		var dfaStartedMask uint64

		if inLeadTrim || inLineIndent || (rawSOI&trimSOI&solStrict&solIndent) != uint16(DeadDFAState) {
			if rawSOI != uint16(DeadDFAState) {
				v := cm.rawSOITrie.trans[(int(rawSOI)<<int(cm.rawSOITrie.alphaShift))|int(cm.rawSOITrie.alphaMap[b])]
				rawSOI = uint16(v)
				if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.rawSOITrie, trackMask, rawSOI, 0, false, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
					return false
				}
			}
			if inLeadTrim {
				if !trimWSLUT[b] {
					inLeadTrim = false
					trimStart = i
					v := cm.trimSOITrie.trans[int(cm.trimSOITrie.alphaMap[b])]
					trimSOI = uint16(v)
					if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.trimSOITrie, trackMask, trimSOI, trimStart, true, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
						return false
					}
				}
			} else if trimSOI != uint16(DeadDFAState) {
				v := cm.trimSOITrie.trans[(int(trimSOI)<<int(cm.trimSOITrie.alphaShift))|int(cm.trimSOITrie.alphaMap[b])]
				trimSOI = uint16(v)
				if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.trimSOITrie, trackMask, trimSOI, trimStart, true, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
					return false
				}
			}
			if solStrict != uint16(DeadDFAState) {
				v := cm.solStrictTrie.trans[(int(solStrict)<<int(cm.solStrictTrie.alphaShift))|int(cm.solStrictTrie.alphaMap[b])]
				solStrict = uint16(v)
				if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.solStrictTrie, trackMask, solStrict, 0, false, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
					return false
				}
			}
			if inLineIndent {
				if !trimWSLUT[b] {
					inLineIndent = false
					solIndentStart = i
					v := cm.solIndentTrie.trans[int(cm.solIndentTrie.alphaMap[b])]
					solIndent = uint16(v)
					if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.solIndentTrie, trackMask, solIndent, solIndentStart, false, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
						return false
					}
				}
			} else if solIndent != uint16(DeadDFAState) {
				v := cm.solIndentTrie.trans[(int(solIndent)<<int(cm.solIndentTrie.alphaShift))|int(cm.solIndentTrie.alphaMap[b])]
				solIndent = uint16(v)
				if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.solIndentTrie, trackMask, solIndent, solIndentStart, false, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
					return false
				}
			}
		}

		var preZW, postZW uint8
		var hasPreZW, hasPostZW bool
		if nRun > 0 || cm.mayStart(b, data, i) {
			if !stepFastGlushkovByte(p, cm, trackMask, b, i, data, runners, &nRun, &preZW, &postZW, &hasPreZW, &hasPostZW, rejectFlags, outFlags, dirtyFlags, regs, regsDirty, outCatMask, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
				return false
			}
		}

		var hasOut bool
		if !use32 {
			nxt := trans16[ac*stride+int(alphaMap[b])]
			ac = int(nxt & 0x7fff)
			hasOut = nxt >= 0x8000
		} else {
			nxt := trans32[ac*stride+int(alphaMap[b])]
			ac = int(nxt & 0x7fffffff)
			hasOut = nxt >= 0x80000000
		}
		if hasOut && !stepFastPureACOutputs(p, cm, trackMask, ac, i, data, runners, &nRun, &postZW, &hasPostZW, rejectFlags, outFlags, dirtyFlags, regs, regsDirty, outCatMask, &pendingSuffix, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
			return false
		}

		if activeProd != 0 {
			if prod1 != nil {
				switch activeProd {
				case 2:
					v := prod1.trans[(int(prodStates[1])<<prod1.alphaShift)|int(prod1.alphaMap[b])]
					if (v & 0x80000000) == 0 {
						ns := uint16(v)
						prodStates[1] = ns
						if ns == prod1.deadState {
							activeProd = 0
						}
						goto stepStandalone
					}
				case 1:
					v := prod0.trans[(int(prodStates[0])<<prod0.alphaShift)|int(prod0.alphaMap[b])]
					if (v & 0x80000000) == 0 {
						ns := uint16(v)
						prodStates[0] = ns
						if ns == prod0.deadState {
							activeProd = 0
						}
						goto stepStandalone
					}
				case 3:
					v0 := prod0.trans[(int(prodStates[0])<<prod0.alphaShift)|int(prod0.alphaMap[b])]
					v1 := prod1.trans[(int(prodStates[1])<<prod1.alphaShift)|int(prod1.alphaMap[b])]
					if ((v0 | v1) & 0x80000000) == 0 {
						ns0, ns1 := uint16(v0), uint16(v1)
						prodStates[0], prodStates[1] = ns0, ns1
						if ns0 == prod0.deadState {
							activeProd &^= 1
						}
						if ns1 == prod1.deadState {
							activeProd &^= 2
						}
						goto stepStandalone
					}
				}
			}
			for pm := activeProd; pm != 0; {
				pi := bits.TrailingZeros64(pm)
				pm &= pm - 1
				prod := &p.prodDFAs[pi]
				v := prod.trans[(int(prodStates[pi])<<prod.alphaShift)|int(prod.alphaMap[b])]
				var ns uint16
				if (v & 0x80000000) == 0 {
					ns = uint16(v)
				} else {
					ed := &prod.effTable[v&0x7fffffff]
					ns = ed.nextState
					if !applyFastPureDFAEffects(p, prod.effects[ed.effStart:ed.effEnd], rejectFlags, outFlags, dirtyFlags, regs, regsDirty, nil, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
						return false
					}
				}
				prodStates[pi] = ns
				if ns == prod.deadState {
					activeProd &^= uint64(1) << pi
				}
			}
		}

	stepStandalone:
		if dm := preDFAMask & (activeDFA &^ dfaStartedMask); dm != 0 {
			for dm != 0 {
				di := bits.TrailingZeros64(dm)
				bit := uint64(1) << di
				dm &^= bit
				si := dfaMap[di]
				if si < 0 || int(si) >= len(standaloneDFAs) {
					return false
				}
				sd := &standaloneDFAs[si]
				v := sd.trans[(int(dfaStates[di])<<sd.alphaShift)|int(sd.alphaMap[b])]
				if (v & 0x80000000) == 0 {
					ns := uint16(v)
					dfaStates[di] = ns
					if ns == uint16(DeadDFAState) && (dfaStartedMask&bit) == 0 {
						activeDFA &^= bit
					}
				} else {
					ed := &sd.effTable[v&0x7fffffff]
					ns := ed.nextState
					var parked bool
					if !applyFastPureDFAEffects(p, sd.effects[ed.effStart:ed.effEnd], rejectFlags, outFlags, dirtyFlags, regs, regsDirty, &parked, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
						return false
					}
					dfaStates[di] = ns
					if parked || (ns == uint16(DeadDFAState) && (dfaStartedMask&bit) == 0) {
						activeDFA &^= bit
					}
					dm &= activeDFA &^ dfaStartedMask
				}
			}
		}
	}

	return commitFastPureEOFFlags(p, cm, prodStates, dfaStates, dfaEnteredMask, regs, regsDirty, &pendingExact, &pendingSuffix, hasPendingTrim, rejectFlags, outFlags, dirtyFlags)
}

// TryFastPureASCIIFlags executes MachineMain, auto-started ProductDFAs, and
// auto-started standalone ParallelDFAs in registers over printable single-line
// ASCII data (0x20..0x7e) without Scratch allocation, CGO crossing, or sub-machine setup.
func (p *Program) TryFastPureASCIIFlags(
	data []byte,
	rejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	jsonString bool,
	outFlags *[FlagWords]uint64,
) bool {
	*outFlags = [FlagWords]uint64{}
	var dirtyFlags uint32
	var regs [MaxRegs]int32
	var regsDirty bool
	var runners [fastMaxRunners]glushkovRunner
	var prodStates, dfaStates [MaxParallelDFAs]uint16
	return p.tryFastTrackFlagsWithScratch(
		data, uint8(TrackMaskRaw), true, true, jsonString,
		rejectFlags, skipSubMask, outFlags, &dirtyFlags, &regs, &regsDirty, nil,
		&runners, &prodStates, &dfaStates,
	)
}

// VerifyZeroRawEffectsASCIIWithScratch checks in a lean zero-alloc register pass
// (no histogram, morphology, window entropy, or Sketch12) that printable single-line
// ASCII data produces zero flags, zero register writes, zero chain entries, and zero
// inline-decoder escape triggers on TrackRaw.
func (p *Program) VerifyZeroRawEffectsASCIIWithScratch(
	data []byte,
	rejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	fs *FastASCIIScratch,
) bool {
	return p.VerifyZeroTrackEffectsASCIIWithScratch(data, uint8(TrackMaskRaw), true, rejectFlags, skipSubMask, fs)
}

func (p *Program) VerifyZeroTrackEffectsASCIIWithScratch(
	data []byte,
	trackMask uint8,
	checkEscapes bool,
	rejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	fs *FastASCIIScratch,
) bool {
	fs.clearRawFlags()
	if fs.RawRegsDirty {
		clear(fs.RawRegs[:p.numRegs])
		fs.RawRegsDirty = false
	}
	fs.RawCatMask = 0
	ok := p.tryFastTrackFlagsWithScratch(
		data, trackMask, true, checkEscapes, false,
		rejectFlags, skipSubMask, &fs.RawFlags, &fs.DirtyRawFlags,
		&fs.RawRegs, &fs.RawRegsDirty, nil,
		&fs.runners, &fs.prodStates, &fs.dfaStates,
	)
	return ok && !fs.RawRegsDirty
}

func (p *Program) VerifyCleanTrackEffectsSingleRegASCIIWithScratch(
	data []byte,
	trackMask uint8,
	checkEscapes bool,
	rejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	allowedReg RegID,
	fs *FastASCIIScratch,
) bool {
	fs.clearRawFlags()
	if fs.RawRegsDirty {
		clear(fs.RawRegs[:p.numRegs])
		fs.RawRegsDirty = false
	}
	fs.RawCatMask = 0
	ok := p.tryFastTrackFlagsWithScratch(
		data, trackMask, false, checkEscapes, false,
		rejectFlags, skipSubMask, &fs.RawFlags, &fs.DirtyRawFlags,
		&fs.RawRegs, &fs.RawRegsDirty, &fs.RawCatMask,
		&fs.runners, &fs.prodStates, &fs.dfaStates,
	)
	if !ok || fs.RawCatMask != 0 {
		return false
	}
	if !fs.RawRegsDirty {
		return true
	}
	for i := 0; i < p.numRegs; i++ {
		if RegID(i) != allowedReg && fs.RawRegs[i] != 0 {
			return false
		}
	}
	return true
}

// VerifyNoChainTrackEffectsASCIIWithScratch runs the single-pass register
// automaton without aborting on incomplete Stage-0 chain runners, certifying
// that zero final-stage chains complete (RawCatMask == 0), zero rejectFlags
// fire, and zero semantic registers in blockedRegsMask are non-zero at EOF.
func (p *Program) VerifyNoChainTrackEffectsASCIIWithScratch(
	data []byte,
	trackMask uint8,
	checkEscapes bool,
	rejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	blockedRegsMask *[MaxRegs / 64]uint64,
	fs *FastASCIIScratch,
) bool {
	fs.clearRawFlags()
	if fs.RawRegsDirty {
		clear(fs.RawRegs[:p.numRegs])
		fs.RawRegsDirty = false
	}
	fs.RawCatMask = 0
	ok := p.tryFastTrackFlagsWithScratch(
		data, trackMask, false, checkEscapes, false,
		rejectFlags, skipSubMask, &fs.RawFlags, &fs.DirtyRawFlags,
		&fs.RawRegs, &fs.RawRegsDirty, &fs.RawCatMask,
		&fs.runners, &fs.prodStates, &fs.dfaStates,
	)
	if !ok || fs.RawCatMask != 0 {
		return false
	}
	if fs.RawRegsDirty && blockedRegsMask != nil {
		for w := 0; w < MaxRegs/64; w++ {
			for m := blockedRegsMask[w]; m != 0; m &= m - 1 {
				r := w*64 + bits.TrailingZeros64(m)
				if r < p.numRegs && fs.RawRegs[r] != 0 {
					return false
				}
			}
		}
	}
	return true
}

func (p *Program) HasBase64PeekASCII(data []byte, fs *FastASCIIScratch) bool {
	n := len(data)
	if n < 12 {
		return false
	}
	var bt b64Tracker
	bt.reset()
	for i := 0; i < n; i++ {
		b := data[i]
		if bt.jwtActive || bt.jwtPos != 0 || bt.curPad != 0 || b64BodyLUT[b] != (bt.curStart >= 0) ||
			(b == 'e' && n-i > 2 && data[i+1] == 'y' && data[i+2] == 'J') {
			bt.step(b, i, false)
		}
	}
	if bt.curStart >= 0 || bt.bestTo > bt.bestFrom || bt.jwtEnd > bt.jwtStart || bt.jwtMatched {
		fs.Stats.B64Len = 0
		_ = bt.finish(data, n, &fs.B64Buf, &fs.Stats, false)
		return fs.Stats.B64Len > 0
	}
	return false
}

func (p *Program) tryScanRawAndStatsWithScratch(
	data []byte,
	roleLUT *[256]uint8,
	enableSyntaxWin bool,
	deferRawKeys bool,
	computeRawSketch bool,
	allowB64 bool,
	b64RejectFlags *[FlagWords]uint64,
	rejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	fs *FastASCIIScratch,
) ([]uint32, bool) {
	fs.clearRawFlags()
	if fs.RawRegsDirty {
		clear(fs.RawRegs[:p.numRegs])
		fs.RawRegsDirty = false
	}
	fs.RawCatMask = 0

	n := len(data)
	cm := &p.machines[MachineMain]

	rawSOI := uint16(DeadDFAState)
	if cm.rawSOITrie.enabled && (cm.rawSOITrie.trackMask&uint8(TrackMaskRaw)) != 0 {
		rawSOI = 0
	}
	trimSOI := uint16(DeadDFAState)
	inLeadTrim := false
	trimStart := 0
	if cm.trimSOITrie.enabled && (cm.trimSOITrie.trackMask&uint8(TrackMaskRaw)) != 0 {
		trimSOI = 0
		inLeadTrim = true
	}
	solStrict := uint16(DeadDFAState)
	if cm.solStrictTrie.enabled && (cm.solStrictTrie.soiTrackMask&uint8(TrackMaskRaw)) != 0 {
		solStrict = 0
	}
	solIndent := uint16(DeadDFAState)
	inLineIndent := false
	solIndentStart := 0
	if cm.solIndentTrie.enabled && (cm.solIndentTrie.trackMask&uint8(TrackMaskRaw)) != 0 {
		solIndent = 0
		inLineIndent = true
	}

	numProds := len(p.prodDFAs)
	for pi := 0; pi < numProds; pi++ {
		fs.prodStates[pi] = 0
	}
	autoStart := p.standaloneAutoMask | p.trackStarts[TrackRaw]
	for m := autoStart; m != 0; m &= m - 1 {
		fs.dfaStates[bits.TrailingZeros64(m)] = 0
	}
	nRun := 0
	var activeProd uint64
	if numProds == 64 {
		activeProd = ^uint64(0)
	} else if numProds > 0 {
		activeProd = (uint64(1) << numProds) - 1
	}
	var prod0, prod1 *compiledProductDFA
	if numProds == 2 {
		prod0, prod1 = &p.prodDFAs[0], &p.prodDFAs[1]
	}
	activeDFA := autoStart
	dfaEnteredMask := autoStart
	var pendingExact, pendingSuffix [PendingFlagWords]uint64
	hasPendingTrim := false
	standaloneDFAs := p.standaloneDFAs
	dfaMap := &p.dfaToStandalone

	ac := 0
	stride := cm.ac.stride
	use32 := cm.ac.use32
	trans16 := cm.ac.trans16
	trans32 := cm.ac.trans32
	alphaMap := &cm.ac.alphaMap

	freq := &fs.freq
	var mask0, mask1 uint64
	defer func() {
		for m := mask0; m != 0; m &= m - 1 {
			freq[bits.TrailingZeros64(m)] = 0
		}
		for m := mask1; m != 0; m &= m - 1 {
			freq[64|bits.TrailingZeros64(m)] = 0
		}
	}()

	var trimAcc trimAccum
	trimAcc.reset()
	var synAcc syntaxWindowAccum
	var bt b64Tracker
	bt.reset()

	half := n / 2
	prevRole := -1
	var prevCase uint8
	var tokenSwitches, alphaAdj, caseFlips, repeatAdj, periodicAdj int
	var roundDepth, sqDepth, curlyDepth, bracketImb, rawMaxNest int
	var headRoles, tailRoles [6]int
	var trans [36]int

	winStep := 12
	nextWinEnd := -1
	hasWinEnt := false
	minWinEnt := 8.0
	maxWinEnt := 0.0
	if n >= 48 {
		nextWinEnd = 23
	}

	var sa sketchAccum
	var usedKeys []uint32
	if deferRawKeys && n >= 5 {
		usedKeys = fs.PackedKeys[:(n+3)/4]
	}

	outFlags := &fs.RawFlags
	dirtyFlags := &fs.DirtyRawFlags
	regs := &fs.RawRegs
	regsDirty := &fs.RawRegsDirty
	outCatMask := &fs.RawCatMask
	runners := &fs.runners
	prodStates := &fs.prodStates
	dfaStates := &fs.dfaStates

	for i := 0; i < n; i++ {
		b := data[i]
		if hasPendingTrim && b != ' ' {
			pendingExact = [PendingFlagWords]uint64{}
			pendingSuffix = [PendingFlagWords]uint64{}
			hasPendingTrim = false
		}

		preDFAMask := activeDFA
		var dfaStartedMask uint64

		// 1. Anchored prefix tries.
		if inLeadTrim || inLineIndent || (rawSOI&trimSOI&solStrict&solIndent) != uint16(DeadDFAState) {
			if rawSOI != uint16(DeadDFAState) {
				v := cm.rawSOITrie.trans[(int(rawSOI)<<int(cm.rawSOITrie.alphaShift))|int(cm.rawSOITrie.alphaMap[b])]
				rawSOI = uint16(v)
				if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.rawSOITrie, uint8(TrackMaskRaw), rawSOI, 0, false, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
					return nil, false
				}
			}
			if inLeadTrim {
				if b != ' ' {
					inLeadTrim = false
					trimStart = i
					v := cm.trimSOITrie.trans[int(cm.trimSOITrie.alphaMap[b])]
					trimSOI = uint16(v)
					if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.trimSOITrie, uint8(TrackMaskRaw), trimSOI, trimStart, true, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
						return nil, false
					}
				}
			} else if trimSOI != uint16(DeadDFAState) {
				v := cm.trimSOITrie.trans[(int(trimSOI)<<int(cm.trimSOITrie.alphaShift))|int(cm.trimSOITrie.alphaMap[b])]
				trimSOI = uint16(v)
				if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.trimSOITrie, uint8(TrackMaskRaw), trimSOI, trimStart, true, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
					return nil, false
				}
			}
			if solStrict != uint16(DeadDFAState) {
				v := cm.solStrictTrie.trans[(int(solStrict)<<int(cm.solStrictTrie.alphaShift))|int(cm.solStrictTrie.alphaMap[b])]
				solStrict = uint16(v)
				if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.solStrictTrie, uint8(TrackMaskRaw), solStrict, 0, false, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
					return nil, false
				}
			}
			if inLineIndent {
				if b != ' ' {
					inLineIndent = false
					solIndentStart = i
					v := cm.solIndentTrie.trans[int(cm.solIndentTrie.alphaMap[b])]
					solIndent = uint16(v)
					if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.solIndentTrie, uint8(TrackMaskRaw), solIndent, solIndentStart, false, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
						return nil, false
					}
				}
			} else if solIndent != uint16(DeadDFAState) {
				v := cm.solIndentTrie.trans[(int(solIndent)<<int(cm.solIndentTrie.alphaShift))|int(cm.solIndentTrie.alphaMap[b])]
				solIndent = uint16(v)
				if (v&0x80000000) != 0 && !applyFastPureTrieOutputs(p, &cm.solIndentTrie, uint8(TrackMaskRaw), solIndent, solIndentStart, false, rejectFlags, outFlags, dirtyFlags, &pendingExact, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
					return nil, false
				}
			}
		}

		// 2. Active & starter Glushkov NFA bitmask runners.
		var preZW, postZW uint8
		var hasPreZW, hasPostZW bool
		if nRun > 0 || cm.mayStart(b, data, i) {
			if !stepFastGlushkovByte(p, cm, uint8(TrackMaskRaw), b, i, data, runners, &nRun, &preZW, &postZW, &hasPreZW, &hasPostZW, rejectFlags, outFlags, dirtyFlags, regs, regsDirty, outCatMask, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
				return nil, false
			}
		}

		// 3. Aho-Corasick transition & pure flag outputs.
		var hasOut bool
		if !use32 {
			nxt := trans16[ac*stride+int(alphaMap[b])]
			ac = int(nxt & 0x7fff)
			hasOut = nxt >= 0x8000
		} else {
			nxt := trans32[ac*stride+int(alphaMap[b])]
			ac = int(nxt & 0x7fffffff)
			hasOut = nxt >= 0x80000000
		}
		if hasOut && !stepFastPureACOutputs(p, cm, uint8(TrackMaskRaw), ac, i, data, runners, &nRun, &postZW, &hasPostZW, rejectFlags, outFlags, dirtyFlags, regs, regsDirty, outCatMask, &pendingSuffix, &hasPendingTrim, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
			return nil, false
		}

		// 4. Merged Product DFAs.
		if activeProd != 0 {
			if prod1 != nil {
				switch activeProd {
				case 2:
					v := prod1.trans[(int(prodStates[1])<<prod1.alphaShift)|int(prod1.alphaMap[b])]
					if (v & 0x80000000) == 0 {
						ns := uint16(v)
						prodStates[1] = ns
						if ns == prod1.deadState {
							activeProd = 0
						}
						goto stepStatsStandalone
					}
				case 1:
					v := prod0.trans[(int(prodStates[0])<<prod0.alphaShift)|int(prod0.alphaMap[b])]
					if (v & 0x80000000) == 0 {
						ns := uint16(v)
						prodStates[0] = ns
						if ns == prod0.deadState {
							activeProd = 0
						}
						goto stepStatsStandalone
					}
				case 3:
					v0 := prod0.trans[(int(prodStates[0])<<prod0.alphaShift)|int(prod0.alphaMap[b])]
					v1 := prod1.trans[(int(prodStates[1])<<prod1.alphaShift)|int(prod1.alphaMap[b])]
					if ((v0 | v1) & 0x80000000) == 0 {
						ns0, ns1 := uint16(v0), uint16(v1)
						prodStates[0], prodStates[1] = ns0, ns1
						if ns0 == prod0.deadState {
							activeProd &^= 1
						}
						if ns1 == prod1.deadState {
							activeProd &^= 2
						}
						goto stepStatsStandalone
					}
				}
			}
			for pm := activeProd; pm != 0; {
				pi := bits.TrailingZeros64(pm)
				pm &= pm - 1
				prod := &p.prodDFAs[pi]
				v := prod.trans[(int(prodStates[pi])<<prod.alphaShift)|int(prod.alphaMap[b])]
				var ns uint16
				if (v & 0x80000000) == 0 {
					ns = uint16(v)
				} else {
					ed := &prod.effTable[v&0x7fffffff]
					ns = ed.nextState
					if !applyFastPureDFAEffects(p, prod.effects[ed.effStart:ed.effEnd], rejectFlags, outFlags, dirtyFlags, regs, regsDirty, nil, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
						return nil, false
					}
				}
				prodStates[pi] = ns
				if ns == prod.deadState {
					activeProd &^= uint64(1) << pi
				}
			}
		}

	stepStatsStandalone:
		// 5. Standalone auto-started & prefix-entered ParallelDFAs.
		if dm := preDFAMask & (activeDFA &^ dfaStartedMask); dm != 0 {
			for dm != 0 {
				di := bits.TrailingZeros64(dm)
				bit := uint64(1) << di
				dm &^= bit
				si := dfaMap[di]
				if si < 0 || int(si) >= len(standaloneDFAs) {
					return nil, false
				}
				sd := &standaloneDFAs[si]
				v := sd.trans[(int(dfaStates[di])<<sd.alphaShift)|int(sd.alphaMap[b])]
				if (v & 0x80000000) == 0 {
					ns := uint16(v)
					dfaStates[di] = ns
					if ns == uint16(DeadDFAState) && (dfaStartedMask&bit) == 0 {
						activeDFA &^= bit
					}
				} else {
					ed := &sd.effTable[v&0x7fffffff]
					ns := ed.nextState
					var parked bool
					if !applyFastPureDFAEffects(p, sd.effects[ed.effStart:ed.effEnd], rejectFlags, outFlags, dirtyFlags, regs, regsDirty, &parked, &activeDFA, &dfaEnteredMask, &dfaStartedMask, dfaStates) {
						return nil, false
					}
					dfaStates[di] = ns
					if parked || (ns == uint16(DeadDFAState) && (dfaStartedMask&bit) == 0) {
						activeDFA &^= bit
					}
					dm &= activeDFA &^ dfaStartedMask
				}
			}
		}

		// 6. Fused single-pass StreamStats, SyntaxWindow, Base64 peek, & Sketch keys.
		trimAcc.step(i, b)
		if enableSyntaxWin {
			synAcc.push(i, b)
		}
		freq[b]++
		if b < 64 {
			mask0 |= uint64(1) << b
		} else {
			mask1 |= uint64(1) << (b - 64)
		}
		if roleLUT != nil {
			role := int(roleLUT[b])
			if i < half {
				headRoles[role]++
			} else {
				tailRoles[role]++
			}
			if prevRole >= 0 {
				trans[prevRole*6+role]++
				tokenSwitches += ((role ^ prevRole) + 7) >> 3
			}
			prevRole = role
		}
		if i > 0 && b == data[i-1] {
			repeatAdj++
		}
		if i >= 2 && ((i >= 3 && b == data[i-3]) || (b == data[i-2] && (b == '/' || b == '.'))) {
			periodicAdj++
		}
		mb := morphByteLUT[b]
		if mb <= 2 {
			pair := int(mb * prevCase)
			alphaAdj += (pair + 7) >> 3
			caseFlips += (pair >> 1) & 1
			prevCase = mb
		} else {
			prevCase = 0
			switch mb {
			case 3:
				roundDepth++
				if roundDepth > rawMaxNest {
					rawMaxNest = roundDepth
				}
			case 4:
				if roundDepth > 0 {
					roundDepth--
				} else {
					bracketImb++
				}
			case 5:
				sqDepth++
				if sqDepth > rawMaxNest {
					rawMaxNest = sqDepth
				}
			case 6:
				if sqDepth > 0 {
					sqDepth--
				} else {
					bracketImb++
				}
			case 7:
				curlyDepth++
				if curlyDepth > rawMaxNest {
					rawMaxNest = curlyDepth
				}
			case 8:
				if curlyDepth > 0 {
					curlyDepth--
				} else {
					bracketImb++
				}
			}
		}
		if i == nextWinEnd {
			var winFreq [256]uint8
			h := computeWin24EntropyBuf(data[i-23:i+1], &winFreq)
			if h < minWinEnt {
				minWinEnt = h
			}
			if h > maxWinEnt {
				maxWinEnt = h
			}
			hasWinEnt = true
			nextWinEnd += winStep
		}
		if bt.jwtActive || bt.jwtPos != 0 || bt.curPad != 0 || b64BodyLUT[b] != (bt.curStart >= 0) ||
			(b == 'e' && n-i > 2 && data[i+1] == 'y' && data[i+2] == 'J') {
			bt.step(b, i, false)
		}
		if usedKeys != nil {
			sa.saveKey(usedKeys, b, true)
		}
	}

	if !commitFastPureEOFFlags(p, cm, prodStates, dfaStates, dfaEnteredMask, regs, regsDirty, &pendingExact, &pendingSuffix, hasPendingTrim, rejectFlags, outFlags, dirtyFlags) {
		return nil, false
	}

	var a, bc uint64
	var sum float64
	for m := mask0; m != 0; m &= m - 1 {
		c := uint8(bits.TrailingZeros64(m))
		cnt := uint64(freq[c])
		sum += regionLogProducts[cnt&(regionLogLimit-1)]
		a += histClass[c].first * cnt
		bc += histClass[c].second * cnt
	}
	for m := mask1; m != 0; m &= m - 1 {
		c := uint8(64 | bits.TrailingZeros64(m))
		cnt := uint64(freq[c])
		sum += regionLogProducts[cnt&(regionLogLimit-1)]
		a += histClass[c].first * cnt
		bc += histClass[c].second * cnt
	}

	outStats := &fs.Stats
	for m := outStats.RawByteMask[0]; m != 0; m &= m - 1 {
		outStats.Freq[bits.TrailingZeros64(m)] = 0
	}
	for m := outStats.RawByteMask[1]; m != 0; m &= m - 1 {
		outStats.Freq[64|bits.TrailingZeros64(m)] = 0
	}
	if outStats.RawByteMask[2]|outStats.RawByteMask[3] != 0 {
		clear(outStats.Freq[128:])
	}

	outStats.BytesTotal = n
	outStats.ValidUTF8 = true
	outStats.NormValidUTF8 = true
	outStats.HasDecoded = false
	outStats.QueryPlusDecoded = false
	outStats.SingleLayerURL = false
	outStats.URLDecodedUpper = false
	outStats.HasFences = false
	outStats.NormLen = 0
	outStats.NestedLayers = 0
	outStats.RawDecodeFlags = 0
	outStats.NormDecodeFlags = 0
	outStats.URLEncBytes = 0
	outStats.HTMLEntCount = 0
	outStats.HexUniEsc = 0
	outStats.CommentHits = 0
	outStats.NullBytes = 0
	outStats.EvasionUnicodeHits = 0
	outStats.BidiMarkHits = 0
	outStats.WeirdSpaces = 0
	outStats.Ctrls = 0
	outStats.HighBytes = 0
	outStats.NormHighBytes = 0
	outStats.NormLetterBytes = 0
	outStats.NormDigits = 0
	outStats.NormAlphas = 0
	outStats.NormVowels = 0
	outStats.NormSymbols = 0
	outStats.NormBlanks = 0
	outStats.NormPrefix = [4]uint16{}
	outStats.NormSpaces = 0
	outStats.NormNewlines = 0
	outStats.NormSlashes = 0
	outStats.B64Len = 0
	outStats.B64Sketch12 = [12]float32{}
	outStats.NormSketch12 = [12]float32{}
	outStats.HasWinEntropy = hasWinEnt
	if hasWinEnt {
		outStats.MinWinEntropy = minWinEnt
		outStats.MaxWinEntropy = maxWinEnt
	} else {
		outStats.MinWinEntropy = 0
		outStats.MaxWinEntropy = 0
	}
	outStats.RawByteMask = [4]uint64{mask0, mask1, 0, 0}
	outStats.NormByteMask = [4]uint64{}
	outStats.RawTrim = trimAcc.finish(n)
	if n >= 256 {
		outStats.RawTrim.LeadIdent64 = hasLeadIdent64(data)
	}
	outStats.RawMaxWSRun = trimAcc.maxWSRun
	outStats.RawIndentedLines = trimAcc.indentedLines
	outStats.NormTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
	outStats.NormMaxWSRun = 0
	outStats.NormIndentedLines = 0
	outStats.Q1Changed = false
	outStats.Q1Len = 0
	outStats.Q1NulCount = 0
	outStats.Q1ByteMask = [4]uint64{}
	outStats.Narrowing = NarrowingFacts{}
	if enableSyntaxWin {
		outStats.SyntaxWindow = synAcc.finish(n)
	} else {
		outStats.SyntaxWindow = SyntaxWindow{}
	}
	outStats.HeadRoles = headRoles
	outStats.TailRoles = tailRoles
	outStats.Trans = trans

	for m := mask0; m != 0; m &= m - 1 {
		c := uint8(bits.TrailingZeros64(m))
		outStats.Freq[c] = freq[c]
	}
	for m := mask1; m != 0; m &= m - 1 {
		c := uint8(64 | bits.TrailingZeros64(m))
		outStats.Freq[c] = freq[c]
	}
	fs.Entropy = max(0, fieldLog2[n]-sum/float64(n))

	outStats.Digits = int(uint16(a))
	outStats.Uppers = int(uint16(a >> 16))
	outStats.Lowers = int(uint16(a >> 32))
	outStats.HexChars = int(a >> 48)
	outStats.Vowels = int(uint16(bc))
	outStats.Alphas = outStats.Uppers + outStats.Lowers
	outStats.Spaces = int(freq[' '])
	outStats.B64Chars = outStats.Alphas + outStats.Digits + int(freq['+']+freq['=']+freq['-']+freq['_']+freq['/'])
	outStats.Symbols = n - (outStats.Alphas + outStats.Digits + outStats.Spaces)
	outStats.DistinctSyms = bits.OnesCount64(mask0&histSymbols[0]) + bits.OnesCount64(mask1&histSymbols[1])
	outStats.Slashes = int(freq['/'])
	outStats.Backslashes = int(freq['\\'])
	outStats.QuotesSingle = int(freq['\''])
	outStats.QuotesDouble = int(freq['"'])
	outStats.QuotesTick = int(freq['`'])
	outStats.RepeatAdj = repeatAdj
	outStats.PeriodicAdj = periodicAdj
	outStats.TokenSwitches = tokenSwitches
	outStats.CaseFlips = caseFlips
	outStats.AlphaAdj = alphaAdj
	outStats.RawMaxBracketNest = rawMaxNest
	outStats.RawBracketImb = bracketImb + roundDepth + sqDepth + curlyDepth
	outStats.LexUnclosedQuote = (outStats.QuotesSingle&1) == 1 || (outStats.QuotesDouble&1) == 1 || (outStats.QuotesTick&1) == 1
	outStats.LexBracketImb = outStats.RawBracketImb

	if bt.curStart >= 0 || bt.bestTo > bt.bestFrom || bt.jwtEnd > bt.jwtStart || bt.jwtMatched {
		_ = bt.finish(data, n, &fs.B64Buf, outStats, true)
		if outStats.B64Len > 0 {
			if !allowB64 {
				return nil, false
			}
			b64Slice := fs.B64Buf[:outStats.B64Len]
			fs.clearB64Flags()
			var b64Regs [MaxRegs]int32
			var b64RegsDirty bool
			if !p.tryFastTrackFlagsWithScratch(
				b64Slice, uint8(TrackMaskBase64), false, false, false,
				b64RejectFlags, skipSubMask, &fs.B64Flags, &fs.DirtyB64Flags,
				&b64Regs, &b64RegsDirty, nil, runners, prodStates, dfaStates,
			) {
				return nil, false
			}
			if outStats.B64Len >= 6 {
				var b64Sa sketchAccum
				b64Sa.pushSlice(b64Slice)
				b64Sa.finish(&outStats.B64Sketch12)
			}
		}
	}

	if usedKeys == nil && computeRawSketch {
		sa.pushSlice(data)
		sa.finish(&outStats.RawSketch12)
	} else {
		outStats.RawSketch12 = [12]float32{}
	}
	return usedKeys, true
}

// TryScanPureASCIIStats preserves the standalone test/caller signature.
func (p *Program) TryScanPureASCIIStats(
	data []byte,
	roleLUT *[256]uint8,
	enableSyntaxWin bool,
	deferPackedKeys bool,
	rejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	jsonString bool,
	outStats *StreamStats,
	outEntropy *float64,
	outFlags *[FlagWords]uint64,
	outRegs *[MaxRegs]int32,
	outPackedKeys []uint32,
) ([]uint32, bool) {
	n := len(data)
	if n <= 0 || n >= regionLogLimit || p == nil || len(p.machines) == 0 ||
		len(p.prodDFAs) > MaxParallelDFAs || (p.subAutoStartMask&^skipSubMask&^p.subEOFOnlyMask) != 0 {
		return nil, false
	}
	cm := &p.machines[MachineMain]
	if cm.onAnyByte != nil || cm.onEOF != nil {
		return nil, false
	}
	for i := 0; i < n; i++ {
		b := data[i]
		if b < 0x20 || b >= 0x7f {
			return nil, false
		}
		if escapeCandLUT[b] {
			if (jsonString && b == '\\' && i+1 < n && (data[i+1] == '"' || data[i+1] == '/')) ||
				hasEscapeTriggerAt(data, i, n) {
				return nil, false
			}
		}
	}
	var fs FastASCIIScratch
	keys, ok := p.tryScanRawAndStatsWithScratch(
		data, roleLUT, enableSyntaxWin, deferPackedKeys && cap(outPackedKeys) >= (n+3)/4, true,
		false, nil, rejectFlags, skipSubMask, &fs,
	)
	if !ok {
		return nil, false
	}
	fs.Stats.BehaviorWitness = 0
	*outStats = fs.Stats
	*outEntropy = fs.Entropy
	*outFlags = fs.RawFlags
	if outRegs != nil {
		*outRegs = fs.RawRegs
	}
	if len(keys) > 0 && cap(outPackedKeys) >= len(keys) {
		dst := outPackedKeys[:len(keys)]
		copy(dst, keys)
		return dst, true
	}
	return nil, true
}

// TryScanHTTPFieldASCIIWithScratch executes single-pass zero-CGO, zero-alloc,
// sparse-reset evaluation into caller-owned FastASCIIScratch fs for:
//  1. Pure printable ASCII inputs (1 <= len(data) < regionLogLimit), including B64Len > 0; AND
//  2. Single-layer %HH URL-encoded printable ASCII inputs.
func (p *Program) TryScanHTTPFieldASCIIWithScratch(
	data []byte,
	roleLUT *[256]uint8,
	enableSyntaxWin bool,
	deferKeys bool,
	literalPlus bool,
	jsonString bool,
	rejectFlags *[FlagWords]uint64,
	b64RejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	fs *FastASCIIScratch,
) (outNorm []byte, usedKeys []uint32, packedKeyBytes uint16, ok bool) {
	n := len(data)
	if n <= 0 || n >= regionLogLimit || p == nil || len(p.machines) == 0 ||
		len(p.prodDFAs) > MaxParallelDFAs || (p.subAutoStartMask&^skipSubMask&^p.subEOFOnlyMask) != 0 {
		return nil, nil, 0, false
	}
	cm := &p.machines[MachineMain]
	if cm.onAnyByte != nil || cm.onEOF != nil {
		return nil, nil, 0, false
	}

	hasPct := false
	for i := 0; i < n; i++ {
		b := data[i]
		if b < 0x20 || b >= 0x7f {
			return nil, nil, 0, false
		}
		if b == '%' {
			hasPct = true
			continue
		}
		if escapeCandLUT[b] {
			if (jsonString && b == '\\' && i+1 < n && (data[i+1] == '"' || data[i+1] == '/')) ||
				hasEscapeTriggerAt(data, i, n) {
				return nil, nil, 0, false
			}
		}
	}

	fs.clearDecFlags()
	if fs.DecRegsDirty {
		clear(fs.DecRegs[:p.numRegs])
		fs.DecRegsDirty = false
	}
	fs.DecCatMask = 0

	if !hasPct {
		keys, rawOK := p.tryScanRawAndStatsWithScratch(
			data, roleLUT, enableSyntaxWin, deferKeys, true,
			true, b64RejectFlags, rejectFlags, skipSubMask, fs,
		)
		if !rawOK {
			return nil, nil, 0, false
		}
		fs.Stats.BehaviorWitness = 0
		var pkBytes uint16
		if len(keys) > 0 {
			pkBytes = uint16(n)
		}
		return nil, keys, pkBytes, true
	}

	// Single-layer %HH URL-encoded ASCII fast path.
	normBuf := &fs.NormBuf
	normLen := 0
	urlEncBytes := 0
	urlHasUpper := false
	var rawDecodeFlags DecodeFlags
	prefix := prefixAccum{table: p.prefixTally}
	var normA, normB, normLo, normHi, normFirst, normLast uint64
	var normTrimAcc trimAccum
	normTrimAcc.reset()
	normBegin, normEnd := -1, -1
	var prevNorm byte

	for i := 0; i < n; i++ {
		b := data[i]
		var outB byte
		if b == '%' {
			if i+2 >= n {
				return nil, nil, 0, false
			}
			hi, lo := unhexByte(data[i+1]), unhexByte(data[i+2])
			if hi < 0 || lo < 0 {
				return nil, nil, 0, false
			}
			dec := byte((hi << 4) | lo)
			if dec < 0x20 || dec >= 0x7f || dec == '%' || dec == '\\' || dec == '&' {
				return nil, nil, 0, false
			}
			if dec >= 'A' && dec <= 'Z' {
				urlHasUpper = true
			}
			rawDecodeFlags |= observeEscapeFlagsAt(data, i)
			outB = asciiLowerLUT[dec]
			urlEncBytes += 3
			i += 2
		} else {
			if b == '\\' || (!literalPlus && b == '+') {
				return nil, nil, 0, false
			}
			if b >= 'A' && b <= 'Z' {
				urlHasUpper = true
			}
			outB = asciiLowerLUT[b]
		}
		if (prevNorm == '$' && outB == '{') ||
			(prevNorm == '/' && outB == '*') ||
			((outB == '\'' || outB == '"') && prevNorm == outB) ||
			(prevNorm == '0' && outB == 'x') ||
			(outB == '>' && normLen >= 2 && normBuf[normLen-2] == '<' &&
				(normBuf[normLen-1] == 'x' || normBuf[normLen-1] == 'y' || normBuf[normLen-1] == 'z')) {
			return nil, nil, 0, false
		}
		prefix.add(normLen, outB)
		c := &normASCII[outB]
		normA += c.a
		normB += c.b
		normLo |= c.lo
		normHi |= c.hi
		if !trimWSLUT[outB] {
			normTrimAcc.curWSRun = 0
			if normTrimAcc.lineState == 1 {
				normTrimAcc.indentedLines++
			}
			normTrimAcc.lineState = 2
			if normBegin < 0 {
				normBegin, normFirst = normLen, normB
			}
			normEnd, normLast = normLen, normB
		} else {
			normTrimAcc.curWSRun++
			if normTrimAcc.curWSRun > normTrimAcc.maxWSRun {
				normTrimAcc.maxWSRun = normTrimAcc.curWSRun
			}
			if outB == '\n' {
				normTrimAcc.lineState = 0
			} else if (outB == ' ' || outB == '\t') && normTrimAcc.lineState == 0 {
				normTrimAcc.lineState = 1
			}
		}
		normBuf[normLen] = outB
		normLen++
		prevNorm = outB
	}
	if urlEncBytes == 0 || normLen == 0 {
		return nil, nil, 0, false
	}
	norm := normBuf[:normLen]
	if (normLo & (uint64(1) << '&')) != 0 {
		for j := 0; j+3 < normLen; j++ {
			if norm[j] == '&' {
				if _, adv := decodeHTMLEntity(norm[j:]); adv > 0 {
					return nil, nil, 0, false
				}
			}
		}
	}

	canDeferNorm := deferKeys && n >= 5 && normLen >= 3
	_, rawOK := p.tryScanRawAndStatsWithScratch(
		data, roleLUT, enableSyntaxWin, false, !canDeferNorm,
		true, b64RejectFlags, rejectFlags, skipSubMask, fs,
	)
	if !rawOK {
		return nil, nil, 0, false
	}

	if !p.tryFastTrackFlagsWithScratch(
		norm, uint8(TrackMaskDecoded), true, false, false,
		rejectFlags, skipSubMask, &fs.DecFlags, &fs.DirtyDecFlags,
		&fs.DecRegs, &fs.DecRegsDirty, &fs.DecCatMask,
		&fs.runners, &fs.prodStates, &fs.dfaStates,
	) {
		return nil, nil, 0, false
	}

	outStats := &fs.Stats
	outStats.HasDecoded = true
	outStats.NestedLayers = 1
	outStats.SingleLayerURL = true
	outStats.URLDecodedUpper = urlHasUpper
	outStats.URLEncBytes = urlEncBytes
	outStats.RawDecodeFlags = rawDecodeFlags
	outStats.NormDecodeFlags = 0
	outStats.NormLen = normLen
	outStats.NormValidUTF8 = true
	outStats.NormByteMask = [4]uint64{normLo, normHi, 0, 0}
	outStats.NormDigits = int(uint16(normA))
	outStats.NormAlphas = int(uint16(normA >> 16))
	outStats.NormVowels = int(uint16(normA >> 32))
	outStats.NormSymbols = int(uint16(normA >> 48))
	outStats.NormPrefix = unpackPrefix(prefix.sum)
	outStats.NormBlanks = int(uint16(normB))
	outStats.NormSpaces = int(uint16(normB >> 16))
	outStats.NormNewlines = int(uint16(normB >> 32))
	outStats.NormSlashes = int(uint16(normB >> 48))

	if normBegin >= 0 {
		normTrimAcc.firstNonWS, normTrimAcc.lastNonWS = normBegin, normEnd
		normTrimAcc.firstByte, normTrimAcc.lastByte = norm[normBegin], norm[normEnd]
		normTrimAcc.blanksCommitted = int(uint16(normLast - normFirst))
		normTrimAcc.nlCommitted = int(uint16((normLast - normFirst) >> 32))
		normTrimAcc.blanksSeen = int(uint16(normB - normLast))
		normTrimAcc.nlSeen = int(uint16((normB - normLast) >> 32))
	} else {
		normTrimAcc.blanksSeen = outStats.NormBlanks
		normTrimAcc.nlSeen = outStats.NormNewlines
	}
	outStats.NormTrim = normTrimAcc.finish(normLen)
	if normLen >= 256 {
		outStats.NormTrim.LeadIdent64 = hasLeadIdent64(norm)
	}
	outStats.NormMaxWSRun = normTrimAcc.maxWSRun
	outStats.NormIndentedLines = normTrimAcc.indentedLines
	outStats.Q1Changed = true
	outStats.Q1Len = normLen
	outStats.Q1NulCount = 0
	outStats.Q1ByteMask = outStats.NormByteMask

	var pkBytes uint16
	if canDeferNorm {
		if normLen >= 5 {
			usedKeys = fs.PackedKeys[:(normLen+3)/4]
			for i := range usedKeys {
				j := min(4*i, normLen-4)
				b := norm[j : j+4]
				usedKeys[i] = uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			}
			pkBytes = uint16(normLen)
		} else {
			usedKeys = fs.PackedKeys[:normLen-2]
			k := uint32(norm[0])<<8 | uint32(norm[1])
			for i, b := range norm[2:] {
				k = k<<8 | uint32(b)
				usedKeys[i] = k
			}
			pkBytes = 0
		}
	}
	if usedKeys == nil {
		var normSa sketchAccum
		normSa.pushSlice(norm)
		normSa.finish(&outStats.NormSketch12)
	}
	outStats.BehaviorWitness = 0
	return norm, usedKeys, pkBytes, true
}

// TryScanHTTPFieldASCIIStats wraps TryScanHTTPFieldASCIIWithScratch for standalone tests.
func (p *Program) TryScanHTTPFieldASCIIStats(
	data []byte,
	roleLUT *[256]uint8,
	enableSyntaxWin bool,
	deferKeys bool,
	literalPlus bool,
	jsonString bool,
	rejectFlags *[FlagWords]uint64,
	b64RejectFlags *[FlagWords]uint64,
	skipSubMask uint64,
	normBuf []byte,
	outStats *StreamStats,
	outEntropy *float64,
	outRawFlags *[FlagWords]uint64,
	outDecFlags *[FlagWords]uint64,
	outRawRegs *[MaxRegs]int32,
	outDecRegs *[MaxRegs]int32,
	outRawCatMask *uint32,
	outDecCatMask *uint32,
	outPackedKeys []uint32,
) (outNorm []byte, usedKeys []uint32, packedKeyBytes uint16, ok bool) {
	var fs FastASCIIScratch
	norm, keys, pkBytes, ok := p.TryScanHTTPFieldASCIIWithScratch(
		data, roleLUT, enableSyntaxWin, deferKeys, literalPlus, jsonString,
		rejectFlags, b64RejectFlags, skipSubMask, &fs,
	)
	if !ok {
		return nil, nil, 0, false
	}
	*outStats = fs.Stats
	*outEntropy = fs.Entropy
	*outRawFlags = fs.RawFlags
	*outDecFlags = fs.DecFlags
	if outRawRegs != nil {
		*outRawRegs = fs.RawRegs
	}
	if outDecRegs != nil {
		*outDecRegs = fs.DecRegs
	}
	if outRawCatMask != nil {
		*outRawCatMask = fs.RawCatMask
	}
	if outDecCatMask != nil {
		*outDecCatMask = fs.DecCatMask
	}
	if len(norm) > 0 && len(normBuf) >= len(norm) {
		outNorm = normBuf[:len(norm)]
		copy(outNorm, norm)
	}
	if len(keys) > 0 && cap(outPackedKeys) >= len(keys) {
		usedKeys = outPackedKeys[:len(keys)]
		copy(usedKeys, keys)
	}
	return outNorm, usedKeys, pkBytes, true
}
