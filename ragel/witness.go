package ragel

import "math/bits"

const (
	maxZeroSignalFastBytes = 4096
	maxWitnessScanBytes    = 1024
)

func witnessLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b | 0x20
	}
	return b
}

// computeWitness16 computes the deterministic 16-bit lexical BehaviorWitness
// over a single track slice s. When len(s) > maxWitnessScanBytes, it returns
// WitnessRawAll (0xffff) conservatively in O(1).
func computeWitness16(s []byte) uint32 {
	n := len(s)
	if n == 0 {
		return 0
	}
	if n > maxWitnessScanBytes {
		return WitnessRawAll
	}
	var (
		w                    uint32
		firstNonWS           = -1
		lastNonWS            = -1
		lastDot              = -1
		eqCount              int
		nonPadEq             int
		hasAmpSemiCommaSpace bool
		hasOpenSq            bool
		hasCloseSq           bool
		pureEnc              = n >= 8 && n <= 384
		b64Run               int
		b64Upper             bool
		b64Other             bool
		b64Punct             bool
		roll5                uint64
	)

	for i := 0; i < n; i++ {
		b := s[i]
		var next, prev byte
		if i+1 < n {
			next = s[i+1]
		}
		if i > 0 {
			prev = s[i-1]
		}
		if b < 0x20 || b >= 0x7f {
			w |= WitnessControlOrHigh
			pureEnc = false
		}
		if b != ' ' && b != '\t' && b != '\n' && b != '\r' && b != '\v' && b != '\f' {
			if firstNonWS < 0 {
				firstNonWS = i
			}
			lastNonWS = i
		}
		lb := witnessLowerASCII(b)
		roll5 = ((roll5 << 8) | uint64(lb)) & 0xffffffffff
		if i >= 4 && (roll5 == 0x70726f746f || roll5 == 0x636f6e7374 || roll5 == 0x636c617373) {
			w |= WitnessProtoToken
		}

		switch b {
		case '.':
			lastDot = i
			if next == '.' {
				w |= WitnessDotDot
			} else if next == '/' {
				w |= WitnessSlashPair
			}
		case '/':
			if next == '/' || next == '.' {
				w |= WitnessSlashPair
			} else if next == '*' {
				w |= WitnessQuoteOrComment
			}
		case ':':
			if next == '/' {
				w |= WitnessSlashPair
			}
			if i > 0 && ((prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '-' || prev == '_') {
				w |= WitnessColonToken
			}
		case ';':
			hasAmpSemiCommaSpace = true
			if next == '.' || next == '/' {
				w |= WitnessSemiOrBackslash
			}
		case '\\':
			w |= WitnessSemiOrBackslash
		case ' ', '\t':
			if b == ' ' {
				hasAmpSemiCommaSpace = true
			}
			if next == '-' || next == '/' {
				w |= WitnessSpaceFlag
			}
		case '_':
			if next == '_' {
				w |= WitnessProtoToken
			}
		case '[':
			hasOpenSq = true
		case ']':
			hasCloseSq = true
		case '(':
			w |= WitnessCallOrMacro
		case '$':
			if next == '{' || next == '(' {
				w |= WitnessCallOrMacro
			}
		case '{':
			if next == '{' || next == '%' {
				w |= WitnessCallOrMacro
			}
		case '<':
			if next == '%' || next == '!' || next == '/' || (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') {
				w |= WitnessCallOrMacro
			}
		case '\'', '"', '`':
			w |= WitnessQuoteOrComment
		case '-':
			if next == '-' {
				w |= WitnessQuoteOrComment
			}
		case '&':
			hasAmpSemiCommaSpace = true
			if next == '#' {
				w |= WitnessQuoteOrComment
			}
		case ',':
			hasAmpSemiCommaSpace = true
		case '=':
			eqCount++
			if i+2 < n || (i+1 < n && s[i+1] != '=') {
				nonPadEq++
			}
		}

		isB64Body := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == '+' || b == '/' || b == '-' || b == '_'
		if !isB64Body && b != '=' && b != '%' {
			pureEnc = false
		}
		if isB64Body || (b == '=' && b64Run > 0) {
			b64Run++
			if b >= 'A' && b <= 'Z' {
				b64Upper = true
			} else {
				b64Other = true
			}
			if b == '+' || b == '/' || b == '-' || b == '_' || b == '=' {
				b64Punct = true
			}
			if b64Run >= 16 && b64Upper && b64Other && (b64Punct || b64Run >= 24) {
				w |= WitnessB64OrHexRun
			}
		} else {
			b64Run = 0
			b64Upper = false
			b64Other = false
			b64Punct = false
		}
	}

	if hasOpenSq && hasCloseSq {
		w |= WitnessProtoToken
	}
	if eqCount > 0 && (hasAmpSemiCommaSpace || nonPadEq >= 2 || (eqCount >= 2 && nonPadEq >= 1)) {
		w |= WitnessMultiAssign
	}
	if pureEnc {
		w |= WitnessB64OrHexRun
	}
	if s[n-1] == '.' || s[n-1] == ' ' || s[n-1] == '\t' || (lastDot >= 0 && lastNonWS >= lastDot && lastNonWS-lastDot <= 8) {
		w |= WitnessTailExt
	}
	if s[0] == '-' && (hasAmpSemiCommaSpace || eqCount > 0 || (n > 1 && (s[1] == ' ' || s[1] == '\t'))) {
		w |= WitnessSpaceFlag
	}
	if s[0] == '/' || s[0] == '\\' || s[0] == '~' {
		w |= WitnessLeadSlashOrCmd
	}
	if n >= 3 && (s[2] == ' ' || s[2] == '\t') {
		c0, c1 := witnessLowerASCII(s[0]), witnessLowerASCII(s[1])
		if (c0 == 'm' && c1 == 'v') || (c0 == 'c' && c1 == 'p') || (c0 == 'd' && c1 == 'd') ||
			(c0 == 'i' && c1 == 'd') || (c0 == 's' && c1 == 'h') || (c0 == 'n' && c1 == 'c') ||
			(c0 == 'r' && c1 == 'm') || (c0 == 'l' && c1 == 's') {
			w |= WitnessLeadSlashOrCmd
		}
	}
	if n >= 4 && witnessLowerASCII(s[0]) == 'e' && witnessLowerASCII(s[1]) == 'x' &&
		witnessLowerASCII(s[2]) == 'e' && witnessLowerASCII(s[3]) == 'c' {
		w |= WitnessLeadSlashOrCmd
	}
	if n >= 2 && s[0] == '0' && witnessLowerASCII(s[1]) == 'x' {
		w |= WitnessMagicLead
	}
	if n >= 2 && s[0] == '+' && (s[1] == 'A' || s[1] == 'a') {
		w |= WitnessMagicLead
	}
	if n >= 3 && witnessLowerASCII(s[0]) == 'e' && witnessLowerASCII(s[1]) == 'y' && witnessLowerASCII(s[2]) == 'j' {
		w |= WitnessMagicLead
	}
	if n >= 3 && s[0] == '%' && s[1] == '2' && witnessLowerASCII(s[2]) == 'b' {
		w |= WitnessMagicLead
	}
	if n >= 4 {
		p4 := uint32(witnessLowerASCII(s[0]))<<24 | uint32(witnessLowerASCII(s[1]))<<16 |
			uint32(witnessLowerASCII(s[2]))<<8 | uint32(witnessLowerASCII(s[3]))
		if p4 == 0x726f3061 || p4 == 0x67617376 || p4 == 0x61636564 ||
			p4 == 0x68747470 || p4 == 0x64617461 || p4 == 0x70686172 ||
			(s[0] == 'P' && s[1] == 'K' && s[2] == 3 && s[3] == 4) {
			w |= WitnessMagicLead
		}
	}
	return w
}

// ComputeBehaviorWitness computes the packed 32-bit BehaviorWitness for raw
// (bits 0..15) and optional decoded norm (bits 16..31).
func ComputeBehaviorWitness(raw, norm []byte, hasDecoded bool) uint32 {
	bw := computeWitness16(raw)
	if hasDecoded && len(norm) > 0 {
		bw |= computeWitness16(norm) << WitnessNormShift
	}
	return bw
}

// EnsureBehaviorWitness computes and caches StreamStats.BehaviorWitness lazily
// on first demand, avoiding scalar witness scans on regions that never inspect it.
func (sc *Scratch) EnsureBehaviorWitness(raw []byte) uint32 {
	if sc == nil {
		return 0
	}
	if sc.witnessReady {
		return sc.Stats.BehaviorWitness
	}
	hasDec := sc.Stats.HasDecoded && sc.Stats.NormLen > 0
	if sc.cgoWitnessValid {
		curNorm := 0
		if hasDec {
			curNorm = sc.Stats.NormLen
		}
		if int(sc.cgoWitnessNormLen) == curNorm {
			sc.Stats.BehaviorWitness = sc.cgoWitnessVal
			sc.witnessReady = true
			return sc.cgoWitnessVal
		}
	}
	var norm []byte
	if hasDec {
		norm = sc.NormBytes()
	}
	bw := ComputeBehaviorWitness(raw, norm, hasDec)
	sc.Stats.BehaviorWitness = bw
	sc.witnessReady = true
	return bw
}

func unhexZeroSig(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b - 'a' + 10)
	case b >= 'A' && b <= 'F':
		return int(b - 'A' + 10)
	default:
		return -1
	}
}

func makeFastTrimStats(total, firstNonWS, lastNonWS, trimSpaces int, firstByte, lastByte byte) TrackTrimStats {
	if firstNonWS < 0 || lastNonWS < firstNonWS {
		return TrackTrimStats{
			FirstNonWS: -1,
			LastNonWS:  -1,
			LeadWS:     total,
		}
	}
	return TrackTrimStats{
		FirstNonWS: firstNonWS,
		LastNonWS:  lastNonWS,
		TrimLen:    lastNonWS - firstNonWS + 1,
		LeadWS:     firstNonWS,
		TrailWS:    total - 1 - lastNonWS,
		FirstByte:  firstByte,
		LastByte:   lastByte,
		TrimSpaces: trimSpaces,
	}
}

// SetZeroSignalRejectFlags copies the program-wide flags which prevent
// Stage-0 certification. A nil mask clears the defaults. Configure this
// before concurrent scanning. Each scan can add flags via StreamOptions.
func (p *Program) SetZeroSignalRejectFlags(reject *[FlagWords]uint64) {
	if p == nil {
		return
	}
	p.zeroSignalReject = nil
	if reject != nil {
		mask := *reject
		p.zeroSignalReject = &mask
	}
	p.setC99ZeroSignalRejectFlags(p.zeroSignalReject)
}

func (p *Program) canPrescanZeroSignal(initCtx ContextFlag, opts *StreamOptions, sc *Scratch, n int) bool {
	if !opts.EnableZeroSignalFast || p == nil || len(p.machines) == 0 || initCtx != 0 ||
		n <= 0 || n > maxZeroSignalFastBytes || sc == nil || sc.rawTrack.lexer.limit != 0 {
		return false
	}
	if opts.ContentMinBytes > 0 || opts.CollectRawLayout || opts.CollectDecodedLayout {
		return false
	}
	if (p.subAutoStartMask &^ opts.SkipSubMachines &^ p.subEOFOnlyMask) != 0 {
		return false
	}
	cm := &p.machines[MachineMain]
	return !cm.ac.use32 && cm.onAnyByte == nil && cm.onEOF == nil
}

// tryZeroSignalFastGo is the Pure-Go Stage-0 zero-signal pre-scanner, producing
// bit-identical Scratch state and StreamStats to C99 ragel_prescan_zerosig_batch24.
func (p *Program) tryZeroSignalFastGo(data []byte, initCtx ContextFlag, opts *StreamOptions, sc *Scratch, mode regionMode, fs *zeroSigGoScratch) bool {
	n := len(data)
	if !p.canPrescanZeroSignal(initCtx, opts, sc, n) {
		return false
	}
	decMode := mode & regionDecodeModeMask
	var (
		m0, m1       uint64
		digits       int
		uppers       int
		lowers       int
		slashes      int
		spaces       int
		pctCount     int
		plusCount    int
		quotesSingle int
		quotesDouble int
		roundDepth   int
		sqDepth      int
		curlyDepth   int
		bracketImb   int
		maxNest      int
		firstNonWS   = -1
		lastNonWS    = -1
		firstByte    byte
		lastByte     byte
		blanksSeen   int
		blanksCommit int
		b64Run       int
		b64Upper     bool
		b64Other     bool
		b64Punct     bool
	)

	for i := 0; i < n; i++ {
		b := data[i]
		if b < 0x20 || b >= 0x7f || b == '\\' || b == '`' {
			return false
		}
		if b == '~' && i+2 < n && data[i+1] == '~' && data[i+2] == '~' {
			return false
		}
		if opts.EnableInlineDecode {
			switch b {
			case '&':
				if i+1 < n && data[i+1] == '#' {
					return false
				}
			case '/':
				if i+1 < n && data[i+1] == '*' {
					return false
				}
			case '\'', '"':
				if i+1 < n && data[i+1] == b {
					return false
				}
			case '0':
				if i+7 < n && (data[i+1]|0x20) == 'x' {
					return false
				}
			case '%':
				if i+2 >= n {
					return false
				}
				hi, lo := unhexZeroSig(data[i+1]), unhexZeroSig(data[i+2])
				if hi < 2 || lo < 0 {
					return false
				}
				decB := byte((hi << 4) | lo)
				if decB < 0x20 || decB >= 0x7f || decB == '%' || decB == '\\' || decB == '`' {
					return false
				}
				pctCount++
			case '+':
				plusCount++
			}
		}
		if opts.EnableBase64Peek {
			if b == 'e' && i+2 < n && data[i+1] == 'y' && data[i+2] == 'J' {
				return false
			}
			isB64Body := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
				b == '+' || b == '/' || b == '-' || b == '_'
			if isB64Body || (b == '=' && b64Run > 0) {
				b64Run++
				if b >= 'A' && b <= 'Z' {
					b64Upper = true
				} else {
					b64Other = true
				}
				if b == '+' || b == '/' || b == '-' || b == '_' || b == '=' {
					b64Punct = true
				}
				if b64Run >= 16 && b64Upper && b64Other && (b64Punct || b64Run >= 24) {
					return false
				}
			} else {
				b64Run = 0
				b64Upper = false
				b64Other = false
				b64Punct = false
			}
		}

		if b < 64 {
			m0 |= uint64(1) << b
		} else {
			m1 |= uint64(1) << (b - 64)
		}

		if b == ' ' {
			spaces++
			if firstNonWS >= 0 {
				blanksSeen++
			}
		} else {
			if firstNonWS < 0 {
				firstNonWS = i
				firstByte = b
			}
			lastNonWS = i
			lastByte = b
			blanksCommit = blanksSeen
			switch {
			case b >= '0' && b <= '9':
				digits++
			case b >= 'A' && b <= 'Z':
				uppers++
			case b >= 'a' && b <= 'z':
				lowers++
			default:
				switch b {
				case '/':
					slashes++
				case '\'':
					quotesSingle++
				case '"':
					quotesDouble++
				case '(':
					roundDepth++
					if roundDepth > maxNest {
						maxNest = roundDepth
					}
				case ')':
					if roundDepth > 0 {
						roundDepth--
					} else {
						bracketImb++
					}
				case '[':
					sqDepth++
					if sqDepth > maxNest {
						maxNest = sqDepth
					}
				case ']':
					if sqDepth > 0 {
						sqDepth--
					} else {
						bracketImb++
					}
				case '{':
					curlyDepth++
					if curlyDepth > maxNest {
						maxNest = curlyDepth
					}
				case '}':
					if curlyDepth > 0 {
						curlyDepth--
					} else {
						bracketImb++
					}
				}
			}
		}
	}

	var rawFlags [FlagWords]uint64
	var dirtyRaw uint32
	var regsDirty bool
	var catMask uint32
	clear(fs.regs[:p.numRegs])
	if !p.tryFastTrackFlagsWithScratch(
		data, uint8(TrackMaskRaw), true, false, decMode == regionJSONString,
		opts.ZeroSignalRejectFlags, opts.SkipSubMachines,
		&rawFlags, &dirtyRaw, &fs.regs, &regsDirty, &catMask,
		&fs.runners, &fs.prodStates, &fs.dfaStates,
	) || regsDirty || catMask != 0 {
		return false
	}

	hasDecoded := false
	queryPlus := false
	urlUpper := false
	normLen := 0
	var normM0, normM1 uint64
	var normDigits, normAlphas, normSlashes, normSpaces int
	var ntFirst, ntLast = -1, -1
	var ntFirstB, ntLastB byte
	var ntBlanksSeen, ntBlanksCommit int

	if opts.EnableInlineDecode && pctCount > 0 {
		decCap := opts.MaxDecodeBytes
		if decCap <= 0 {
			decCap = DefaultMaxDecodeBytes
		}
		if n > decCap {
			return false
		}
		reserve := regionDecodeMin
		if !sc.regionLane {
			reserve = DefaultMaxDecodeBytes
		}
		ensureStreamDecodeBufs(sc, max(reserve, n), opts.CompactLargeOffsets)
		convertPlus := decMode == regionAuto && spaces == 0 && plusCount > 0

		for i := 0; i < n; {
			b := data[i]
			var outB byte
			if b == '%' {
				hi, lo := unhexZeroSig(data[i+1]), unhexZeroSig(data[i+2])
				decB := byte((hi << 4) | lo)
				if decB >= 'A' && decB <= 'Z' {
					urlUpper = true
					outB = decB | 0x20
				} else {
					outB = decB
				}
				i += 3
			} else {
				if b >= 'A' && b <= 'Z' {
					urlUpper = true
					outB = b | 0x20
				} else if convertPlus && b == '+' {
					queryPlus = true
					outB = ' '
				} else {
					outB = b
				}
				i++
			}
			if normLen > 0 {
				prev := sc.normBuf[normLen-1]
				if (prev == '&' && outB == '#') || (prev == '/' && outB == '*') ||
					((prev == '\'' || prev == '"') && outB == prev) ||
					(prev == '~' && outB == '~') {
					return false
				}
			}
			sc.normBuf[normLen] = outB
			normLen++
			if outB < 64 {
				normM0 |= uint64(1) << outB
			} else {
				normM1 |= uint64(1) << (outB - 64)
			}
			if outB == ' ' {
				normSpaces++
				if ntFirst >= 0 {
					ntBlanksSeen++
				}
			} else {
				if ntFirst < 0 {
					ntFirst = normLen - 1
					ntFirstB = outB
				}
				ntLast = normLen - 1
				ntLastB = outB
				ntBlanksCommit = ntBlanksSeen
				switch {
				case outB >= '0' && outB <= '9':
					normDigits++
				case outB >= 'a' && outB <= 'z':
					normAlphas++
				case outB == '/':
					normSlashes++
				}
			}
		}
		if (normM0&(uint64(1)<<'0')) != 0 && (normM1&(uint64(1)<<('x'-64))) != 0 {
			for k := 0; k+7 < normLen; k++ {
				if sc.normBuf[k] == '0' && sc.normBuf[k+1] == 'x' {
					return false
				}
			}
		}
		hasDecoded = true
	}

	var decFlags [FlagWords]uint64
	var dirtyDec uint32
	if hasDecoded {
		regsDirty = false
		catMask = 0
		clear(fs.regs[:p.numRegs])
		if !p.tryFastTrackFlagsWithScratch(
			sc.normBuf[:normLen], uint8(TrackMaskDecoded), true, false, false,
			opts.ZeroSignalRejectFlags, opts.SkipSubMachines,
			&decFlags, &dirtyDec, &fs.regs, &regsDirty, &catMask,
			&fs.runners, &fs.prodStates, &fs.dfaStates,
		) || regsDirty || catMask != 0 {
			return false
		}
	}

	// Commit exact lightweight Scratch & StreamStats state.
	sc.resetStats(n, opts)
	sc.clearLayouts()
	sc.content.enabled = 0
	sc.curQuoteByte = 0
	sc.curBracketDepth = 0
	sc.rawSketchKeys = nil
	sc.packedRawKeys = false
	sc.preferNormSketch = false

	sc.rawTrack.trackKind = TrackRaw
	sc.rawTrack.reset(p.numChains, p.totalStepSlots, initCtx, p, opts.SkipSubMachines)
	sc.rawTrack.positions.reset(opts.CollectChainPositions)
	if dirtyRaw != 0 {
		for m := dirtyRaw; m != 0; m &= m - 1 {
			w := bits.TrailingZeros32(m)
			sc.rawTrack.flags[w] = rawFlags[w]
			sc.rawTrack.unfFlags[w] = rawFlags[w]
		}
		sc.rawTrack.dirtyFlagWords = dirtyRaw
	}

	st := &sc.Stats
	st.ZeroSignalCertified = true
	st.RawByteMask = [4]uint64{m0, m1, 0, 0}
	st.Freq['%'] = uint16(pctCount)
	sc.statsDirtyMorph = true

	alphas := uppers + lowers
	st.Digits = digits
	st.Uppers = uppers
	st.Lowers = lowers
	st.Alphas = alphas
	st.Spaces = spaces
	st.Slashes = slashes
	st.QuotesSingle = quotesSingle
	st.QuotesDouble = quotesDouble
	st.Symbols = n - (alphas + digits + spaces)
	st.DistinctSyms = bits.OnesCount64(m0&histSymbols[0]) + bits.OnesCount64(m1&histSymbols[1])
	st.RawMaxBracketNest = maxNest
	st.RawBracketImb = bracketImb + roundDepth + sqDepth + curlyDepth
	st.LexUnclosedQuote = (quotesSingle&1) == 1 || (quotesDouble&1) == 1
	st.LexBracketImb = st.RawBracketImb
	st.RawTrim = makeFastTrimStats(n, firstNonWS, lastNonWS, blanksCommit, firstByte, lastByte)

	if hasDecoded {
		sc.decTrack.ensure(p)
		sc.decTrack.trackKind = TrackDecoded
		sc.decTrack.reset(p.numChains, p.totalStepSlots, initCtx, p, opts.SkipSubMachines)
		sc.decTrack.positions.reset(opts.CollectChainPositions)
		sc.decTrackClean = dirtyDec == 0
		sc.decTrackProg = p
		if dirtyDec != 0 {
			for m := dirtyDec; m != 0; m &= m - 1 {
				w := bits.TrailingZeros32(m)
				sc.decTrack.flags[w] = decFlags[w]
				sc.decTrack.unfFlags[w] = decFlags[w]
			}
			sc.decTrack.dirtyFlagWords = dirtyDec
		}
		st.HasDecoded = true
		st.SingleLayerURL = true
		st.QueryPlusDecoded = queryPlus
		st.URLDecodedUpper = urlUpper
		st.NestedLayers = 1
		st.NormLen = normLen
		st.URLEncBytes = 3 * pctCount
		st.NormDigits = normDigits
		st.NormAlphas = normAlphas
		st.NormSlashes = normSlashes
		st.NormSpaces = normSpaces
		st.NormBlanks = normSpaces
		st.NormSymbols = normLen - (normAlphas + normDigits + normSpaces)
		st.NormValidUTF8 = true
		st.NormByteMask = [4]uint64{normM0, normM1, 0, 0}
		st.NormTrim = makeFastTrimStats(normLen, ntFirst, ntLast, ntBlanksCommit, ntFirstB, ntLastB)
		sc.statsDirtyNorm = true
	}
	st.BehaviorWitness = 0
	sc.witnessReady = false

	if !opts.SkipLegacyMaterialize {
		p.materializeLegacyOutputs(sc)
	}
	return true
}

type zeroSigGoScratch struct {
	regs       [MaxRegs]int32
	runners    [fastMaxRunners]glushkovRunner
	prodStates [MaxParallelDFAs]uint16
	dfaStates  [MaxParallelDFAs]uint16
}
