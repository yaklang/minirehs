package ragel

const maxWitnessScanBytes = 1024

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
	var norm []byte
	if hasDec {
		norm = sc.NormBytes()
	}
	bw := ComputeBehaviorWitness(raw, norm, hasDec)
	sc.Stats.BehaviorWitness = bw
	sc.witnessReady = true
	return bw
}

// SetZeroSignalRejectFlags copies the program-wide flags which prevent
// zero-signal certification. A nil mask clears the defaults. Configure this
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
}
