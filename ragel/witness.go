package ragel

import "bytes"

const maxWitnessScanBytes = 1024

// WitnessPrefixRule declaratively configures a leading-prefix check for the
// caller-defined WitnessMagicLead bit.
type WitnessPrefixRule struct {
	Prefix    []byte
	FoldASCII bool
}

// WitnessSpec declaratively supplies optional token, leading-word, and
// leading-prefix matchers for caller-defined witness bits. Minirehs itself
// embeds zero hardcoded protocol, command, or serialization magic tables.
type WitnessSpec struct {
	// TokenSubstrs5 are optional 5-byte lowercase ASCII substrings matched
	// against the input (sets WitnessProtoToken).
	TokenSubstrs5 []string
	// DoubleUnderscore enables "__" matching for WitnessProtoToken.
	DoubleUnderscore bool
	// LeadWords2 are optional 2-byte lowercase ASCII words followed by space or
	// tab at offset 0 (sets WitnessLeadSlashOrCmd).
	LeadWords2 []string
	// LeadWords are optional lowercase ASCII prefixes at offset 0 (sets
	// WitnessLeadSlashOrCmd).
	LeadWords []string
	// PrefixLeads are optional leading prefix rules at offset 0 (sets
	// WitnessMagicLead).
	PrefixLeads []WitnessPrefixRule
}

func witnessLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b | 0x20
	}
	return b
}

func witnessPack5(s string) (uint64, bool) {
	if len(s) != 5 {
		return 0, false
	}
	var v uint64
	for i := 0; i < 5; i++ {
		v = (v << 8) | uint64(witnessLowerASCII(s[i]))
	}
	return v, true
}

func witnessMatchPrefix(s, pfx []byte, fold bool) bool {
	if len(pfx) == 0 || len(s) < len(pfx) {
		return false
	}
	if !fold {
		return bytes.HasPrefix(s, pfx)
	}
	for i := 0; i < len(pfx); i++ {
		if witnessLowerASCII(s[i]) != witnessLowerASCII(pfx[i]) {
			return false
		}
	}
	return true
}

// computeWitness16 computes the deterministic 16-bit lexical BehaviorWitness
// over a single track slice s. When len(s) > maxWitnessScanBytes, it returns
// WitnessRawAll (0xffff) conservatively in O(1). Optional caller-declared
// token/word/prefix checks are evaluated only when spec is non-nil.
func computeWitness16(s []byte, spec *WitnessSpec) uint32 {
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
		needRoll5            = spec != nil && len(spec.TokenSubstrs5) > 0
		needDoubleUS         = spec != nil && spec.DoubleUnderscore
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
		if needRoll5 {
			lb := witnessLowerASCII(b)
			roll5 = ((roll5 << 8) | uint64(lb)) & 0xffffffffff
			if i >= 4 && w&WitnessProtoToken == 0 {
				for _, tok := range spec.TokenSubstrs5 {
					if packed, ok := witnessPack5(tok); ok && roll5 == packed {
						w |= WitnessProtoToken
						break
					}
				}
			}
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
			if needDoubleUS && next == '_' {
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
	if n >= 2 && s[0] == '0' && witnessLowerASCII(s[1]) == 'x' {
		w |= WitnessMagicLead
	}
	if spec != nil {
		if n >= 3 && (s[2] == ' ' || s[2] == '\t') && len(spec.LeadWords2) > 0 {
			c0, c1 := witnessLowerASCII(s[0]), witnessLowerASCII(s[1])
			for _, lw := range spec.LeadWords2 {
				if len(lw) == 2 && c0 == witnessLowerASCII(lw[0]) && c1 == witnessLowerASCII(lw[1]) {
					w |= WitnessLeadSlashOrCmd
					break
				}
			}
		}
		if w&WitnessLeadSlashOrCmd == 0 {
			for _, lw := range spec.LeadWords {
				if len(lw) > 0 && witnessMatchPrefix(s, []byte(lw), true) {
					w |= WitnessLeadSlashOrCmd
					break
				}
			}
		}
		if w&WitnessMagicLead == 0 {
			for i := range spec.PrefixLeads {
				pr := &spec.PrefixLeads[i]
				if witnessMatchPrefix(s, pr.Prefix, pr.FoldASCII) {
					w |= WitnessMagicLead
					break
				}
			}
		}
	}
	return w
}

// ComputeBehaviorWitness computes the packed 32-bit purely lexical
// BehaviorWitness for raw (bits 0..15) and optional decoded norm (bits 16..31).
func ComputeBehaviorWitness(raw, norm []byte, hasDecoded bool) uint32 {
	return ComputeBehaviorWitnessWithSpec(raw, norm, hasDecoded, nil)
}

// ComputeBehaviorWitnessWithSpec computes the packed 32-bit BehaviorWitness
// using optional caller-declared WitnessSpec rules in addition to the generic
// lexical bitmask.
func ComputeBehaviorWitnessWithSpec(raw, norm []byte, hasDecoded bool, spec *WitnessSpec) uint32 {
	bw := computeWitness16(raw, spec)
	if hasDecoded && len(norm) > 0 {
		bw |= computeWitness16(norm, spec) << WitnessNormShift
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
