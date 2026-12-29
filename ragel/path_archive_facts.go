package ragel

import "bytes"

// Syntax marker bit indices for caller-compiled PathNameSpec.SyntaxMask.
const (
	PathSyntaxBitSchemeSep = iota
	PathSyntaxBitDotDot
	PathSyntaxBitZWSP
	PathSyntaxBitDataStream
	PathSyntaxBitNulEsc
	PathSyntaxBitAttrSplit
	PathSyntaxBitMultibyteQuote
	PathSyntaxBitPaddedDot
)

// CompilePathSyntaxMask builds a single-pass LiteralMask combining universal
// RFC path delimiters (`://`, `../`, `..\`, UTF-8 ZWSP) with caller-supplied
// syntax token lists for PathNameSpec.SyntaxMask.
func CompilePathSyntaxMask(dataStream, nulEsc, attrSplit, multibyteQuote, paddedDot []string) (*LiteralMask, error) {
	spec := []LiteralBit{
		{Bit: PathSyntaxBitSchemeSep, Text: "://"},
		{Bit: PathSyntaxBitDotDot, Text: "../"},
		{Bit: PathSyntaxBitDotDot, Text: `..\`},
		{Bit: PathSyntaxBitZWSP, Text: "\xe2\x80\x8b"},
	}
	add := func(bit int, toks []string) {
		for _, t := range toks {
			if t != "" {
				spec = append(spec, LiteralBit{Bit: bit, Text: t})
			}
		}
	}
	add(PathSyntaxBitDataStream, dataStream)
	add(PathSyntaxBitNulEsc, nulEsc)
	add(PathSyntaxBitAttrSplit, attrSplit)
	add(PathSyntaxBitMultibyteQuote, multibyteQuote)
	add(PathSyntaxBitPaddedDot, paddedDot)
	return CompileLiteralMask(spec)
}

var pathRFCBasicMask = func() *LiteralMask {
	m, err := CompilePathSyntaxMask(nil, nil, nil, nil, nil)
	if err != nil {
		panic(err)
	}
	return m
}()

// PathNameSpec configures generic filename and path structure inspection
// without embedding any domain-specific policy or verdict.
type PathNameSpec struct {
	ExtClassifier         *ASCIIClassifier // caller-defined extension bit classes
	ExactNameClassifier   *ASCIIClassifier // caller-defined exact basename classes
	SuffixMask            *LiteralMask     // caller-defined trailing suffix literals
	ControlMask           *LiteralMask     // caller-defined Unicode control / tag sequences
	DotAliasMask          *LiteralMask     // caller-defined alternate dot sequences
	DotAliasTokens        []string         // caller-defined alternate dot spellings
	TraversalMask         *LiteralMask     // caller-defined encoded traversal sequences
	StripTokens           []string         // caller-defined zero-width / invisible sequences to strip
	PrefixMask            *LiteralMask     // caller-defined path prefix literals
	SubExprWordClassifier *ASCIIClassifier // caller-defined $(word)/`word` token classes
	SyntaxMask            *LiteralMask     // optional caller-compiled CompilePathSyntaxMask
	AttrSplitTokens       []string         // optional caller-supplied attribute-split delimiter tokens
	MultibyteQuoteTokens  []string         // optional caller-supplied multibyte quote delimiter tokens
	PaddedDotTokens       []string         // optional caller-supplied padded-dot delimiter tokens
	NulEscTokens          []string         // optional caller-supplied escaped-NUL delimiter tokens
	MaxBytes              int
}

// PathNameFacts reports purely structural filename/path properties and
// caller-declared classifier bitmasks. Callers apply their own policy.
type PathNameFacts struct {
	DotCount              uint8
	LastExtBits           uint64
	PrevExtBits           uint64
	Prev2ExtBits          uint64
	ExactNameBits         uint64
	SuffixMaskBits        uint64
	PrefixMaskBits        uint64
	SubExprWordBits       uint64
	AttrExtBits           uint64
	AltDotExtBits         uint64
	StreamExtBits         uint64
	NulPrefixExtBits      uint64
	TrailingExtBits       uint64
	QuotedExtBits         uint64
	MultibyteQuoteExtBits uint64
	MultibyteTailExtBits  uint64
	PaddedDotExtBits      uint64
	PaddedTailExtBits     uint64
	HasSpace              bool
	HasSchemeSep          bool
	HasPercent            bool
	HasNUL                bool
	HasControlUnicode     bool
	HasDotDot             bool
	HasAttrDotDot         bool
	HasColonDataStream    bool
	HasSubExpr            bool
	HasTrailingDotOrWS    bool
	SafeStemChars         bool
}

// EvalOn inspects filename/path structural invariants over the requested view
// using O(1) CharMask checks and one single-pass AC syntax mask (cold <1% gated evaluator).
func (spec *PathNameSpec) EvalOn(o RegionOutput, v ViewSpec) (PathNameFacts, bool) {
	if spec == nil {
		return PathNameFacts{}, false
	}
	maxB := spec.MaxBytes
	if maxB <= 0 {
		maxB = 512
	}
	raw, mask, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 3 || len(raw) > maxB {
		return PathNameFacts{}, false
	}
	if mask[0]&(1<<'\n'|1<<'\r') != 0 {
		return PathNameFacts{}, true
	}
	var out PathNameFacts
	// O(1) character-presence facts from the already-computed CharMask.
	out.HasSpace = mask[0]&(1<<' '|1<<'\t') != 0
	out.HasPercent = mask[0]&(1<<'%') != 0
	out.HasNUL = mask[0]&1 != 0
	hasDot := mask[0]&(1<<'.') != 0
	hasColon := mask[0]&(1<<':') != 0
	hasSlash := mask[0]&(1<<'/') != 0 || mask[1]&(1<<('\\'-64)) != 0
	hasHigh := (mask[2] | mask[3]) != 0

	// Single-pass AC scan for multi-byte syntactic markers, skipped in O(1)
	// when no trigger byte exists in the already-computed CharMask.
	synMask := spec.SyntaxMask
	if synMask == nil {
		synMask = pathRFCBasicMask
	}
	var synLo uint64
	mayPathSyntax := (hasColon && (hasSlash || mask[0]&(1<<'$') != 0)) ||
		(hasDot && (hasSlash || out.HasSpace)) ||
		out.HasPercent || mask[1]&(1<<('\\'-64)) != 0 ||
		mask[0]&(1<<'\''|1<<'"') != 0 || mask[3]&(1<<(0xe2-192)) != 0 ||
		spec.SyntaxMask != nil
	if mayPathSyntax {
		synLo, _ = synMask.MatchesMasked(raw, &mask)
	}
	out.HasSchemeSep = synLo&(1<<PathSyntaxBitSchemeSep) != 0
	out.HasDotDot = synLo&(1<<PathSyntaxBitDotDot) != 0
	if !out.HasDotDot && spec.TraversalMask != nil && (out.HasPercent || mask[1]&(1<<('\\'-64)) != 0) {
		if lo, hi := spec.TraversalMask.MatchesMasked(raw, &mask); (lo | hi) != 0 {
			out.HasDotDot = true
		}
	}

	clsExt := func(b []byte) uint64 {
		if spec.ExtClassifier == nil || len(b) < 2 || len(b) > 10 {
			return 0
		}
		return spec.ExtClassifier.Classify(b)
	}

	// Single-pass dot counter & last-3-dot / last-slash / first-nul locator.
	lastSlash, lastDot, prevDot, prev2Dot, firstNul := -1, -1, -1, -1, -1
	for i, c := range raw {
		switch c {
		case '.':
			if out.DotCount < 255 {
				out.DotCount++
			}
			prev2Dot, prevDot, lastDot = prevDot, lastDot, i
		case '/', '\\':
			lastSlash = i
		case 0:
			if firstNul < 0 {
				firstNul = i
			}
		}
	}

	// 1. Embedded subexpression `prefix$(word).ext` or `prefix`word`.ext` (gated by O(1) mask)
	if mask[0]&(1<<'$') != 0 || mask[1]&(1<<('`'-64)) != 0 {
		i := 0
		for i < len(raw) && (isAlphaASCII(raw[i]) || (raw[i] >= '0' && raw[i] <= '9') || raw[i] == '_' || raw[i] == '-' || raw[i] == '.') {
			i++
		}
		if i < len(raw) {
			rem := raw[i:]
			var stop byte
			var startOff int
			if rem[0] == '$' && len(rem) > 2 && rem[1] == '(' {
				stop, startOff = ')', 2
			} else if rem[0] == '`' && len(rem) > 2 {
				stop, startOff = '`', 1
			}
			if stop != 0 {
				if z := bytes.IndexByte(rem[startOff:], stop); z >= 2 {
					inner := trimASCIISpace(rem[startOff : startOff+z])
					tail := rem[startOff+z+1:]
					if len(inner) >= 2 && isAlphaASCII(inner[0]) && (len(tail) == 0 || tail[0] == '.') {
						out.HasSubExpr = true
						word := inner
						if sp := bytes.IndexAny(word, " \t/"); sp > 0 {
							word = word[:sp]
						}
						if spec.SubExprWordClassifier != nil {
							out.SubExprWordBits = spec.SubExprWordClassifier.Classify(word)
						}
					}
				}
			}
		}
	}

	if hasSlash && spec.PrefixMask != nil {
		lo, _ := spec.PrefixMask.MatchesMasked(raw, &mask)
		out.PrefixMaskBits = lo
	}
	if !out.HasSpace && hasDot && (hasHigh || out.HasPercent || mask[1]&(1<<('\\'-64)) != 0) && spec.ControlMask != nil {
		if lo, hi := spec.ControlMask.MatchesMasked(raw, &mask); (lo | hi) != 0 {
			out.HasControlUnicode = true
		}
	}

	// 2. Alternate dot or caller-supplied invisible sequences inside extension
	if !out.HasSpace && (hasHigh || out.HasPercent || mask[1]&(1<<('\\'-64)) != 0) {
		if spec.DotAliasMask != nil && len(spec.DotAliasTokens) > 0 {
			if lo, hi := spec.DotAliasMask.MatchesMasked(raw, &mask); (lo | hi) != 0 {
				if idx, tlen := findFirstFoldToken(raw, spec.DotAliasTokens); idx > 0 {
					out.AltDotExtBits |= clsExt(raw[idx+tlen:])
				}
			}
		}
		if hasDot && (synLo&(1<<PathSyntaxBitZWSP) != 0 || (len(spec.StripTokens) > 0 && (out.HasPercent || mask[1]&(1<<('\\'-64)) != 0))) {
			var stripped [512]byte
			n, removed := stripFoldTokens(raw, stripped[:], spec.StripTokens)
			if removed {
				if d := bytes.LastIndexByte(stripped[:n], '.'); d > 0 {
					out.AltDotExtBits |= clsExt(stripped[d+1 : n])
				}
			}
		}
	}

	// 3. Embedded attribute split (only when AC hit PathSyntaxBitAttrSplit)
	if synLo&(1<<PathSyntaxBitAttrSplit) != 0 && len(spec.AttrSplitTokens) > 0 {
		if idx, slen := findFirstFoldToken(raw, spec.AttrSplitTokens); idx > 2 && bytes.IndexByte(raw[:idx], ' ') < 0 {
			first := stripOuterQuoteBytes(raw[:idx])
			second := stripOuterQuoteBytes(trimASCIISpace(raw[idx+slen:]))
			if d1 := bytes.LastIndexByte(first, '.'); d1 > 0 {
				out.AttrExtBits |= clsExt(first[d1+1:])
			}
			if d2 := bytes.LastIndexByte(second, '.'); d2 > 0 {
				out.AttrExtBits |= clsExt(second[d2+1:])
			}
			if out.HasDotDot {
				out.HasAttrDotDot = true
			}
		}
	}

	// 4. Outer-quoted filename (`"a.ext"`)
	if len(raw) >= 6 && !out.HasSpace && raw[0] == '"' && raw[len(raw)-1] == '"' && bytes.IndexByte(raw[1:len(raw)-1], '"') < 0 {
		inner := raw[1 : len(raw)-1]
		if d := bytes.LastIndexByte(inner, '.'); d > 0 {
			out.QuotedExtBits = clsExt(inner[d+1:])
		}
	}

	// 5. Multibyte quote separator (only when AC hit PathSyntaxBitMultibyteQuote)
	if !out.HasSpace && hasDot && synLo&(1<<PathSyntaxBitMultibyteQuote) != 0 && len(spec.MultibyteQuoteTokens) > 0 {
		if idx, slen := findFirstFoldToken(raw, spec.MultibyteQuoteTokens); idx > 3 {
			prefix, suffix := raw[:idx], raw[idx+slen:]
			if d := bytes.LastIndexByte(prefix, '.'); d > 0 && len(suffix) >= 3 && suffix[0] == '.' {
				out.MultibyteQuoteExtBits = clsExt(prefix[d+1:])
				out.MultibyteTailExtBits = clsExt(suffix[1:])
			}
		}
	}

	// 6. Space/tab-padded dot (only when AC hit PathSyntaxBitPaddedDot)
	if hasDot && !out.HasSchemeSep && synLo&(1<<PathSyntaxBitPaddedDot) != 0 && len(spec.PaddedDotTokens) > 0 {
		if sidx, slen := findFirstFoldToken(raw, spec.PaddedDotTokens); sidx > 3 {
			prefix, _ := trimTrailingFilenameChars(raw[:sidx])
			if len(prefix) == 0 {
				prefix = raw[:sidx]
			}
			suffix := raw[sidx+slen:]
			if bytes.IndexByte(prefix, ' ') < 0 && bytes.IndexByte(prefix, '\t') < 0 {
				if d := bytes.LastIndexByte(prefix, '.'); d > 0 && isSafeFilenameStem(prefix[:d]) {
					out.PaddedDotExtBits = clsExt(prefix[d+1:])
					out.PaddedTailExtBits = clsExt(suffix)
				}
			}
		}
	}

	// Permit RFC 5987/2231 `charset'lang'filename` prefix (e.g. `UTF-8''app.php`)
	if hasDot && mask[0]&(1<<'\'') != 0 && mask[0]&(1<<'<'|1<<'>'|1<<'"'|1<<'=') == 0 {
		if q1 := bytes.IndexByte(raw, '\''); q1 > 0 && q1 < 24 {
			if q2 := bytes.IndexByte(raw[q1+1:], '\''); q2 >= 0 && q1+1+q2+1 < len(raw) {
				sub := raw[q1+1+q2+1:]
				if bytes.IndexByte(sub, '\'') < 0 && len(sub) >= 4 && isSafeFilenameStem(sub) {
					if d := bytes.LastIndexByte(sub, '.'); d > 0 && d+1 < len(sub) {
						out.SafeStemChars = true
						out.LastExtBits = clsExt(sub[d+1:])
						return out, true
					}
				}
			}
		}
	}

	const ctrlMask = (uint64(1)<<32 - 1) &^ (1<<'\t' | 1)
	const delimMask = 1<<'<' | 1<<'>' | 1<<'"' | 1<<'\'' | 1<<'='
	if mask[0]&(ctrlMask|delimMask) != 0 {
		return out, true
	}

	// 7. NUL truncation (gated by O(1) HasNUL or AC PathSyntaxBitNulEsc)
	if hasDot && (out.HasNUL || (synLo&(1<<PathSyntaxBitNulEsc) != 0 && len(spec.NulEscTokens) > 0)) {
		nidx, nlen := firstNul, 1
		if nidx < 0 {
			nidx, nlen = findFirstFoldToken(raw, spec.NulEscTokens)
		}
		if nidx > 3 && bytes.IndexByte(raw[:nidx], ' ') < 0 {
			prefix, suffix := raw[:nidx], raw[nidx+nlen:]
			if d := bytes.LastIndexByte(prefix, '.'); d > 0 && len(suffix) >= 2 && suffix[0] == '.' {
				out.NulPrefixExtBits = clsExt(prefix[d+1:])
			}
		}
	}

	// 8. Semicolon/pipe delimiter before `.tail` (gated by O(1) mask)
	if hasDot && (mask[0]&(1<<';') != 0 || mask[1]&(1<<('|'-64)) != 0 || out.HasPercent) {
		i := len(raw) - 1
		for i >= 0 && (isAlphaASCII(raw[i]) || (raw[i] >= '0' && raw[i] <= '9') || raw[i] == '.') {
			i--
		}
		if i > 2 {
			sidx, sepLen := -1, 0
			if raw[i] == ';' || raw[i] == '|' {
				sidx, sepLen = i, 1
			} else if raw[i] == '%' && i+3 < len(raw) &&
				((raw[i+1] == '3' && asciiLowerLUT[raw[i+2]] == 'b') || (raw[i+1] == '7' && asciiLowerLUT[raw[i+2]] == 'c')) {
				sidx, sepLen = i, 3
			}
			if sidx > 2 {
				prefix, suffix := raw[:sidx], raw[sidx+sepLen:]
				if len(suffix) >= 3 && suffix[0] == '.' && bytes.IndexByte(prefix, ' ') < 0 {
					if d := bytes.LastIndexByte(prefix, '.'); d > 0 {
						out.StreamExtBits |= clsExt(prefix[d+1:])
					}
				}
			}
		}
	}

	// 9. Colon alternate data stream (gated by O(1) hasColon & AC PathSyntaxBitDataStream)
	if !out.HasSpace && hasDot && hasColon && !out.HasSchemeSep &&
		!(len(raw) >= 3 && raw[1] == ':' && (raw[2] == '\\' || raw[2] == '/')) {
		if synLo&(1<<PathSyntaxBitDataStream) != 0 {
			out.HasColonDataStream = true
		} else if cidx := bytes.IndexByte(raw, ':'); cidx > 3 {
			prefix, suffix := raw[:cidx], raw[cidx+1:]
			if d := bytes.LastIndexByte(prefix, '.'); d > 0 && bytes.IndexByte(suffix, '.') >= 0 {
				valid := len(suffix) > 0
				for _, c := range suffix {
					if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '$') {
						valid = false
						break
					}
				}
				if valid {
					out.StreamExtBits |= clsExt(prefix[d+1:])
				}
			}
		}
	}

	// 10. Trailing dot / whitespace / %20 / %09
	if last := raw[len(raw)-1]; last == ' ' || last == '\t' || last == '.' || last == '0' || last == '9' {
		trimmed, hadTrail := trimTrailingFilenameChars(raw)
		if hadTrail && len(trimmed) > 0 && bytes.IndexByte(trimmed, ' ') < 0 && bytes.IndexByte(trimmed, '\t') < 0 && !out.HasSchemeSep {
			out.HasTrailingDotOrWS = true
			if spec.SuffixMask != nil {
				lo, _ := spec.SuffixMask.Terminal(trimmed)
				out.SuffixMaskBits = lo
			}
			if d := bytes.LastIndexByte(trimmed, '.'); d > 0 && isSafeFilenameStem(trimmed[:d]) {
				out.TrailingExtBits = clsExt(trimmed[d+1:])
			}
		}
	}

	if out.HasSpace || out.HasSchemeSep {
		return out, true
	}

	// 11. Basename extension chain (`stem.prev2.prev.last`) using single-pass dot positions
	baseOff := lastSlash + 1
	base := raw[baseOff:]
	if len(base) >= 3 && spec.ExactNameClassifier != nil {
		out.ExactNameBits = spec.ExactNameClassifier.Classify(base)
	}
	out.SafeStemChars = len(base) >= 4 && isSafeFilenameStem(base)
	if out.SafeStemChars && lastDot > baseOff && lastDot+1 < len(raw) {
		out.LastExtBits = clsExt(raw[lastDot+1:])
		if prevDot > baseOff && prevDot+1 < lastDot {
			out.PrevExtBits = clsExt(raw[prevDot+1 : lastDot])
			if prev2Dot > baseOff && prev2Dot+1 < prevDot {
				out.Prev2ExtBits = clsExt(raw[prev2Dot+1 : prevDot])
			}
		}
	}
	return out, true
}

func findFirstFoldToken(b []byte, toks []string) (int, int) {
	for _, tok := range toks {
		if idx := indexFoldASCIIBytes(b, tok); idx >= 0 {
			return idx, len(tok)
		}
	}
	return -1, 0
}

func stripFoldTokens(raw, dst []byte, toks []string) (int, bool) {
	n := 0
	removed := false
	for i := 0; i < len(raw) && n < len(dst); {
		if i+3 <= len(raw) && raw[i] == 0xe2 && raw[i+1] == 0x80 && raw[i+2] == 0x8b {
			i += 3
			removed = true
			continue
		}
		matched := false
		for _, tok := range toks {
			if len(tok) > 0 && hasPrefixFoldASCII(raw[i:], tok) {
				i += len(tok)
				removed = true
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		dst[n] = raw[i]
		n++
		i++
	}
	return n, removed
}

func stripOuterQuoteBytes(b []byte) []byte {
	for len(b) >= 2 && ((b[0] == '"' && b[len(b)-1] == '"') || (b[0] == '\'' && b[len(b)-1] == '\'')) {
		b = b[1 : len(b)-1]
	}
	return b
}

func isSafeFilenameStem(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if !(isAlphaASCII(c) || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/') {
			return false
		}
	}
	return true
}

func trimTrailingFilenameChars(b []byte) ([]byte, bool) {
	out := b
	trimmed := false
	for len(out) > 0 {
		last := out[len(out)-1]
		if last == ' ' || last == '\t' || last == '.' {
			out = out[:len(out)-1]
			trimmed = true
			continue
		}
		if len(out) >= 3 && (hasSuffixFoldASCII(out, "%20") || hasSuffixFoldASCII(out, "%09")) {
			out = out[:len(out)-3]
			trimmed = true
			continue
		}
		break
	}
	return out, trimmed
}

// ArchiveContainerSpec configures generic TAR/ZIP container inspection.
type ArchiveContainerSpec struct {
	MaxBytes    int
	MarkerMasks [4]*LiteralMask
}

// ArchiveContainerFacts reports purely structural TAR/ZIP header geometry and
// caller-configured literal mask hits.
type ArchiveContainerFacts struct {
	IsTarUstar        bool
	TarTypeFlag       byte
	TarLinkNonEmpty   bool
	ZipLFHCount       uint16
	ZipCDHCount       uint16
	ZipHasEOCD        bool
	ZipOverlap        bool
	ZipCDHMismatch    bool
	ZipHasDotDotEntry bool
	MaskBits          [4]uint64
}

// EvalOn inspects binary POSIX ustar headers, binary ZIP LFH/CDH/EOCD
// geometry, and caller-provided literal masks in one single pass (cold <1% gated evaluator).
func (spec *ArchiveContainerSpec) EvalOn(o RegionOutput, v ViewSpec) (ArchiveContainerFacts, bool) {
	maxB := 8192
	if spec != nil && spec.MaxBytes > 0 {
		maxB = spec.MaxBytes
	}
	raw, _, _, _, ok := o.resolveView(v)
	if !ok || len(raw) < 12 || len(raw) > maxB {
		return ArchiveContainerFacts{}, false
	}
	var out ArchiveContainerFacts
	if len(raw) >= 263 && raw[257] == 'u' && raw[258] == 's' && raw[259] == 't' && raw[260] == 'a' && raw[261] == 'r' {
		out.IsTarUstar = true
		out.TarTypeFlag = raw[156]
		out.TarLinkNonEmpty = raw[157] != 0
	}
	if len(raw) >= 30 {
		readLE16 := func(b []byte) uint16 { return uint16(b[0]) | (uint16(b[1]) << 8) }
		readLE32 := func(b []byte) uint32 {
			return uint32(b[0]) | (uint32(b[1]) << 8) | (uint32(b[2]) << 16) | (uint32(b[3]) << 24)
		}
		var prevEnd uint64
		var firstCDHOff uint32
		hasCDH := false
		var eocdEntries uint16
		var eocdCDOff uint32
		for i := 0; i+4 <= len(raw); i++ {
			if raw[i] != 'P' || raw[i+1] != 'K' {
				continue
			}
			b2, b3 := raw[i+2], raw[i+3]
			switch {
			case b2 == 3 && b3 == 4 && i+30 <= len(raw):
				comp := readLE32(raw[i+18 : i+22])
				fnLen := uint32(readLE16(raw[i+26 : i+28]))
				exLen := uint32(readLE16(raw[i+28 : i+30]))
				if prevEnd > uint64(i) {
					out.ZipOverlap = true
				}
				if i+30+int(fnLen) <= len(raw) {
					if lo, _ := pathRFCBasicMask.Matches(raw[i+30 : i+30+int(fnLen)]); lo&(1<<PathSyntaxBitDotDot) != 0 {
						out.ZipHasDotDotEntry = true
					}
				}
				if end := uint64(i) + 30 + uint64(fnLen) + uint64(exLen) + uint64(comp); end > prevEnd {
					prevEnd = end
				}
				out.ZipLFHCount++
			case b2 == 1 && b3 == 2 && i+46 <= len(raw):
				if !hasCDH {
					hasCDH = true
					firstCDHOff = uint32(i)
				}
				fnLen := int(readLE16(raw[i+28 : i+30]))
				if i+46+fnLen <= len(raw) {
					if lo, _ := pathRFCBasicMask.Matches(raw[i+46 : i+46+fnLen]); lo&(1<<PathSyntaxBitDotDot) != 0 {
						out.ZipHasDotDotEntry = true
					}
				}
				out.ZipCDHCount++
			case b2 == 5 && b3 == 6 && i+22 <= len(raw):
				out.ZipHasEOCD = true
				eocdEntries = readLE16(raw[i+10 : i+12])
				eocdCDOff = readLE32(raw[i+16 : i+20])
			}
		}
		if out.ZipHasEOCD {
			if (hasCDH && eocdCDOff != firstCDHOff) || (out.ZipLFHCount > 0 && eocdEntries != out.ZipLFHCount) || (out.ZipCDHCount > 0 && eocdEntries != out.ZipCDHCount) {
				out.ZipCDHMismatch = true
			}
		}
	}
	if spec != nil {
		for k := range spec.MarkerMasks {
			if spec.MarkerMasks[k] != nil {
				lo, _ := spec.MarkerMasks[k].Matches(raw)
				out.MaskBits[k] = lo
			}
		}
	}
	return out, true
}
