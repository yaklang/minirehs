package morpheme

import (
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// runeEvent represents one decoded character delivered in single-pass order
// together with its exact raw byte span [rawStart, rawEnd) and transform provenance.
type runeEvent struct {
	r         rune
	rawStart  uint32
	rawEnd    uint32
	transform TransformMask
	validUTF8 bool
}

// utf8StreamState decodes raw byte chunks into UTF-8 runeEvents in O(n) single pass
// with 100% chunk-boundary invariance (1-byte chunks == full-buffer pass).
type utf8StreamState struct {
	buf      [4]byte
	bufStart uint32
	bufLen   uint8
}

func (u *utf8StreamState) reset() {
	u.bufStart = 0
	u.bufLen = 0
}

// derivedStreamState incrementally produces a controlled derived view from the
// primary raw byte stream in the SAME single pass, maintaining bounded carry state
// (<= 12 bytes) across arbitrary chunk splits with exact [rawStart, rawEnd) mapping.
type derivedStreamState struct {
	mode       InputMode
	hypothesis bool
	maxBytes   uint32
	outBytes   uint32
	overflowed bool
	changed    bool

	state uint8
	// Carry buffer for in-flight escape sequences (%XX, \uXXXX, &#xHHHH;, &name;)
	escBuf   [12]byte
	escStart uint32
	escEnd   uint32
	escLen   uint8

	// Pending UTF-16 high surrogate (\uD800..\uDBFF) awaiting \uDC00..\uDFFF
	highSurr      rune
	highSurrStart uint32
	highSurrEnd   uint32
}

const (
	drvNormal uint8 = iota
	drvPct1
	drvPct2
	drvBackslash
	drvHexX1
	drvHexX2
	drvUni1
	drvUni2
	drvUni3
	drvUni4
	drvAfterHighSurr
	drvAfterHighSurrSlash
	drvEntity

	// Percent-decoded raw bytes may themselves form multi-byte UTF-8 runes (e.g. %EF%BC%87 -> '＇' -> '\'')
)

func (d *derivedStreamState) reset(mode InputMode, hypothesis bool, maxBytes uint32) {
	*d = derivedStreamState{
		mode:       mode,
		hypothesis: hypothesis,
		maxBytes:   maxBytes,
	}
}

// pctUTF8State reassembles percent-decoded byte sequences (%E4%B8%AD or %EF%BC%87)
// into valid UTF-8 runes before compatibility folding, preserving [firstPctStart, lastPctEnd).
type pctUTF8State struct {
	buf   [4]byte
	start uint32
	end   uint32
	n     uint8
	xf    TransformMask
}

func hexVal(b byte) int { return ragel.ASCIIHexValue(b) }

// classifyScript identifies the Unicode script family of a rune in O(1) range checks.
func classifyScript(r rune) ScriptMask {
	if r < 0x80 {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return ScriptASCII
		}
		return 0
	}
	switch {
	case r >= 0x00C0 && r <= 0x024F || r >= 0x1E00 && r <= 0x1EFF:
		return ScriptLatinExt
	case r >= 0x0370 && r <= 0x03FF:
		return ScriptGreek
	case r >= 0x0400 && r <= 0x052F:
		return ScriptCyrillic
	case r >= 0x0590 && r <= 0x06FF:
		return ScriptArabicHeb
	case r >= 0x3040 && r <= 0x30FF || r >= 0xAC00 && r <= 0xD7AF || r >= 0x1100 && r <= 0x11FF:
		return ScriptKanaHangul
	case r >= 0x4E00 && r <= 0x9FFF || r >= 0x3400 && r <= 0x4DBF || r >= 0xF900 && r <= 0xFAFF || r >= 0x20000 && r <= 0x2EBE0:
		return ScriptHanCJK
	case r >= 0xFF01 && r <= 0xFF60 || r >= 0xFFE0 && r <= 0xFFE6 || r >= 0xFE50 && r <= 0xFE6B:
		return ScriptFullwidth
	case r >= 0x1D400 && r <= 0x1D7FF:
		return ScriptMathCompat
	default:
		if r > 0x80 {
			return ScriptOtherIntl
		}
		return 0
	}
}

// isUnicodeSpace returns true for non-ASCII Unicode whitespace separators (excluding C1 NEL).
func isUnicodeSpace(r rune) bool {
	switch r {
	case 0x00A0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005,
		0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000:
		return true
	default:
		return false
	}
}

// isControlOrZeroWidth returns true for C0 controls (except \t, \n, \r), DEL,
// C1 controls (U+0080..U+009F including U+0085 NEL), zero-width chars, and Bidi overrides.
func isControlOrZeroWidth(r rune) bool {
	if r < 0x20 {
		return r != '\t' && r != '\n' && r != '\r'
	}
	if r == 0x7F || (r >= 0x80 && r <= 0x9F) {
		return true
	}
	switch {
	case r == 0x00AD: // Soft hyphen
		return true
	case r >= 0x200B && r <= 0x200F: // ZWSP, ZWNJ, ZWJ, LRM, RLM
		return true
	case r >= 0x202A && r <= 0x202E: // Bidi embedding/override
		return true
	case r >= 0x2060 && r <= 0x2069: // Word joiner, invisible operators, Bidi isolates
		return true
	case r == 0xFEFF: // Zero-width no-break space / BOM
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode Tags block (prompt/WAF smuggling)
		return true
	default:
		return false
	}
}

// isCJKProsePunct returns true for pure CJK natural-language punctuation that has
// no ASCII operator counterpart (e.g. '。', '、', '「', '」', '【', '】', '《', '》').
func isCJKProsePunct(r rune) bool {
	switch r {
	case '。', '、', '「', '」', '『', '』', '【', '】', '《', '》', '〈', '〉', '—', '…', '·', '～':
		return true
	default:
		return false
	}
}

// foldCompatibilityRune performs O(1) deterministic compatibility folding for
// fullwidth ASCII, small form variants, mathematical alphanumeric symbols,
// one-digit enclosed numerals, and compatibility operators.
// It NEVER folds CJK characters or pure Cyrillic/Greek words.
func foldCompatibilityRune(r rune) (rune, bool) {
	// 1. Fullwidth ASCII variants: U+FF01..U+FF5E -> 0x21..0x7E ('!'..'~')
	if r >= 0xFF01 && r <= 0xFF5E {
		return r - 0xFEE0, true
	}
	// Only one-to-one compatibility mappings. Enclosed multi-digit
	// numbers and decorated operators must not be truncated to a digit.
	switch {
	case r >= 0x2460 && r <= 0x2468:
		return '1' + r - 0x2460, true
	case r == 0x24ea:
		return '0', true
	case r >= 0x24b6 && r <= 0x24cf:
		return 'A' + r - 0x24b6, true
	case r >= 0x24d0 && r <= 0x24e9:
		return 'a' + r - 0x24d0, true
	case r == 0x017f:
		return 's', true
	case r == 0x212a:
		return 'K', true
	case r == 0x210e:
		return 'h', true
	}
	// 2. Ideographic space U+3000 & NBSP U+00A0 -> ' '
	if isUnicodeSpace(r) {
		if r == 0x2028 || r == 0x2029 {
			return '\n', true
		}
		return ' ', true
	}
	// 3. C1 Next Line (NEL U+0085) -> '\n'
	if r == 0x0085 {
		return '\n', true
	}
	// 4. Small form variants (U+FE50..U+FE6B)
	switch r {
	case 0xFE50:
		return ',', true
	case 0xFE52:
		return '.', true
	case 0xFE54:
		return ';', true
	case 0xFE55:
		return ':', true
	case 0xFE56:
		return '?', true
	case 0xFE57:
		return '!', true
	case 0xFE59:
		return '(', true
	case 0xFE5A:
		return ')', true
	case 0xFE5B:
		return '{', true
	case 0xFE5C:
		return '}', true
	case 0xFE5F:
		return '#', true
	case 0xFE60:
		return '&', true
	case 0xFE61:
		return '*', true
	case 0xFE62:
		return '+', true
	case 0xFE63:
		return '-', true
	case 0xFE64:
		return '<', true
	case 0xFE65:
		return '>', true
	case 0xFE66:
		return '=', true
	case 0xFE68:
		return '\\', true
	case 0xFE69:
		return '$', true
	case 0xFE6A:
		return '%', true
	case 0xFE6B:
		return '@', true
	}
	// 5. Compatibility slashes, minus, quotes, and pipes
	switch r {
	case 0x2044, 0x2215: // Fraction slash, Division slash
		return '/', true
	case 0x2216: // Set minus
		return '\\', true
	case 0x2212, 0x2010, 0x2011, 0x2012, 0x2013: // Minus sign & dashes
		return '-', true
	case 0x2018, 0x2019, 0x02BC, 0xFF07: // Typographic single quotes / modifier apostrophe
		return '\'', true
	case 0x201C, 0x201D, 0xFF02: // Typographic double quotes
		return '"', true
	case 0x2223: // Divides
		return '|', true
	case 0xFF61: // Halfwidth ideographic full stop
		return '.', true
	case 0xFF62:
		return '[', true
	case 0xFF63:
		return ']', true
	case 0xFF64:
		return ',', true
	}
	// 6. Mathematical Alphanumeric Symbols (U+1D400..U+1D7FF)
	if r >= 0x1D400 && r <= 0x1D7FF {
		if folded, ok := foldMathAlnum(r); ok {
			return folded, true
		}
	}
	return r, false
}

// foldMathAlnum maps Mathematical Bold/Italic/BoldItalic/Script/Fraktur/DoubleStruck/
// Sans/Mono Latin letters and digits (U+1D400..U+1D7FF) back to ASCII 'A'-'Z', 'a'-'z', '0'-'9'.
func foldMathAlnum(r rune) (rune, bool) {
	// Mathematical digits: 5 contiguous blocks of 10 digits from U+1D7CE..U+1D7FF
	if r >= 0x1D7CE && r <= 0x1D7FF {
		return '0' + (r-0x1D7CE)%10, true
	}
	// Mathematical Latin blocks: 13 blocks of 52 letters (26 upper + 26 lower) from U+1D400..U+1D6A3
	if r >= 0x1D400 && r <= 0x1D6A3 {
		off := (r - 0x1D400) % 52
		if off < 26 {
			return 'A' + off, true
		}
		return 'a' + (off - 26), true
	}
	// Special Planck constant h (U+210E)
	if r == 0x210E {
		return 'h', true
	}
	return r, false
}

// foldHomoglyphASCII maps high-confusable Cyrillic/Greek single-character homoglyphs
// ONLY when verifying mixed-script single-token evasion (never applied to pure non-Latin words).
func foldHomoglyphASCII(r rune) (byte, bool) {
	switch r {
	case 0x0430, 0x03B1: // Cyrillic/Greek 'a'
		return 'a', true
	case 0x0441, 0x03F2: // Cyrillic/Greek 'c'
		return 'c', true
	case 0x0435, 0x03B5: // Cyrillic/Greek 'e'
		return 'e', true
	case 0x0456, 0x03B9: // Cyrillic/Greek 'i'
		return 'i', true
	case 0x043E, 0x03BF: // Cyrillic/Greek 'o'
		return 'o', true
	case 0x0440, 0x03C1: // Cyrillic/Greek 'p'
		return 'p', true
	case 0x0455: // Cyrillic 's'
		return 's', true
	case 0x0445, 0x03C7: // Cyrillic/Greek 'x'
		return 'x', true
	case 0x0443: // Cyrillic 'y'
		return 'y', true
	case 0x0410, 0x0391:
		return 'A', true
	case 0x0412, 0x0392:
		return 'B', true
	case 0x0421:
		return 'C', true
	case 0x0415, 0x0395:
		return 'E', true
	case 0x041D, 0x0397:
		return 'H', true
	case 0x0406, 0x0399:
		return 'I', true
	case 0x041A, 0x039A:
		return 'K', true
	case 0x041C, 0x039C:
		return 'M', true
	case 0x041E, 0x039F:
		return 'O', true
	case 0x0420, 0x03A1:
		return 'P', true
	case 0x0405:
		return 'S', true
	case 0x0422, 0x03A4:
		return 'T', true
	case 0x0425, 0x03A7:
		return 'X', true
	}
	return 0, false
}

// decodeNamedHTMLEntity resolves common security-relevant HTML/XML character entities
// in bounded stack space with zero heap allocations.
func decodeNamedHTMLEntity(body []byte) (rune, bool) {
	// Fast length switch + ASCII case-insensitive match for entities without ';' stripped
	switch len(body) {
	case 2:
		if eqFold2(body, 'l', 't') {
			return '<', true
		}
		if eqFold2(body, 'g', 't') {
			return '>', true
		}
	case 3:
		if eqFold3(body, 'a', 'm', 'p') {
			return '&', true
		}
		if eqFold3(body, 't', 'a', 'b') {
			return '\t', true
		}
	case 4:
		if eqFold4(body, 'q', 'u', 'o', 't') {
			return '"', true
		}
		if eqFold4(body, 'a', 'p', 'o', 's') {
			return '\'', true
		}
		if eqFold4(body, 'n', 'b', 's', 'p') {
			return ' ', true
		}
		if eqFold4(body, 's', 'o', 'l', 0) {
			return 0, false
		}
	case 5:
		if eqFoldSlice(body, "colon") {
			return ':', true
		}
		if eqFoldSlice(body, "comma") {
			return ',', true
		}
		if eqFoldSlice(body, "lpar;") {
			return 0, false
		}
		if eqFoldSlice(body, "grave") {
			return '`', true
		}
		if eqFoldSlice(body, "quest") {
			return '?', true
		}
	case 6:
		if eqFoldSlice(body, "lbrace") {
			return '{', true
		}
		if eqFoldSlice(body, "rbrace") {
			return '}', true
		}
		if eqFoldSlice(body, "equals") {
			return '=', true
		}
		if eqFoldSlice(body, "dollar") {
			return '$', true
		}
	case 7:
		if eqFoldSlice(body, "newline") {
			return '\n', true
		}
		if eqFoldSlice(body, "bsol") {
			return 0, false
		}
	}
	if eqFoldSlice(body, "sol") {
		return '/', true
	}
	if eqFoldSlice(body, "bsol") {
		return '\\', true
	}
	if eqFoldSlice(body, "lpar") {
		return '(', true
	}
	if eqFoldSlice(body, "rpar") {
		return ')', true
	}
	if eqFoldSlice(body, "semi") {
		return ';', true
	}
	if eqFoldSlice(body, "excl") {
		return '!', true
	}
	if eqFoldSlice(body, "num") {
		return '#', true
	}
	if eqFoldSlice(body, "percnt") {
		return '%', true
	}
	if eqFoldSlice(body, "ast") {
		return '*', true
	}
	if eqFoldSlice(body, "plus") {
		return '+', true
	}
	if eqFoldSlice(body, "verbar") || eqFoldSlice(body, "vert") {
		return '|', true
	}
	// Numeric HTML entities: #123 or #x3c
	if len(body) >= 2 && body[0] == '#' {
		var val uint32
		if body[1] == 'x' || body[1] == 'X' {
			if len(body) < 3 || len(body) > 8 {
				return 0, false
			}
			for i := 2; i < len(body); i++ {
				hv := hexVal(body[i])
				if hv < 0 {
					return 0, false
				}
				val = (val << 4) | uint32(hv)
			}
		} else {
			if len(body) > 8 {
				return 0, false
			}
			for i := 1; i < len(body); i++ {
				if body[i] < '0' || body[i] > '9' {
					return 0, false
				}
				val = val*10 + uint32(body[i]-'0')
			}
		}
		if val <= 0x10FFFF && !(val >= 0xD800 && val <= 0xDFFF) {
			if val == 0 {
				return 0, true
			}
			return rune(val), true
		}
	}
	return 0, false
}

func lowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + 32
	}
	return b
}

func eqFold2(b []byte, c0, c1 byte) bool {
	return lowerASCII(b[0]) == c0 && lowerASCII(b[1]) == c1
}

func eqFold3(b []byte, c0, c1, c2 byte) bool {
	return lowerASCII(b[0]) == c0 && lowerASCII(b[1]) == c1 && lowerASCII(b[2]) == c2
}

func eqFold4(b []byte, c0, c1, c2, c3 byte) bool {
	return lowerASCII(b[0]) == c0 && lowerASCII(b[1]) == c1 && lowerASCII(b[2]) == c2 && lowerASCII(b[3]) == c3
}

func eqFoldSlice(b []byte, target string) bool {
	if len(b) != len(target) {
		return false
	}
	for i := 0; i < len(target); i++ {
		if lowerASCII(b[i]) != target[i] {
			return false
		}
	}
	return true
}

// decodeUTF8Step feeds a single raw byte at rawPos into utf8StreamState and calls emit
// for zero, one, or up to 4 runeEvents (on invalid continuation recovery).
func (u *utf8StreamState) feedByte(b byte, rawPos uint32, emit func(runeEvent)) {
	if u.bufLen == 0 {
		if b < 0x80 {
			emit(runeEvent{r: rune(b), rawStart: rawPos, rawEnd: rawPos + 1, validUTF8: true})
			return
		}
		// Start of multi-byte or invalid lead byte
		if b < 0xC2 || b > 0xF4 {
			emit(runeEvent{r: utf8.RuneError, rawStart: rawPos, rawEnd: rawPos + 1, validUTF8: false})
			return
		}
		u.buf[0] = b
		u.bufStart = rawPos
		u.bufLen = 1
		return
	}

	// Inside multi-byte UTF-8 sequence
	u.buf[u.bufLen] = b
	u.bufLen++
	if utf8.FullRune(u.buf[:u.bufLen]) {
		r, width := utf8.DecodeRune(u.buf[:u.bufLen])
		if r == utf8.RuneError && width == 1 {
			// First byte was invalid; emit error for first byte, then re-process remaining carry bytes!
			firstPos := u.bufStart
			var rem [3]byte
			remN := int(u.bufLen) - 1
			copy(rem[:], u.buf[1:u.bufLen])
			u.bufLen = 0
			emit(runeEvent{r: utf8.RuneError, rawStart: firstPos, rawEnd: firstPos + 1, validUTF8: false})
			for i := 0; i < remN; i++ {
				u.feedByte(rem[i], firstPos+1+uint32(i), emit)
			}
			return
		}
		start := u.bufStart
		end := start + uint32(width)
		u.bufLen = 0
		emit(runeEvent{r: r, rawStart: start, rawEnd: end, validUTF8: true})
	}
}

func (u *utf8StreamState) flushEOF(emit func(runeEvent)) bool {
	if u.bufLen == 0 {
		return false
	}
	for i := uint8(0); i < u.bufLen; i++ {
		pos := u.bufStart + uint32(i)
		emit(runeEvent{r: utf8.RuneError, rawStart: pos, rawEnd: pos + 1, validUTF8: false})
	}
	u.bufLen = 0
	return true
}
