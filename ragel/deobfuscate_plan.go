package ragel

import (
	"bytes"
	"errors"
	"unicode"
	"unicode/utf8"
)

// MediaRuleScope selects which part of a media-type header a rule inspects.
type MediaRuleScope uint8

const (
	// MediaRuleWholePrefix matches at the beginning of the full media-type string.
	MediaRuleWholePrefix MediaRuleScope = iota
	// MediaRuleWholeContains matches anywhere in the full media-type string.
	MediaRuleWholeContains
	// MediaRuleEssenceExact matches the trimmed essence before ';'.
	MediaRuleEssenceExact
	// MediaRuleEssenceSuffix matches the suffix of the trimmed essence before ';'.
	MediaRuleEssenceSuffix
)

// MediaClassRule binds one ASCII-case-insensitive media-type token to an output bit.
type MediaClassRule struct {
	Bit   int
	Text  string
	Scope MediaRuleScope
}

// MediaClassSpec configures a compiled MediaClassPlan.
type MediaClassSpec struct {
	Rules []MediaClassRule
}

// MediaClassPlan classifies media-type / content-type headers in zero allocations
// without requiring callers to lowercase the header string first.
type MediaClassPlan struct {
	wholePrefix   *BytePatternPlan
	wholeContains *BytePatternPlan
	essenceExact  *BytePatternPlan
	essenceSuffix *BytePatternPlan
}

// CompileMediaClassPlan compiles caller-declared media-type classification rules.
func CompileMediaClassPlan(spec MediaClassSpec) (*MediaClassPlan, error) {
	if len(spec.Rules) == 0 {
		return nil, errors.New("ragel: empty media class spec")
	}
	var wp, wc, ee, es []BytePattern
	for _, r := range spec.Rules {
		if r.Bit < 0 || r.Bit > 63 || len(r.Text) == 0 {
			return nil, errors.New("ragel: invalid media class rule")
		}
		bp := BytePattern{ID: r.Bit, Text: r.Text, FoldASCII: true}
		switch r.Scope {
		case MediaRuleWholePrefix:
			wp = append(wp, bp)
		case MediaRuleWholeContains:
			wc = append(wc, bp)
		case MediaRuleEssenceExact:
			ee = append(ee, bp)
		case MediaRuleEssenceSuffix:
			es = append(es, bp)
		default:
			return nil, errors.New("ragel: unknown media rule scope")
		}
	}
	p := &MediaClassPlan{}
	var err error
	if len(wp) > 0 {
		p.wholePrefix, err = CompileBytePatternPlan(BytePatternSpec{Patterns: wp})
		if err != nil {
			return nil, err
		}
	}
	if len(wc) > 0 {
		p.wholeContains, err = CompileBytePatternPlan(BytePatternSpec{Patterns: wc})
		if err != nil {
			return nil, err
		}
	}
	if len(ee) > 0 {
		p.essenceExact, err = CompileBytePatternPlan(BytePatternSpec{Patterns: ee})
		if err != nil {
			return nil, err
		}
	}
	if len(es) > 0 {
		p.essenceSuffix, err = CompileBytePatternPlan(BytePatternSpec{Patterns: es})
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

func trimMediaEssenceString(s string) string {
	end := len(s)
	for i := 0; i < len(s); i++ {
		if s[i] == ';' {
			end = i
			break
		}
	}
	s = s[:end]
	// Fast ASCII trim; fall back to Unicode space trim only on non-ASCII edges.
	start := 0
	for start < len(s) {
		c := s[start]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
			start++
			continue
		}
		if c >= 0x80 {
			r, w := utf8.DecodeRuneInString(s[start:])
			if unicode.IsSpace(r) {
				start += w
				continue
			}
		}
		break
	}
	s = s[start:]
	for len(s) > 0 {
		c := s[len(s)-1]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
			s = s[:len(s)-1]
			continue
		}
		if c >= 0x80 {
			r, w := utf8.DecodeLastRuneInString(s)
			if unicode.IsSpace(r) {
				s = s[:len(s)-w]
				continue
			}
		}
		break
	}
	return s
}

func trimMediaEssenceBytes(b []byte) []byte {
	if semi := bytes.IndexByte(b, ';'); semi >= 0 {
		b = b[:semi]
	}
	start := 0
	for start < len(b) {
		c := b[start]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
			start++
			continue
		}
		if c >= 0x80 {
			r, w := utf8.DecodeRune(b[start:])
			if unicode.IsSpace(r) {
				start += w
				continue
			}
		}
		break
	}
	b = b[start:]
	for len(b) > 0 {
		c := b[len(b)-1]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f' {
			b = b[:len(b)-1]
			continue
		}
		if c >= 0x80 {
			r, w := utf8.DecodeLastRune(b)
			if unicode.IsSpace(r) {
				b = b[:len(b)-w]
				continue
			}
		}
		break
	}
	return b
}

// ClassifyString evaluates all compiled media-type rules on ct with zero allocations.
func (p *MediaClassPlan) ClassifyString(ct string) uint64 {
	if p == nil || len(ct) == 0 {
		return 0
	}
	var out uint64
	if p.wholePrefix != nil {
		out |= p.wholePrefix.MatchPrefixString(ct)
	}
	if p.wholeContains != nil {
		out |= p.wholeContains.ScanString(ct)
	}
	if p.essenceExact != nil || p.essenceSuffix != nil {
		ess := trimMediaEssenceString(ct)
		if len(ess) > 0 {
			if p.essenceExact != nil {
				out |= p.essenceExact.MatchExactString(ess)
			}
			if p.essenceSuffix != nil {
				out |= p.essenceSuffix.MatchSuffixString(ess)
			}
		}
	}
	return out
}

// ClassifyBytes evaluates all compiled media-type rules on ct with zero allocations.
func (p *MediaClassPlan) ClassifyBytes(ct []byte) uint64 {
	if p == nil || len(ct) == 0 {
		return 0
	}
	var out uint64
	if p.wholePrefix != nil {
		out |= p.wholePrefix.MatchPrefix(ct)
	}
	if p.wholeContains != nil {
		out |= p.wholeContains.Scan(ct)
	}
	if p.essenceExact != nil || p.essenceSuffix != nil {
		ess := trimMediaEssenceBytes(ct)
		if len(ess) > 0 {
			if p.essenceExact != nil {
				out |= p.essenceExact.MatchExact(ess)
			}
			if p.essenceSuffix != nil {
				out |= p.essenceSuffix.MatchSuffix(ess)
			}
		}
	}
	return out
}

// HasUTF8Replacement reports whether b contains the UTF-8 encoding of U+FFFD
// (0xEF 0xBF 0xBD) using a single IndexByte-accelerated pass.
func HasUTF8Replacement(b []byte) bool {
	for i := 0; i+2 < len(b); {
		rel := bytes.IndexByte(b[i:len(b)-2], 0xef)
		if rel < 0 {
			return false
		}
		pos := i + rel
		if b[pos+1] == 0xbf && b[pos+2] == 0xbd {
			return true
		}
		i = pos + 1
	}
	return false
}

// HasShiftedPrefix locates the first occurrence of the 2-byte marker [p0, p1]
// inside b[:min(len(b), maxBytes)] and reports whether at least 5 bytes remain
// from that offset and the third byte falls within [thirdLo, thirdHi].
func HasShiftedPrefix(b []byte, maxBytes int, p0, p1, thirdLo, thirdHi byte) bool {
	sample := b
	if maxBytes > 0 && len(sample) > maxBytes {
		sample = sample[:maxBytes]
	}
	for i := 0; i+1 < len(sample); {
		rel := bytes.IndexByte(sample[i:len(sample)-1], p0)
		if rel < 0 {
			return false
		}
		pos := i + rel
		if sample[pos+1] == p1 {
			if pos+4 >= len(sample) {
				return false
			}
			c2 := sample[pos+2]
			return c2 >= thirdLo && c2 <= thirdHi
		}
		i = pos + 1
	}
	return false
}

// AppendFoldASCII appends src to dst while folding ASCII letters to lowercase
// (when upper is false) or uppercase (when upper is true).
func AppendFoldASCII(dst, src []byte, upper bool) []byte {
	if upper {
		for _, c := range src {
			if c >= 'a' && c <= 'z' {
				c -= 32
			}
			dst = append(dst, c)
		}
		return dst
	}
	for _, c := range src {
		dst = append(dst, asciiLowerLUT[c])
	}
	return dst
}

// FoldASCIIString returns s folded to ASCII lowercase (upper=false) or uppercase
// (upper=true). Returns s without allocating when no byte requires change.
func FoldASCIIString(s string, upper bool) string {
	changed := false
	if upper {
		for i := 0; i < len(s); i++ {
			if s[i] >= 'a' && s[i] <= 'z' {
				changed = true
				break
			}
		}
	} else {
		for i := 0; i < len(s); i++ {
			if s[i] >= 'A' && s[i] <= 'Z' {
				changed = true
				break
			}
		}
	}
	if !changed {
		return s
	}
	buf := make([]byte, len(s))
	if upper {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'a' && c <= 'z' {
				c -= 32
			}
			buf[i] = c
		}
	} else {
		for i := 0; i < len(s); i++ {
			buf[i] = asciiLowerLUT[s[i]]
		}
	}
	return string(buf)
}

// FoldUnicodeLowerBytes converts src to lowercase preserving full Unicode rune
// mapping for non-ASCII sequences and using fast ASCII lookup for ASCII bytes.
func FoldUnicodeLowerBytes(src []byte) string {
	buf := make([]byte, 0, len(src))
	for i := 0; i < len(src); {
		if src[i] < 0x80 {
			buf = append(buf, asciiLowerLUT[src[i]])
			i++
			continue
		}
		r, w := utf8.DecodeRune(src[i:])
		buf = utf8.AppendRune(buf, unicode.ToLower(r))
		i += w
	}
	return string(buf)
}
