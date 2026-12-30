package ragel

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"unicode/utf16"
	"unicode/utf8"
)

// WordOrder distinguishes an explicit order from absent evidence.
type WordOrder uint8

const (
	NoWords WordOrder = iota
	LittleWords
	BigWords
)

// DetectWordOrder uses BOM, declared order and a bounded 64-byte sample,
// in that order. A tentative order is never a validity claim.
func DetectWordOrder(b []byte, declared WordOrder) WordOrder {
	if len(b) >= 2 {
		if b[0] == 0xff && b[1] == 0xfe {
			return LittleWords
		}
		if b[0] == 0xfe && b[1] == 0xff {
			return BigWords
		}
	}
	if declared == BigWords || declared == LittleWords {
		return declared
	}
	if len(b) < 4 || b[0] != 0 && b[1] != 0 && b[2] != 0 && b[3] != 0 {
		return 0
	}
	sampleLen := len(b)
	if sampleLen > 64 {
		sampleLen = 64
	}
	pairs := sampleLen / 2
	if pairs < 3 {
		return 0
	}
	evenZeroOddASCII := 0
	oddZeroEvenASCII := 0
	for i := 0; i < pairs; i++ {
		e, o := b[2*i], b[2*i+1]
		if e == 0 && ((o >= 0x20 && o <= 0x7e) || o == '\r' || o == '\n' || o == '\t') {
			evenZeroOddASCII++
		} else if o == 0 && ((e >= 0x20 && e <= 0x7e) || e == '\r' || e == '\n' || e == '\t') {
			oddZeroEvenASCII++
		}
	}
	if oddZeroEvenASCII*10 >= pairs*6 && evenZeroOddASCII == 0 {
		return LittleWords // UTF-16LE
	}
	if evenZeroOddASCII*10 >= pairs*6 && oddZeroEvenASCII == 0 {
		return BigWords // UTF-16BE
	}
	return 0
}

// AppendUTF16 stops at a scalar boundary. A split or malformed pair is explicit.
func AppendUTF16(out, b []byte, bigEndian bool, maxBytes int) ([]byte, GrammarStatus) {
	word := func(b []byte) uint16 {
		if bigEndian {
			return binary.BigEndian.Uint16(b)
		}
		return binary.LittleEndian.Uint16(b)
	}
	if maxBytes < 0 || len(out) > maxBytes {
		return out, Overflow
	}
	var issue GrammarStatus
	for len(b) >= 2 {
		r := rune(word(b))
		b = b[2:]
		if utf16.IsSurrogate(r) {
			dec := utf8.RuneError
			if len(b) >= 2 {
				dec = utf16.DecodeRune(r, rune(word(b)))
			}
			if dec != utf8.RuneError {
				b = b[2:]
			} else {
				issue |= Invalid
			}
			r = dec
		}
		if utf8.RuneLen(r) > maxBytes-len(out) {
			return out, issue | Overflow
		}
		out = utf8.AppendRune(out, r)
	}
	if len(b) != 0 {
		issue |= Invalid
	}
	return out, issue
}

// ShiftedWordsSpec controls optional recognition of undeclared UTF-7
// runs. Initial and Reject are ASCII sets applied to the first and
// subsequent 16-bit units. Declared streams ignore those two filters.
type ShiftedWordsSpec struct {
	Sample, MaxRun   int
	First, Low, High byte
	Initial, Reject  string
}
type ShiftedWordsPlan struct {
	sample, maxRun   int
	first, low, high byte
	initial, reject  [256]bool
}

func CompileShiftedWords(s ShiftedWordsSpec) (*ShiftedWordsPlan, error) {
	if s.Sample < 5 || s.MaxRun < 3 || s.MaxRun > 1024 || s.High < s.Low || len(s.Initial) == 0 {
		return nil, errors.New("ragel: invalid shifted-word declaration")
	}
	p := &ShiftedWordsPlan{sample: s.Sample, maxRun: s.MaxRun, first: s.First, low: s.Low, high: s.High}
	for i := 0; i < len(s.Initial); i++ {
		p.initial[s.Initial[i]] = true
	}
	for i := 0; i < len(s.Reject); i++ {
		p.reject[s.Reject[i]] = true
	}
	return p, nil
}

// Detect uses the first matching introducer, without treating absence
// inside the sample as a syntax error.
func (p *ShiftedWordsPlan) Detect(b []byte, declared bool) bool {
	if p == nil || p.maxRun == 0 {
		return false
	}
	if declared {
		return bytes.IndexByte(b, '+') >= 0
	}
	return HasShiftedPrefix(b, p.sample, '+', p.first, p.low, p.high)
}

func (p *ShiftedWordsPlan) admit(raw []byte) bool {
	if len(raw) < 2 || len(raw)&1 != 0 || raw[0] != 0 || !p.initial[raw[1]] {
		return false
	}
	for i := 2; i < len(raw); i += 2 {
		if raw[i] == 0 && (raw[i+1] < 32 || p.reject[raw[i+1]]) {
			return false
		}
	}
	return true
}
func shiftAlphabet(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
}

// Decode shares the output budget across all runs. Implicit recognition
// is strict and bounded. A malformed declared run can contain more
// introducers. Keep its known alphabet end to avoid searching the suffix
// again at each introducer. No invalid one-symbol tail is decoded.
func (p *ShiftedWordsPlan) Decode(b []byte, maxBytes int, implicit bool, out []byte) ([]byte, bool, GrammarStatus) {
	return p.decode(b, maxBytes, implicit, false, out)
}

// Printable uses the same strict framing with a distinct projection.
// An accepted run must consist entirely of printable ASCII words.
// Uncommitted introducers retain form-style space semantics.
func (p *ShiftedWordsPlan) Printable(b []byte, maxBytes int, out []byte) ([]byte, bool, GrammarStatus) {
	return p.decode(b, maxBytes, true, true, out)
}
func printableWords(raw []byte) bool {
	if len(raw)%2 != 0 {
		return false
	}
	for i := 0; i < len(raw); i += 2 {
		if raw[i] != 0 || raw[i+1] < 0x20 || raw[i+1] >= 0x7f {
			return false
		}
	}
	return true
}
func (p *ShiftedWordsPlan) decode(b []byte, maxBytes int, implicit, printable bool, out []byte) ([]byte, bool, GrammarStatus) {
	fallback := byte('+')
	if printable {
		fallback = ' '
	}

	if p == nil || p.maxRun == 0 || maxBytes < 0 {
		return nil, false, Invalid
	}
	limit := len(b)
	if maxBytes <= len(b)/2 {
		limit = maxBytes * 2
	}
	knownEnd := 0
	out = out[:0]
	changed := false
	var issue GrammarStatus
	i := 0
	for i < limit && len(out) < maxBytes {
		if b[i] != '+' {
			out = append(out, b[i])
			i++
			continue
		}
		if implicit && (limit-i < 5 || b[i+1] != p.first || b[i+2] < p.low || b[i+2] > p.high) {
			out = append(out, fallback)
			i++
			continue
		}
		if i+1 < limit && b[i+1] == '-' {
			out = append(out, fallback)
			i += 2
			changed = true
			continue
		}
		start, j := i+1, i+1
		if !implicit && j < knownEnd {
			j = knownEnd
		}
		for j < limit && (!implicit || j-start <= p.maxRun) && shiftAlphabet(b[j]) {
			j++
		}
		if implicit && (j-start > p.maxRun || j == limit || b[j] != '-') {
			out = append(out, fallback)
			i++
			continue
		}
		if !implicit {
			knownEnd = j
			if j-start < 3 || (j-start)%4 == 1 {
				issue |= Invalid
				out = append(out, fallback)
				i++
				continue
			}
		}
		span := b[start:j]
		var stack [96]byte
		raw16 := stack[:]
		if n := base64.RawStdEncoding.DecodedLen(len(span)); n > len(raw16) {
			raw16 = make([]byte, n)
		}
		encoding := base64.RawStdEncoding
		if implicit {
			encoding = strictUTF7Encoding
		}
		n, err := encoding.Decode(raw16, span)
		if printable {
			if err != nil || n < 2 || !printableWords(raw16[:n]) || n/2 > maxBytes-len(out) {
				out = append(out, fallback)
				i++
				continue
			}
			for k := 1; k < n; k += 2 {
				out = append(out, raw16[k])
			}
			changed = true
			i = j + 1
			continue
		}
		if err != nil || n < 2 || implicit && !p.admit(raw16[:n]) {
			issue |= Invalid
			out = append(out, fallback)
			i++
			continue
		}
		var bad GrammarStatus
		out, bad = AppendUTF16(out, raw16[:n], true, maxBytes)
		issue |= bad
		changed = true
		if bad&Overflow != 0 {
			break
		}
		if j < limit && b[j] == '-' {
			j++
		}
		i = j
	}
	if i < len(b) {
		issue |= Overflow
	}
	return out, changed, issue
}

var strictUTF7Encoding = base64.RawStdEncoding.Strict()
