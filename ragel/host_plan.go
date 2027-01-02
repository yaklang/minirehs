package ragel

import (
	"errors"
	"unicode/utf8"
)

// HostSpec declares whole-label classes and optional rune classes for
// ASCII-compatible encoded labels. Label expressions share one anchored DFA.
// Unicode ranges are inclusive. Several ranges can project onto the same bit.
type HostSpec struct {
	Labels  []string
	Decoded []HostRuneRange
}

type HostRuneRange struct {
	Lo, Hi rune
	Bit    int
}

type HostPlan struct {
	labels  *ASCIIClassifier
	decoded []HostRuneRange
}

func CompileHostPlan(s HostSpec) (*HostPlan, error) {
	p := new(HostPlan)
	if len(s.Labels) != 0 {
		c, err := CompileASCIIClassifier(s.Labels, 1024)
		if err != nil {
			return nil, err
		}
		p.labels = c
	}
	if len(s.Decoded) > 256 {
		return nil, errors.New("ragel: host range budget exceeded")
	}
	for _, v := range s.Decoded {
		if !utf8.ValidRune(v.Lo) || !utf8.ValidRune(v.Hi) || v.Lo > v.Hi || uint(v.Bit) >= 64 {
			return nil, errors.New("ragel: invalid host rune range")
		}
	}
	p.decoded = append([]HostRuneRange(nil), s.Decoded...)
	return p, nil
}

// HostFacts refer to one host[:port] spelling, without user info.
// Colon and Close are the first colon and ']' (-1 when absent). The
// DNS projection stops at Colon. A bracketed address needs a separate IP
// interpretation. A trailing root dot is recorded separately from labels.
// Interior excludes the first and last labels. Deep also excludes the
// penultimate label. Last, Prev and Third mark the last three label starts.
// Decoded only includes successfully decoded ACE labels.
type HostFacts struct {
	// Penultimate is the class mask of the label immediately before Final.
	// LDHName describes only the dotted character repertoire and the first
	// octet. Internal label length, hyphen edges and empty labels have
	// independent semantics in Qualified. PortDigits is lexical (1..5
	// digits), so it does not imply a valid nonzero numeric service.
	Penultimate                                                               uint64
	LDHName, PortDigits                                                       bool
	Colon, Close, LastColon, LastClose                                        int
	Last, Prev, Third                                                         int
	Labels, NameEnd                                                           int
	Final, Interior, Deep, Decoded                                            uint64
	Qualified, Rooted, Bracketed, Simple, AlphaFinal, DecimalPort, PaddedPort bool
}

// HostReader is restricted to one field and retains no caller-owned buffer.
// Neither label width overflow nor malformed ACE data discards earlier facts.
type HostReader struct {
	plan                                                    *HostPlan
	f                                                       HostFacts
	n, start, dash, port                                    int
	dfa                                                     uint16
	pending                                                 uint64
	ace                                                     [63]byte
	prefix                                                  uint32
	badName, badPort, nonAlpha, numbered, afterDash, closed bool
}

func (p *HostPlan) Start() HostReader {
	return HostReader{plan: p, dfa: 1, dash: -1, f: HostFacts{Colon: -1, Close: -1, LastColon: -1, LastClose: -1, Simple: true}}
}

func (p *HostPlan) Inspect(b []byte) HostFacts {
	s := p.Start()
	s.Feed(b)
	return s.Finish()
}

func (s *HostReader) Feed(b []byte) {
	if s.closed {
		return
	}
	for _, c := range b {
		s.push(c)
	}
}

func (s *HostReader) push(c byte) {
	f := &s.f
	i := s.n
	s.n++
	if c == ':' {
		f.LastColon = i
	}
	if c == ']' {
		f.LastClose = i
	}
	if c == ']' && f.Close < 0 {
		f.Close = i
	}
	alpha := isAlphaASCII(c)
	digit := c >= '0' && c <= '9'
	if !alpha && !digit && c != '-' && c != '.' && c != '_' && c != ':' {
		f.Simple = false
	}
	if f.Colon >= 0 {
		n := i - f.Colon
		if n == 1 {
			s.numbered = c == '0'
		}
		if n > 5 || !digit {
			s.badPort = true
		} else {
			s.port = s.port*10 + int(c-'0')
		}
		return
	}
	if c == ':' {
		f.Colon = i
		return
	}
	if i == 0 {
		f.Bracketed = c == '['
		f.LDHName = alpha || digit
	} else if !alpha && !digit && c != '-' && c != '.' {
		f.LDHName = false
	}
	if c == '.' {
		s.commit(i)
		s.start = i + 1
		return
	}
	j := i - s.start
	if !alpha {
		s.nonAlpha = true
		if !digit && (c != '-' || j == 0) {
			s.badName = true
		}
	}
	s.afterDash = c == '-'
	if j >= 63 {
		s.badName = true
	}
	if s.dfa != 0 && s.plan.labels != nil {
		s.dfa = s.plan.labels.next[s.dfa][c]
	}
	if len(s.plan.decoded) > 0 {
		if j < 4 {
			if alpha {
				c |= 32
			}
			s.prefix = s.prefix<<8 | uint32(c)
		} else if s.prefix == hostACE && j-4 < len(s.ace) {
			s.ace[j-4] = c
			if c == '-' {
				s.dash = j - 4
			}
		}
	}
}

const hostACE = uint32('x')<<24 | uint32('n')<<16 | uint32('-')<<8 | '-'

func (s *HostReader) commit(end int) {
	f := &s.f
	n := end - s.start
	if n == 0 || s.afterDash {
		s.badName = true
	}
	// Advance the two right-context windows only at a label boundary.
	if f.Labels >= 3 {
		f.Deep |= s.pending
	}
	if f.Labels >= 2 {
		s.pending = f.Final
		f.Interior |= f.Final
	}
	f.Penultimate = f.Final
	if s.plan.labels != nil {
		f.Final = s.plan.labels.output[s.dfa]
	}
	f.Labels++
	f.Third, f.Prev, f.Last = f.Prev, f.Last, s.start
	f.AlphaFinal = n > 0 && !s.nonAlpha
	if n > 4 && n-4 <= len(s.ace) && s.prefix == hostACE {
		var buf [64]rune
		if k, ok := decodeACERunes(s.ace[:n-4], s.dash, &buf); ok {
			for _, cp := range buf[:k] {
				for _, v := range s.plan.decoded {
					if cp >= v.Lo && cp <= v.Hi {
						f.Decoded |= 1 << v.Bit
					}
				}
			}
		}
	}
	s.dfa = 1
	s.afterDash = false
	s.nonAlpha = false
	s.prefix = 0
	s.dash = -1
}

// Finish commits the last label once and seals this reader.
func (s *HostReader) Finish() HostFacts {
	if s.closed {
		return s.f
	}
	s.closed = true
	f := &s.f
	end := s.n
	if f.Colon >= 0 {
		end = f.Colon
		f.PortDigits = !s.badPort && s.n > f.Colon+1
		f.DecimalPort = !s.badPort && s.port > 0 && s.port <= 65535
		f.PaddedPort = s.numbered && s.n-f.Colon > 2
	}
	f.Simple = f.Simple && s.n > 0
	f.Rooted = end > 0 && end == s.start
	if !f.Rooted {
		s.commit(end)
	} else {
		end--
	}
	f.NameEnd = end
	f.Qualified = !s.badName && end >= 3 && end <= 253 && f.Labels >= 2
	return *f
}

// RFC 3492. The label stream already found the final basic-code delimiter.
func decodeACERunes(ace []byte, delim int, out *[64]rune) (int, bool) {
	if len(ace) == 0 || len(ace) > 63 {
		return 0, false
	}
	nLen := 0
	idx := 0
	if delim >= 0 {
		for i := 0; i < delim; i++ {
			c := ace[i]
			if c >= 0x80 || nLen >= len(out) {
				return 0, false
			}
			out[nLen] = rune(c)
			nLen++
		}
		idx = delim + 1
	}
	n := int32(128)
	iVal := int32(0)
	bias := int32(72)
	for idx < len(ace) {
		oldi := iVal
		w := int32(1)
		for k := int32(36); ; k += 36 {
			if idx >= len(ace) {
				return 0, false
			}
			c := ace[idx]
			idx++
			var digit int32
			switch {
			case c >= 'a' && c <= 'z':
				digit = int32(c - 'a')
			case c >= 'A' && c <= 'Z':
				digit = int32(c - 'A')
			case c >= '0' && c <= '9':
				digit = int32(c-'0') + 26
			default:
				return 0, false
			}
			if digit > (0x7fffffff-iVal)/w {
				return 0, false
			}
			iVal += digit * w
			t := k - bias
			if t < 1 {
				t = 1
			} else if t > 26 {
				t = 26
			}
			if digit < t {
				break
			}
			if w > 0x7fffffff/(36-t) {
				return 0, false
			}
			w *= 36 - t
		}
		if nLen >= len(out) {
			return 0, false
		}
		outLen := int32(nLen + 1)
		delta := iVal - oldi
		if oldi == 0 {
			delta /= 700
		} else {
			delta /= 2
		}
		delta += delta / outLen
		k := int32(0)
		for delta > ((36-1)*26)/2 {
			delta /= 36 - 1
			k += 36
		}
		bias = k + ((36-1+1)*delta)/(delta+38)
		if iVal/outLen > 0x7fffffff-n {
			return 0, false
		}
		n += iVal / outLen
		if n < 0x80 || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff) {
			return 0, false
		}
		pos := int(iVal % outLen)
		copy(out[pos+1:nLen+1], out[pos:nLen])
		out[pos] = rune(n)
		nLen++
		iVal = int32(pos) + 1
	}
	return nLen, nLen > 0
}
