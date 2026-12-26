package ragel

import (
	"errors"
	"strings"
)

// EncodedObjectSpec declares a bounded scheduling hint for quoted names
// followed by '=' in a percent-encoded object. A single-layer name starts
// with Prefix (ASCII letters, case insensitive). A repeated layer must
// have uniform %25HH escapes. Neither mode treats '+' as a space.
type EncodedObjectSpec struct {
	Prefix                        string
	MinSingle, MinRepeated, Limit int
	// SingleVeto is a set of non-letter literal bytes and also applies
	// to their %20..%29 spellings. RepeatedVeto
	// applies to the output of each well-formed %25HH escape.
	SingleVeto, RepeatedVeto string
}

type EncodedObjectPlan struct {
	prefix                        string
	minSingle, minRepeated, limit int
	single, repeated              [256]bool
}

func CompileEncodedObjectPlan(s EncodedObjectSpec) (*EncodedObjectPlan, error) {
	if s.Limit <= 0 || s.MinSingle < 0 || s.MinSingle > s.Limit || s.MinRepeated < 0 || s.MinRepeated > s.Limit || len(s.Prefix) == 0 || len(s.Prefix) > 64 {
		return nil, errors.New("ragel: invalid encoded object limits or prefix")
	}
	for j := 0; j < len(s.Prefix); j++ {
		if !isAlphaASCII(s.Prefix[j]) {
			return nil, errors.New("ragel: expected ASCII name prefix")
		}
	}
	p := &EncodedObjectPlan{prefix: strings.ToLower(s.Prefix), minSingle: s.MinSingle, minRepeated: s.MinRepeated, limit: s.Limit}
	for i := 0; i < len(s.SingleVeto); i++ {
		c := s.SingleVeto[i]
		if isAlphaASCII(c) {
			return nil, errors.New("ragel: name alphabet overlaps single-layer veto")
		}
		p.single[c] = true
	}
	for i := 0; i < len(s.RepeatedVeto); i++ {
		p.repeated[s.RepeatedVeto[i]] = true
	}
	return p, nil
}

// objectHead commits a bounded lookahead to exactly one prefix. The
// assignment scanner continues after that prefix, including its quote.
func objectHead(b []byte) int {
	if len(b) < 6 || b[0] != '%' {
		return 0
	}
	switch b[1] {
	case '7':
		if b[2]|32 == 'b' && b[3] == '%' && b[4] == '2' && b[5] == '2' {
			return 6
		}
	case '2':
		if len(b) >= 10 && b[2] == '5' && b[3] == '7' && b[4]|32 == 'b' && b[5] == '%' && b[6] == '2' && b[7] == '5' && b[8] == '2' && b[9] == '2' {
			return 10
		}
	}
	return 0
}

func (p *EncodedObjectPlan) fieldEnd(b []byte, sep byte) (int, bool, uint8) {
	return p.objectEnd(b, sep, nil)
}

func (p *EncodedObjectPlan) objectEnd(b []byte, sep byte, wire *cookieWire) (int, bool, uint8) {
	head := objectHead(b)
	if head == 0 {
		return -1, false, 0
	}
	n, plus, ok := p.scan(b, sep, head == 10, head, wire)
	if ok {
		if head == 6 && n >= p.minSingle {
			return n, plus, 1
		}
		if head == 10 && n >= p.minRepeated {
			return n, plus, 2
		}
	}
	return n, plus, 0
}

// Scan finds the raw end, a literal plus, and an assignment hint in
// one field. Only '&' and ';' have object syntax. The caller can select
// a minimum size after framing. The length limit never clips the field.
func (p *EncodedObjectPlan) Scan(b []byte, sep byte, repeated bool) (end int, plus, hint bool) {
	return p.scan(b, sep, repeated, 0, nil)
}

// A validated object opener comprises %7B%22 or %257B%2522. Respect
// vetoes for the projected prefix without feeding it a second time.
func (p *EncodedObjectPlan) scan(b []byte, sep byte, repeated bool, head int, wire *cookieWire) (end int, plus, hint bool) {
	end = head
	if head != 0 && (repeated && (p.repeated['{'] || p.repeated['"']) || !repeated && (p.single['%'] || p.single['7'] || p.single['"'])) {
		goto tail
	}
	if p != nil && (sep == ';' || sep == '&') {
		if head != 0 && !repeated {
			// The last token of the committed prefix was a quote.
			end, hint = p.assignment(b, end)
		}
		for end < len(b) && end < p.limit && b[end] != sep {
			c := b[end]
			if c <= ' ' && wire != nil {
				if c == 0 {
					wire.nul = true
				} else if cookieSpace(c) {
					next, veto := wire.objectSpace(b, end, p, repeated)
					if next == end {
						return end, plus, hint
					}
					end = next
					if veto {
						hint = false
						break
					}
					continue
				}
			}
			end++
			if c == '+' {
				plus = true
				hint = false
				break
			}
			if repeated {
				if c != '%' {
					continue
				}
				if len(b)-end < 4 || b[end] != '2' || b[end+1] != '5' {
					hint = false
					break
				}
				x, ok := escapeOctet(b[end+2:])
				if !ok || p.repeated[x] {
					hint = false
					break
				}
				hint = hint || x == '='
				end += 4
				continue
			}
			if c == '%' && len(b)-end >= 2 && b[end] == '2' && b[end+1]-'0' <= 9 {
				c = ' ' + b[end+1] - '0'
				end += 2
			}
			if p.single[c] {
				hint = false
				break
			}
			if c == '"' && !hint {
				end, hint = p.assignment(b, end)
			}
		}
	}
tail:
	if wire != nil {
		// At the exact activation budget only physical whitespace can
		// still complete a valid object. Past it we only need framing.
		if hint && end == p.limit && end < len(b) && cookieSpace(b[end]) {
			next, _ := wire.objectSpace(b, end, p, repeated)
			if next == end {
				return end, plus, true
			}
			end = next
		}
		end += wire.stop(b[end:])
		return end, plus, hint && !plus && end <= p.limit
	}
	for end < len(b) && b[end] != sep {
		plus = plus || b[end] == '+'
		end++
	}
	return end, plus, p != nil && hint && !plus && end <= p.limit
}

func (p *EncodedObjectPlan) assignment(b []byte, end int) (int, bool) {
	if len(b)-end <= len(p.prefix) || !hasPrefixFoldBytes(b[end:], p.prefix) {
		return end, false
	}
	end += len(p.prefix)
	for end < len(b) && end < p.limit && isAlphaASCII(b[end]) {
		end++
	}
	return end, end < len(b) && (b[end] == '=' || b[end] == '%' && hasPrefixFoldBytes(b[end:], "%3d"))
}
