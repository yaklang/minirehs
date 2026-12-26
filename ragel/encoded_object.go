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

func (p *EncodedObjectPlan) fieldEnd(b []byte, sep byte) (int, bool, uint8) {
	if hasPrefixFoldBytes(b, "%7b%22") {
		n, plus, ok := p.Scan(b, sep, false)
		if n >= p.minSingle && ok {
			return n, plus, 1
		}
		return n, plus, 0
	}
	if hasPrefixFoldBytes(b, "%257b%2522") {
		n, plus, ok := p.Scan(b, sep, true)
		if n >= p.minRepeated && ok {
			return n, plus, 2
		}
		return n, plus, 0
	}
	return -1, false, 0
}

// Scan finds the raw end, a literal plus, and an assignment hint in
// one field. Only '&' and ';' have object syntax. The caller can select
// a minimum size after framing. The length limit never clips the field.
func (p *EncodedObjectPlan) Scan(b []byte, sep byte, repeated bool) (end int, plus, hint bool) {
	if p != nil && (sep == ';' || sep == '&') {
		if repeated {
			for end < len(b) && end < p.limit && b[end] != sep {
				c := b[end]
				end++
				if c == '+' {
					plus = true
					hint = false
					break
				}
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
			}
		} else {
			for end < len(b) && end < p.limit && b[end] != sep {
				c := b[end]
				end++
				if c == '+' {
					plus = true
					hint = false
					break
				}
				if c == '%' && len(b)-end >= 2 && b[end] == '2' && b[end+1]-'0' <= 9 {
					c = ' ' + b[end+1] - '0'
					end += 2
				}
				if p.single[c] {
					hint = false
					break
				}
				if c != '"' || hint || len(b)-end <= len(p.prefix) || !hasPrefixFoldBytes(b[end:], p.prefix) {
					continue
				}
				end += len(p.prefix)
				for end < len(b) && end < p.limit && isAlphaASCII(b[end]) {
					end++
				}
				hint = end < len(b) && (b[end] == '=' || b[end] == '%' && hasPrefixFoldBytes(b[end:], "%3d"))
			}
		}
	}
	for end < len(b) && b[end] != sep {
		plus = plus || b[end] == '+'
		end++
	}
	return end, plus, p != nil && hint && !plus && end <= p.limit
}
