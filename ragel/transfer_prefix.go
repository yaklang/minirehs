package ragel

import "errors"

// TransferPrefix assigns independent bits to three exact head facts.
// Hex is an allowed leading octet. Base64 is a strict quartet with
// compatible alphabets. Preview is two admissible loose quartets.
// Length, suffix padding and optional assignment framing still belong
// to the enclosing production. These facts never validate a full token.
type TransferPrefix struct{ Hex, Base64, Preview uint64 }

// CompilePrefix specializes the fixed transfer alphabet and byte policy
// into a small DFA. Its state keeps only the unresolved low bits of the
// preceding sextet, plus the alphabet needed for the first quartet.
func (p *TransferPlan) CompilePrefix(out TransferPrefix, limit int) (*ASCIIClassifier, error) {
	type state struct {
		n, carry, alpha, hex uint8
		live                 bool
		value                uint64
	}
	if p == nil || out.Hex|out.Base64|out.Preview == 0 {
		return nil, errors.New("ragel: invalid transfer prefix")
	}
	maxLen := uint8(2)
	if out.Base64 != 0 {
		maxLen = 4
	}
	if out.Preview != 0 {
		maxLen = 8
	}
	start := state{live: out.Base64|out.Preview != 0}
	return compileASCIIMachine(start, limit, func(s state) uint64 { return s.value }, func(s state, c byte) (state, bool) {
		if s.n >= maxLen {
			return state{}, false
		}
		next := state{n: s.n + 1}
		if out.Hex != 0 && s.n < 2 {
			if v := ASCIIHexValue(c); v >= 0 {
				if s.n == 0 {
					next.hex = byte(v) + 1
				} else if s.hex != 0 && p.hex[(s.hex-1)<<4|byte(v)] {
					next.value |= out.Hex
				}
			}
		}
		if s.live {
			v := tokenSextets[c]
			if v < 256 {
				x := byte(v & 63)
				if s.n < 4 && out.Base64 != 0 {
					next.alpha = s.alpha | byte(v&192)
				}
				switch s.n & 3 {
				case 0:
					next.live = p.firstOutput[x]
					next.carry = x << 2
				case 1:
					next.live = p.ok[s.carry|x>>4]
					next.carry = x << 4
				case 2:
					next.live = p.ok[s.carry|x>>2]
					next.carry = x << 6
				case 3:
					next.live = p.ok[s.carry|x]
				}
				if next.live && next.n == 4 && next.alpha != 192 {
					next.value |= out.Base64
				}
				if next.live && next.n == 8 {
					next.value |= out.Preview
				}
				if next.n >= 4 {
					next.alpha = 0
				}
				if next.n == maxLen || !next.live {
					next.carry, next.alpha, next.live = 0, 0, false
				}
			}
		}
		return next, next.live || next.hex != 0 || next.value != 0
	})
}
