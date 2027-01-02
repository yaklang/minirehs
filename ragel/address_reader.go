package ragel

// AddressShape is a set of independent lexical facts about a bare host
// spelling. They describe neither reachability nor destination policy.
// A name ending in a root dot, a port, a zone and enclosing brackets
// belong to the parent production, never to this token.
type AddressShape uint8

const (
	AddressQualified AddressShape = 1 << iota
	AddressAlphaEnd
	AddressIPv4
	AddressIPv6
	AddressUnspecified
	AddressLetters // qualified with at least one ASCII letter
)

// AddressReader can be embedded in a delimiter machine and checkpointed
// by value. The zero value starts one token. No part of the token needs
// to be retained, including the ambiguous prefix of an IPv4 tail in IPv6.
type AddressReader struct {
	labelShape
	n, value                                              uint16
	digits, dots, groups                                  byte
	ipBad, notDecimal, nonzero, colon, compressed, double bool
}

type labelShape struct {
	label, last              byte
	hasDot, nameBad, letters bool
}

func (s *labelShape) push(b byte) {
	if !s.nameBad {
		if b == '.' {
			s.nameBad = s.label == 0 || s.last == '-'
			s.hasDot = true
			s.label = 0
		} else {
			s.letters = s.letters || isAlphaASCII(b)
			s.nameBad = s.label == 63 || ((b < '0' || b > '9') && !isAlphaASCII(b) && (b != '-' || s.label == 0))
			s.label++
		}
	}
	s.last = b
}

func (s *labelShape) qualified(width uint16) bool {
	return width >= 3 && width <= 253 && !s.nameBad && s.hasDot && s.label != 0 && s.last != '-'
}

func (r *AddressReader) Feed(data []byte) {
	for _, b := range data {
		r.put(b)
	}
}

func (r *AddressReader) put(b byte) { r.putValue(b, nil) }

func (r *AddressReader) putValue(b byte, v *groupValues) {
	if r.n >= 254 {
		return
	}
	i := r.n
	r.n++
	prev := r.last
	r.labelShape.push(b)
	digit := b >= '0' && b <= '9'
	if r.ipBad {
		return
	}
	if i >= 45 {
		r.ipBad = true
		return
	}
	switch b {
	case ':':
		if r.dots != 0 {
			r.ipBad = true
			return
		}
		r.colon = true
		r.double = prev == ':'
		if r.double {
			if r.compressed {
				r.ipBad = true
				return
			}
			r.compressed = true
			if v != nil {
				v.gap = r.groups
			}
		} else if r.digits != 0 {
			if v != nil && r.groups < 8 {
				v.words[r.groups] = v.word
				v.word = 0
			}
			r.groups++
		}
		r.clearGroup()
	case '.':
		if !r.octet() || r.dots == 3 {
			r.ipBad = true
			return
		}
		if v != nil {
			v.dotted = v.dotted<<8 | uint32(r.value)
		}
		r.dots++
		r.clearGroup()
	default:
		if i == 1 && prev == ':' || r.digits == 4 || !digit && (b|32)-'a' > 5 {
			r.ipBad = true
			return
		}
		if !digit || r.digits >= 3 || r.digits == 1 && r.value == 0 {
			r.notDecimal = true
		}
		if !r.notDecimal {
			r.value = r.value*10 + uint16(b-'0')
		}
		if v != nil {
			v.word = v.word<<4 | uint16(ASCIIHexValue(b))
		}
		r.digits++
		r.nonzero = r.nonzero || b != '0'
	}
}

func (r *AddressReader) clearGroup() {
	r.digits, r.value, r.notDecimal = 0, 0, false
}

func (r *AddressReader) octet() bool { return r.digits != 0 && !r.notDecimal && r.value <= 255 }

// Facts is a non-destructive checkpoint. Accepted prefixes never survive
// an invalid extension of the current token.
func (r *AddressReader) Facts() AddressShape {
	if r.n < 1 || r.n > 253 {
		return 0
	}
	var result AddressShape
	if r.labelShape.qualified(r.n) {
		result = AddressQualified
		if r.letters {
			result |= AddressLetters
		}
		if isAlphaASCII(r.last) {
			result |= AddressAlphaEnd
		}
	}
	if r.ipBad {
		return result
	}
	groups := r.groups
	if r.dots != 0 {
		if r.dots != 3 || !r.octet() {
			return result
		}
		groups += 2
	} else if r.digits != 0 {
		groups++
	} else if !r.double {
		return result
	}
	if r.colon {
		if r.compressed && groups >= 8 || !r.compressed && groups != 8 {
			return result
		}
		result |= AddressIPv6
	} else if r.dots == 3 {
		result |= AddressIPv4
	} else {
		return result
	}
	if !r.nonzero {
		result |= AddressUnspecified
	}
	return result
}

func InspectAddress(data []byte) AddressShape {
	var r AddressReader
	r.Feed(data)
	return r.Facts()
}
