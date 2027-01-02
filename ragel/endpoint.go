package ragel

// AddressSet selects lexical properties. It is independent of the
// transport and of any application policy on the selected address.
type AddressSet struct{ Any, Exclude AddressShape }

func (s AddressSet) Matches(f AddressShape) bool {
	return f&s.Any != 0 && f&s.Exclude == 0
}

// EndpointSpec describes either a space-separated pair, a pair whose
// host is quoted and followed by a comma, or that pair in parentheses.
// The service is a positive decimal port with no leading zero.
type EndpointSpec struct {
	Hosts AddressSet
	Form  EndpointForm
}

type EndpointForm uint8

const (
	EndpointWords EndpointForm = iota
	EndpointList
	EndpointTuple
)

func (s EndpointSpec) valid() bool {
	const known = AddressQualified | AddressAlphaEnd | AddressIPv4 | AddressIPv6 | AddressUnspecified | AddressLetters
	return s.Form <= EndpointTuple && s.Hosts.Any&^s.Hosts.Exclude != 0 && (s.Hosts.Any|s.Hosts.Exclude)&^known == 0
}

type endpointCursor struct {
	address      AddressReader
	port         uint16
	phase, quote uint8
}

const (
	endpointStart uint8 = iota
	endpointQuote
	endpointName
	endpointComma
	endpointNumber
	endpointDigits
	endpointEnd
	endpointDone
	endpointBad
)

func (e *endpointCursor) put(s EndpointSpec, b byte) {
	pad := b == ' ' || b == '\t'
	switch e.phase {
	case endpointStart:
		if s.Form == EndpointWords {
			e.phase = endpointName
			e.address.put(b)
			return
		}
		if pad {
			return
		}
		if s.Form == EndpointTuple {
			if b != '(' {
				e.phase = endpointBad
				return
			}
			e.phase = endpointQuote
			return
		}
		fallthrough
	case endpointQuote:
		if pad {
			return
		}
		if b != '\'' && b != '"' {
			e.phase = endpointBad
			return
		}
		e.phase, e.quote = endpointName, b
		return
	case endpointName:
		if (s.Form == EndpointWords && !pad) || (s.Form != EndpointWords && b != e.quote) {
			e.address.put(b)
			return
		}
		if !s.Hosts.Matches(e.address.Facts()) {
			e.phase = endpointBad
			return
		}
		if s.Form == EndpointWords {
			e.phase = endpointNumber
		} else {
			e.phase = endpointComma
		}
		return
	case endpointComma:
		if pad {
			return
		}
		if b == ',' {
			e.phase = endpointNumber
			return
		}
	case endpointNumber:
		if pad {
			return
		}
		if b >= '1' && b <= '9' {
			e.phase = endpointDigits
			e.port = uint16(b - '0')
			return
		}
	case endpointDigits:
		if b >= '0' && b <= '9' {
			next := uint32(e.port)*10 + uint32(b-'0')
			if next > 65535 {
				e.phase = endpointBad
				return
			}
			e.port = uint16(next)
			return
		}
		if s.Form == EndpointWords {
			e.phase = endpointBad
			return
		}
		e.phase = endpointEnd
		fallthrough
	case endpointEnd:
		if pad {
			return
		}
		if s.Form == EndpointTuple && b == ')' {
			e.phase = endpointDone
			return
		}
	case endpointDone:
		if pad {
			return
		}
	}
	e.phase = endpointBad
}

func (e *endpointCursor) accepted(s EndpointSpec) bool {
	switch s.Form {
	case EndpointTuple:
		return e.phase == endpointDone
	case EndpointList:
		return e.phase == endpointDigits || e.phase == endpointEnd
	default:
		return e.phase == endpointDigits
	}
}
