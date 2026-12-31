package ragel

import "encoding/binary"

// endpointMember combines address grammar, service, origin and alternative
// numeric spelling on the same symbol. A colon only *proposes* a decimal
// service. A following colon or a completed IPv6 group resolves that state.
type endpointMember struct {
	start, end, n                                int
	node                                         uint16
	invalid                                      bool
	number                                       uint64
	name, resource                               AtomKey
	ipv4                                         IPv4NumberReader
	address                                      AddressReader
	groups                                       groupValues
	colons, portCount                            int
	port                                         uint32
	bracket, closed, invalidPort, dotted, masked bool
	// A reference with a scheme has two slashes before its authority.
	refState         uint8
	percent          uint8
	high             byte
	utf              [3]byte
	used             int
	altered, decoded bool
}

func (m *endpointMember) push(p *seriesRule, b byte) {
	switch p.Kind {
	case SeriesWords:
		m.node = seriesStep(p.Words, m.node, b)
		return
	case SeriesNumbers:
		n := uint64(b - '0')
		if n > 9 || m.number > (^uint64(0)-n)/10 {
			m.invalid = true
			return
		}
		m.number = m.number*10 + n
		return
	case SeriesReference:
		switch m.refState {
		case 0:
			if b == '/' {
				m.refState = 5
				m.resource.add(b)
				return
			}
			if !isAlphaASCII(b) {
				m.invalid = true
			}
			m.refState = 1
			return
		case 1:
			if b == ':' {
				m.refState = 2
			} else if !isAlphaASCII(b) && !(b >= '0' && b <= '9') && b != '-' && b != '+' && b != '.' {
				m.invalid = true
			}
			return
		case 2, 3:
			if b != '/' {
				m.invalid = true
			}
			m.refState++
			return
		case 4:
			if b == '/' || b == '?' || b == '#' {
				m.refState = 6
				m.resource.add(b)
				return
			}
		case 5, 6:
			m.resource.add(b)
			return
		}
	}
	if p.Percent {
		if m.percent != 0 {
			n := ASCIIHexValue(b)
			if n < 0 {
				m.invalid = true
				m.percent = 0
				return
			}
			if m.percent == 1 {
				m.high = byte(n << 4)
				m.percent = 2
				return
			}
			b = m.high | byte(n)
			m.percent = 0
		} else if b == '%' {
			m.percent = 1
			m.decoded = true
			return
		}
	}
	if p.WideDigits && (m.used != 0 || b >= 0x80) {
		m.utf[m.used] = b
		m.used++
		if m.used < 3 {
			return
		}
		m.used = 0
		t := m.utf
		switch {
		case t[0] == 0xef && t[1] == 0xbc && t[2] >= 0x90 && t[2] <= 0x99:
			b = '0' + t[2] - 0x90
		case t == [3]byte{0xe3, 0x80, 0x82} || t == [3]byte{0xef, 0xbc, 0x8e} || t == [3]byte{0xef, 0xbd, 0xa1}:
			b = '.'
		default:
			m.invalid = true
			return
		}
		m.altered = true
	}
	m.consume(p, b)
}

func (m *endpointMember) consume(p *seriesRule, b byte) {
	m.n++
	if m.n == 1 {
		if b == '[' {
			m.bracket = true
			return
		}
		m.masked = p.Placeholder && b == '_'
	}
	if b >= 'A' && b <= 'Z' {
		b += 'a' - 'A'
	}
	m.node = seriesStep(p.Words, m.node, b)
	if m.bracket && !m.closed {
		if b == ']' {
			m.closed = true
			return
		}
		m.address.putValue(b, &m.groups)
		m.ipv4.push(b)
		m.dotted = m.dotted || b == '.'
		return
	}
	if !m.closed {
		m.address.putValue(b, &m.groups)
		m.dotted = m.dotted || b == '.'
	}
	if b == ':' {
		m.colons++
		return
	}
	if m.colons == 0 {
		if m.closed {
			m.invalid = true
			return
		}
		m.name.add(b)
		m.ipv4.push(b)
		if b < '!' || b >= 0x7f || b == '/' || b == '@' || b == '\\' || b == '#' || b == '?' || b == '%' {
			m.invalid = true
		}
	} else if m.colons == 1 {
		m.portCount++
		if b < '0' || b > '9' || m.portCount > 5 {
			m.invalidPort = true
			return
		}
		if m.portCount == 1 && b == '0' {
			m.altered = true
		}
		m.port = m.port*10 + uint32(b-'0')
	}
}
func (m *endpointMember) finish(p *seriesRule, out *SeriesFacts) SeriesAtom {
	x := SeriesAtom{Start: m.start, End: m.end, Number: m.number, Decoded: m.decoded, Invalid: m.start < 0 || m.invalid || m.percent != 0 || m.used != 0}
	if p.Words != nil && m.node != 0 {
		x.Word = p.Words.out[m.node]
	}
	if p.Kind == SeriesNumbers {
		x.Numeric = !x.Invalid
		return x
	}
	if p.Kind == SeriesWords {
		return x
	}
	if p.Kind == SeriesReference {
		out.Resource = m.resource
		out.Absolute = m.refState == 4 || m.refState == 6
		if m.refState == 5 {
			return x
		}
		if !out.Absolute {
			x.Invalid = true
			return x
		}
	}
	if p.Placeholder && (m.masked && m.n > 1 || x.Word != 0) {
		x.Placeholder = true
		return x
	}
	if m.bracket != m.closed || m.n == 0 {
		x.Invalid = true
		return x
	}
	x.Alternate = m.decoded || m.altered
	if m.colons == 1 {
		if m.portCount == 0 || m.port > 65535 || m.invalidPort {
			x.Invalid = true
		}
		x.Port = uint16(m.port)
	}
	out.Service = x.Port
	if a, ok := m.groups.done(m.address); ok && (m.bracket || m.colons >= 2) {
		x.Address = a
		x.V6 = true
		// Host and service are different products. Only address bytes
		// contribute to the identity, including an elided run of zeroes.
		for _, v := range a {
			out.Name.add(v)
		}
		x.Alternate = x.Decoded || (!m.dotted && isMappedSeriesAddress(a)) ||
			(m.dotted && binary.BigEndian.Uint64(a[:8]) == 0 && binary.BigEndian.Uint32(a[8:12]) == 0)
		return x
	}
	if m.colons > 1 {
		x.Invalid = true
	}
	out.Name = m.name
	ip := m.ipv4.Facts()
	if n, valid := ip.Packed(); valid {
		x.V4 = true
		binary.BigEndian.PutUint32(x.Address[12:], n)
		x.Alternate = x.Alternate || ip.Count != 4 || ip.LeadingZero || ip.Hex || m.bracket
	} else if p.Kind == SeriesEndpoints || m.bracket || !m.name.Present() {
		x.Invalid = true
	}
	return x
}
func isMappedSeriesAddress(a [16]byte) bool {
	return binary.BigEndian.Uint64(a[:8]) == 0 && binary.BigEndian.Uint32(a[8:12]) == 65535
}
