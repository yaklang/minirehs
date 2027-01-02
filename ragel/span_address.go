package ragel

import "encoding/binary"

// AddressValue is a detached result of the numeric host production.
// IPv6 is valid only with Valid6. Dotted reports the spelling of its
// last two groups. No policy about the address's scope lives here.
type AddressValue struct {
	IPv6           [16]byte
	Valid6, Dotted bool
	Bracketed      bool
	PaddedPort     bool
	// The immediately preceding quartet of labels at a declared suffix.
	LabelValue uint32
	LabelEnd   int
	HasLabels  bool
}

// groupValues is advanced at the same transitions as AddressReader.
// The only expansion is a bounded shift of at most eight committed
// numeric groups at acceptance. No input is retained.
type groupValues struct {
	words  [8]uint16
	word   uint16
	dotted uint32
	gap    uint8
}

func (v *groupValues) done(r AddressReader) (out [16]byte, valid bool) {
	if r.Facts()&AddressIPv6 == 0 {
		return out, false
	}
	n := int(r.groups)
	if r.dots != 0 {
		if n > 6 {
			return out, false
		}
		tail := v.dotted<<8 | uint32(r.value)
		v.words[n] = uint16(tail >> 16)
		v.words[n+1] = uint16(tail)
		n += 2
	} else if r.digits != 0 {
		if n >= 8 {
			return out, false
		}
		v.words[n] = v.word
		n++
	}
	for i := 0; i < n; i++ {
		j := i
		if r.compressed && i >= int(v.gap) {
			j += 8 - n
		}
		binary.BigEndian.PutUint16(out[j*2:], v.words[i])
	}
	return out, true
}

type spanHost struct {
	groups                             groupValues
	labels                             numberSuffix
	bracket, closed, bad, port, padded bool
	value, width                       int
}

// A close delimiter commits the address only if the remainder is an
// empty suffix or a complete decimal port. Invalid continuations revoke it.
func (h *spanHost) step(p *SpanValues, r *AddressReader, b byte, at int) {
	if p.NumberLabels != 0 && !h.bracket {
		h.labels.step(p, b, at)
	}
	if at == 1 && b == '[' {
		h.bracket = true
		return
	}
	if h.bracket {
		if !h.closed && b == ']' {
			h.closed = true
			return
		}
		if h.closed {
			if !h.port && b == ':' {
				h.port = true
				return
			}
			if !h.port || b < '0' || b > '9' || h.width == 5 {
				h.bad = true
				return
			}
			if h.width == 0 {
				h.padded = b == '0'
			}
			h.value = h.value*10 + int(b-'0')
			h.width++
			return
		}
	}
	r.putValue(b, &h.groups)
}

func (h spanHost) complete(r AddressReader) (v AddressValue) {
	v.Bracketed = h.bracket
	v.Dotted = r.dots != 0
	if h.labels.valid {
		v.LabelValue, v.LabelEnd, v.HasLabels = h.labels.ip, h.labels.end, true
	}
	if h.bad || h.bracket && !h.closed || h.port && (h.value == 0 || h.value > 65535) {
		return v
	}
	v.PaddedPort = h.padded && h.width > 1
	v.IPv6, v.Valid6 = h.groups.done(r)
	return v
}

// numberSuffix stores only the last four consecutive numeric labels.
// A host classifier supplies the suffix membership. This accumulator
// does not infer meaning from that suffix or interpret nonnumeric names.
type numberSuffix struct {
	reader        IPv4NumberReader
	last, ip      uint32
	seen, end     int
	valid, closed bool
}

func (q *numberSuffix) step(p *SpanValues, b byte, at int) {
	if q.closed {
		return
	}
	if b == ':' {
		q.closed = true
		return
	}
	if p.LabelBreaks[b>>6]&(1<<(b&63)) != 0 {
		x := q.reader.Facts()
		q.reader = IPv4NumberReader{}
		if x.Status == 0 && x.Count == 1 && x.Parts[0] < 256 && x.Longest <= 16 {
			q.last = q.last<<8 | x.Parts[0]
			q.seen++
		} else {
			q.seen = 0
		}
		if q.seen >= 4 {
			q.ip, q.end, q.valid = q.last, at-1, true
		}
		return
	}
	if q.reader.f.Status&Invalid == 0 {
		q.reader.push(b)
	}
}
