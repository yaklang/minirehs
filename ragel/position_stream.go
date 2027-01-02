package ragel

// positionSpec is installed for a message, before the first physical
// region. Selection happens once per physical lane, including shared
// fields. Neither subscriber requires retaining the field until delivery.
type positionSpec struct {
	edges *EdgePlan
	short *ShortLayoutPlan
}

func (s *RegionScanner) positions() positionSpec {
	if s.outputs == nil {
		return positionSpec{}
	}
	return s.outputs.positions
}

type positionStream struct {
	active         bool
	head, suffixAt int
	prefix, suffix uint16
	width          int
	spec           positionSpec
	edge           EdgeResult
	token          edgeTransfer
	layout         ShortLayout
	equal          [8]byte // in-flight column comparisons only
}

func (x *positionStream) begin(sub positionSpec, n int) {
	x.spec = positionSpec{}
	x.active = false
	if n == 0 {
		return
	}
	if n <= 8 && sub.short != nil {
		x.spec.short = sub.short
		x.layout = ShortLayout{Width: uint8(n)}
	}
	p := sub.edges
	if p != nil && n >= p.min && n <= p.max {
		x.spec.edges = p
		x.edge = EdgeResult{}
		x.prefix, x.suffix = 1, 1
		x.head = p.limit
		if p.prefix != nil {
			x.edge.Prefix = p.prefix.output[1]
		}
		x.suffixAt = n - p.tail
		if len(p.heads) != 0 && n >= 2 {
			x.head = max(x.head, 12)
			x.token = edgeTransfer{ok: true}
		}
	}
	x.width = n
	x.active = x.spec.edges != nil || x.spec.short != nil
}

func (x *positionStream) emit(b byte, i int) {
	if l := x.spec.short; l != nil {
		x.equal[i] = b
		l.mark(&x.layout.Raw, b, i)
	}
	p := x.spec.edges
	if p == nil {
		return
	}
	if p.reject[b>>6]&(1<<(b&63)) != 0 {
		x.spec.edges = nil
		x.token = edgeTransfer{}
		x.active = x.spec.short != nil
		return
	}
	if i < x.head {
		if i < p.limit && x.prefix != 0 {
			x.prefix = p.prefix.next[x.prefix][b]
			x.edge.Prefix |= p.prefix.output[x.prefix]
		}
		if len(p.heads) != 0 && i < 12 && x.width >= 2 {
			x.token.emit(b, i)
			if i+1 == min(12, x.width) {
				x.edge.Transfer = x.token.result(p, x.width)
				x.token = edgeTransfer{}
			}
		}
	}
	if i >= x.suffixAt {
		// The tail language accepts any ASCII prefix. A high byte
		// restarts it at the next position, with no reverse search.
		x.suffix = p.suffix.next[x.suffix][b]
		if x.suffix == 0 {
			x.suffix = 1
		}
		if i+1 == x.width {
			x.edge.Suffix = p.suffix.output[x.suffix]
		}
	}
}

func (x *positionStream) decoded(b byte, i int) {
	if i >= len(x.equal) {
		return
	}
	x.spec.short.mark(&x.layout.Decoded, b, i)
	if x.equal[i] == b {
		x.layout.Equal |= 1 << i
	}
}

// A single sextet sequence commits up to three full groups and one
// partial tail. A bad later group does not cancel earlier valid groups.
type edgeTransfer struct {
	buf       [9]byte
	n, groups uint8
	mask      uint16
	first     int16
	hex       bool
	ok        bool
}

func (h *edgeTransfer) emit(b byte, i int) {
	if i == 0 {
		h.first = int16(ASCIIHexValue(b))
	}
	if i == 1 {
		a := ASCIIHexValue(b)
		h.hex = h.first >= 0 && a >= 0
		h.first = h.first<<4 | int16(a)
	}
	if !h.ok {
		return
	}
	u := tokenSextets[b]
	if u >= 256 {
		h.ok = false
		return
	}
	if i < 4 {
		h.mask |= uint16(u)
	}
	q := byte(u & 63)
	switch i & 3 {
	case 0:
		h.buf[h.n] = q << 2
	case 1:
		h.buf[h.n] |= q >> 4
		h.n++
		h.buf[h.n] = q << 4
	case 2:
		h.buf[h.n] |= q >> 2
		h.n++
		h.buf[h.n] = q << 6
	case 3:
		h.buf[h.n] |= q
		h.n++
		h.groups++
	}
}

func (h *edgeTransfer) result(p *EdgePlan, n int) (mask uint32) {
	head := Base64Head{digits: n, valid: h.ok && min(n, 12)%4 != 1, bytes: int(h.n), groups: int(h.groups), buf: h.buf}
	for i, t := range p.heads {
		var ok bool
		switch {
		case t.Hex:
			ok = h.hex && t.Plan.hex[byte(h.first)]
		case t.Strict:
			ok = head.groups != 0 && h.mask&192 != 192 && t.Plan.Groups(&head, 1)
		case t.UTF8:
			ok = t.Plan.UTF8Prefix(&head)
		default:
			k := int(t.Groups)
			if k == 0 {
				k = min(n/4, 3)
			}
			ok = t.Plan.Groups(&head, k)
		}
		if ok {
			mask |= 1 << i
		}
	}
	return
}

func (x *positionStream) completeEdge(p *EdgePlan, t *StreamStats, n int) (EdgeResult, bool) {
	if p == nil || x.spec.edges != p || x.width != n || n != t.BytesTotal || t.ZeroSignalCertified || t.FastScalarCertified ||
		p.reject != ([4]uint64{}) && t.RawByteMask == ([4]uint64{}) {
		return EdgeResult{}, false
	}
	return x.edge, true
}
