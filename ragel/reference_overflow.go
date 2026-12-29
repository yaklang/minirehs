package ragel

// The authority grammar has a smaller budget than the enclosing view.
// Never extend that grammar's authority or erase Overflow. A caller can
// still compare the complete spelling with an origin, without keeping an
// unbounded token or falling back to a second field scan.
type referenceOverflow struct {
	scanned, width, colon, dots, second, hostWidth int
	head                                           [9]byte
	ip                                             [128]byte
	state                                          uint16
	full, portBase, atEnd, suffix                  uint64
	portN                                          int
	port                                           [3]byte
	bracket, started, hostDone                     bool
	labels                                         suffixHash
}

const hashSeed uint64 = 14695981039346656037

func hashNext(h uint64, c byte) uint64 {
	return (h ^ uint64(asciiLowerLUT[c])) * 1099511628211
}

type suffixPart struct {
	live, settled uint64
	saw           bool
}

func (s *suffixPart) step(b byte, space bool) {
	if !s.saw {
		if space {
			return
		}
		s.live = hashSeed
		s.saw = true
	}
	s.live = hashNext(s.live, b)
	if !space {
		s.settled = max(1, s.live)
	}
}

// Each dot has two possible roles until the next byte: a label
// separator or one trailing root. Snapshot the preceding interpretation
// and keep at most the last three possible registrable suffixes.
type suffixHash struct {
	all, one, two, three  suffixPart
	n, part, prior, count int
	last                  byte
	accepted              uint64
}

func (s *suffixHash) push(c byte, space bool) {
	prev := s.hash()
	s.all.step(c, space)
	s.one.step(c, space)
	s.two.step(c, space)
	s.three.step(c, space)
	s.n++
	if c == '.' {
		s.one, s.two, s.three = suffixPart{}, s.one, s.two
		s.count++
		s.prior, s.part = s.part, 0
	} else {
		s.part++
	}
	s.last = c
	s.accepted = s.hash()
	if c == '.' && s.n > 1 {
		s.accepted = prev
	}
}
func (s *suffixHash) hash() uint64 {
	if s.count == 0 || s.n-s.part <= 1 || s.last >= '0' && s.last <= '9' {
		return s.all.settled
	}
	if s.count > 1 && s.part == 2 && s.prior <= 3 && s.n-s.part-s.prior > 2 {
		return s.three.settled
	}
	return s.two.settled
}

func (o *referenceOverflow) push(c *ASCIIClassifier, b byte) {
	n := o.width
	o.width++
	if n < len(o.ip) {
		o.ip[n] = b
	}
	if o.colon < 0 || n < o.colon {
		if n < len(o.head) {
			o.head[n] = b
		}
		if b == '.' {
			o.dots++
			if o.dots == 2 {
				o.second = n
			}
		}
		if o.state != 0 {
			o.state = c.next[o.state][b]
		}
		o.hostWidth++
	}
	ws := b == ' ' || b >= '\t' && b <= '\r'
	if !o.started {
		if ws {
			return
		}
		o.started = true
		o.full = hashSeed
		o.bracket = b == '['
	}
	if b == ':' && !o.bracket {
		o.portN = 0
		if o.full != hashSeed {
			o.portBase = o.full
		}
		if !o.hostDone {
			o.suffix = o.labels.accepted
		}
		o.hostDone = true
	} else if o.portBase != 0 {
		if o.portN < len(o.port) {
			o.port[o.portN] = b
		}
		o.portN++
	}
	o.full = hashNext(o.full, b)
	if !o.hostDone {
		o.labels.push(b, ws)
		if !ws {
			o.suffix = o.labels.accepted
		}
	}
	if !ws {
		o.atEnd = o.full
		if o.portBase != 0 && (o.portN == 2 && o.port[0] == '8' && o.port[1] == '0' || o.portN == 3 && o.port == [3]byte{'4', '4', '3'}) {
			o.atEnd = o.portBase
		}
	}
}

func (d *referenceLayoutState) extend(t *referenceToken, n int) {
	r := &t.reader
	f := &r.f
	if f.Start < 0 || f.Status&Overflow == 0 {
		return
	}
	p := &d.plan.spec
	end := f.End
	if end < 0 {
		end = n - r.queued
	}
	bound := f.Start + r.plan.maxAuth
	if end <= bound {
		return
	}
	o := &d.extra
	if !d.head.extended {
		h := r.host
		*o = referenceOverflow{scanned: bound, colon: h.Finish().Colon, state: 1}
		d.head.extended = true
		start := max(0, f.At-f.Start+1)
		if start == 0 && f.LeadingDot {
			start++
		}
		// The finite lexical token changes representation here. It is
		// consumed once, then each additional committed byte extends it.
		for _, b := range t.word[start:r.plan.maxAuth] {
			o.push(p.Host, b)
		}
	}
	for o.scanned < end {
		o.push(p.Host, d.head.last[o.scanned&7])
		o.scanned++
	}
}

func (o *referenceOverflow) publish(p *ReferenceLayoutSpec, z *ReferenceSections) {
	if !o.started {
		return
	}
	z.HostHash, z.DomainHash = max(1, o.atEnd), o.suffix
	if o.bracket {
		z.DomainHash = z.HostHash
	}
	z.Bracket = o.width > 2 && o.head[0] == '['
	if o.width <= len(o.ip) {
		z.HostIP = classifyIPAuthorityBytes(o.ip[:o.width])
	}
	z.Port = z.Facts.Host.Colon >= 0 || z.HostIP.HasPort
	if o.hostWidth >= 4 {
		z.HostClasses = p.Host.output[o.state]
	}
	if o.dots == 2 && o.second >= 11 && o.second+2 < o.hostWidth && o.head[8] == '.' {
		// A hex label check depends only on its first eight octets
		// and the already committed suffix shape.
		z.HexLabel = hexLocalPrefix(o.head[:8])
	}
}
