package ragel

// Compact serialization uses the first recognized object start. Header
// properties, delimiters and optional payload matches are reduced as
// decoded bytes arrive. The spelling and decoded header are never kept.
type compactProperty struct {
	word   uint32
	n, end int
	hits   uint64
	state  uint16
	phase  byte
	slash  bool
}

func (q *compactProperty) put(b byte, m *LiteralMask) {
	switch q.phase {
	case 1:
		switch b {
		case ' ', '\t', ':':
			return
		case '"':
			q.phase = 2
		default:
			q.phase = 4
		}
		return
	case 2:
		if b == '"' && !q.slash {
			q.phase = 3
			return
		}
		q.slash = b == '\\' && !q.slash
		if m != nil {
			var mask uint64
			q.state, mask, _ = m.Step(q.state, b)
			q.hits |= mask
		} else {
			if q.n == 0 && envelopeSpace(b) {
				return
			}
			if q.n < 4 {
				q.word = q.word<<8 | uint32(asciiLowerLUT[b])
			}
			q.n++
			if !envelopeSpace(b) {
				q.end = q.n
			}
		}
	}
}

type envelopeCompact struct {
	alg, kid, jku, x5u      compactProperty
	keys                    uint64
	seen, bad, closed       bool
	size, digits, decoded   int
	stage, left, mask, last byte
	shift                   uint16
	ps                      uint16
	hits                    uint64
}

func (x *envelopeCompact) start(p *WireFormatPlan) {
	*x = envelopeCompact{seen: true}
	for _, b := range rfc7515ObjPrefix {
		x.push(p, b)
	}
}

func (x *envelopeCompact) push(p *WireFormatPlan, b byte) {
	if x.closed {
		return
	}
	if b == '.' {
		switch x.stage {
		case 0:
			if x.size < 8 || x.size > 1024 || x.digits&3 == 1 || x.bad || x.decoded < 6 || x.last != '}' || x.alg.phase != 3 || x.alg.end == 0 {
				x.closed = true
				return
			}
		case 1:
			if x.size <= 3 {
				x.closed = true
				return
			}
			if x.bad || x.digits&3 == 1 || x.size > 1024 {
				x.hits = 0
			}
		default:
			x.stage = 3
			x.closed = true
			return
		}
		x.stage++
		x.digits, x.size, x.left, x.shift = 0, 0, 0, 0
		return
	}
	k := tokenSextets[b]
	if (k >= 256 || k&64 != 0) && b != '=' {
		x.closed = true
		return
	}
	x.size++
	if x.stage == 2 {
		return
	}
	if x.stage == 1 && x.size <= len(rfc7515ObjPrefix) && b != rfc7515ObjPrefix[x.size-1] {
		x.closed = true
		return
	}
	if x.size > 1024 {
		x.bad = true
		return
	}
	if b == '=' {
		return
	}
	if x.digits+1 != x.size {
		x.bad = true
		return
	}
	x.digits++
	x.shift = x.shift<<6 | k&63
	x.left += 6
	if x.left < 8 {
		return
	}
	x.left -= 8
	v := byte(x.shift >> x.left)
	if x.stage == 1 {
		if p.spec.JWSSampleMask != nil {
			var hits uint64
			x.ps, hits, _ = p.spec.JWSSampleMask.Step(x.ps, v)
			x.hits |= hits
		}
		return
	}
	if x.decoded == 0 && v != '{' {
		x.closed = true
		return
	}
	x.decoded++
	x.last = v
	if x.mask != 0 {
		x.alg.put(v, nil)
		x.kid.put(v, p.spec.JWSKeyIDMask)
		x.jku.put(v, p.spec.JWSURLMask)
		x.x5u.put(v, p.spec.JWSURLMask)
	}
	x.keys = x.keys<<8 | uint64(asciiLowerLUT[v])
	// The fixed five-byte identifiers include both quote marks.
	if v == '"' {
		var f *compactProperty
		switch x.keys & 0xffffffffff {
		case 0x22616c6722:
			f = &x.alg
		case 0x226b696422:
			f = &x.kid
		case 0x226a6b7522:
			f = &x.jku
		case 0x2278357522:
			f = &x.x5u
		}
		if f != nil && f.phase == 0 {
			x.mask = 1
			f.phase = 1
		}
	}
}

func (x *envelopeCompact) commit(out *WireFormatFacts, sample uint64) {
	if !x.seen || x.stage != 2 {
		return
	}
	out.Formats |= WireFmtCompactJWS
	s := &out.JWS
	s.ValidStructure = true
	s.EmptySignature = x.size == 0
	s.AlgIsNone = x.alg.end == 4 && x.alg.word == 0x6e6f6e65
	s.HasKeyID = x.kid.phase != 0
	s.HasRemoteKeyURL = x.jku.phase != 0 || x.x5u.phase != 0
	if x.kid.phase == 3 {
		s.KeyIDMaskBits = x.kid.hits
	}
	if x.jku.phase == 3 {
		s.URLMaskBits = x.jku.hits
	}
	if x.x5u.phase == 3 {
		s.URLMaskBits |= x.x5u.hits
	}
	if s.EmptySignature || s.AlgIsNone || s.HasKeyID || s.HasRemoteKeyURL {
		s.SampleMaskBits = sample | x.hits
	}
}
