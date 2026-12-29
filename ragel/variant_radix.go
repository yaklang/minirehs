package ragel

// A radix probe retains at most the low six unresolved bits. Outputs
// stay private until alphabet, padding, trailing whitespace, minimum
// length and printable fraction have all been established.
type radixProbe struct {
	match                      variantMatch
	patterns                   variantPatterns
	n, pad, decoded, printable int
	word                       uint16
	alphabet, left             uint8
	invalid, space             bool
}

func (r *radixProbe) accept(p *VariantSpec, a *acDFA, b byte, next *radixProbe, outer bool) {
	if r.invalid {
		return
	}
	if b == ' ' || b >= '\t' && b <= '\r' {
		if r.n != 0 {
			r.space = true
		}
		return
	}
	if r.space {
		r.invalid = true
		return
	}
	if b == '=' {
		r.pad++
		return
	}
	x := tokenSextets[b]
	if r.pad != 0 || x >= 256 || outer && r.n == 0 && (x < 2 || x >= 4 && x < 8) {
		r.invalid = true
		return
	}
	r.alphabet |= uint8(x & 192)
	if r.alphabet == 192 {
		r.invalid = true
		return
	}
	r.n++
	r.word = r.word<<6 | (x & 63)
	r.left += 6
	if r.left < 8 {
		return
	}
	r.left -= 8
	c := byte(r.word >> r.left)
	if c < 32 && c != '\t' && c != '\r' && c != '\n' || c == 127 {
		r.invalid = true
		return
	}
	if c < 127 {
		r.printable++
	}
	r.match.step(a, c)
	if r.decoded < p.SearchLimit || r.decoded < p.FirstLimit {
		r.patterns.push(p, r.decoded, c)
	}
	if next != nil && r.decoded < p.InnerRadix {
		next.accept(p, a, c, nil, false)
	}
	r.decoded++
}
func (r *radixProbe) ok(p *VariantSpec) bool {
	if r.invalid || r.decoded < 6 || r.n < 8 || r.n&3 == 1 || r.printable*100 < r.decoded*p.MinPrintable {
		return false
	}
	if r.alphabet != 128 && (r.n+r.pad)&3 == 0 && r.pad > 2 {
		return false
	}
	return true
}

type radixPair struct{ source, inner radixProbe }

func (r *radixPair) emit(p *VariantSpec, a *acDFA, b byte) {
	if !r.source.invalid {
		r.source.accept(p, a, b, &r.inner, true)
	}
}
func (r *radixPair) commit(p *VariantSpec, dst *RadixHits) {
	if !r.source.ok(p) {
		return
	}
	dst.Decoded = true
	dst.Primary.merge(r.source.patterns.commit(p, r.source.decoded, r.source.match.found))
	if r.source.decoded <= p.InnerRadix && r.inner.ok(p) {
		dst.Nested.merge(r.inner.patterns.commit(p, r.inner.decoded, r.inner.match.found))
	}
}

type radixStream struct {
	token          radixPair
	results        RadixHits
	quoted, inside bool
	width          int
}

func (v *radixStream) reset() {
	v.quoted = false
	v.inside = false
	v.width = 0
	v.results = RadixHits{}
	v.token = radixPair{}
}
func (v *radixStream) fork(src *radixStream) { *v = *src }
func (v *radixStream) push(p *VariantSpec, a *acDFA, b byte) {
	if b == p.Quote {
		if v.inside && v.width >= p.MinQuoted && v.width <= p.MaxQuoted {
			v.token.commit(p, &v.results)
		}
		v.quoted = true
		v.inside = !v.inside
		v.width = 0
		if v.inside {
			v.token = radixPair{}
		}
		return
	}
	if v.quoted {
		if !v.inside {
			return
		}
		v.width++
		if v.width > p.MaxQuoted {
			return
		}
	} else if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
		v.token.source.invalid = true
	}
	v.token.emit(p, a, b)
}
func (v *radixStream) result(p *VariantSpec, n int) RadixHits {
	if n < 8 || n > p.Radix {
		return RadixHits{}
	}
	if v.quoted {
		return v.results
	}
	var out RadixHits
	v.token.commit(p, &out)
	return out
}
