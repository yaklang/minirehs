package ragel

// variantPatterns carries the two bounded DFA cursors. The first
// delimited body owns its own state; failure cannot start a later body.
type variantPatterns struct {
	search, first uint16
	phase         uint8
	matches, body uint64
}

func (v *variantPatterns) push(p *VariantSpec, i int, b byte) {
	if i < p.SearchLimit {
		if b >= 128 {
			v.search = 1
		} else {
			if i == 0 {
				v.search = 1
			}
			v.search = p.Search.next[v.search][b]
			v.matches |= p.Search.output[v.search]
		}
	}
	if i >= p.FirstLimit || v.phase == 4 {
		return
	}
	switch v.phase {
	case 0:
		if b == p.Start[0] {
			v.phase = 1
		}
	case 1:
		if b == p.Start[1] {
			v.phase = 2
			v.first = 1
		} else if b != p.Start[0] {
			v.phase = 0
		}
	default:
		if v.phase == 3 {
			if b == p.End[1] {
				v.body = p.First.output[v.first]
				v.phase = 4
				return
			}
			v.first = p.First.next[v.first][p.End[0]]
			v.phase = 2
		}
		if b == p.End[0] {
			v.phase = 3
		} else {
			v.first = p.First.next[v.first][b]
		}
	}
}
func (v *variantPatterns) commit(p *VariantSpec, n int, bits uint32) VariantHits {
	h := variantBits(bits)
	if n >= p.MinPattern {
		if n <= p.SearchLimit {
			h.Search = v.matches
		}
		if n <= p.FirstLimit {
			h.First = v.body
		}
	}
	return h
}

// Use the same FoldReader as the independent view. Only the suffix
// beginning at the first non-identity transition is materialized.
// Rebinding dst after a fork keeps two spellings isolated.
type variantFold struct {
	r     FoldReader
	match variantMatch
	buf   [512]byte
}

func (f *variantFold) fork(p *FoldPlan, m variantMatch, i int, prev byte) {
	f.match = m
	f.r = p.Start(f.buf[:], nil)
	f.r.prev = prev
	f.r.result.Read = i
	f.r.result.Bytes = i
}
func (f *variantFold) feed(a *acDFA, unit []byte, last bool) {
	if f.r.result.Status&(Overflow|Invalid) != 0 {
		return
	}
	f.r.dst = f.buf[:]
	i := f.r.result.Bytes
	z := f.r.Feed(unit, last)
	for ; i < z.Bytes; i++ {
		f.match.step(a, f.buf[i])
	}
}

type variantSpelling struct {
	main     variantMatch
	patterns variantPatterns
	radix    radixStream
	fold     variantFold
	n        int
	prev     byte
	folding  bool
}

func (v *variantSpelling) reset() {
	v.main = variantMatch{}
	v.patterns = variantPatterns{}
	v.n = 0
	v.prev = 0
	v.folding = false
	v.radix.reset()
}
func (v *variantSpelling) fork(s *variantSpelling) {
	v.main, v.patterns, v.n, v.prev, v.folding = s.main, s.patterns, s.n, s.prev, s.folding
	v.radix.fork(&s.radix)
	if s.folding {
		v.fold.match = s.fold.match
		v.fold.r = s.fold.r
	}
}

// Conversion subscribers see a byte before the source automaton commits
// it. A fork can therefore inherit the exact suffix and search states.
func (v *variantSpelling) before(p *VariantSpec, a *acDFA, b byte) {
	i := v.n
	if i < p.SearchLimit || i < p.FirstLimit {
		v.patterns.push(p, i, b)
	}
	if i < p.Radix && (!v.radix.token.source.invalid || b == p.Quote || v.radix.inside) {
		v.radix.push(p, a, b)
	}
	if i < p.Fold.limit {
		if !v.folding && (b >= 128 || p.Fold.ascii[b] != 0 || p.FoldTriggers[b>>6]&(1<<(b&63)) != 0) {
			v.folding = true
			v.fold.fork(p.Fold, v.main, i, v.prev)
		}
		if v.folding {
			v.fold.feed(a, []byte{b}, false)
		}
		v.prev = b
	}
	v.n++
}
func (v *variantSpelling) finish(p *VariantSpec, a *acDFA) {
	if v.folding && v.n <= p.Fold.limit {
		v.fold.feed(a, nil, true)
	}
}
func (v *variantSpelling) folded(p *VariantSpec) VariantHits {
	if v.folding && v.n <= p.Fold.limit && v.n <= p.Rewrite && v.fold.r.result.Status == 0 && v.fold.r.result.Bytes > 0 {
		return variantBits(v.fold.match.found)
	}
	return VariantHits{}
}
func (v *variantSpelling) layer(p *VariantSpec) VariantLayer {
	return VariantLayer{Bytes: v.n, Direct: v.patterns.commit(p, v.n, v.main.found), Folded: v.folded(p), Transfer: v.radix.result(p, v.n)}
}
