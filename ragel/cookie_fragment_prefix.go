package ragel

import "errors"

// CookiePrefixFilter excludes an impossible first prefix. Its literals
// include the boundary byte. Only the first acceptance of the named class
// can supply a negative fact. A digest hit, including a collision, never
// proves a match.
type CookiePrefixFilter struct {
	On               FactID
	Exact, FoldASCII []string
}

type cookiePrefixFilter struct {
	trigger uint64
	keys    map[uint32]struct{}
}

// WithFragmentPrefixFilter binds a bounded set of constant spellings to
// a compiled prefix class. The hash is the running raw key hash; no key
// bytes or additional scanner are retained. The continuation uses the same
// accumulator if another class took over before this boundary.
func (g *CookieGrammar) WithFragmentPrefixFilter(spec CookiePrefixFilter) (*CookieGrammar, error) {
	bit := idBit(uint64(spec.On))
	if g == nil || g.compact == nil || bit&g.compact.prefixFacts == 0 || g.compact.exclude != nil || g.compact.out[0].fragmentFacts&bit != 0 ||
		len(spec.Exact)+len(spec.FoldASCII) == 0 {
		return nil, errors.New("ragel: invalid Cookie prefix filter")
	}
	p := &cookiePrefixFilter{trigger: bit, keys: make(map[uint32]struct{})}
	// Bound expanded spellings and recursion independently of the DFA.
	left := 1 << 15
	for _, words := range []struct {
		terms []string
		fold  bool
	}{{spec.Exact, false}, {spec.FoldASCII, true}} {
		for _, s := range words.terms {
			if len(s) == 0 || len(s) > 64 || !p.add(s, words.fold, 2166136261, &left) {
				return nil, errors.New("ragel: Cookie prefix filter exceeds literal budget")
			}
		}
	}
	c, h := *g, *g.compact
	h.exclude = p
	c.compact = &h
	c.rebuildNative()
	return &c, nil
}

func (p *cookiePrefixFilter) add(s string, fold bool, h uint32, left *int) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if fold && isAlphaASCII(c) && !p.add(s[i+1:], fold, (h^uint32(c^32))*16777619, left) {
			return false
		}
		h = (h ^ uint32(c)) * 16777619
	}
	if *left == 0 {
		return false
	}
	*left--
	p.keys[h] = struct{}{}
	return true
}

func (p *cookieHeadPlan) observePrefix(e *CookieEvent, hash uint32, added uint64) {
	if f := p.exclude; f != nil && added&f.trigger != 0 && !e.First {
		_, found := f.keys[hash]
		e.PrefixExcluded = !found
	}
}
