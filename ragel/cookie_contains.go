package ragel

import (
	"errors"
	"math/bits"
)

// WithValueContains adds a case-folded substring output to the raw
// value machine. It shares the delimiter cursor, including byte, pair
// and eight-byte transitions. The bit is valid exactly when FormsKnown
// holds, independently of admission decisions and percent spellings.
// Terms must be nonempty graphic ASCII, excluding the field separator.
// The packed dictionary has 64 positions including one stop per term.
func (g *CookieGrammar) WithValueContains(bit uint64, words ...string) (*CookieGrammar, error) {
	if g == nil || g.fields == nil || g.fields.forms == nil || g.fields.contains != nil || g.fields.windows != nil && g.fields.windows.bits&bit != 0 || len(words) == 0 || bits.OnesCount64(bit) != 1 {
		return nil, errors.New("ragel: invalid value word declaration")
	}
	for _, mask := range g.fields.forms.output {
		if mask&bit != 0 {
			return nil, errors.New("ragel: conflicting value word bit")
		}
	}
	names, err := CompileNamePlan(NameSpec{Contains: words})
	if err != nil {
		return nil, err
	}
	p := &cookieContains{output: bit}
	var pos int
	for i, term := range words {
		if len(term)+1 > 64-pos {
			return nil, errors.New("ragel: value word position limit")
		}
		p.begin |= 1 << pos
		if len(term) == 1 {
			p.hasLen1 = true
		}
		src := bits.TrailingZeros64(names.words[i]) - len(term) + 1
		for n := range len(term) {
			c := term[n]
			if c < '!' || c > '~' || c == ';' {
				return nil, errors.New("ragel: invalid value word symbol")
			}
			// Use the name compiler's ASCII equivalence classes.
			for x := range p.byteStep {
				if names.key[x].positions&(1<<(src+n)) != 0 {
					p.byteStep[x] |= 1 << (pos + n)
					switch n {
					case 0:
						p.first[x>>6] |= 1 << (x & 63)
					case 1:
						p.second[x>>6] |= 1 << (x & 63)
					}
				}
			}
		}
		pos += len(term)
		p.last |= 1 << (pos - 1)
		pos++
	}
	// A stop bit keeps a hit visible when the first byte of a pair
	// terminates a word. It cannot enter another term except through its
	// own start state. Compose the two transitions at compile time.
	p.both = p.begin | p.begin<<1
	p.end = p.last | p.last<<1
	for i := range p.byteStep {
		p.byteStep[i] |= p.last << 1
	}
	// These bytes have been consumed by the encoded object dispatch.
	for _, v := range []string{"%7B%22", "%7b%22"} {
		var s cookieWordState
		for i := range len(v) {
			s.step(p, v[i])
		}
		p.head[(v[2]>>5)&1] = s
	}
	out := *g
	field := *g.fields
	field.contains = p
	out.fields = &field
	out.rebuildNative()
	return &out, nil
}

type cookieContains struct {
	begin, both, last, end, output uint64
	first, second                  [2]uint64
	hasLen1                        bool
	head                           [2]cookieWordState
	byteStep                       [128]uint64
}
type cookieWordState struct{ active, seen uint64 }

func (x *cookieWordState) step(p *cookieContains, c byte) {
	x.active = (x.active<<1 | p.begin) & p.byteStep[c&127]
	x.seen |= x.active
}
func (x *cookieWordState) pair(p *cookieContains, w uint64) {
	begin := p.begin
	a := (x.active<<1 | begin) & p.byteStep[byte(w)&127]
	s := x.seen | a
	a = (a<<1 | begin) & p.byteStep[byte(w>>8)&127]
	x.active = a
	x.seen = s | a
}

// startBlock returns true when the block needs ordered transitions.
// Without an incoming prefix, a one-byte term or any second symbol,
// only the final byte can leave a prefix for the next block.
func (x *cookieWordState) startBlock(p *cookieContains, w, lo, hi uint64) bool {
	if x.active != 0 {
		return true
	}
	if p.first[0]&lo|p.first[1]&hi == 0 {
		return false
	}
	if p.hasLen1 || p.second[0]&lo|p.second[1]&hi != 0 {
		return true
	}
	x.active = p.begin & p.byteStep[byte(w>>56)&127]
	return false
}

func (x *cookieWordState) block(p *cookieContains, w uint64) {
	begin := p.begin
	step := &p.byteStep
	a, s := x.active, x.seen
	a = (a<<1 | begin) & step[byte(w)&127]
	s |= a
	a = (a<<1 | begin) & step[byte(w>>8)&127]
	s |= a
	a = (a<<1 | begin) & step[byte(w>>16)&127]
	s |= a
	a = (a<<1 | begin) & step[byte(w>>24)&127]
	s |= a
	a = (a<<1 | begin) & step[byte(w>>32)&127]
	s |= a
	a = (a<<1 | begin) & step[byte(w>>40)&127]
	s |= a
	a = (a<<1 | begin) & step[byte(w>>48)&127]
	s |= a
	a = (a<<1 | begin) & step[byte(w>>56)&127]
	x.active = a
	x.seen = s | a
}
func (x cookieWordState) publish(p *cookieContains, out *CookieValue) {
	if p != nil && out.FormsKnown && x.seen&p.end != 0 {
		out.Forms |= p.output
	}
}
