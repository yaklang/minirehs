package ragel

import (
	"errors"
	"unicode"
	"unicode/utf8"
)

// TrailingClass is a compiled subscription for late prefix ends. The
// initial alphabet gates the raw field. Each requested spelling then
// tracks its own last excluded symbol, even if a transform changed width.
type TrailingClass struct {
	spec             WindowPrefix
	initial, allowed [256]bool
}

func CompileTrailingClass(p WindowPrefix) (*TrailingClass, error) {
	if p.MaxInput < 1 || len(p.Initial) == 0 {
		return nil, errors.New("ragel: empty trailing class selector")
	}
	q := &TrailingClass{spec: p}
	for i := 0; i < len(p.Initial); i++ {
		q.initial[p.Initial[i]] = true
	}
	for i := 0; i < len(p.TailASCII); i++ {
		b := p.TailASCII[i]
		if b >= 128 {
			return nil, errors.New("ragel: invalid ASCII tail alphabet")
		}
		q.allowed[b] = true
	}
	return q, nil
}

// trailingAlphabet is shared with the local window index. UTF-8 state is
// bounded to one rune and a malformed unit cannot absorb a new starter.
type trailingAlphabet struct {
	lastOuter  int
	incomplete [utf8.UTFMax]byte
	held       int
}

func (a *trailingAlphabet) push(p *WindowPrefix, i int, b byte, allowed bool) {
	if a.held != 0 && utf8.RuneStart(b) {
		a.lastOuter = i
		a.held = 0
	}
	if b < utf8.RuneSelf {
		if !allowed {
			a.lastOuter = i + 1
		}
		return
	}
	a.incomplete[a.held] = b
	a.held++
	if utf8.FullRune(a.incomplete[:a.held]) {
		c, n := utf8.DecodeRune(a.incomplete[:a.held])
		if n != a.held || !(p.Letters && unicode.IsLetter(c) || p.Numbers && unicode.IsNumber(c)) {
			a.lastOuter = i + 1
		}
		a.held = 0
	}
}

// TrailingFacts is independent of the field and of the scratch lifetime.
// Only continuation positions in the first 512 bytes can affect a query.
type TrailingFacts struct {
	width, from  int
	continuation [8]uint64
}

// Accepts tests a byte offset in [1,512]. A non-empty tail must start at
// a rune boundary. An offset at the committed end denotes an empty tail.
func (a *TrailingFacts) Accepts(offset int) bool {
	return offset > 0 && offset <= 512 && offset <= a.width && offset >= a.from &&
		(offset == a.width || a.continuation[(offset-1)>>6]&(1<<((offset-1)&63)) == 0)
}

type trailingCursor struct {
	plan *TrailingClass
	trailingAlphabet
	TrailingFacts
}

func (c *trailingCursor) begin(p *TrailingClass) {
	if p == nil {
		c.plan = nil
		return
	}
	*c = trailingCursor{plan: p}
}
func (c *trailingCursor) put(b byte, i int) {
	if i >= c.plan.spec.MaxInput {
		c.width = 0
		return
	}
	if i > 0 && i <= 512 && b&0xc0 == 0x80 {
		c.continuation[(i-1)>>6] |= 1 << ((i - 1) & 63)
	}
	c.push(&c.plan.spec, i, b, c.plan.allowed[b])
	c.width = i + 1
}

// TrailingClass returns only committed results from this subscription.
func (a *ActionFacts) TrailingClass(p *TrailingClass, t TrackKind) (TrailingFacts, bool) {
	r := a.track(t)
	if r == nil || t == TrackBase64 || p == nil || r.trailing.plan != p || r.trailing.width == 0 {
		return TrailingFacts{}, false
	}
	c := &r.trailing
	f := c.TrailingFacts
	f.from = c.lastOuter
	if c.held != 0 {
		f.from = f.width
	}
	return f, true
}

// Certified scalars bypass normal lane initialization.
func (sc *Scratch) omitTrailing() {
	sc.rawTrack.trailing.plan = nil
	if sc.decTrack.trackRuntime != nil {
		sc.decTrack.trailing.plan = nil
	}
}
