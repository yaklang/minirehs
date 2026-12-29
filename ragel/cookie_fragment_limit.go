package ragel

import "errors"

// CookiePrefixLimit measures the bytes before the first Separator on
// whole-fragment form On. Trim removes only leading and trailing members.
// A missing separator never provides evidence.
type CookiePrefixLimit struct {
	On        FactID
	Separator byte
	Trim      string
	MaxBytes  int
}

// Each classifier has at most 1024 non-dead states. Two 11-bit lanes
// leave 10 bits for a saturated counter, without enlarging the reader.
const (
	cookieLaneBits  = 11
	cookieLaneMask  = 1<<cookieLaneBits - 1
	cookieSpanShift = 2 * cookieLaneBits
	cookieSpanMax   = 1<<(32-cookieSpanShift) - 1
)

func (t cookieContinuation) base() uint16 { return uint16(t&cookieLaneMask) - 1 }

type cookiePrefixLimit struct {
	on   uint64
	sep  byte
	trim [256]bool
	max  cookieContinuation
}

// WithFragmentPrefixLimit attaches a register to the live head cuts of
// one primary form. Every possible trim byte and separator must already
// cause a cut. Thus all bytes before the first cut are known interior
// bytes and their width is simply the offset of that edge.
func (g *CookieGrammar) WithFragmentPrefixLimit(s CookiePrefixLimit) (*CookieGrammar, error) {
	bit := idBit(uint64(s.On))
	if g == nil || g.compact == nil || g.compact.span != nil || g.compact.tail.primary == 0 || g.compact.tail.ops != nil ||
		bit == 0 || bit&g.compact.prefixFacts != 0 || s.MaxBytes < 1 || s.MaxBytes > cookieSpanMax-3 ||
		s.Separator == '=' || s.Separator == ';' || cookieSpace(s.Separator) {
		return nil, errors.New("ragel: invalid Cookie prefix limit")
	}
	c, h := *g, *g.compact
	hasCut := func(b byte) bool { return h.cuts[b>>6]&(1<<(b&63)) != 0 }
	if !hasCut(s.Separator) {
		return nil, errors.New("ragel: unobserved Cookie separator")
	}
	w := &cookiePrefixLimit{on: bit, sep: s.Separator, max: cookieContinuation(s.MaxBytes)}
	for i := 0; i < len(s.Trim); i++ {
		b := s.Trim[i]
		if !hasCut(b) || b == s.Separator {
			return nil, errors.New("ragel: invalid Cookie trim set")
		}
		w.trim[b] = true
	}
	live := cookiePredecessors(&ASCIIClassifier{next: h.tail.next, output: h.tail.output}, bit>>h.factShift)
	if bit>>h.factShift == 0 || live == nil {
		return nil, errors.New("ragel: expected whole Cookie form")
	}
	h.out = append([]cookieHeadOutput(nil), h.out...)
	for i := range h.out {
		r := &h.out[i]
		if r.resume != 0 && live[r.resume.base()] != 0 {
			r.resume |= 1 << cookieSpanShift
		}
	}
	h.span = w
	c.compact = &h
	c.rebuildNative()
	return &c, nil
}

func (w *cookiePrefixLimit) start(e *CookieEvent, t cookieContinuation, offset int, b byte) cookieContinuation {
	n := cookieContinuation(1)
	if offset > int(w.max) {
		n = w.max + 3
	} else {
		n += cookieContinuation(offset)
	}
	return t&^(1<<cookieSpanShift) | w.advance(e, n, b)<<cookieSpanShift
}

// One means leading trim. At max+2 the excess could still be trailing
// trim. Only a further non-trim byte can turn it into confirmed overflow.
func (w *cookiePrefixLimit) advance(e *CookieEvent, n cookieContinuation, b byte) cookieContinuation {
	if b == w.sep {
		e.PrefixWithinLimit = n != w.max+3
		return 0
	}
	if n == w.max+3 || n == 1 && w.trim[b] {
		return n
	}
	if n <= w.max {
		n++
	} else if w.trim[b] {
		n = w.max + 2
	} else {
		n = w.max + 3
	}
	return n
}

func (p *cookieHeadPlan) finishPrefix(e *CookieEvent, left *cookieCheckpoint, raw []byte) {
	if c := p.tail.comparison; e.FragmentFacts&c.unknown != 0 {
		c.finish(e, left, raw)
	}
	if x := e.FragmentSpan; x.Start != 0 && (e.FragmentFacts&p.tail.spanOutputs == 0 || x.End <= x.Start || int(x.End) > e.End-e.Start || e.End-e.Start > 65535) {
		e.FragmentSpan = CookieSpan{}
	}
	if p.phrase != nil {
		left.phrases.finish(p.phrase, e)
	}
	if e.PrefixExcluded && e.FragmentFacts&p.exclude.trigger == 0 {
		e.PrefixExcluded = false
	}
	if e.PrefixWithinLimit && e.FragmentFacts&p.span.on == 0 {
		e.PrefixWithinLimit = false
	}
}
