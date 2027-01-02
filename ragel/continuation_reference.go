package ragel

import (
	"errors"
	"math/bits"
)

// ContinuationReference binds the spelling of an accepted AfterTerm, excluding
// its last symbol. That symbol starts a quote-aware suffix ending at Terminal.
// A Self marker just before Terminal closes the binding. Otherwise both the
// saved spelling and the optional Following term must occur in the suffix
// after Terminal. Only the facts escape the lifetime of the cursor.
type ContinuationReference struct {
	Accept            uint64
	Quotes            [4]uint64
	Following         [2]uint64
	Terminal, Self    byte
	MaxWidth, MaxOpen int
}

type BindingFacts struct {
	Accepted, Closed int
	Status           GrammarStatus
}

type continuationRefPlan struct {
	ContinuationReference
	lanes   uint16
	trigger uint64
}

func compileContinuationRef(x *ContinuationReference, after []AfterTerm) (*continuationRefPlan, error) {
	if x == nil {
		return nil, nil
	}
	if x.MaxWidth < 1 || x.MaxWidth > 4096 || x.MaxOpen < 1 || x.MaxOpen > 16 || x.Accept == 0 || x.Terminal == x.Self || x.Quotes[x.Terminal>>6]&(1<<(x.Terminal&63)) != 0 {
		return nil, errors.New("ragel: invalid continuation reference")
	}
	p := &continuationRefPlan{ContinuationReference: *x}
	var trigger, outputs uint64
	for i, v := range after {
		var mask uint64
		for _, w := range v.Form.output {
			mask |= w << v.Offset
		}
		if mask&x.Accept == 0 {
			continue
		}
		if (trigger != 0 && trigger != v.Trigger) || v.First || v.NonOverlapping {
			return nil, errors.New("ragel: independent reference starts")
		}
		trigger = v.Trigger
		p.trigger = trigger
		outputs |= mask
		p.lanes |= 1 << i
	}
	if x.Accept&^outputs != 0 {
		return nil, errors.New("ragel: absent reference continuation")
	}
	return p, nil
}

// Prefix links are extended during the original traversal. The label
// comparison always uses exact octets, including across a view fork.
type referenceLabel struct {
	text         []byte
	fail         []uint16
	pos          int
	seen, marked bool
}

func (l *referenceLabel) reset() {
	l.text, l.fail = l.text[:0], l.fail[:0]
	l.pos, l.seen, l.marked = 0, false, false
}
func (l *referenceLabel) extend(b byte, n int) {
	if cap(l.text) < n {
		l.text = make([]byte, 0, n)
		l.fail = make([]uint16, 0, n)
	}
	k := uint16(0)
	if end := len(l.text); end > 0 {
		k = l.fail[end-1]
		for k > 0 && l.text[k] != b {
			k = l.fail[k-1]
		}
		if l.text[k] == b {
			k++
		}
	}
	l.text = append(l.text, b)
	l.fail = append(l.fail, k)
}
func (l *referenceLabel) feed(b byte, mark bool) bool {
	l.marked = l.marked || mark
	if !l.seen {
		for l.pos != 0 && l.text[l.pos] != b {
			l.pos = int(l.fail[l.pos-1])
		}
		if l.text[l.pos] == b {
			l.pos++
		}
		l.seen = l.pos == len(l.text)
	}
	return l.seen && l.marked
}

type refState struct {
	labels       [17]referenceLabel
	open         uint16
	prior, quote byte
	tail, wide   bool
}

func (r *languageCursor) refStateAt(i int) *refState {
	q := r.refBank[i]
	if q == nil {
		q = new(refState)
		r.refBank[i] = q
	}
	q.open, q.prior, q.quote, q.tail, q.wide = 0, 0, 0, false, false
	q.labels[16].reset()
	return q
}
func (s *refState) fork(parent *refState) {
	s.open, s.prior, s.quote, s.tail, s.wide = parent.open, parent.prior, parent.quote, parent.tail, parent.wide
	for m := uint32(parent.open) | 1<<16; m != 0; m &= m - 1 {
		i := bits.TrailingZeros32(m)
		from, to := &parent.labels[i], &s.labels[i]
		if cap(to.text) < cap(from.text) {
			to.text = make([]byte, 0, cap(from.text))
			to.fail = make([]uint16, 0, cap(from.fail))
		}
		to.text = append(to.text[:0], from.text...)
		to.fail = append(to.fail[:0], from.fail...)
		to.pos, to.seen, to.marked = from.pos, from.seen, from.marked
	}
}

func (r *languageCursor) refStep(i int, b byte, first, second, accepted uint64, prior uint16) {
	p := r.plan.binding
	z := &r.cells[i]
	f := &z.facts.Binding
	s := z.binding
	if s == nil {
		if prior&p.lanes == 0 || (z.activeAfter&p.lanes == 0 && accepted&p.Accept == 0) {
			return
		}
		s = r.refStateAt(i)
		z.binding = s
	}
	if m := s.open; m != 0 {
		marker := first&p.Following[0] != 0 || second&p.Following[1] != 0
		for ; m != 0; m &= m - 1 {
			k := bits.TrailingZeros16(m)
			if s.labels[k].feed(b, marker) {
				s.open &^= 1 << k
				f.Closed++
			}
		}
	}
	label := &s.labels[16]
	if !s.tail {
		if accepted&p.Accept != 0 {
			f.Accepted++
			if s.wide || len(label.text) == 0 {
				f.Status |= Truncated
				label.reset()
				s.wide = false
				return
			}
			s.tail = true
			s.prior = 0
		} else {
			if z.activeAfter&p.lanes == 0 || first&p.trigger != 0 {
				label.reset()
				s.wide = false
				if s.open == 0 {
					z.binding = nil
				}
			} else if prior&p.lanes != 0 {
				if len(label.text) < p.MaxWidth {
					label.extend(b, p.MaxWidth)
				} else {
					s.wide = true
				}
			}
			return
		}
	}
	if s.quote != 0 {
		if b == s.quote {
			s.quote = 0
		}
	} else if b == p.Terminal {
		if p.Self != 0 && s.prior == p.Self {
			f.Closed++
		} else if j := bits.TrailingZeros16(^s.open); j >= p.MaxOpen {
			f.Status |= Overflow
		} else {
			s.open |= 1 << j
			label.marked = p.Following == [2]uint64{}
			s.labels[j], *label = *label, s.labels[j]
		}
		label.reset()
		s.tail = false
		if s.open == 0 {
			z.binding = nil
		}
	} else if p.Quotes[b>>6]&(1<<(b&63)) != 0 {
		s.quote = b
	}
	s.prior = b
}
