package ragel

import "errors"

// LeadingPlan accepts one anchored production, optionally after a
// required preamble. The first accepting transition closes each part.
// A failed production never restarts at a later position.
type LeadingPlan struct {
	before, token *ASCIIClassifier
	limit         int
}

func CompileLeading(before, token *ASCIIClassifier, limit int) (*LeadingPlan, error) {
	valid := func(p *ASCIIClassifier) bool {
		return p != nil && len(p.next) > 1 && len(p.output) == len(p.next) && p.output[1] == 0 && p.maxLenLimit == 0
	}
	if limit <= 0 || limit > 1<<24 || !valid(token) || before != nil && !valid(before) {
		return nil, errors.New("ragel: invalid leading production")
	}
	return &LeadingPlan{before, token, limit}, nil
}

// LeadingFacts uses offsets relative to the beginning of this production,
// including the preamble. Examined excludes any unneeded suffix.
type LeadingFacts struct {
	Start, End, Examined int
	Classes              uint64
	Status               GrammarStatus
}
type leadingState struct {
	facts  LeadingFacts
	state  uint16
	prefix bool
}

func (s *leadingState) reset(p *LeadingPlan) {
	*s = leadingState{state: 1, prefix: p.before != nil}
}
func (s *leadingState) put(p *LeadingPlan, b byte) {
	if s.state == 0 {
		return
	}
	z := &s.facts
	if z.Examined == p.limit {
		z.Status = Overflow
		s.state = 0
		return
	}
	z.Examined++
	q := p.token
	if s.prefix {
		q = p.before
	}
	s.state = q.next[s.state][b]
	v := q.output[s.state]
	if v == 0 {
		return
	}
	if s.prefix {
		z.Start = z.Examined
		s.state = 1
		s.prefix = false
	} else {
		z.Classes, z.End = v, z.Examined
		s.state = 0
	}
}
func (s *leadingState) result() LeadingFacts {
	z := s.facts
	if s.state != 0 && z.Examined > 0 {
		z.Status |= Partial
	}
	return z
}

// Leading returns the bounded prefix already observed during this field.
// It cannot acquire or advance any view.
func (o FlowOutput) Leading() LeadingFacts {
	if o.field != nil && o.field.series != nil && o.field.series.rule.Leading != nil {
		src := o.field.series
		result := src.lead.result()
		if src.out.Status != 0 {
			result.Classes = 0
			result.Status |= src.out.Status
		}
		return result
	}
	return LeadingFacts{}
}

// RemainderFacts describes bytes AFTER a self-delimiting record, never
// data consumed by that record. Start is the absolute input offset.
type RemainderFacts struct {
	Start, Bytes int
	Leading      LeadingFacts
}
type remainderState struct {
	lead           leadingState
	count          int
	active, closed bool
}

// FeedIsolated accepts a chunk of one isolated message, including any
// surplus after its framing boundary. It returns the number of bytes
// used for the record itself. Callers advance by the entire chunk.
// Feed retains its normal pipelining behavior and never examines surplus.
func (r *FlowCursor) FeedIsolated(src []byte, final bool) (int, error) {
	z := &r.remainder
	p := r.projection.source
	if p == nil || r.machine.running || z.closed || r.machine.done && !z.active {
		return 0, errGrammarLifecycle
	}
	if len(src) > int(^uint(0)>>1)-r.machine.pos-z.count {
		return 0, errGrammarOffset
	}
	used := 0
	if !z.active {
		var err error
		if used, err = r.Feed(src, final); err != nil {
			return used, err
		}
		if !r.machine.done {
			return used, nil
		}
		z.active = true
		if p.trailing != nil {
			z.lead.reset(p.trailing)
		}
	}
	z.closed = final
	z.count += len(src) - used
	if p.trailing != nil {
		for i := used; i < len(src) && z.lead.state != 0; i++ {
			z.lead.put(p.trailing, src[i])
		}
	}
	return used, nil
}
func (r *FlowCursor) Remainder() RemainderFacts {
	z := &r.remainder
	if !z.active {
		return RemainderFacts{}
	}
	return RemainderFacts{Start: r.machine.pos, Bytes: z.count, Leading: z.lead.result()}
}
