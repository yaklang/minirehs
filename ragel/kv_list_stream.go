package ragel

// KVListObservation separates a completed negative from missing input.
// Entries past the compiled relation horizon keep their delimiter facts
// but do not participate in the bounded comparison set.
type KVListObservation struct {
	Facts  KVListFacts
	Width  int
	Status GrammarStatus
	Excess bool
}

type kvCommas struct {
	decoded, raw kvComma
	n            int
	fork         bool
}
type kvCursor struct {
	facts                                     KVListFacts
	entry                                     kvEntry
	value                                     kvAssignment
	semi, commaRole                           uint64
	comma                                     kvCommas
	depths                                    [3]kvDepth
	width, length, last                       int
	exclude                                   uint16
	ampPrefix                                 uint8
	hasCode, skip, question, blocked, newline bool
	excess                                    bool
}
type kvTrailing struct {
	value  kvAssignment
	comma  kvCommas
	depths [3]kvDepth
}

// KVListReader is a reusable, single-owner cursor. It never stores a
// caller's buffers. Reset only resets validity, not unused token slots.
type KVListReader struct {
	plan   *KVListPlan
	cur    kvCursor
	trail  kvTrailing
	shared [3]bool
	// Exact spelling of the current width-three unit, valid through its notification only.
	digits    [2]byte
	next      [3]percentTail
	result    KVListObservation
	sealed    bool
	bank      kvBank
	left      [3][kvNestedLimit]byte
	commaKeys [2][kvListLimit]byte
}

func (r *KVListReader) Reset(p *KVListPlan) {
	r.plan = p
	r.cur = kvCursor{exclude: 1}
	r.cur.depths[0].open = true
	r.sealed = false
	r.result = KVListObservation{}
	r.shared = [3]bool{}
	for i := range r.next {
		r.next[i] = percentTail{active: true, list: r, level: uint8(i)}
	}
}

// Feed consumes a standalone spelling. Attached fields receive the
// identical unit events directly from the enclosing stream.
func (r *KVListReader) Feed(chunk []byte) error {
	if r.plan == nil || r.sealed {
		return errGrammarLifecycle
	}
	for _, b := range chunk {
		r.push(b)
	}
	return nil
}
func (r *KVListReader) push(b byte) {
	r.cur.width++
	if r.shared[0] {
		return
	}
	if r.cur.blocked || r.cur.width > r.plan.limit {
		return
	}
	if d := r.plan.percent; d != nil && (r.next[0].next != 0 || d.literal[b] != uint16(b)) {
		r.next[0].push(nil, d, termPoint{}, b, nil)
	} else {
		r.unit(0, b, false, 1)
	}
}

func (r *KVListReader) closeDepths(start int) {
	if d := r.plan.percent; d != nil {
		for i := start; i < len(r.next); i++ {
			if !r.shared[i] {
				r.next[i].pending(nil, d, nil)
			}
		}
	}
}
func (r *KVListReader) unit(level uint8, b byte, plus bool, width int) {
	s := &r.cur
	if s.blocked || s.width > r.plan.limit {
		return
	}
	if level != 0 {
		if r.shared[level] && s.length == s.last+1 && width == 1 && !plus && pairSpace(b) {
			r.trail.depths[level] = s.depths[level]
		}
		if !s.facts.HasAmp && s.length <= kvNestedLimit+1 {
			r.branch(int(level), b, width)
		}
		return
	}
	if s.length+width > r.plan.limit {
		s.blocked = true
		return
	}
	lit := width == 1 && !plus
	if lit && pairSpace(b) {
		if s.length == 0 {
			return
		}
		if s.last == s.length {
			// Whitespace resolves any pending escape. Save only the open
			// token summaries, so outer padding can be dropped at EOF.
			r.closeDepths(1)
			r.trail = kvTrailing{value: s.value, comma: s.comma, depths: s.depths}
		}
		if b == '\r' || b == '\n' {
			s.newline = true
		}
	} else {
		if s.newline || lit && b == '<' {
			s.blocked = true
			return
		}
		s.last = s.length + width
	}
	if d := r.plan.excludes; d != nil && s.exclude != 0 {
		if !lit {
			s.exclude = 0
		} else {
			s.exclude = d.next[int(s.exclude)*d.width+int(d.class[b])]
			if d.out[s.exclude] != 0 {
				s.blocked = true
				return
			}
		}
	}
	if s.question {
		s.question = false
		if !lit || b != '?' {
			s.skip = true
		} else {
			r.part('?', false, 1)
		}
	}
	s.length += width
	if s.length == 1 && lit && b == '?' && !r.plan.outer {
		s.question = true
		return
	}
	r.part(b, plus, width)
}
func (r *KVListReader) part(b byte, plus bool, width int) {
	s := &r.cur
	if r.plan.percent != nil && !s.facts.HasAmp && s.length <= kvNestedLimit+1 && (b != '&' || width != 1) {
		r.encodedAmp(b, width)
		r.branch(0, b, width)
	}
	r.assignment(b, width, plus)
}

func (r *KVListReader) Finish() KVListObservation {
	if r.plan == nil {
		return KVListObservation{Status: Invalid}
	}
	if r.sealed {
		return r.result
	}
	r.sealed = true
	s := &r.cur
	r.result.Width = s.width
	if s.width > r.plan.limit {
		r.result.Status = Overflow
		return r.result
	}
	r.closeDepths(0)
	if s.blocked || s.last < 5 {
		return r.result
	}
	if s.length > s.last {
		s.value = r.trail.value
		s.comma = r.trail.comma
		s.depths = r.trail.depths
	}
	rawLen := s.last
	if s.skip {
		rawLen--
	}
	r.result.Facts = KVListFacts{HasAmp: s.facts.HasAmp, HasComma: s.facts.HasComma, HasSemi: s.facts.HasSemi}
	if !s.facts.HasAmp {
		if !s.facts.HasSemi && s.commaRole != 0 {
			r.result.Facts.RuleHits = r.commaBits()
		}
		if rawLen <= kvNestedLimit && s.hasCode && r.separated() {
			r.result.Facts.HasNestedSepInValue, r.result.Facts.FromEscaped = true, true
			return r.result
		}
		if !s.facts.HasSemi {
			return r.result
		}
	}
	r.commitEntry()
	if s.facts.HasSemi {
		s.facts.RuleHits |= s.semi
	}
	r.result.Facts = s.facts
	r.result.Excess = s.excess
	return r.result
}
