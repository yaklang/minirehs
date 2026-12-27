package ragel

import "errors"

// SegmentSpec describes a bounded list of nonempty byte strings. Alphabet
// and Separators are disjoint sets of output bytes. Escaped declares which
// output bytes may be percent encoded, EscapedOnly requires this spelling.
// Restrictions apply to the decoded item, never to the adjacent item.
type SegmentSpec struct {
	Alphabet, Separators, Escaped, EscapedOnly string
	NotFirst, NotLast, NoRepeat                string
	MinItems, MaxItems, MaxWidth               int
	Literals                                   *LiteralMask
}

const (
	segmentAccept byte = 1 << iota
	segmentBreak
	segmentNoStart
	segmentNoEnd
	segmentNoDouble
)

// SegmentPlan holds no parser state. Encoded and literal transitions share
// the same actions but have independent alphabets.
type SegmentPlan struct {
	literal, escaped [256]byte
	min, max, width  int
	literals         *LiteralMask
	percent          bool
}

func CompileSegmentPlan(s SegmentSpec) (*SegmentPlan, error) {
	if s.MinItems < 1 || s.MaxItems < s.MinItems || s.MaxItems > 65535 || s.MaxWidth < 1 || s.MaxWidth > 65535 ||
		len(s.Alphabet) == 0 || len(s.Separators) == 0 || s.Literals != nil && len(s.Literals.trans) == 0 {
		return nil, errors.New("ragel: invalid segment grammar or limits")
	}
	p := &SegmentPlan{percent: len(s.Escaped) > 0, min: s.MinItems, max: s.MaxItems, width: s.MaxWidth, literals: s.Literals}
	var action [256]byte
	for i := 0; i < len(s.Alphabet); i++ {
		action[s.Alphabet[i]] = segmentAccept
	}
	for i := 0; i < len(s.Separators); i++ {
		action[s.Separators[i]] |= segmentBreak
	}
	for i := 0; i < len(s.NotFirst); i++ {
		action[s.NotFirst[i]] |= segmentNoStart
	}
	for i := 0; i < len(s.NotLast); i++ {
		action[s.NotLast[i]] |= segmentNoEnd
	}
	for i := 0; i < len(s.NoRepeat); i++ {
		action[s.NoRepeat[i]] |= segmentNoDouble
	}
	for c, a := range action {
		if a != 0 && a != segmentBreak && (a&(segmentBreak|segmentAccept)) != segmentAccept {
			return nil, errors.New("ragel: conflicting segment classes")
		}
		p.literal[c] = a
	}
	for i := 0; i < len(s.Escaped); i++ {
		c := s.Escaped[i]
		if action[c] == 0 {
			return nil, errors.New("ragel: undefined segment escape")
		}
		p.escaped[c] = action[c]
	}
	for i := 0; i < len(s.EscapedOnly); i++ {
		c := s.EscapedOnly[i]
		if p.escaped[c] == 0 {
			return nil, errors.New("ragel: required escape not declared")
		}
		p.literal[c] = 0
	}
	if len(s.Escaped) > 0 && p.literal['%'] != 0 {
		return nil, errors.New("ragel: ambiguous segment escape prefix")
	}
	return p, nil
}

// SegmentReader emits the case-preserving view, exact alphabet, optional
// literal bits and WordPlan spans together. A reader is scoped to a field.
// Discard projections unless the final Feed returns zero.
type SegmentReader struct {
	plan                           *SegmentPlan
	words                          *WordPlan
	Mask                           [4]uint64
	Bits                           [2]uint64
	Bytes, RawBytes, Items         int
	bad                            GrammarStatus
	width                          int
	ac                             uint16
	word                           prefixWordRun
	escape, high, last, lastAction byte
	done                           bool
}

// Start optionally binds the field's word projection. No data is retained.
func (p *SegmentPlan) Start(words *WordPlan) SegmentReader {
	return SegmentReader{plan: p, words: words}
}

// Feed accepts arbitrary cuts, including the middle of an escape. Use the
// same caller-owned output buffer throughout. The optional word observer
// sees offsets in dst. A nil dst selects facts only. Input may not alias dst.
// On failure the caller can continue other grammar lanes from the same wire
// cursor. This specialized reader never restarts a failed field.
func (s *SegmentReader) Feed(raw, dst []byte, final bool, word func(WordSpan)) GrammarStatus {
	p := s.plan
	if s.bad != 0 {
		return s.bad
	}
	if p == nil || s.done {
		return Invalid
	}
	for _, c := range raw {
		s.RawBytes++
		var a byte
		if s.escape != 0 {
			h := syntaxBytes[c].hex
			if h >= 16 {
				s.bad = Invalid
				return s.bad
			}
			if s.escape == 1 {
				s.escape = 2
				s.high = h << 4
				continue
			}
			s.escape = 0
			c = s.high | h
			a = p.escaped[c]
		} else {
			a = p.literal[c]
			if c == '%' && p.percent {
				s.escape = 1
				continue
			}
		}
		if !s.commit(c, a, dst, word) {
			return s.bad
		}
	}
	if !final {
		if s.escape != 0 {
			return Partial | Pending
		}
		return Partial
	}
	return s.finish(word)
}

// commit applies only the segment production. A wire cursor can keep
// producing its independent view after this production has failed.
func (s *SegmentReader) commit(c, a byte, dst []byte, word func(WordSpan)) bool {
	p := s.plan
	if a == 0 {
		s.bad = Invalid
		return false
	}
	if a == segmentBreak {
		if s.width == 0 || s.lastAction&segmentNoEnd != 0 || s.Items+1 >= p.max {
			s.bad = Invalid
			return false
		}
		s.Items++
		s.width = 0
	} else {
		if s.width >= p.width || s.width == 0 && a&segmentNoStart != 0 || s.width > 0 && a&segmentNoDouble != 0 && c == s.last {
			s.bad = Invalid
			return false
		}
		s.width++
	}
	if dst != nil {
		if s.Bytes >= len(dst) {
			s.bad = Overflow
			return false
		}
		dst[s.Bytes] = c
	}
	s.last, s.lastAction = c, a
	s.Mask[c>>6] |= uint64(1) << (c & 63)
	if p.literals != nil {
		state, lo, hi := p.literals.Step(s.ac, c)
		s.ac = state
		s.Bits[0] |= lo
		s.Bits[1] |= hi
	}
	if w := s.words; w != nil {
		if !s.word.extend(w, w.alphabet[c]) {
			s.word.delimit(s.Bytes, word)
		} else {
			s.word.advance(c)
		}
	}
	s.Bytes++
	return true
}

func (s *SegmentReader) finish(word func(WordSpan)) GrammarStatus {
	p := s.plan
	s.done = true
	if s.escape != 0 || s.width == 0 || s.lastAction&segmentNoEnd != 0 || s.Items+1 < p.min {
		s.bad = Invalid
		return s.bad
	}
	s.Items++
	if s.words != nil {
		s.word.commit(s.Bytes, word)
	}
	return 0
}
