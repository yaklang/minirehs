package ragel

import "strings"

// WirePattern supplies an ASCII envelope for co-compilation with the
// enclosing field DFA. A negative result from that DFA rules out this
// grammar. Width, count limits, positions and repeated punctuation must
// still be verified by the segment cursor. High literal bytes cannot be
// represented by an ASCII classifier.
func (p *SegmentPlan) WirePattern() (string, bool) {
	if p == nil || p.min == 0 {
		return "", false
	}
	const digits = "0123456789abcdef"
	production := func(kind byte) string {
		var lit, esc strings.Builder
		for c := 0; c < 256; c++ {
			if p.literal[c]&kind != 0 {
				if c >= 128 {
					return ""
				}
				lit.WriteString("\\x")
				lit.WriteByte(digits[c>>4])
				lit.WriteByte(digits[c&15])
			}
			if p.escaped[c]&kind != 0 {
				if esc.Len() != 0 {
					esc.WriteByte('|')
				}
				esc.WriteByte('%')
				esc.WriteByte(digits[c>>4])
				esc.WriteByte(digits[c&15])
			}
		}
		var expr string
		if lit.Len() > 0 {
			expr = "[" + lit.String() + "]"
		}
		if esc.Len() > 0 {
			encoded := "(?i:" + esc.String() + ")"
			if expr == "" {
				return encoded
			}
			expr = "(?:" + expr + "|" + encoded + ")"
		}
		return expr
	}
	item, sep := production(segmentAccept), production(segmentBreak)
	if item == "" || sep == "" {
		return "", false
	}
	item += "+"
	if p.max == 1 {
		return item, true
	}
	quantifier := "*"
	if p.min > 1 {
		quantifier = "+"
	}
	return item + "(?:" + sep + item + ")" + quantifier, true
}

// SegmentField projects a case-preserving percent layer and its list
// grammar from one wire cursor. Parts and word callbacks are provisional
// until a successful final Feed. A rejected list cannot cancel the view.
type SegmentField struct {
	Parts SegmentReader
	wire  requestValueState
	done  bool
}

// StartPercent accepts a permissive, literal-plus transport plan. dst and
// the optional source offsets must be disjoint from the wire input.
func (p *SegmentPlan) StartPercent(words *WordPlan, wire *PercentPlan, dst []byte, offsets []uint16) SegmentField {
	x := SegmentField{Parts: p.Start(words)}
	if p == nil || !p.percent || wire == nil || wire.options != (PercentOptions{AllowMalformed: true}) {
		return x
	}
	x.wire.begin(wire, 0, dst, offsets)
	x.wire.omitOffsets = offsets == nil
	return x
}

// Feed follows the transport to the end even on a local list error.
// Only complete, well-formed escapes can reach the escaped alphabet.
func (x *SegmentField) Feed(chunk []byte, final bool, word func(WordSpan)) GrammarStatus {
	w, s := &x.wire, &x.Parts
	if x.done || w.view.plan == nil {
		return Invalid
	}
	for _, c := range chunk {
		escaped := w.pending == 2
		w.put(c)
		if s.bad != 0 || w.Status != 0 || w.pending != 0 {
			continue
		}
		v := w.data[s.Bytes]
		a := s.plan.literal[v]
		if escaped {
			a = s.plan.escaped[v]
		}
		s.commit(v, a, nil, word)
	}
	s.RawBytes = w.RawEnd
	if !final {
		status := Partial | w.Status | s.bad
		if w.pending != 0 {
			status |= Pending
		}
		return status
	}
	x.done = true
	w.finish()
	if w.Status|s.bad != 0 {
		s.done = true
		s.bad |= w.Status
		return s.bad
	}
	return s.finish(word)
}

// Projection is available after the final transport commit, even when
// Parts was invalid. It borrows dst and never exposes an overflow prefix.
func (x *SegmentField) Projection() PercentProjection {
	if !x.done || x.wire.Status&Overflow != 0 {
		return PercentProjection{}
	}
	return x.wire.view
}

// Span maps an interval of the committed field to its original spelling.
func (x *SegmentField) Span(start, end int) (GrammarSpan, bool) {
	if !x.done || x.wire.omitOffsets {
		return GrammarSpan{}, false
	}
	return x.wire.Span(start, end)
}
