package ragel

// A reader may subscribe exactly once before the first input byte.
// PercentProjection.Lexical exposes the result after commit only.
func (s *requestValueState) subscribe(p *LexicalPlan, x *LexicalCursor) error {
	if p == nil || x == nil || s.view.plan == nil || s.view.words != nil || s.RawEnd != s.RawStart || s.Status != 0 {
		return errGrammarLifecycle
	}
	x.Reset(p)
	s.view.words = x
	return nil
}

// ObserveLexicon requests the same lexical facts as ProjectLexical
// while a text production consumes its percent spelling.
func (s *TextReader) ObserveLexicon(p *LexicalPlan, x *LexicalCursor) error {
	if s == nil || s.done || s.RawBytes != 0 || s.status != 0 {
		return errGrammarLifecycle
	}
	return s.wire.subscribe(p, x)
}

// ObserveLexicon is independent of segment validity. A rejected segment
// does not abort the remaining transport or its lexical observations.
func (s *SegmentField) ObserveLexicon(p *LexicalPlan, x *LexicalCursor) error {
	if s == nil || s.done {
		return errGrammarLifecycle
	}
	return s.wire.subscribe(p, x)
}

// Lexical only accepts the exact committed spelling of a successful
// reader. A private copy, a borrowed normalized lane, expanded NULs or
// a narrower prefix must each obtain evidence from their own producer.
func (v *PercentProjection) Lexical(p *LexicalPlan, data []byte) (LexicalFacts, int, int, bool) {
	if v == nil || !v.ok || p == nil || v.words == nil || v.words.plan != p || len(data) == 0 ||
		len(data) != len(v.data) || len(data) != v.words.width || &data[0] != &v.data[0] {
		return LexicalFacts{}, 0, 0, false
	}
	f, a, b := v.words.Facts()
	return f, a, b, true
}
