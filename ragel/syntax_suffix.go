package ragel

// SuffixView borrows a second interpretation of the raw field starting
// at SuffixStart. Returned coordinates (including mapping errors) are
// local to that suffix. Add the returned offset to raw coordinates to
// locate them in the enclosing field. The suffix observes the same
// committed bytes as the enclosing field, without a second scan.
// It has its own grammar, token, edit and depth budgets. MaxBytes is
// shared with the enclosing field. No view is reported for an empty
// suffix. The event callback and token reducer see only their original
// tracks.
func (s *SyntaxState) SuffixView(mode FieldEncoding) (FieldView, uint32, bool) {
	if s == nil || !s.done || s.opts.SuffixStart == 0 || s.opts.FieldAlternatives == 0 ||
		s.out.Bytes <= uint64(s.opts.SuffixStart) {
		return FieldView{}, 0, false
	}
	v, ok := s.alternatives.suffix.FieldView(mode)
	if !ok {
		return FieldView{}, 0, false
	}
	return v, uint32(s.opts.SuffixStart), true
}

// SuffixView has the lifetime of FieldView and uses raw-track coordinates.
// Only the enclosing track's raw byte stream feeds the suffix.
func (sc *Scratch) SuffixView(mode FieldEncoding) (FieldView, uint32, bool) {
	if sc == nil || sc.rawTrack.lexer.limit == 0 {
		return FieldView{}, 0, false
	}
	return sc.rawTrack.grammar.SuffixView(mode)
}

func (a *fieldAlternatives) resetSuffix(o SyntaxOptions) {
	a.skip = uint32(o.SuffixStart)
	o.MaxBytes -= o.SuffixStart
	o.SuffixStart = 0
	if a.suffix == nil {
		a.suffix = new(SyntaxState)
	}
	child := a.suffix
	if child.opts != o {
		child.opts = o
		child.prepareObservers(o)
	}
	child.Reset()
}

func (s *SyntaxState) pushWithSuffix(b byte, raw *syntaxLexer, declared *fieldLexer) {
	s.pushAlternatives(b, raw, declared)
	a := s.alternatives
	if a.skip > 0 {
		a.skip--
		return
	}
	g := a.suffix
	g.pushAlternatives(b, &g.lex, g.declaredLexer())
}

func (s *SyntaxState) finishSuffix() {
	from := uint64(s.opts.SuffixStart)
	if s.out.Bytes > from {
		g := s.alternatives.suffix
		// Account for the complete length even when MaxBytes stopped
		// both observers before EOF.
		g.bytes = s.out.Bytes - from
		g.Finish()
	}
}
