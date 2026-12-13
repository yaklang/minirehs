package ragel

// SetSyntax enables optional structural summaries on streaming scans. It
// does not change the compiled program, lane ordering or lexical results.
// A zero configuration disables observation. Storage is local to this
// scratch and is reused across fields. Configure only between scans.
func (sc *Scratch) SetSyntax(opts SyntaxOptions) error {
	o, err := opts.limits()
	if err != nil {
		return err
	}
	if sc == nil {
		return errRegionState
	}
	sc.configureSyntax(o)
	return nil
}

func (sc *Scratch) configureSyntax(o SyntaxOptions) {
	if o.Languages == 0 {
		o.Field = FieldIdentity
	}
	sc.rawTrack.configureSyntax(o)
	o.Field = FieldIdentity
	sc.decTrack.configureSyntax(o)
	if !o.IncludeBase64 {
		o.Languages = 0
	}
	sc.b64Track.configureSyntax(o)
}

func (tr *trackRuntime) configureSyntax(o SyntaxOptions) {
	tr.lexer = syntaxLexer{}
	tr.fieldLex = fieldLexer{}
	if tr.grammar == nil {
		if o.Languages == 0 {
			return
		}
		tr.grammar = new(SyntaxState)
	}
	tr.grammar.opts = o
	tr.grammar.prepareField()
	tr.grammar.done = false
}

func (tr *trackRuntime) beginSyntax() {
	s := tr.grammar
	if s.opts.Languages != 0 {
		s.Reset()
		tr.lexer = s.lex
		tr.fieldLex = fieldLexer{mode: s.opts.Field}
	}
}

// TrackSyntax returns a borrowed summary in the coordinates of that
// track. Nil means it was not collected or the track was not present.
// Use NormRawRange before comparing a decoded event with a raw event.
// A Base64 track has its own coordinates and no such projection.
func (sc *Scratch) TrackSyntax(track TrackKind) *SyntaxSummary {
	if sc == nil || track > TrackBase64 || sc.rawTrack.lexer.limit == 0 {
		return nil
	}
	tr := sc.trackPtr(track)
	if tr == nil || tr.lexer.limit == 0 || tr.grammar == nil || !tr.grammar.done {
		return nil
	}
	return &tr.grammar.out
}

type regionSyntax struct {
	opts         SyntaxOptions
	selectRegion func(index int) bool
	plan         func(index int) SyntaxOptions
}

func (r *regionSyntax) active() bool { return r.opts.Languages != 0 || r.plan != nil }

// SetSyntax enables the same observer on selected regions. A nil selector
// observes all fields. The selector runs once per admitted input in its
// original order, before the batch is submitted. It receives the caller's
// index, not the scratch lane index. It must not reenter the scanner.
func (s *RegionScanner) SetSyntax(opts SyntaxOptions, selector func(int) bool) error {
	if s == nil || s.program == nil || s.visit != nil {
		return errRegionState
	}
	o, err := opts.limits()
	if err != nil {
		return err
	}
	if o.Languages == 0 {
		if s.syntax.active() {
			for _, sc := range s.lanes {
				if sc != nil {
					sc.configureSyntax(o)
				}
			}
		}
		s.syntax = regionSyntax{}
		return nil
	}
	s.syntax = regionSyntax{opts: o, selectRegion: selector}
	return nil
}

// SetSyntaxPlan selects a grammar set, encoding and budgets for each
// admitted field. It replaces SetSyntax. A nil plan disables collection.
// The callback has the same lifetime and ordering rules as the selector
// in SetSyntax. Invalid options abort the batch before its first visit.
func (s *RegionScanner) SetSyntaxPlan(plan func(index int) SyntaxOptions) error {
	if plan == nil {
		return s.SetSyntax(SyntaxOptions{}, nil)
	}
	if s == nil || s.program == nil || s.visit != nil {
		return errRegionState
	}
	s.syntax = regionSyntax{plan: plan}
	return nil
}

func (s *RegionScanner) selectSyntax(lanes []*Scratch) error {
	for i, sc := range lanes {
		o := s.syntax.opts
		if plan := s.syntax.plan; plan != nil {
			var err error
			o, err = plan(s.ids[i]).limits()
			if err != nil {
				return err
			}
		} else if selectRegion := s.syntax.selectRegion; selectRegion != nil && !selectRegion(s.ids[i]) {
			o.Languages = 0
		}
		if o.Languages == 0 {
			if sc.rawTrack.grammar == nil || sc.rawTrack.grammar.opts.Languages == 0 {
				continue
			}
		} else if st := sc.rawTrack.grammar; st != nil && st.opts == o {
			continue
		}
		sc.configureSyntax(o)
	}
	return nil
}
