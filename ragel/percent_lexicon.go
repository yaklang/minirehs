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
	if !v.CoversLexicon(p, data) {
		return LexicalFacts{}, 0, 0, false
	}
	f, a, b := v.words.Facts()
	return f, a, b, true
}

// LayerFacts belongs to one nonempty committed spelling. Its ranges
// are view-relative. It carries no access to the parent text.
type LayerFacts struct {
	Lexical    LexicalFacts
	Start, End int
	Octets     OctetFacts
	Layers     uint8
}

// ProjectLayer consumes the facts emitted by the transport decoder. A
// conditional inner transform is bounded to two windows. storage must
// be independent of data and have space for both windows when activated.
// The caller can keep LayerFacts after reusing storage.
func (v *PercentProjection) ProjectLayer(p *LexicalPlan, data []byte, s *OctetSelection, storage []byte) (LayerFacts, bool) {
	f, a, b, ok := v.Lexical(p, data)
	if !ok {
		return LayerFacts{}, false
	}
	return projectEmission(f, a, b, v.data, v.mask, s, storage)
}

func projectEmission(f LexicalFacts, a, b int, data []byte, mask [4]uint64, s *OctetSelection, storage []byte) (LayerFacts, bool) {
	out := LayerFacts{Lexical: f, Start: a, End: b}
	if s == nil || a == b || !s.enabled(TrackTrimStats{TrimLen: b - a, FirstByte: data[a]}, mask) {
		return out, true
	}
	if s.plan == nil || len(storage) < 2*s.plan.window {
		return LayerFacts{}, false
	}
	w := s.plan.window
	var first, second OctetCursor
	first.Subscribe(s.plan)
	x, ok := first.Prefix(s.plan.decoder, storage[:w], data[a:b])
	if !ok {
		return LayerFacts{}, false
	}
	out.Octets, ok = first.Facts(s.plan)
	out.Layers = 1
	if !ok || !out.Octets.Repeat {
		return out, ok
	}
	clipped := out.Octets.Clipped
	second.Subscribe(s.plan)
	if _, ok = second.Prefix(s.plan.decoder, storage[w:2*w], x); !ok {
		return LayerFacts{}, false
	}
	out.Octets, ok = second.Facts(s.plan)
	out.Octets.Clipped = out.Octets.Clipped || clipped
	out.Layers = 2
	return out, ok
}

// CoversLexicon tests identity without touching the spelling or computing
// a derived transform. It is useful for consumers with several URI policies.
func (v *PercentProjection) CoversLexicon(p *LexicalPlan, data []byte) bool {
	return v != nil && v.ok && p != nil && v.words != nil && v.words.plan == p && len(data) > 0 && len(data) == len(v.data) && len(data) == v.words.width && &data[0] == &v.data[0]
}
