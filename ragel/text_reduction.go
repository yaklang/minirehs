package ragel

// TextWord reports one maximal word in a declared view. Before and After
// are caller-defined separator classes. RawStart and RawEnd are the
// half-open source interval, including any escapes producing the word.
// Events remain provisional until the enclosing field commits.
type TextWord struct {
	WordFacts
	RawStart, RawEnd int
	Before, After    uint8
}

// Bounded per-reader word state, independent of the source lifetime.
type textReduction struct {
	plan                 *WordReduction
	word                 wordProjection
	start, source        int
	extra, before, after uint8
}

// StartPercentStream consumes the same case-preserving transfer as
// StartPercent. Emitted bytes flow to the grammar directly. No stored
// spelling, arbitrary offset lookup or Projection is available.
func (p *TextPlan) StartPercentStream(w *WordPlan, wire *PercentPlan) TextReader {
	r := p.StartPercent(w, wire, nil, nil)
	r.wire.transient = true
	return r
}

func (s *TextReader) drainWordBytes(visit func(WordSpan)) {
	w := &s.wire
	for i := uint8(0); i < w.emitCount; i++ {
		if x := &s.reduction; x.plan != nil && w.escapedWidth&(1<<i) != 0 {
			x.extra = 2
		}
		s.step(w.emission[i], visit)
	}
	w.emitCount, w.escapedWidth = 0, 0
}

// ObserveWords attaches projections to the existing maximal word
// boundaries. A materialized percent view uses its own offsets; use
// StartPercentStream for original spans with bounded storage.
func (s *TextReader) ObserveWords(p *WordReduction) error {
	if s.plan == nil || s.trigrams == nil || p == nil || s.reduction.plan != nil || s.done || s.RawBytes != 0 || s.status != 0 ||
		s.wire.view.plan != nil && !s.wire.transient || s.run.forms != nil {
		return errGrammarLifecycle
	}
	s.reduction.plan = p
	return nil
}

// FeedReduced gives the visitor detached facts only. The reader never
// stores the visitor or an input chunk. A nil visitor drops the events.
func (s *TextReader) FeedReduced(chunk []byte, final bool, visit func(TextWord)) GrammarStatus {
	x := &s.reduction
	if x.plan == nil {
		return Invalid
	}
	if visit == nil {
		return s.Feed(chunk, final, nil)
	}
	return s.Feed(chunk, final, func(w WordSpan) {
		visit(TextWord{WordFacts: x.word.result(x.plan, w, w.End, s.done), RawStart: x.start, RawEnd: x.source, Before: x.before, After: x.after})
	})
}
