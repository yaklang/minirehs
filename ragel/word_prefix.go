package ragel

// prefixWordRun adds an optional prefix DFA to the word boundaries of a
// text or segment grammar. Only the committed output alphabet drives it.
// Keep wordRun itself unchanged for callers with no prefix subscription.
type prefixWordRun struct {
	wordRun
	forms   *ASCIIClassifier
	bits    uint64
	state   uint16
	stopped bool
}

func (s *prefixWordRun) bind(forms *ASCIIClassifier, rawBytes int) bool {
	if forms == nil || len(forms.next) < 2 {
		return false
	}
	if s.forms != nil {
		return s.forms == forms
	}
	if rawBytes != 0 {
		return false
	}
	s.forms = forms
	s.state, s.bits = 1, forms.output[1]
	return true
}

func (s *prefixWordRun) advance(c byte) {
	if s.state != 0 {
		s.state = s.forms.next[s.state][c]
		s.bits |= s.forms.output[s.state]
	}
}

// Deliver all prefix classes (including any empty match) before reset.
// A dead prefix never suppresses the remaining tags or trigram hits.
func (s *prefixWordRun) delimit(pos int, visit func(WordSpan)) {
	s.wordRun.delimit(pos, visit)
	if s.forms != nil && !s.stopped {
		s.state, s.bits = 1, s.forms.output[1]
	}
}

// The existing readers set done immediately before committing the EOF
// word. A delimiter, even at the very end of a chunk, is never EOF.
func (s *prefixWordRun) observer(done *bool, visit func(WordFacts) bool) func(WordSpan) {
	if visit == nil || s.stopped {
		return nil
	}
	return func(span WordSpan) {
		if !s.stopped && !visit(WordFacts{WordSpan: span, Prefix: s.bits, Final: *done}) {
			s.stopped, s.state = true, 0
		}
	}
}

// FeedWordPrefixes is Feed with WordSpan, Prefix and Final outputs for
// each original-case word. Bind the same compiled classifier from the
// first chunk. With no WordPlan the reader emits no word events. Returning
// false from visit stops only this subscription for the rest of the field.
// Stopped is sticky across cuts. Transport and grammar continue to produce
// the ordinary Feed status. Events are provisional until field commit.
func (s *TextReader) FeedWordPrefixes(chunk []byte, final bool, forms *ASCIIClassifier, visit func(WordFacts) bool) (stopped bool, status GrammarStatus) {
	if s.trigrams == nil {
		return false, s.Feed(chunk, final, nil)
	}
	if s.reduction.plan != nil || !s.run.bind(forms, s.RawBytes) {
		return s.run.stopped, Invalid
	}
	status = s.Feed(chunk, final, s.run.observer(&s.done, visit))
	return s.run.stopped, status
}

// FeedWordPrefixes is Feed with the same prefix contract as TextReader.
// Only bytes accepted by the segment production reach a word.
func (s *SegmentReader) FeedWordPrefixes(raw, dst []byte, final bool, forms *ASCIIClassifier, visit func(WordFacts) bool) (stopped bool, status GrammarStatus) {
	if s.words == nil {
		return false, s.Feed(raw, dst, final, nil)
	}
	if !s.word.bind(forms, s.RawBytes) {
		return s.word.stopped, Invalid
	}
	status = s.Feed(raw, dst, final, s.word.observer(&s.done, visit))
	return s.word.stopped, status
}

// FeedWordPrefixes observes the segment production's word events in the
// emitted view. A list error does not interrupt the separate wire cursor.
func (x *SegmentField) FeedWordPrefixes(chunk []byte, final bool, forms *ASCIIClassifier, visit func(WordFacts) bool) (stopped bool, status GrammarStatus) {
	s := &x.Parts
	if s.words == nil {
		return false, x.Feed(chunk, final, nil)
	}
	if !s.word.bind(forms, s.RawBytes) {
		return s.word.stopped, Invalid
	}
	status = x.Feed(chunk, final, s.word.observer(&s.done, visit))
	return s.word.stopped, status
}
