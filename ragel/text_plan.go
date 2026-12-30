package ragel

import "errors"

// TextSpec selects whole-view forms and the same exact, prefix, suffix,
// substring and boundary terms as Schema. A caller may also bind its
// trigram vocabulary at field start. A rejected form never stops the
// other independent facts or the transport projection.
type TextSpec struct {
	// Brackets, when nonempty, is the explicit opening and closing
	// byte pair. Balance is lexical and independent of quoting.
	Brackets string
	// WordStats requests count and adjacent-pair outputs from the
	// supplied WordPlan, including pairs that cross run boundaries.
	WordStats bool
	Forms     *ASCIIClassifier
	Words     []Word
}

// TextPlan is immutable. It borrows a compiled DFA, never input bytes.
type TextPlan struct {
	declarations []Word // immutable input for linked track subscriptions
	open, close  byte
	wordStats    bool
	forms        *ASCIIClassifier
	lex          grammarLexicon
	contains     *literalPositions
	fields       *[2]fieldPositions
}

// WithForms specializes the whole-view classifier without compiling the
// lexicon again. The original plan is unchanged.
func (p *TextPlan) WithForms(forms *ASCIIClassifier) (*TextPlan, error) {
	if p == nil || forms == nil || len(forms.next) < 2 {
		return nil, errors.New("ragel: expected a plan and an initialized text classifier")
	}
	q := *p
	q.forms = forms
	return &q, nil
}

func CompileTextPlan(s TextSpec) (*TextPlan, error) {
	if s.Forms != nil && len(s.Forms.next) < 2 {
		return nil, errors.New("ragel: uninitialized text classifier")
	}
	p := &TextPlan{forms: s.Forms, wordStats: s.WordStats, declarations: append([]Word(nil), s.Words...)}
	if s.Brackets != "" {
		if len(s.Brackets) != 2 || s.Brackets[0] == s.Brackets[1] {
			return nil, errors.New("ragel: expected distinct opening and closing bytes")
		}
		p.open, p.close = s.Brackets[0], s.Brackets[1]
	}
	if err := p.lex.declare(s.Words); err != nil {
		return nil, err
	}
	// A small set of substring terms needs no boundary, prefix or
	// suffix state. Compile exact and folded positions in one register.
	if p.lex.ids != 0 && p.lex.ids == p.lex.modes[WordContains] {
		total := 0
		for _, w := range s.Words {
			total += len(w.Text)
		}
		if total <= 64 {
			p.contains = new(literalPositions)
			for _, w := range s.Words {
				p.contains.appendWord(w.Text, int(w.ID-1), w.FoldASCII)
			}
			return p, nil
		}
	}
	if p.lex.ids != p.lex.modes[WordContains] {
		p.fields = buildFieldPositions(s.Words)
		if p.fields != nil {
			return p, nil
		}
	}
	p.lex.build(s.Words)
	return p, nil
}

// TextReader observes bytes as they are emitted. Words, Classes, Forms
// and Mask are final only after a successful last Feed. Word callbacks
// are provisional and receive offsets in the emitted view.
type TextReader struct {
	reduction textReduction
	// Depth is signed. MinDepth exposes a premature close even if a
	// later opening would make the final net balance appear valid.
	Depth, MinDepth, MaxDepth, Opens int
	Count                            int
	Pairs                            byte
	prevPair                         uint16
	plan                             *TextPlan
	column                           *ColumnReader
	trigrams                         *WordPlan
	run                              prefixWordRun
	match                            wordState
	positions, positions2            uint64
	wire                             requestValueState
	status                           GrammarStatus
	form                             uint16
	wireForm                         uint16
	wireForms                        *ASCIIClassifier
	WireForms                        uint64
	folded                           []byte
	done                             bool
	RawBytes, Bytes                  int
	Mask                             [4]uint64
	Words, Forms                     uint64
	Classes                          Class
}

func (p *TextPlan) Start(w *WordPlan) TextReader {
	return TextReader{plan: p, trigrams: w, form: 1}
}

// StartPercent projects one permissive, case-preserving layer and applies
// this plan to its output. Strict readers call Projection().Read with
// their own policy. The storage must not alias input. Pass nil for an
// unused origin table, or supply one entry per output byte to enable Span
// within the 16384-byte source window.
func (p *TextPlan) StartPercent(w *WordPlan, wire *PercentPlan, dst []byte, origin []uint16) TextReader {
	r := p.Start(w)
	if wire == nil || wire.options != (PercentOptions{AllowMalformed: true, PlusAsSpace: wire.options.PlusAsSpace, EscapedPlusAsSpace: wire.options.EscapedPlusAsSpace}) {
		r.status = Invalid
		return r
	}
	r.wire.begin(wire, 0, dst, origin)
	r.wire.omitOffsets = origin == nil
	return r
}

// ObserveSpelling optionally recognizes forms on the source and writes
// a second ASCII-folded output while StartPercent emits the original
// case. Call before the first Feed. Both outputs have the same coordinates.
// Buffers must be disjoint. A nil output disables folding. A short buffer
// returns Overflow from Feed. Only committed fields may use WireForms.
func (s *TextReader) ObserveSpelling(forms *ASCIIClassifier, folded []byte) error {
	if s.wire.transient && folded != nil || s.wire.view.plan == nil || s.RawBytes != 0 || s.done || s.status != 0 || forms != nil && len(forms.next) < 2 {
		return errGrammarLifecycle
	}
	s.wireForms, s.wireForm, s.folded = forms, 1, folded
	return nil
}

// WordSource maps a word already issued to the current callback. Until
// final commit, this span and all word facts are provisional. A subsequent
// incomplete or invalid field cannot certify the prefix.
func (s *TextReader) WordSource(word WordSpan) (GrammarSpan, bool) {
	a, b := word.Start, word.End
	if s.plan == nil || s.status&Overflow != 0 || a < 0 || b <= a || b > s.Bytes {
		return GrammarSpan{}, false
	}
	if s.wire.view.plan == nil {
		return GrammarSpan{Start: a, End: b, RawStart: a, RawEnd: b}, true
	}
	o := s.wire.origin
	if b > len(o) {
		return GrammarSpan{}, false
	}
	end := int(o[b-1]&requestOffset) + 1
	if o[b-1]&requestEscape != 0 {
		end += 2
	}
	return GrammarSpan{Start: a, End: b, RawStart: int(o[a] & requestOffset), RawEnd: end}, true
}

// Publish the optional folded spelling before any word callback.
// The lexical projections always consume the original case.
func (s *TextReader) projectedByte() byte {
	c := s.wire.view.data[s.Bytes]
	if s.folded != nil {
		if s.Bytes >= len(s.folded) {
			s.wire.Status |= Overflow
		} else {
			s.folded[s.Bytes] = asciiLowerLUT[c]
		}
	}
	return c
}

func (s *TextReader) step(c byte, visit func(WordSpan)) {
	if x := s.column; x != nil && x.forked {
		x.pushView(c, s.Bytes)
	}
	p := s.plan
	if s.form != 0 && p.forms != nil {
		s.form = p.forms.next[s.form][c]
	}
	if t := p.contains; t != nil {
		s.positions = (s.positions<<1 | t.starts) & t.accept[c]
		if s.positions&t.ends != 0 {
			hits, _ := t.outputs(s.positions)
			s.Words |= hits
		}
	} else if p.fields != nil {
		s.stepFieldWords(c)
	} else if p.lex.ids != 0 {
		s.Words |= s.match.textStep(&p.lex, c, s.Bytes, s.Words)
	}
	if p.open != p.close {
		switch c {
		case p.open:
			s.Opens++
			s.Depth++
			s.MaxDepth = max(s.MaxDepth, s.Depth)
		case p.close:
			s.Depth--
			s.MinDepth = min(s.MinDepth, s.Depth)
		}
	}
	if w := s.trigrams; w != nil {
		e := w.alphabet[c]
		if p.wordStats {
			s.Count += e.count()
			if s.prevPair != 0 {
				s.Pairs |= w.second[s.prevPair-1][c]
			}
			s.prevPair = e.row()
		}
		if !s.run.extend(w, e) {
			if x := &s.reduction; x.plan != nil {
				x.after = x.plan.spec.Separators[c]
			}
			s.run.delimit(s.Bytes, visit)
			if x := &s.reduction; x.plan != nil {
				x.before = x.after
			}
		} else {
			s.run.advance(c)
			if x := &s.reduction; x.plan != nil {
				pos := s.Bytes - s.run.span.Start
				if pos == 0 {
					x.start = x.source
				}
				x.word.advance(x.plan, c, pos, true)
			}
		}
		if x := &s.reduction; x.plan != nil {
			x.source += 1 + int(x.extra)
			x.extra = 0
		}
	}
	s.Bytes++
}

// Feed accepts arbitrary cuts. Invalid|Recovered denotes a malformed
// spelling preserved by the permissive wire policy. Overflow invalidates
// the projection. A caller must not admit an incomplete prefix.
func (s *TextReader) Feed(chunk []byte, final bool, visit func(WordSpan)) GrammarStatus {
	if s.plan == nil || s.done || s.status == Invalid {
		return Invalid
	}
	if len(chunk) > int(^uint(0)>>1)-s.RawBytes {
		s.status |= Overflow
		s.done = true
		return s.status
	}
	s.RawBytes += len(chunk)
	if w := &s.wire; w.view.plan != nil {
		for _, c := range chunk {
			if x := s.column; x != nil {
				x.pushSource(c)
			}
			if s.wireForm != 0 && s.wireForms != nil {
				s.wireForm = s.wireForms.next[s.wireForm][c]
			}
			// Text projections that do not request source offsets need
			// neither an assignment key nor a second source alphabet.
			// Emit ordinary bytes straight into the view and grammar.
			// Leave all escapes, pending and exceptional bytes to the
			// transport state so a split triplet has exactly one owner.
			if w.omitOffsets && w.pending == 0 && c != '%' && c != '+' && c != 0 &&
				s.folded == nil && s.Bytes < len(w.data) && w.Status&Overflow == 0 {
				w.RawEnd++
				w.data[s.Bytes] = c
				if w.view.words != nil {
					w.view.words.Push(c)
				}
				w.view.data = w.data[:s.Bytes+1]
				w.view.mask[c>>6] |= uint64(1) << (c & 63)
				s.step(c, visit)
				continue
			}
			w.put(c)
			if w.transient {
				s.drainWordBytes(visit)
				continue
			}
			// A malformed escape releases at most two pending bytes
			// followed by the current byte. No emitted byte is replayed.
			for s.Bytes < len(w.view.data) {
				s.step(s.projectedByte(), visit)
			}
		}
		if final {
			if w.transient {
				w.flush(w.RawEnd - w.RawStart)
				s.drainWordBytes(visit)
			} else {
				w.finish()
			}
			for s.Bytes < len(w.view.data) {
				s.step(s.projectedByte(), visit)
			}
			s.Mask = w.view.mask
		}
		s.status = w.Status
		if w.pending != 0 {
			return s.status | Partial | Pending
		}
	} else {
		for _, c := range chunk {
			if x := s.column; x != nil {
				if x.subscriber != nil {
					x.nextSource(c)
				}
				x.raw.put(c)
			}
			s.Mask[c>>6] |= 1 << (c & 63)
			s.step(c, visit)
		}
	}
	if !final {
		return s.status | Partial
	}
	s.done = true
	if s.status&Overflow != 0 {
		return s.status
	}
	if s.trigrams != nil {
		if s.reduction.plan != nil {
			s.reduction.after = 0
		}
		s.run.commit(s.Bytes, visit)
	}
	if s.plan.forms != nil {
		s.Forms = s.plan.forms.output[s.form]
	}
	if s.wireForms != nil {
		s.WireForms = s.wireForms.output[s.wireForm]
	}
	if p := s.plan.fields; p != nil {
		s.Words |= p[0].wordBits(s.positions&p[0].terminal) | p[1].wordBits(s.positions2&p[1].terminal)
	} else {
		s.Words |= s.match.right | s.match.suffix
	}
	s.Classes = s.plan.lex.classify(s.Words)
	if x := s.column; x != nil && x.subscriber != nil {
		r := x.subscriber
		x.subscriber = nil
		if s.status == 0 {
			if x.expected != x.offset {
				s.status = Invalid
			} else {
				r.EndRegion()
			}
		}
	}
	return s.status
}

// Projection is empty until commit. The result borrows the caller's dst.
func (s *TextReader) Projection() PercentProjection {
	if s.wire.transient || !s.done || s.status&Overflow != 0 {
		return PercentProjection{}
	}
	return s.wire.view
}

// Span returns the input interval of a committed output interval.
func (s *TextReader) Span(start, end int) (GrammarSpan, bool) {
	if !s.done || s.status&Overflow != 0 || start < 0 || end < start || end > s.Bytes {
		return GrammarSpan{}, false
	}
	if s.wire.view.plan == nil {
		return GrammarSpan{Start: start, End: end, RawStart: start, RawEnd: end}, true
	}
	if s.wire.omitOffsets {
		return GrammarSpan{}, false
	}
	return s.wire.Span(start, end)
}
