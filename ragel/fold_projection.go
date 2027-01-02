package ragel

// FoldToken describes a complete word in the output alphabet. The source
// interval runs from its first contributing symbol through the last one,
// including any internal elisions. Facts retain both case fingerprints.
type FoldToken struct {
	GrammarSpan
	Facts   LexemeFacts
	Changed bool
}

// FoldProjection subscribes to one derived view. Base is the position of
// the supplied source in its own coordinate space. If the input is already
// decoded, chain Origin with its upstream mapping to recover wire offsets.
// Origin runs once per output byte or elision (an empty output interval).
// Expansion bytes share the input interval. Events contain no input slices
// and are provisional until a complete, successful FoldResult.
//
// Lexemes provides whole-word matching, Words provides WordPlan trigrams.
// Neither is activated without its callback. Mask describes the exact full
// view. TrimMask and LowerTrimMask describe the ASCII-whitespace-trimmed
// view with original and ASCII-lowercased spelling, respectively.
type FoldProjection struct {
	Base    int
	Origin  func(GrammarSpan)
	Lexemes *LexemePlan
	Token   func(FoldToken)
	Words   *WordPlan
	Word    func(WordSpan)

	Trim                          GrammarSpan
	Mask, TrimMask, LowerTrimMask [4]uint64
	space                         uint64
	token                         FoldToken
	run                           wordRun
}

func (o *FoldProjection) reset() {
	o.Trim = GrammarSpan{}
	o.Mask, o.TrimMask, o.LowerTrimMask = [4]uint64{}, [4]uint64{}, [4]uint64{}
	o.space = 0
	o.token = FoldToken{}
	o.run = wordRun{}
}

func (o *FoldProjection) elide(pos, at, width int) {
	if o.Origin != nil {
		o.Origin(GrammarSpan{Start: pos, End: pos, RawStart: o.Base + at, RawEnd: o.Base + at + width})
	}
	o.token.Changed = true
}

func (o *FoldProjection) accept(c byte, pos, at, width int, changed bool, match LexemeMatch) {
	span := GrammarSpan{Start: pos, End: pos + 1, RawStart: o.Base + at, RawEnd: o.Base + at + width}
	if o.Origin != nil {
		o.Origin(span)
	}
	o.Mask[c>>6] |= 1 << (c & 63)
	if c == ' ' || c >= '\t' && c <= '\r' {
		if o.Trim.End != 0 {
			o.space |= 1 << c
		}
	} else {
		if o.Trim.End == 0 {
			o.Trim.Start, o.Trim.RawStart = pos, span.RawStart
		}
		o.Trim.End, o.Trim.RawEnd = pos+1, span.RawEnd
		o.TrimMask[0] |= o.space
		o.LowerTrimMask[0] |= o.space
		o.space = 0
		o.TrimMask[c>>6] |= 1 << (c & 63)
		fold := asciiLowerLUT[c]
		o.LowerTrimMask[fold>>6] |= 1 << (fold & 63)
	}
	if o.Words != nil && o.Word != nil {
		o.run.step(o.Words, c, pos, o.Word)
	}
	if o.Lexemes == nil || o.Token == nil {
		return
	}
	t := &o.token
	if !o.Lexemes.Accepts(c) {
		o.commit()
		return
	}
	if t.End == 0 {
		t.Start, t.RawStart = pos, span.RawStart
		t.Facts = o.Lexemes.StartFacts()
	}
	t.End, t.RawEnd = pos+1, span.RawEnd
	t.Changed = t.Changed || changed
	if match.plan == o.Lexemes {
		// The contextual rule already advanced this exact classifier.
		// Copy only the state. The token already owns its plan. Passing
		// the reader's plan pointer into a callback would also make
		// the caller's destination escape through the reader.
		t.Facts.Match.state = match.state
		t.Facts.project(c, o.Lexemes.spell[c])
	} else {
		t.Facts.PushASCII(c)
	}
}

func (o *FoldProjection) commit() {
	if o.token.End != 0 {
		o.Token(o.token)
	}
	o.token = FoldToken{}
}

func (o *FoldProjection) finish(r FoldResult) {
	if o.Trim.End == 0 {
		o.Trim = GrammarSpan{Start: r.Bytes, End: r.Bytes, RawStart: o.Base + r.Read, RawEnd: o.Base + r.Read}
	}
	o.commit()
	if o.Words != nil && o.Word != nil {
		o.run.commit(r.Bytes, o.Word)
	}
}

// StartLexical binds the output cursor before any input can arrive.
// Return the borrow as part of the reader value. It never escapes into
// a longer-lived mutable owner. Destination and cursor are exclusive
// until the caller has consumed the final layer.
func (p *FoldPlan) StartLexical(dst []byte, out *FoldProjection, lex *LexicalPlan, cursor *LexicalCursor) FoldReader {
	r := p.Start(dst, out)
	if lex == nil || cursor == nil || p == nil {
		r.result.Status = Invalid
		return r
	}
	cursor.Reset(lex)
	r.spelling = cursor
	return r
}

// ProjectLayer exposes results only after a successful final commit. The
// returned mask uses original output case and covers the untrimmed field.
func (r *FoldReader) ProjectLayer(p *LexicalPlan, s *OctetSelection, storage []byte) (LayerFacts, [4]uint64, bool) {
	if r == nil || !r.done || r.result.Status != 0 || r.spelling == nil || r.spelling.plan != p || p == nil || r.spelling.width != r.result.Bytes || r.result.Bytes == 0 {
		return LayerFacts{}, [4]uint64{}, false
	}
	f, a, b := r.spelling.Facts()
	v, ok := projectEmission(f, a, b, r.dst[:r.result.Bytes], r.seen, s, storage)
	return v, r.seen, ok
}
