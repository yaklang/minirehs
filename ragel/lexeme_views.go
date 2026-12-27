package ragel

// BeginNormalized joins the normalized input to the exact raw field used
// for this Scratch. The producer uses normalized positions and decisions,
// while Cursor accepts only the original field. Neither input nor Scratch
// may change until all consumers finish. A failed binding returns false.
func (p *LexemeProjection) BeginNormalized(raw []byte, base int, sc *Scratch, buf *LexemeBuffer, work *LexemeWork) (LexemeField, bool) {
	if sc == nil || !sc.Stats.HasDecoded || sc.Stats.BytesTotal != len(raw) || buf == nil || base < 0 || base > int(^uint(0)>>1)-len(raw) {
		return LexemeField{}, false
	}
	norm := sc.NormBytes()
	if len(norm) == 0 {
		return LexemeField{}, false
	}
	f := p.Begin(norm, base, sc.TrackRuns(TrackDecoded), buf, work)
	if !f.live() {
		return LexemeField{}, false
	}
	f.origin, f.mapping = raw, sc
	return f, true
}

func (f *LexemeField) putWord(x LexemeFacts, start, end int) {
	f.put(lexemeSpan{start: start, end: end, raw: x.RawHash, fold: x.FoldHash, state: x.Match.state, shape: x.Shape, kind: spanWord})
}

// mappedWord consumes each normalized symbol once. Only a literal,
// contiguous interval that differs at most by ASCII case can also be
// offered to the raw consumer. An escape or elision remains logical-only.
// The two DFA states share every identical transition, including after
// reconvergence. The fingerprints always use their own spelling.
func (f *LexemeField) mappedWord(at int, b []byte, indexed int, keys *JSONKeyReader) (int, uint64, uint32) {
	p := f.p.words
	from, to, ok := f.mapping.TrackRawRange(TrackDecoded, at, at+1)
	if !ok || to != from+1 {
		if f.work != nil {
			f.work.LogicalOnly++
		}
		return p.prefix(b, keys)
	}
	x := p.StartFacts()
	logical := p.Start()
	table := p.class.next
	n := 0
	for n < len(b) && (n < indexed || p.Accepts(b[n])) {
		c := b[n]
		if keys != nil {
			keys.push(c)
		}
		prev := logical.state
		logical = logical.advance(table, c)
		if ok && from+n < len(f.origin) {
			r := f.origin[from+n]
			info := p.spell[r]
			if info&lexemeAccepted == 0 || (r != c && byte(info) != c) {
				ok = false
			} else {
				if r == c && x.Match.state == prev {
					x.Match.state = logical.state
				} else if x.Match.state != 0 {
					x.Match.state = table[x.Match.state][r]
				}
				x.project(r, info)
			}
		} else {
			ok = false
		}
		n++
	}
	if ok {
		f.putWord(x, f.base+at, f.base+at+n)
	} else if f.work != nil {
		f.work.LogicalOnly++
	}
	classes, hash := p.Result(logical)
	return n, classes, hash
}

// SymbolWord reduces already decoded symbols. The logical word still
// accepts classified symbols across caller-defined joins. A later raw
// consumer only sees an uninterrupted, exact, one-byte spelling.
type SymbolWord struct {
	field       *LexemeField
	state       LexemeState
	facts       LexemeFacts
	start, next int
	exact       bool
}

// StartSymbolWord begins at the absolute offset of the first symbol.
// Symbol coordinates come from a SymbolCursor over this same field.
func (f *LexemeField) StartSymbolWord(start int) SymbolWord {
	if !f.live() || f.mapping != nil || start < f.base || start-f.base >= len(f.src) {
		return SymbolWord{}
	}
	w := SymbolWord{field: f, state: f.p.words.Start(), start: start, next: start, exact: f.buf != nil}
	if w.exact {
		w.facts = f.p.words.StartFacts()
	}
	return w
}

// Step leaves a non-word symbol with the enclosing cursor.
func (w *SymbolWord) Step(s Symbol) bool {
	f := w.field
	if !f.live() || !f.p.words.Step(&w.state, s.Byte) {
		return false
	}
	if w.exact {
		i := w.next - f.base
		if s.Source != SymbolRaw || s.Start != i || s.End != i+1 || i >= len(f.src) || s.Byte != f.src[i] {
			w.exact = false
		} else {
			w.facts.project(s.Byte, lexemeSpelling[s.Byte])
			w.next++
		}
	}
	return true
}

// Finish commits a word at an absolute boundary. A skipped final joiner
// prevents raw projection even if all other symbols were literal.
func (w *SymbolWord) Finish(end int) (uint64, uint32) {
	f := w.field
	if !f.live() {
		return 0, 0
	}
	if w.exact && end == w.next {
		w.facts.Match.state = w.state.state
		f.putWord(w.facts, w.start, end)
	} else if f.work != nil {
		f.work.LogicalOnly++
	}
	w.field = nil
	return f.p.words.Result(w.state)
}
