package ragel

import "errors"

// LexemeProjection binds token reductions to a word grammar. Decimal
// prefixes are unsigned and limited to a caller-specified number of digits.
// Subsequent exponent, fraction and sign decisions belong to the consumer.
type LexemeProjection struct {
	words        *LexemePlan
	digits       int
	alphanumeric bool
}

func CompileLexemeProjection(words *LexemePlan, decimalDigits int) (*LexemeProjection, error) {
	if words == nil || decimalDigits < 1 || decimalDigits > 19 {
		return nil, errors.New("ragel: invalid lexeme projection")
	}
	p := &LexemeProjection{words: words, digits: decimalDigits, alphanumeric: true}
	for i := 0; i < 128; i++ {
		if (syntaxBytes[i].kind == byteLetter || syntaxBytes[i].kind == byteDigit) && !words.Accepts(byte(i)) {
			p.alphanumeric = false
			break
		}
	}
	return p, nil
}

// LexemeWork is an optional cumulative work ledger. UsedBytes counts
// transitions avoided in the consumer, excluding any already-fed prefix.
// Each independent consumer contributes to Used*, including limit proofs.
// BorrowedFormUnits are direct track reads outside the span buffer.
// Overflow counts unretained spans, never a change to a parser budget.
type LexemeWork struct {
	FormUnits, UsedFormUnits, BorrowedFormUnits    int
	MappedWords, LogicalOnly                       int
	Words, Spaces, Decimals                        int
	ProjectedBytes, IndexedBytes                   int
	UsedWords, UsedSpaces, UsedDecimals, UsedBytes int
	Overflow, Skipped, Limited, Rejected           int
}

// A span carries only the two hash hints and the terminal state needed to
// resume a longer token. A decimal span uses raw for the prefix value.
type lexemeSpan struct {
	start, end int
	raw, fold  uint64
	state      uint16
	shape      LexemeShape
	kind       byte
}

const (
	spanWord byte = iota
	spanSpaces
	spanDecimal
	spanForm
)

// LexemeBuffer is caller-owned storage for a bounded forward projection.
// It never retains a source slice, a spelling or an observer. Reuse starts
// a new field and invalidates every earlier cursor.
type LexemeBuffer struct {
	spans [128]lexemeSpan
	epoch uint64
}

// LexemeField borrows one immutable source and optional index while its
// producer and consumer run. All coordinates are absolute half-open spans.
// Producers visit starts in increasing order. The zero value emits nothing.
type LexemeField struct {
	// A subscribed projection has no source reader. A lease and identity
	// authorize only the same physical field during its delivery.
	owner         *regionDelivery
	lease         uint64
	bound         FieldOrigin
	units         FormSpelling
	p             *LexemeProjection
	buf           *LexemeBuffer
	work          *LexemeWork
	src           []byte
	origin        []byte
	mapping       *Scratch
	form          []byte
	epoch         uint64
	base, next, n int
	runs          RunIndex
	run           int
	keys          fieldJSONKeys
}

// Begin starts a field. runs, when present, must belong to src and remain
// valid until the producer has finished. Unknown indexes use RunIndex{}.
// A nil buffer requests only the first consumer, without spelling facts.
func (p *LexemeProjection) Begin(src []byte, base int, runs RunIndex, buf *LexemeBuffer, work *LexemeWork) LexemeField {
	if p == nil || base < 0 || base > int(^uint(0)>>1)-len(src) {
		return LexemeField{}
	}
	if buf == nil {
		return LexemeField{p: p, src: src, base: base, next: base}
	}
	buf.epoch++
	if !p.alphanumeric || runs.n != len(src) {
		runs = RunIndex{}
	}
	return LexemeField{p: p, buf: buf, work: work, src: src, epoch: buf.epoch, base: base, next: base, runs: runs}
}

// BeginOutput binds a LexemeField directly to an active delivered RegionOutput's
// raw or normalized spelling without exposing byte slices outside package ragel.
func (p *LexemeProjection) BeginOutput(o RegionOutput, useNormalized bool, buf *LexemeBuffer, work *LexemeWork) (LexemeField, bool) {
	raw := o.activeRaw()
	if p == nil || raw == nil {
		return LexemeField{}, false
	}
	if useNormalized {
		return p.BeginNormalized(raw, 0, o.lane, buf, work)
	}
	var runs RunIndex
	if o.lane != nil {
		runs = o.lane.TrackRuns(TrackRaw)
	}
	return p.Begin(raw, 0, runs, buf, work), true
}

func (f *LexemeField) live() bool {
	return f != nil && f.p != nil && (f.buf == nil || f.buf.epoch == f.epoch) && (f.owner == nil || f.lease == f.owner.lease && f.bound.Owns(f.owner.activeData))
}

func (f *LexemeField) put(s lexemeSpan) {
	if f.buf == nil || s.start < f.next || s.end <= s.start || s.end-f.base > len(f.src) {
		return
	}
	if f.mapping != nil {
		if s.kind != spanWord {
			return
		}
		from, to, ok := f.mapping.TrackRawRange(TrackDecoded, s.start-f.base, s.end-f.base)
		if !ok || to-from != s.end-s.start || to > len(f.origin) || f.n > 0 && from+f.base < f.buf.spans[f.n-1].end {
			if f.work != nil {
				f.work.LogicalOnly++
			}
			return
		}
		f.next = s.end
		s.start, s.end = from+f.base, to+f.base
		if f.work != nil {
			f.work.MappedWords++
		}
	} else {
		f.next = s.end
	}
	if f.n == len(f.buf.spans) {
		if f.work != nil {
			f.work.Overflow++
		}
		return
	}
	f.buf.spans[f.n] = s
	f.n++
	if w := f.work; w != nil {
		w.ProjectedBytes += s.end - s.start
		switch s.kind {
		case spanForm:
			w.FormUnits++
		case spanWord:
			w.Words++
		case spanDecimal:
			w.Decimals++
		case spanSpaces:
			w.Spaces++
		}
	}
}

// indexedEnd advances the track index only forward. An accepted separator
// (e.g. '_') connects successive runs; the index alone is not a word.
func (f *LexemeField) indexedEnd(at int) int {
	for f.run < f.runs.Len() {
		_, end, _, ok := f.runs.Run(f.run)
		f.run++
		if !ok || end < at {
			continue
		}
		if end == len(f.src) || !f.p.words.Accepts(f.src[end]) {
			return end
		}
	}
	return at
}

// Word classifies one maximal run at start. The state used for the first
// consumer's class bits also supplies the continuation for the second.
// Its return values match LexemePlan.Prefix, including the relative length.
func (f *LexemeField) Word(start int) (int, uint64, uint32) { return f.word(start, nil) }
func (f *LexemeField) word(start int, keys *JSONKeyReader) (int, uint64, uint32) {
	if !f.live() || start < f.next || start-f.base >= len(f.src) {
		return 0, 0, 0
	}
	at := start - f.base
	p := f.p.words
	b := f.src[at:]
	if f.buf == nil {
		return p.prefix(b, keys)
	}
	if f.n == len(f.buf.spans) {
		n, c, h := p.prefix(b, keys)
		f.put(lexemeSpan{start: start, end: start + n})
		return n, c, h
	}
	indexed := 0
	if f.runs.a != nil {
		indexed = f.indexedEnd(at) - at
		if f.work != nil {
			f.work.IndexedBytes += indexed
		}
	}
	if f.mapping != nil {
		return f.mappedWord(at, b, indexed, keys)
	}
	// Keep both consumers' reductions local until the boundary. A dead
	// DFA stops reading transitions, but all three hashes still advance.
	raw, fold, shape := lexemeOffset64, lexemeOffset64, LexemeShape(0)
	table := p.class.next
	s := p.Start()
	n := 0
	for n < len(b) {
		c := b[n]
		info := p.spell[c]
		if info&lexemeAccepted == 0 && n >= indexed {
			break
		}
		if keys != nil {
			keys.push(c)
		}
		s = s.advance(table, c)
		raw, fold, shape = info.appendByte(c, raw, fold, shape)
		n++
	}
	f.put(lexemeSpan{start: start, end: start + n, kind: spanWord, raw: raw, fold: fold, state: s.state, shape: shape})
	classes, hash := p.Result(s)
	return n, classes, hash
}

// DecimalPrefix returns the value and length of at most limit leading
// digits without consuming a delimiter.
func DecimalPrefix(b []byte, limit int) (uint64, int) { return decimalPrefix(b, limit, nil) }
func decimalPrefix(b []byte, limit int, keys *JSONKeyReader) (uint64, int) {
	var value uint64
	i := 0
	for i < len(b) && i < limit && i < 19 && b[i]-'0' < 10 {
		if keys != nil {
			keys.push(b[i])
		}
		value = value*10 + uint64(b[i]-'0')
		i++
	}
	return value, i
}

// Decimal consumes the entire decimal run but retains only its bounded
// leading value. Its end never claims an uncomputed suffix.
func (f *LexemeField) Decimal(start int) int { return f.decimal(start, nil) }
func (f *LexemeField) decimal(start int, keys *JSONKeyReader) int {
	if !f.live() || start < f.next || start-f.base >= len(f.src) {
		return 0
	}
	b := f.src[start-f.base:]
	n := 0
	if f.mapping == nil && f.buf != nil && f.n < len(f.buf.spans) {
		var value uint64
		value, n = decimalPrefix(b, f.p.digits, keys)
		f.put(lexemeSpan{start: start, end: start + n, raw: value, kind: spanDecimal})
	} else if f.mapping == nil && f.work != nil {
		f.work.Overflow++
	}
	for n < len(b) && b[n]-'0' < 10 {
		if keys != nil {
			keys.push(b[n])
		}
		n++
	}
	return n
}

// SpacePrefix delimits only literal ASCII spaces. Other whitespace may
// have independent origin, line and transport semantics.
func SpacePrefix(b []byte) int {
	i := 0
	for i < len(b) && b[i] == ' ' {
		i++
	}
	return i
}

// Horizontal consumes spaces and tabs as one run and projects each
// literal space span. Tabs stay visible to the second grammar.
func (f *LexemeField) Horizontal(start int) int { return f.horizontal(start, nil) }
func (f *LexemeField) horizontal(start int, keys *JSONKeyReader) int {
	if !f.live() || start < f.next || start-f.base >= len(f.src) {
		return 0
	}
	b := f.src[start-f.base:]
	i := 0
	for i < len(b) {
		switch b[i] {
		case ' ':
			n := SpacePrefix(b[i:])
			if keys != nil {
				for j := 0; j < n; j++ {
					keys.push(' ')
				}
			}
			f.put(lexemeSpan{start: start + i, end: start + i + n, kind: spanSpaces})
			i += n
		case '\t':
			if keys != nil {
				keys.push('\t')
			}
			i++
		default:
			return i
		}
	}
	return i
}

// HasSpans reports whether this projection has facts for a consumer.
func (f *LexemeField) HasSpans() bool {
	return f.live() && (f.n > 0 || f.form != nil || f.units.Valid())
}

// LexemeCursor is a forward-only consumer of a projection. A chunk may
// use only facts fully visible inside its own byte and decoder budget.
type LexemeCursor struct {
	field         *LexemeField
	begin, end, i int
	form          attachedForm
}

// Cursor rejects a copy, a different view and stale storage even when
// bytes happen to compare equal. Call after the producer has finished.
func (f *LexemeField) Cursor(chunk []byte, start int) LexemeCursor {
	if f == nil {
		return LexemeCursor{}
	}
	// A delivered field lends only its identity to a bounded chunk.
	// Both its beginning and end must lie within the current lease.
	var valid bool
	var form attachedForm
	if f.owner != nil {
		valid = f.live() && start >= 0 && len(chunk) > 0 && start <= f.bound.width-len(chunk) && &chunk[0] == &f.owner.activeData[start]
		if valid {
			form = attachedForm{chunk, f.units}
		}
	} else {
		source := f.src
		if f.mapping != nil {
			source = f.origin
		}
		valid = f.live() && f.buf != nil && start >= f.base && len(chunk) != 0 && start-f.base <= len(source)-len(chunk) && &chunk[0] == &source[start-f.base]
	}
	if !valid {
		if f.work != nil {
			f.work.Rejected++
		}
		return LexemeCursor{}
	}
	// Independent consumers can enter at a later physical cut. Previously
	// consumed spans must not be counted as skips again. The table has a
	// fixed upper bound, including for streams of one-byte chunks.
	first := 0
	if start > f.base {
		for hi := f.n; first < hi; {
			mid := (first + hi) / 2
			if f.buf.spans[mid].start < start {
				first = mid + 1
			} else {
				hi = mid
			}
		}
	}
	return LexemeCursor{field: f, begin: start, end: start + len(chunk), i: first, form: form}
}

func (c *LexemeCursor) take(kind byte, start, at, remaining int) *lexemeSpan {
	if c == nil || !c.field.live() || start < c.begin || at < start || at >= c.end {
		return nil
	}
	f := c.field
	for c.i < f.n {
		s := &f.buf.spans[c.i]
		if s.start > start {
			break
		}
		c.i++
		if s.start != start || s.kind != kind || s.end <= at {
			if f.work != nil {
				f.work.Skipped++
			}
			continue
		}
		if s.end > c.end || s.end-at > remaining {
			if f.work != nil {
				f.work.Limited++
			}
			return nil
		}
		if w := f.work; w != nil {
			w.UsedBytes += s.end - at
			switch kind {
			case spanForm:
				w.UsedFormUnits++
			case spanWord:
				w.UsedWords++
			case spanDecimal:
				w.UsedDecimals++
			case spanSpaces:
				w.UsedSpaces++
			}
		}
		return s
	}
	return nil
}

// Word resumes the identical spelling [start,at) and reports the number of
// new bytes consumed. A zero length leaves the destination unchanged.
func (c *LexemeCursor) Word(dst *LexemeFacts, start, at, remaining int) int {
	s := c.take(spanWord, start, at, remaining)
	if s == nil {
		return 0
	}
	*dst = LexemeFacts{RawHash: s.raw, FoldHash: s.fold, Shape: s.shape, Match: LexemeMatch{plan: c.field.p.words, state: s.state}}
	return s.end - at
}

func (c *LexemeCursor) Spaces(at, remaining int) int {
	if s := c.take(spanSpaces, at, at, remaining); s != nil {
		return s.end - at
	}
	return 0
}

func (c *LexemeCursor) Decimal(at, remaining int) (uint64, int) {
	if s := c.take(spanDecimal, at, at, remaining); s != nil {
		return s.raw, s.end - at
	}
	return 0, 0
}
