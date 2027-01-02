package ragel

import "errors"

// RecordChunkSpec selects physical-line observations in addition to the
// transfer-decoded prefix. Marks sees all original octets, including
// opaque data and any unframed suffix. Bit zero also records its first
// match end. MaxLines bounds recovery. MaxDigits limits prefix decoding.
type RecordChunkSpec struct {
	Chunks              *ChunkPlan
	Marks               *LiteralMask
	MaxLines, MaxDigits int
}

type RecordChunkPlan struct {
	framing             ChunkPlan
	trailers            *PropertyPlan
	marks               *LiteralMask
	maxLines, maxDigits int
}

func CompileRecordChunkPlan(s RecordChunkSpec) (*RecordChunkPlan, error) {
	if s.Chunks == nil || s.Chunks.trailers == nil || s.Chunks.trailers.keys == nil || s.MaxLines <= 0 || s.MaxDigits <= 0 {
		return nil, errors.New("ragel: invalid chunk record plan")
	}
	// Trailer fields belong to the physical capture cursor, including
	// those following a recovered zero. Keep only framing in ChunkReader.
	p := &RecordChunkPlan{framing: *s.Chunks, trailers: s.Chunks.trailers, marks: s.Marks, maxLines: s.MaxLines, maxDigits: s.MaxDigits}
	p.framing.trailers = nil
	return p, nil
}

// RecordChunkTrailer is a physical field following the first literal
// zero line. It is evidence about a capture, not a committed wire trailer.
// A missing colon preserves the entire trimmed name and ends this scope.
type RecordChunkTrailer struct {
	NameStart, NameEnd int
	Class              Class
	Colon, SimpleName  bool
}

type RecordChunkFacts struct {
	First                            ChunkLine
	Next, LastNonSpace, FirstMarkEnd int
	MarksLo, MarksHi                 uint64
	Lines, Trailers, Chunks, Decoded int
	HasCR, ZeroExtension, Complete   bool
	Status                           GrammarStatus
}

// RecordChunkReader keeps at most one pending size and physical header.
// Only full, extension-free chunks within both caller budgets contribute
// decoded bytes and raw/derived spans. An uncertain size stops decoding,
// while the bounded physical cursor continues without rewinding.
type RecordChunkReader struct {
	p                                                *RecordChunkPlan
	transfer                                         ChunkReader
	f                                                RecordChunkFacts
	data                                             []byte
	spans                                            []GrammarSpan
	trailers                                         []RecordChunkTrailer
	h                                                nestedProperty
	line                                             int
	initial                                          [2]byte
	state                                            uint16
	cr, zero, badName, stopLines, stopTransfer, done bool
}

// Reset borrows data, spans and trailers until Done. All three lengths
// are hard budgets. Only data[:Facts().Decoded] is committed. A partial
// final chunk may have written to the remaining scratch. Keep the data
// buffer disjoint from input supplied to Feed.
func (r *RecordChunkReader) Reset(p *RecordChunkPlan, base int, data []byte, spans []GrammarSpan, trailers []RecordChunkTrailer) error {
	next, err := p.reader(base, data, spans, trailers)
	if err == nil {
		*r = next
	}
	return err
}

// Read consumes a complete capture with caller-owned, bounded output.
// It uses the incremental machine without retaining any result slices.
func (p *RecordChunkPlan) Read(src, data []byte, spans []GrammarSpan, trailers []RecordChunkTrailer) (RecordChunkFacts, error) {
	r, err := p.reader(0, data, spans, trailers)
	if err != nil {
		return RecordChunkFacts{}, err
	}
	if err = r.Feed(src, true); err != nil {
		return RecordChunkFacts{}, err
	}
	return r.Facts(), nil
}

func (p *RecordChunkPlan) reader(base int, data []byte, spans []GrammarSpan, trailers []RecordChunkTrailer) (RecordChunkReader, error) {
	if p == nil || len(data) == 0 {
		return RecordChunkReader{}, errGrammarLifecycle
	}
	if base < 0 {
		return RecordChunkReader{}, errGrammarOffset
	}
	r := RecordChunkReader{p: p, data: data, spans: spans, trailers: trailers, line: base,
		f: RecordChunkFacts{Next: base, LastNonSpace: base}}
	_ = r.transfer.Reset(&p.framing, base, len(data))
	r.transfer.startLine(base)
	return r, nil
}

func (r *RecordChunkReader) Status() GrammarStatus {
	st := r.f.Status
	if r.p != nil && !r.done {
		st |= Partial
		if !r.stopLines && r.line < r.f.Next || !r.stopTransfer && !r.transfer.Done() {
			st |= Pending
		}
	}
	return st
}

func (r *RecordChunkReader) Facts() RecordChunkFacts {
	f := r.f
	f.Status = r.Status()
	return f
}

func (r *RecordChunkReader) Done() bool { return r.done }

func (r *RecordChunkReader) Feed(src []byte, final bool) error {
	if r.p == nil || r.done {
		return errGrammarLifecycle
	}
	if len(src) > startUnset-r.f.Next {
		return errGrammarOffset
	}
	var e ChunkEvent
	for !r.stopTransfer && !r.transfer.Done() && (len(src) > 0 || final) {
		n, ok, err := r.transfer.next(src, final && len(src) == 0, &e, r)
		if err != nil {
			return err
		}
		src = src[n:]
		if ok {
			r.project(&e)
		}
	}
	for _, c := range src {
		r.observe(c)
	}
	f := &r.f
	f.Status |= r.transfer.facts.Status
	f.Complete = r.transfer.facts.Complete
	if final {
		if f.First.Next == 0 {
			l := r.transfer.line
			l.End, l.Next = f.Next, f.Next
			if r.transfer.cr {
				l.End--
			}
			l.BadSize = l.BadSize || l.Digits == 0
			l.Padded = r.transfer.leading || r.transfer.space && !l.Extension
			f.First = l
		}
		if !r.stopLines && r.line < f.Next {
			r.endLine(f.Next)
		}
		r.done = true
	}
	return nil
}

func (r *RecordChunkReader) project(e *ChunkEvent) {
	f := &r.f
	switch e.Kind {
	case ChunkSize:
		l := e.Line
		if f.First.Next == 0 {
			f.First = l
		}
		if l.Digits > r.p.maxDigits {
			f.Status |= Overflow
		}
		if l.BadSize || l.Extension || l.Digits > r.p.maxDigits {
			r.stopTransfer = true
			f.Status |= Invalid | Recovered
		} else if l.Size > 0 && (f.Chunks == len(r.spans) || l.Size > uint64(len(r.data)-f.Decoded)) {
			r.stopTransfer = true
			f.Status |= Overflow
		}
	case ChunkData:
		if r.transfer.remaining == 0 {
			r.spans[f.Chunks] = GrammarSpan{RawStart: r.transfer.line.Next, RawEnd: e.Data.RawEnd, Start: f.Decoded, End: e.Data.End}
			f.Chunks++
			f.Decoded = e.Data.End
		}
	}
}

// The transfer cursor has not inspected these bytes. Fold them directly
// into the derived view during their sole physical-line visit.
func (r *RecordChunkReader) payload(b []byte, off int) {
	dst := r.data[off : off+len(b)]
	for i, c := range b {
		dst[i] = c
		r.observe(c)
	}
}

func (r *RecordChunkReader) observe(c byte) {
	f := &r.f
	pos := f.Next
	f.Next++
	f.HasCR = f.HasCR || c == '\r'
	if !recordHTTPSpace(c) {
		f.LastNonSpace = f.Next
	}
	if m := r.p.marks; m != nil {
		var lo, hi uint64
		r.state, lo, hi = m.Step(r.state, c)
		f.MarksLo |= lo
		f.MarksHi |= hi
		if lo&1 != 0 && f.FirstMarkEnd == 0 {
			f.FirstMarkEnd = f.Next
		}
	}
	if r.stopLines {
		return
	}
	if f.Lines >= r.p.maxLines {
		f.Status |= Overflow
		r.stopLines = true
		return
	}
	if c == '\n' {
		r.endLine(pos)
		return
	}
	r.cr = c == '\r'
	if i := pos - r.line; i < len(r.initial) {
		r.initial[i] = c
	}
	if r.zero && r.h.Delimiter < 0 {
		space := recordHTTPSpace(c)
		if c != ':' && !space {
			r.badName = r.badName || pos != r.h.NameEnd || !recordHTTPNameByte(c)
		}
		r.h.put(r.p.trailers, pos, c, space)
	}
}

func (r *RecordChunkReader) endLine(end int) {
	if r.cr {
		end--
		r.cr = false
	}
	width := end - r.line
	f := &r.f
	f.Lines++
	if !r.zero {
		if width == 1 && r.initial[0] == '0' {
			r.zero = true
		}
		if width > 2 && r.initial[0] == '0' && r.initial[1] == ';' {
			f.ZeroExtension = true
		}
	} else if width == 0 {
		r.stopLines = true
	} else if f.Trailers >= min(len(r.trailers), r.p.framing.maxTrailers) {
		r.stopLines = true
		f.Status |= Overflow
	} else {
		h := &r.h
		r.trailers[f.Trailers] = RecordChunkTrailer{NameStart: h.NameStart, NameEnd: h.NameEnd,
			Class: h.Class, Colon: h.Delimiter >= 0, SimpleName: !r.badName && h.NameEnd > h.NameStart}
		f.Trailers++
		if h.Delimiter < 0 {
			r.stopLines = true
			f.Status |= Invalid | Recovered
		}
	}
	r.line = f.Next
	if r.zero && !r.stopLines {
		r.h.begin(r.line)
		r.badName = false
	}
}
