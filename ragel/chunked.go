package ragel

import (
	"bytes"
	"errors"
)

// ChunkSpec declares trailer roles. A nil Trailers selects framing only.
// MaxTrailers bounds the number of delivered fields (default 256). Once
// exhausted the reader still follows the frame to its exact end.
// BlockSyntax describes a run of length-prefixed blocks. Prefix and End
// terminate each length and block. A zero length introduces final properties.
// Suffix recognizes metadata after Separator. NonASCII is an optional
// representative class for opaque octets accepted by that recognizer.
type BlockSyntax struct {
	Prefix, End, Separator, NonASCII    byte
	Radix                               int
	Padding, Leading, AdditionalPadding string
	Suffix                              *ASCIIClassifier
}

type ChunkSpec struct {
	Syntax      BlockSyntax
	Trailers    *PropertyPlan
	MaxTrailers int
}

type ChunkPlan struct {
	syntax           BlockSyntax
	radix            uint64
	pad, lead, extra [256]bool
	marker           [5]byte
	trailers         *PropertyPlan
	maxTrailers      int
}

func CompileChunkPlan(s ChunkSpec) (*ChunkPlan, error) {
	if s.MaxTrailers < 0 {
		return nil, errors.New("ragel: invalid trailer budget")
	}
	if s.MaxTrailers == 0 {
		s.MaxTrailers = 256
	}
	v := s.Syntax
	if v.Radix < 2 || v.Radix > 16 || v.End == v.Prefix || v.Separator == v.End || v.Separator == v.Prefix || v.NonASCII >= 128 ||
		v.Suffix != nil && (len(v.Suffix.output) < 2 || v.Suffix.maxLenLimit != 0) {
		return nil, errors.New("ragel: invalid block spec")
	}
	p := &ChunkPlan{syntax: v, trailers: s.Trailers, maxTrailers: s.MaxTrailers, radix: uint64(v.Radix),
		marker: [5]byte{v.Prefix, v.End, '0', v.Prefix, v.End}}
	for i := range len(v.Padding) {
		p.pad[v.Padding[i]] = true
	}
	for i := range len(v.Leading) {
		p.lead[v.Leading[i]] = true
	}
	for i := range len(v.AdditionalPadding) {
		p.extra[v.AdditionalPadding[i]] = true
	}
	return p, nil
}

type ChunkKind uint8

const (
	ChunkSize ChunkKind = iota + 1
	ChunkData
	ChunkTrailer
)

// ChunkLine describes a terminated size line. Size is usable unless
// BadSize is set. Digits excludes padding and the extension. Zeroes
// counts just the leading zeroes. End excludes CRLF (or a bare LF).
type ChunkLine struct {
	Start, End, Next                                               int
	Size                                                           uint64
	Digits, Zeroes                                                 int
	Padded, BadSize, SizeOverflow, Extension, BadExtension, BareLF bool
}

// ChunkEvent commits a size, a contiguous payload fragment from the
// current input, or one trailer field. Data.RawStart/RawEnd are absolute
// wire positions. Data.Start/End address the transfer-decoded entity.
// Fragments of a chunk can be coalesced by contiguous wire positions.
// The zero line is a ChunkSize. The final blank line is not a trailer.
type ChunkEvent struct {
	Kind    ChunkKind
	Line    ChunkLine
	Data    GrammarSpan
	Trailer PropertyEvent
	Status  GrammarStatus
}

type ChunkFacts struct {
	Start, Next, Decoded, Chunks, Trailers     int
	LeadingSpace, BadSeparator, Last, Complete bool
	Truncated, DataLimited, TrailerLimited     bool
	Status                                     GrammarStatus
}

type chunkPhase uint8

const (
	chunkLead chunkPhase = iota
	chunkLine
	chunkBytes
	chunkCR
	chunkLF
	chunkHeaders
	chunkDone
)

// ChunkReader consumes one transfer coding. It owns no input or output
// buffers. A size or field is committed once, even across a CR/LF split.
type ChunkReader struct {
	plan           *ChunkPlan
	facts          ChunkFacts
	limit          int
	remaining      uint64
	phase          chunkPhase
	cr             bool
	line           ChunkLine
	ext            uint16
	space, leading bool
	header         nestedProperty
}

// Reset sets the absolute wire base and a positive derived byte budget.
// The budget also bounds delivered data fragments and nonzero size
// events. A terminal zero at the exact byte limit is still observable.
func (r *ChunkReader) Reset(p *ChunkPlan, start, maxBytes int) error {
	if p == nil || maxBytes <= 0 {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	*r = ChunkReader{plan: p, limit: maxBytes, facts: ChunkFacts{Start: start, Next: start}}
	return nil
}

func (r *ChunkReader) Done() bool { return r.phase == chunkDone }

func (r *ChunkReader) Status() GrammarStatus {
	s := r.facts.Status
	if r.plan != nil && !r.Done() {
		s |= Partial
		if r.phase != chunkLead && (r.phase != chunkHeaders || r.facts.Next != r.header.Start) {
			s |= Pending
		}
	}
	return s
}

func (r *ChunkReader) Facts() ChunkFacts {
	f := r.facts
	f.Status = r.Status()
	return f
}

// Next consumes through at most one event. Advance by used and call
// again with the remaining suffix and the same final flag until exhausted
// or Done. A final empty call resolves a pending EOF. The suffix after a
// complete message or an undecipherable size belongs to the caller.
// No guessed size can turn that suffix into another chunk.
func (r *ChunkReader) Next(src []byte, final bool, out *ChunkEvent) (used int, ok bool, err error) {
	return r.next(src, final, out, nil)
}

// Wire syntax observes control bytes. The capture grammar additionally
// tracks physical lines and opaque payload spans in its own reader.
// Neither changes framing for a plain ChunkReader.
func (r *ChunkReader) next(src []byte, final bool, out *ChunkEvent, capture *RecordChunkReader) (used int, ok bool, err error) {
	if r.plan == nil || out == nil || r.Done() {
		return 0, false, errGrammarLifecycle
	}
	f := &r.facts
	if len(src) > int(^uint(0)>>1)-f.Next {
		return 0, false, errGrammarOffset
	}
	for used < len(src) && !r.Done() {
		if r.phase == chunkBytes {
			n := int(min(r.remaining, uint64(len(src)-used)))
			take := min(n, r.limit-f.Decoded)
			if n > take {
				f.Status |= Overflow
				f.DataLimited = true
			}
			start := f.Next
			if capture != nil {
				capture.payload(src[used:used+n], f.Decoded)
			}
			f.Next += n
			used += n
			r.remaining -= uint64(n)
			if r.remaining == 0 {
				r.phase = chunkCR
			}
			if take != 0 {
				*out = ChunkEvent{Kind: ChunkData, Data: GrammarSpan{RawStart: start, RawEnd: start + take, Start: f.Decoded, End: f.Decoded + take}}
				f.Decoded += take
				ok = true
				break
			}
			continue
		}
		c := src[used]
		pos := f.Next
		if capture != nil {
			capture.observe(c)
		}
		f.Next++
		used++
		switch r.phase {
		case chunkLead:
			if r.plan.lead[c] {
				f.LeadingSpace = true
				f.Status |= Invalid | Recovered
				continue
			}
			r.startLine(pos)
		case chunkCR, chunkLF:
			if r.phase == chunkCR && c == r.plan.syntax.Prefix {
				r.phase = chunkLF
				continue
			}
			if c != r.plan.syntax.End || r.phase == chunkCR {
				f.BadSeparator = true
				f.Status |= Invalid | Recovered
			}
			if c == r.plan.syntax.End {
				r.startLine(pos + 1)
				continue
			}
			// A missing CRLF must not consume the next size digit.
			r.startLine(pos)
		case chunkHeaders:
			if r.trailerByte(c, pos, out) {
				ok = true
			}
			if !ok {
				continue
			}
		}
		if r.phase == chunkLine {
			if c == r.plan.syntax.End {
				ok = r.commitLine(pos, out)
			} else {
				if r.cr {
					if capture != nil {
						r.sizeByte(' ')
					} else {
						r.sizeByte(r.plan.syntax.Prefix)
					}
				}
				r.cr = c == r.plan.syntax.Prefix
				if !r.cr {
					if capture != nil && r.plan.extra[c] {
						c = ' '
					}
					r.sizeByte(c)
				}
			}
		}
		if ok {
			break
		}
	}
	if final && used == len(src) && !r.Done() {
		f.Truncated = true
		f.Status |= Partial | Invalid
		if r.phase == chunkBytes && f.Decoded == r.limit {
			f.DataLimited = true
			f.Status |= Overflow
		}
		r.phase = chunkDone
	}
	return used, ok, nil
}

func (r *ChunkReader) startLine(pos int) {
	r.line = ChunkLine{Start: pos}
	r.ext = 1
	r.phase, r.cr, r.space, r.leading = chunkLine, false, false, false
}

func (r *ChunkReader) sizeByte(c byte) {
	l := &r.line
	if l.Extension {
		r.ext = r.plan.suffixNext(r.ext, c)
		return
	}
	if c == r.plan.syntax.Separator {
		l.Extension = true
		return
	}
	if r.plan.pad[c] {
		r.space = true
		r.leading = r.leading || l.Digits == 0
		return
	}
	v := unhexByte(c)
	if v < 0 || int(v) >= r.plan.syntax.Radix || (r.space && l.Digits > 0) {
		l.BadSize = true
	}
	r.space = false
	if l.BadSize {
		return
	}
	if v == 0 && l.Digits == l.Zeroes {
		l.Zeroes++
	}
	l.Digits++
	if l.Size > (1<<63-1-uint64(v))/r.plan.radix {
		l.BadSize, l.SizeOverflow = true, true
		return
	}
	l.Size = l.Size*r.plan.radix + uint64(v)
}

func (r *ChunkReader) commitLine(pos int, out *ChunkEvent) bool {
	f, l := &r.facts, &r.line
	l.End, l.Next = pos, pos+1
	l.BareLF = !r.cr
	if r.cr {
		l.End--
		r.cr = false
	}
	l.Padded = r.leading || r.space && !l.Extension
	l.BadSize = l.BadSize || l.Digits == 0
	l.BadExtension = l.Extension && !r.plan.suffixMatch(r.ext)
	var st GrammarStatus
	deliver := !f.DataLimited
	switch {
	case l.BadSize:
		st = Invalid
		if l.SizeOverflow {
			st |= Overflow
		}
		r.phase = chunkDone
	case l.Size == 0:
		f.Last = true
		r.phase = chunkHeaders
		r.header.begin(f.Next)
	default:
		f.Chunks++
		r.phase, r.remaining = chunkBytes, l.Size
		if l.Size > uint64(r.limit-f.Decoded) {
			f.DataLimited = true
			st |= Overflow
		}
	}
	if l.Padded || l.BadExtension || l.BareLF {
		st |= Invalid
		if !l.BadSize {
			st |= Recovered
		}
	}
	f.Status |= st
	if !deliver && !f.Last {
		return false
	}
	*out = ChunkEvent{Kind: ChunkSize, Line: *l, Status: st}
	return true
}

func (r *ChunkReader) trailerByte(c byte, pos int, out *ChunkEvent) bool {
	f, p, h := &r.facts, r.plan, &r.header
	if r.cr && c == r.plan.syntax.End {
		r.cr = false
		if pos-1 == h.Start {
			f.Complete = true
			r.phase = chunkDone
			return false
		}
		f.Trailers++
		if f.Trailers > p.maxTrailers {
			f.TrailerLimited = true
			f.Status |= Overflow
		} else if p.trailers != nil {
			e := h.finish(pos-1, pos+1)
			f.Status |= e.Status
			*out = ChunkEvent{Kind: ChunkTrailer, Trailer: e, Status: e.Status}
		}
		h.begin(pos + 1)
		return !f.TrailerLimited && p.trailers != nil
	}
	if p.trailers != nil && f.Trailers < p.maxTrailers {
		if r.cr {
			h.put(p.trailers, pos-1, r.plan.syntax.Prefix, false)
		}
		if c != r.plan.syntax.Prefix {
			h.put(p.trailers, pos, c, r.plan.pad[c])
		}
	}
	if r.cr || c == r.plan.syntax.End {
		f.Status |= Invalid | Recovered
	}
	r.cr = c == r.plan.syntax.Prefix
	return false
}

func (p *ChunkPlan) suffixNext(state uint16, c byte) uint16 {
	if p.syntax.Suffix == nil {
		return 0
	}
	if c >= 128 && p.syntax.NonASCII != 0 {
		c = p.syntax.NonASCII
	}
	return p.syntax.Suffix.next[state][c]
}
func (p *ChunkPlan) suffixMatch(state uint16) bool {
	return p.syntax.Suffix != nil && p.syntax.Suffix.output[state] != 0
}

// AcceptSuffix consumes an independent metadata value, excluding its separator.
func (p *ChunkPlan) AcceptSuffix(src []byte) bool {
	state := uint16(1)
	for _, b := range src {
		state = p.suffixNext(state, b)
	}
	return p.suffixMatch(state)
}

// ChunkTail is a tentative view of an incomplete data fragment. Start
// points just after a possible zero line. No field here commits a frame
// or advances the parent reader.
type ChunkTail struct {
	Start, Fields int
	Found, Empty  bool
	Status        GrammarStatus
}

// InspectTail is optional for callers with a known short final fragment.
// ChunkReader skips payload by length, so this is the first framing
// inspection of those bytes. Stop at a blank line or the caller's field
// budget. The last field can be unterminated. Never infer a new message.
func (p *ChunkPlan) InspectTail(fragment []byte, base int, dst []PropertyEvent) (ChunkTail, error) {
	if p == nil || p.trailers == nil {
		return ChunkTail{}, errGrammarLifecycle
	}
	if base < 0 || len(fragment) > int(^uint(0)>>1)-base {
		return ChunkTail{}, errGrammarOffset
	}
	i := bytes.Index(fragment, p.marker[:])
	if i < 0 {
		return ChunkTail{}, nil
	}
	i += 5
	t := ChunkTail{Found: true, Start: base + i, Empty: len(fragment)-i == 2 && fragment[i] == p.syntax.Prefix && fragment[i+1] == p.syntax.End}
	for i < len(fragment) {
		if t.Fields == len(dst) || t.Fields == p.maxTrailers {
			t.Status |= Overflow
			break
		}
		var h nestedProperty
		h.begin(base + i)
		for i < len(fragment) && !(fragment[i] == p.syntax.Prefix && i+1 < len(fragment) && fragment[i+1] == p.syntax.End) {
			h.put(p.trailers, base+i, fragment[i], p.trailers.trim[fragment[i]])
			i++
		}
		end := base + i
		if end == h.Start {
			break
		}
		if i < len(fragment) {
			i += 2
		}
		dst[t.Fields] = h.finish(end, base+i)
		t.Status |= dst[t.Fields].Status
		t.Fields++
	}
	return t, nil
}
