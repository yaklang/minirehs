package ragel

import (
	"bytes"
	"errors"
)

// ChunkSpec declares trailer roles. A nil Trailers selects framing only.
// MaxTrailers bounds the number of delivered fields (default 256). Once
// exhausted the reader still follows the frame to its exact end.
type ChunkSpec struct {
	Trailers    *HeaderPlan
	MaxTrailers int
}

type ChunkPlan struct {
	trailers    *HeaderPlan
	maxTrailers int
}

func CompileChunkPlan(s ChunkSpec) (*ChunkPlan, error) {
	if s.MaxTrailers < 0 {
		return nil, errors.New("ragel: invalid trailer budget")
	}
	if s.MaxTrailers == 0 {
		s.MaxTrailers = 256
	}
	return &ChunkPlan{s.Trailers, s.MaxTrailers}, nil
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
	Trailer HeaderEvent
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
	ext            chunkExtension
	space, leading bool
	header         bodyHeader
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

func chunkSpace(c byte) bool { return c == ' ' || c == '\t' }

// Next consumes through at most one event. Advance by used and call
// again with the remaining suffix and the same final flag until exhausted
// or Done. A final empty call resolves a pending EOF. The suffix after a
// complete message or an undecipherable size belongs to the caller.
// No guessed size can turn that suffix into another chunk.
func (r *ChunkReader) Next(src []byte, final bool, out *ChunkEvent) (used int, ok bool, err error) {
	return r.next(src, final, out, nil, nil)
}

// Wire syntax observes control bytes. The capture grammar additionally
// tracks physical lines and opaque payload spans in its own reader.
// Neither changes framing for a plain ChunkReader.
func (r *ChunkReader) next(src []byte, final bool, out *ChunkEvent, raw *httpAtoms, capture *RecordChunkReader) (used int, ok bool, err error) {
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
		if raw != nil {
			raw.put(c)
		}
		pos := f.Next
		if capture != nil {
			capture.observe(c)
		}
		f.Next++
		used++
		switch r.phase {
		case chunkLead:
			if cookieSpace(c) {
				f.LeadingSpace = true
				f.Status |= Invalid | Recovered
				continue
			}
			r.startLine(pos)
		case chunkCR, chunkLF:
			if r.phase == chunkCR && c == '\r' {
				r.phase = chunkLF
				continue
			}
			if c != '\n' || r.phase == chunkCR {
				f.BadSeparator = true
				f.Status |= Invalid | Recovered
			}
			if c == '\n' {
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
			if c == '\n' {
				ok = r.commitLine(pos, out)
			} else {
				if r.cr {
					if capture != nil {
						r.sizeByte(' ')
					} else {
						r.sizeByte('\r')
					}
				}
				r.cr = c == '\r'
				if !r.cr {
					if capture != nil && (c == '\v' || c == '\f') {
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
	r.ext = extNameStart
	r.phase, r.cr, r.space, r.leading = chunkLine, false, false, false
}

func (r *ChunkReader) sizeByte(c byte) {
	l := &r.line
	if l.Extension {
		r.ext = r.ext.step(c)
		return
	}
	if c == ';' {
		l.Extension = true
		return
	}
	if chunkSpace(c) {
		r.space = true
		r.leading = r.leading || l.Digits == 0
		return
	}
	v := unhexByte(c)
	if v < 0 || (r.space && l.Digits > 0) {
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
	if l.Size > (1<<63-1)>>4 {
		l.BadSize, l.SizeOverflow = true, true
		return
	}
	l.Size = l.Size<<4 | uint64(v)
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
	l.BadExtension = l.Extension && !r.ext.valid()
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
	if r.cr && c == '\n' {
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
			h.put(p.trailers, pos-1, '\r', false)
		}
		if c != '\r' {
			h.put(p.trailers, pos, c, chunkSpace(c))
		}
	}
	if r.cr || c == '\n' {
		f.Status |= Invalid | Recovered
	}
	r.cr = c == '\r'
	return false
}

// Chunk extensions have a different alphabet and quote grammar from
// media type parameters. Whitespace after a token requires a delimiter.
type chunkExtension uint8

const (
	extNameStart chunkExtension = iota
	extName
	extNamePad
	extValueStart
	extToken
	extQuote
	extEscape
	extEnd
	extPad
	extInvalid
)

func (s chunkExtension) valid() bool { return s == extName || s == extToken || s == extEnd }

func (s chunkExtension) step(c byte) chunkExtension {
	switch s {
	case extNameStart:
		if chunkSpace(c) {
			return s
		}
		if cookieNameOctet(c) {
			return extName
		}
	case extName, extNamePad:
		if s == extName && cookieNameOctet(c) {
			return s
		}
		if chunkSpace(c) {
			return extNamePad
		}
		if c == '=' {
			return extValueStart
		}
		if c == ';' {
			return extNameStart
		}
	case extValueStart:
		if chunkSpace(c) {
			return s
		}
		if cookieNameOctet(c) {
			return extToken
		}
		if c == '"' {
			return extQuote
		}
	case extToken, extEnd, extPad:
		if s == extToken && cookieNameOctet(c) {
			return s
		}
		if chunkSpace(c) {
			return extPad
		}
		if c == ';' {
			return extNameStart
		}
	case extEscape, extQuote:
		if c < 32 && c != '\t' || c == 127 {
			return extInvalid
		}
		if s == extQuote {
			if c == '"' {
				return extEnd
			}
			if c == '\\' {
				return extEscape
			}
		}
		return extQuote
	}
	return extInvalid
}

// ValidChunkExtensions validates the bytes after the first semicolon
// with the same finite state machine used for incremental framing.
func ValidChunkExtensions(b []byte) bool {
	s := extNameStart
	for _, c := range b {
		s = s.step(c)
	}
	return s.valid()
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
func (p *ChunkPlan) InspectTail(fragment []byte, base int, dst []HeaderEvent) (ChunkTail, error) {
	if p == nil || p.trailers == nil {
		return ChunkTail{}, errGrammarLifecycle
	}
	if base < 0 || len(fragment) > int(^uint(0)>>1)-base {
		return ChunkTail{}, errGrammarOffset
	}
	i := bytes.Index(fragment, []byte("\r\n0\r\n"))
	if i < 0 {
		return ChunkTail{}, nil
	}
	i += 5
	t := ChunkTail{Found: true, Start: base + i, Empty: len(fragment)-i == 2 && fragment[i] == '\r' && fragment[i+1] == '\n'}
	for i < len(fragment) {
		if t.Fields == len(dst) || t.Fields == p.maxTrailers {
			t.Status |= Overflow
			break
		}
		var h bodyHeader
		h.begin(base + i)
		for i < len(fragment) && !(fragment[i] == '\r' && i+1 < len(fragment) && fragment[i+1] == '\n') {
			h.put(p.trailers, base+i, fragment[i], cookieSpace(fragment[i]))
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
