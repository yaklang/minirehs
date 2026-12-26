package ragel

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// JSONStringSpec describes facts to produce while locating a closing
// double quote. Names operates on the decoded spelling. RawTags are
// collected on unescaped source bytes. MatchUnit is sampled at compile
// time for each UTF-16 unit. No caller function runs on message bytes.
type JSONStringSpec struct {
	Names              *NamePlan
	Spelling           *JSONSpellingSpec
	RawTags            [256]uint16
	MatchUnit          func(uint16) bool
	BeforeEscapedQuote string
}

type JSONStringPlan struct {
	names        *NamePlan
	raw          [256]uint32
	mapping      *jsonMap
	units        *[1024]uint64
	before, mask uint64
	width        int
}

func CompileJSONStrings(s JSONStringSpec) (*JSONStringPlan, error) {
	if len(s.BeforeEscapedQuote) > 8 {
		return nil, errors.New("ragel: JSON quote context exceeds eight bytes")
	}
	p := &JSONStringPlan{names: s.Names, width: len(s.BeforeEscapedQuote)}
	for i, v := range s.RawTags {
		p.raw[i] = uint32(v)
	}
	if s.Spelling != nil {
		if err := p.compileSpelling(*s.Spelling); err != nil {
			return nil, err
		}
	}
	for i := 0; i < p.width; i++ {
		p.before = p.before<<8 | uint64(s.BeforeEscapedQuote[i])
		p.mask = p.mask<<8 | 255
	}
	if s.MatchUnit != nil {
		p.units = new([1024]uint64)
		for v := 0; v < 65536; v++ {
			if s.MatchUnit(uint16(v)) {
				p.units[v>>6] |= uint64(1) << (v & 63)
			}
		}
	}
	return p, nil
}

// JSONString is a committed view. [Start,End) excludes quotes. Name is
// computed over the entire decoded spelling even if the optional output
// did not fit. An unpaired surrogate is recorded separately from invalid
// JSON syntax, since some transports preserve it as a Unicode replacement.
type JSONString struct {
	Start, End, Bytes                            int
	Name                                         NameFacts
	Tags, LayoutEscapes                          uint16
	UnicodeUnits, MatchedUnits                   int
	Status                                       GrammarStatus
	Closed, Escaped, Simple, Surrogate, Unpaired bool
	BeforeQuote, RawNonASCII, Wide               bool
}

// JSONStringReader can be resumed after every octet, including an escape
// prefix or the high half of a surrogate pair. It borrows only dst, never
// the input. A nil dst requests facts alone.
type JSONStringReader struct {
	jsonStringState
	decoder jsonDecoder
	done    bool
}

type jsonStringState struct {
	plan *JSONStringPlan
	jsonStringProgress
	dest     []byte
	spelling *JSONSpelling
}

// Keep continuation facts separate from caller-owned destinations.
// The container can then use its inline buffers without storing pointers
// back into itself between calls.
type jsonStringProgress struct {
	key                    jsonKeyProjection
	marks                  JSONTextMarks
	wantMarks              bool
	facts                  JSONString
	state, starts, history uint64
	quotePrefix            bool
	alias                  uint64
	changed                bool
}

func (r *JSONStringReader) Reset(p *JSONStringPlan, start int, dst []byte) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	*r = JSONStringReader{}
	r.plan, r.dest = p, dst
	r.facts.Start, r.facts.End = start, start
	if n := p.names; n != nil {
		r.starts = n.starts | n.anchored
	}
	return nil
}

func (r *JSONStringReader) Status() GrammarStatus {
	st := r.facts.Status
	if !r.done {
		st |= Partial
		if r.decoder.pending() {
			st |= Pending
		}
	}
	return st
}

func (s *jsonStringState) output(c byte) {
	i := s.facts.Bytes
	if s.key.recover && s.key.changed && i >= len(s.dest) {
		s.facts.Status |= Overflow
		return
	}
	if s.key.hashing {
		s.key.fold(c)
	}
	if s.dest != nil {
		if i < len(s.dest) {
			s.dest[i] = c
		} else {
			s.facts.Status |= Overflow
		}
	}
	if n := s.plan.names; n != nil {
		sym := &n.key[c]
		f := &s.facts.Name
		f.Shape += sym.shape
		s.state = (s.state<<1&^n.anchored | s.starts) & sym.positions
		s.starts = n.starts
		if hit := s.state & n.hit; hit != 0 && f.first == 0 {
			f.first, f.FirstShape = hit, f.Shape
		}
	}
	s.facts.Bytes = i + 1
}

func (s *jsonStringState) simple(code byte) {
	s.facts.Simple = true
	if code != '"' {
		s.key.otherEscape = true
	}
	if code == '"' && s.quotePrefix {
		s.facts.BeforeQuote = true
	}
	if (code == 'n' || code == 't' || code == 'r') && s.facts.LayoutEscapes < 65535 {
		s.facts.LayoutEscapes++
	}
}

func (m *JSONTextMarks) unit(u uint16) {
	switch {
	case u < 32:
		m.EscapedC0 |= uint32(1) << u
	case u == 0x2028:
		m.EscapedLine = true
	case u == 0x2029:
		m.EscapedParagraph = true
	}
}

func (s *jsonStringState) unicode(u uint16) {
	if s.wantMarks {
		s.marks.unit(u)
	}
	f := &s.facts
	f.UnicodeUnits++
	if t := s.plan.units; t != nil && t[u>>6]&(uint64(1)<<(u&63)) != 0 {
		f.MatchedUnits++
	}
	if u >= 0x100 {
		f.Wide = true
	}
	if u >= 0xd800 && u <= 0xdfff {
		f.Surrogate = true
	}
}

func (s *jsonStringState) commit() {
	if n := s.plan.names; n != nil {
		f := &s.facts.Name
		f.Contains = f.first != 0
		f.Exact = s.state&n.exact != 0
		if !f.Contains {
			f.FirstShape = f.Shape
		}
	}
}

// Next starts just after the opening quote. Success consumes the closing
// quote but no following separator. An unfinished final string is returned
// with Invalid and Closed=false, preserving its complete available prefix.
func (r *JSONStringReader) Next(b []byte, final bool, out *JSONString) (used int, ok bool, err error) {
	if r.plan == nil || r.done || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(b) > int(^uint(0)>>1)-r.facts.End {
		return 0, false, errGrammarOffset
	}
	used = r.consume(b, final)
	if r.done {
		*out = r.facts
	}
	return used, r.done, nil
}

func (r *JSONStringReader) consume(b []byte, final bool) int {
	return r.consumeField(b, final, nil, nil)
}

// asciiNamePrefix advances the canonical and mapped dictionary in
// lockstep while both see the same bytes. Path and key hashes are
// independent: the former consumes original octets, the latter folded
// decoded octets. The first non-ASCII, control or escape remains owned
// by the incremental decoder.
type asciiNamePrefix struct {
	state, first, starts    uint64
	shape, firstShape, tags uint32
	path, folded, history   uint64
}

func (p *JSONStringPlan) namePrefix(b []byte, x *asciiNamePrefix) int {
	n := p.names
	state, starts := uint64(0), n.starts|n.anchored
	var first, history uint64
	var shape, firstShape, tags uint32
	path, fold := x.path, x.folded
	i := 0
	for ; i < len(b); i++ {
		c := b[i]
		if c-' ' >= 128-' ' || c == '"' || c == '\\' {
			break
		}
		tags |= p.raw[c]
		sym := &n.key[c]
		shape += sym.shape
		state = (state<<1&^n.anchored | starts) & sym.positions
		starts = n.starts
		if hit := state & n.hit; hit != 0 && first == 0 {
			first, firstShape = hit, shape
		}
		history = history<<8 | uint64(c)
		path = (path ^ uint64(c)) * jsonFNVPrime
		fold = (fold ^ uint64(asciiLowerLUT[c])) * jsonFNVPrime
	}
	*x = asciiNamePrefix{state, first, starts, shape, firstShape, tags, path, fold, history}
	return i
}

// A chunk may end in the prefix. Commit only what was consumed and
// preserve the exact dictionary and escape states for the next chunk.
func (r *JSONStringReader) beginName(b []byte, path *uint64) int {
	if r.spelling != nil && len(b) > len(r.spelling.data) {
		b = b[:len(r.spelling.data)]
	}
	x := asciiNamePrefix{path: *path, folded: r.key.hash}
	n := r.plan.namePrefix(b, &x)
	*path = x.path
	if r.key.hashing {
		r.key.hash = x.folded
	}
	r.state, r.starts, r.history = x.state, x.starts, x.history
	f := &r.facts
	f.Bytes, f.Tags = n, uint16(x.tags)
	f.Name.Shape, f.Name.first, f.Name.FirstShape = x.shape, x.first, x.firstShape
	if r.dest != nil && copy(r.dest, b[:n]) < n {
		f.Status |= Overflow
	}
	if v := r.spelling; v != nil {
		r.alias = x.state
		v.Tags = byte(x.tags >> 16)
		v.n = uint8(copy(v.data[:], b[:n]))
	}
	return n
}

// The same decoder supplies text facts and any active grammar lane.
func (r *JSONStringReader) consumeField(b []byte, final bool, field *GrammarStream, path *uint64) int {
	i, base := 0, r.facts.End
	t := jsonSink{text: &r.jsonStringState}
	if field != nil && field.field.Derived.View == JSONView {
		t.stream = field
	}
	if path != nil && field == nil && base == r.facts.Start && r.plan.names != nil {
		i = r.beginName(b, path)
	}
	for ; i < len(b); i++ {
		c := b[i]
		if c == '"' && r.decoder.n != 1 {
			r.facts.Closed = true
			break
		}
		if c < 32 && r.wantMarks && r.decoder.n != 1 {
			r.marks.RawC0 |= uint32(1) << c
		}
		if r.decoder.n == 1 && r.facts.Bytes < len(r.dest) {
			r.key.changed = true
		}
		if c == '\\' && r.decoder.n != 1 {
			r.facts.Escaped = true
			r.quotePrefix = r.plan.width > 0 && base+i-r.facts.Start >= r.plan.width && r.history&r.plan.mask == r.plan.before
		}
		if r.plan.width != 0 {
			r.history = r.history<<8 | uint64(c)
		}
		if r.decoder.n == 0 {
			r.facts.Tags |= uint16(r.plan.raw[c])
			if c >= 128 {
				r.facts.RawNonASCII = true
				if c >= 0xc4 {
					r.facts.Wide = true
				}
			}
		}
		if path != nil {
			*path = (*path ^ uint64(c)) * jsonFNVPrime
		}
		if t.stream != nil {
			field.field.RawEnd++
			field.raw.consume(field, &field.field.Raw, c, base+i, base+i+1)
		} else if field != nil {
			field.acceptByte(c)
		}
		r.decoder.step(t, c, base+i)
	}
	r.facts.End = base + i
	if final || r.facts.Closed {
		r.decoder.close(t, r.facts.End)
		if !r.facts.Closed {
			r.facts.Status |= Invalid
		}
		r.commit()
		r.finishSpelling()
		r.done = true
		if r.facts.Closed {
			i++
		}
	}
	return i
}

// Read accepts a contiguous buffer starting at its first content byte.
// Offsets are relative to that byte. The caller may safely borrow the raw
// spelling when Escaped is false. Only use dst for escaped strings that
// fit. A requested output budget is checked even on a borrowed spelling
// so that fragmented and contiguous callers see the same overflow.
// To collect across fragments use JSONStringReader instead.
func (p *JSONStringPlan) Read(b []byte, dst []byte) (v JSONString) {
	p.read(b, dst, false, nil, &v, false)
	return
}

// Boundaries omits raw tags and can skip entire words of plain ASCII.
// It preserves escape, validity and decoded output facts. A requested
// name projection still runs and therefore disables the ASCII shortcut.
func (p *JSONStringPlan) Boundaries(b []byte, dst []byte) JSONString {
	var v JSONString
	p.BoundariesInto(b, dst, &v)
	return v
}

// ReadInto writes directly to a reusable result. A non-nil spelling
// also requests the comparison projections declared by the schema.
// The output cannot overlap the input or the decoded destination.
func (p *JSONStringPlan) ReadInto(b, dst []byte, out *JSONString, spelling *JSONSpelling) {
	if spelling != nil {
		spelling.start()
		if p.mapping == nil {
			spelling.Available = false
			spelling = nil
		}
	}
	p.read(b, dst, false, spelling, out, false)
}

// BoundariesInto writes the result of Boundaries to reusable storage.
func (p *JSONStringPlan) BoundariesInto(b, dst []byte, out *JSONString) {
	p.read(b, dst, true, nil, out, false)
	out.Tags = 0
}

func (p *JSONStringPlan) read(b []byte, dst []byte, boundaries bool, spelling *JSONSpelling, f *JSONString, marks bool) JSONTextMarks {
	// Stay in registers for the ordinary ASCII case. The reader and
	// pending decoder state are needed only from the first special byte.
	var state, first, starts uint64
	var shape, firstShape, tags uint32
	n := p.names
	i := 0
	if n == nil {
		if boundaries {
			i = JSONASCIIEnd(b)
		}
		for ; i < len(b); i++ {
			c := b[i]
			if c < 32 || c >= 128 || c == '"' || c == '\\' {
				break
			}
			tags |= p.raw[c]
		}
	} else {
		var x asciiNamePrefix
		i = p.namePrefix(b, &x)
		state, first, starts = x.state, x.first, x.starts
		shape, firstShape, tags = x.shape, x.firstShape, x.tags
	}
	closed := i < len(b) && b[i] == '"'
	if spelling != nil {
		if i > len(spelling.data) {
			spelling.skip, spelling.Overflow = true, true
		} else if !(closed && p.mapping.changedOnly) {
			spelling.Available = closed
			spelling.n = uint8(copy(spelling.data[:], b[:i]))
			spelling.Tags = byte(tags >> 16)
		}
	}
	*f = JSONString{}
	f.Tags = uint16(tags)
	f.End, f.Bytes = i, i
	f.Name.Shape, f.Name.first, f.Name.FirstShape = shape, first, firstShape
	if closed {
		if dst != nil && i > len(dst) {
			f.Status |= Overflow
		}
		f.Closed = true
		if n != nil {
			f.Name.Contains = first != 0
			f.Name.Exact = state&n.exact != 0
			if first == 0 {
				f.Name.FirstShape = shape
			}
		}
		return JSONTextMarks{}
	}
	return p.readSuffix(b, dst, spelling, f, state, starts, marks)
}

// Carry the complete prefix state into the incremental decoder. Copies
// only materialize requested output or bounded lookbehind.
func (p *JSONStringPlan) readSuffix(b, dst []byte, spelling *JSONSpelling, f *JSONString, state, starts uint64, marks bool) JSONTextMarks {
	var r JSONStringReader
	r.wantMarks = marks
	i := f.End
	r.plan, r.facts, r.state, r.starts = p, *f, state, starts
	r.spelling, r.alias = spelling, state
	if p.width != 0 {
		for _, c := range b[max(0, i-p.width):i] {
			r.history = r.history<<8 | uint64(c)
		}
	}
	if dst != nil {
		r.dest = dst
		if copy(dst, b[:i]) < i {
			r.facts.Status |= Overflow
		}
	}
	r.consume(b[i:], true)
	*f = r.facts
	return r.marks
}

// JSONASCIIEnd skips full ASCII words up to a quote, backslash, control
// or high byte. An incomplete last word is left for the caller. The
// first matching lane is exact even if borrows also mark later lanes.
func JSONASCIIEnd(b []byte) int {
	const ones = 0x0101010101010101
	i := 0
	for last := len(b) - 8; i <= last; {
		word := binary.LittleEndian.Uint64(b[i : i+8])
		stop := word | (word - 0x20*ones) | ((word ^ ('"' * ones)) - ones) | ((word ^ ('\\' * ones)) - ones)
		if mask := stop & (0x80 * ones); mask != 0 {
			return i + bits.TrailingZeros64(mask)/8
		}
		i += 8
	}
	return i
}
