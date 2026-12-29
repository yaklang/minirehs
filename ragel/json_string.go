package ragel

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// Bits 0..15 carry raw tags and bits 16..23 carry ASCII spelling tags.
const jsonTextStop uint32 = 1 << 24

// rawPrefix reduces tags up to the first byte requiring the decoder.
// A block containing an action commits its exact prefix, leaving the
// action byte and all later bytes to the caller.
func (p *JSONStringPlan) rawPrefix(raw []byte) (int, uint32) {
	var tags uint32
	i := 0
	for len(raw)-i >= 8 {
		word := binary.LittleEndian.Uint64(raw[i:])
		if mask := jsonASCIIStops(word); mask != 0 {
			count := bits.TrailingZeros64(mask) >> 3
			for j := 0; j < count; j++ {
				tags |= p.raw[byte(word)]
				word >>= 8
			}
			return i + count, tags
		}
		tags |= p.raw[byte(word)] | p.raw[byte(word>>8)] | p.raw[byte(word>>16)] | p.raw[byte(word>>24)] |
			p.raw[byte(word>>32)] | p.raw[byte(word>>40)] | p.raw[byte(word>>48)] | p.raw[byte(word>>56)]
		i += 8
	}
	for ; i < len(raw); i++ {
		op := p.raw[raw[i]]
		if op&jsonTextStop != 0 {
			break
		}
		tags |= op
	}
	return i, tags
}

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
	words        *TextVocabulary
	names        *NamePlan
	raw          [256]uint32
	mapping      *jsonMap
	units        *[1024]uint64
	before, mask uint64
	width        int
	asciiTags    bool
}

func CompileJSONStrings(s JSONStringSpec) (*JSONStringPlan, error) {
	if len(s.BeforeEscapedQuote) > 8 {
		return nil, errors.New("ragel: JSON quote context exceeds eight bytes")
	}
	p := &JSONStringPlan{names: s.Names, width: len(s.BeforeEscapedQuote)}
	for i, v := range s.RawTags {
		p.raw[i] = uint32(v)
		if i < 32 || i >= 128 || i == '"' || i == '\\' {
			p.raw[i] |= jsonTextStop
		} else if v != 0 {
			p.asciiTags = true
		}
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
	word                   textTransition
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

func (p *JSONStringPlan) namePrefix(b []byte, x *asciiNamePrefix, hash bool) int {
	n := p.names
	state, starts := x.state, x.starts
	first, history := x.first, x.history
	shape, firstShape, tags := x.shape, x.firstShape, x.tags
	path, fold := x.path, x.folded
	i := 0
	rawTab, keyTab := &p.raw, &n.key
	anchored, hit, startsMask := n.anchored, n.hit, n.starts
	if !hash {
		for ; i < len(b); i++ {
			c := b[i]
			op := rawTab[c]
			if op&jsonTextStop != 0 {
				break
			}
			tags |= op
			sym := &keyTab[c]
			shape += sym.shape
			state = (state<<1&^anchored | starts) & sym.positions
			starts = startsMask
			if match := state & hit; match != 0 && first == 0 {
				first, firstShape = match, shape
			}
			history = history<<8 | uint64(c)
			path = (path ^ uint64(c)) * jsonFNVPrime
		}
	} else {
		for ; i < len(b); i++ {
			c := b[i]
			op := rawTab[c]
			if op&jsonTextStop != 0 {
				break
			}
			tags |= op
			sym := &keyTab[c]
			shape += sym.shape
			state = (state<<1&^anchored | starts) & sym.positions
			starts = startsMask
			if match := state & hit; match != 0 && first == 0 {
				first, firstShape = match, shape
			}
			history = history<<8 | uint64(c)
			path = (path ^ uint64(c)) * jsonFNVPrime
			fold = (fold ^ uint64(asciiLowerLUT[c])) * jsonFNVPrime
		}
	}
	*x = asciiNamePrefix{state, first, starts, shape, firstShape, tags, path, fold, history}
	return i
}

// ASCII units have identical canonical and alternate spellings. A
// successful ASCII escape can be followed by another shared run, too.
// Keep the two lanes separate once mapping or recovery has changed one.
func (r *JSONStringReader) nameRun(b, dst []byte, v *JSONSpelling, path *uint64) int {
	f := &r.facts
	x := asciiNamePrefix{starts: r.starts, path: *path, folded: r.key.hash}
	if f.Bytes != 0 || f.Status != 0 {
		if r.changed || f.RawNonASCII || f.Status&Invalid != 0 || f.Unpaired {
			return 0
		}
		if r.key.recover && r.key.changed {
			if f.Bytes >= len(dst) {
				return 0
			}
			b = b[:min(len(b), len(dst)-f.Bytes)]
		}
		x.state, x.first, x.history = r.state, f.Name.first, r.history
		x.shape, x.firstShape, x.tags = f.Name.Shape, f.Name.FirstShape, uint32(f.Tags)
	}
	// Stop at the spelling budget once. The next nonempty run marks
	// overflow while the canonical dictionary and hashes continue.
	if v != nil && !v.skip && int(v.n) < len(v.data) {
		b = b[:min(len(b), len(v.data)-int(v.n))]
	}
	i := r.plan.namePrefix(b, &x, r.key.hashing)
	*path = x.path
	if r.key.hashing {
		r.key.hash = x.folded
	}
	r.state, r.starts, r.history = x.state, x.starts, x.history
	f.Tags = uint16(x.tags)
	f.Name.Shape, f.Name.first, f.Name.FirstShape = x.shape, x.first, x.firstShape
	if v != nil && !v.skip && i != 0 {
		if int(v.n) == len(v.data) {
			v.skip, v.Overflow = true, true
		} else {
			r.alias = x.state
			v.Tags |= byte(x.tags >> 16)
			v.n += uint8(copy(v.data[v.n:], b[:i]))
		}
	}
	return f.appendRun(b[:i], dst)
}

// Non-ASCII octets have zero shape and no transitions in NamePlan.
// The spelling still observes each complete code point, while the raw
// route and byte tags see every original octet, including invalid UTF-8.
// A clipped transformed key must retain output's per-byte admission.
func (r *JSONStringReader) nameUTF(b []byte, path *uint64) int {
	f := &r.facts
	tags, h, history := uint32(f.Tags), *path, r.history
	t := jsonSink{text: &r.jsonStringState}
	i := 0
	for ; i < len(b) && b[i] >= 128; i++ {
		c := b[i]
		r.decoder.rawUTF(t, c)
		if r.key.hashing {
			if r.spelling != nil && !f.Escaped && f.Status&Invalid == 0 {
				r.key.foldMapped(c, &r.decoder)
			} else {
				r.key.fold(c)
			}
		}
		if c >= 0xc4 {
			f.Wide = true
		}
		tags |= r.plan.raw[c]
		h = (h ^ uint64(c)) * jsonFNVPrime
		history = history<<8 | uint64(c)
	}
	*path, r.history = h, history
	f.RawNonASCII, f.Tags = true, uint16(tags)
	r.state, r.starts = 0, r.plan.names.starts
	return f.appendRun(b[:i], r.dest)
}

// appendRun counts the entire untransformed run independently of the
// remaining output budget. Recovery of transformed keys uses output.
func (f *JSONString) appendRun(raw, dst []byte) int {
	i := len(raw)
	if dst != nil && i > 0 {
		if f.Bytes >= len(dst) || copy(dst[f.Bytes:], raw) < i {
			f.Status |= Overflow
		}
	}
	f.Bytes += i
	return i
}

// A raw value has no name, spelling or path consumer. Validate UTF-8
// with the existing continuation state, and materialize the run once.
// The first escape, control or quote stays with the token grammar.
func (r *JSONStringReader) valueRun(b, dst []byte) int {
	f := &r.facts
	tags, history := uint32(f.Tags), r.history
	i := 0
	// Reuse the same action table after an escape or a chunk boundary.
	// A pending UTF-8 sequence must consume its very next byte itself.
	if len(b) >= 8 && r.decoder.remaining == 0 && b[0] < 128 {
		if r.plan.asciiTags {
			var prefix uint32
			i, prefix = r.plan.rawPrefix(b)
			tags |= prefix
		} else {
			i = JSONASCIIEnd(b)
		}
		if r.plan.width != 0 {
			if i >= 8 {
				history = binary.BigEndian.Uint64(b[i-8 : i])
			} else if i != 0 {
				// Only the committed high bytes of this word enter history.
				shift := uint(i * 8)
				history = history<<shift | binary.BigEndian.Uint64(b)>>(64-shift)
			}
		}
	}
	for ; i < len(b); i++ {
		c := b[i]
		if c < ' ' || c == '"' || c == '\\' {
			break
		}
		if c >= 128 || r.decoder.remaining != 0 {
			r.decoder.rawUTF(jsonSink{text: &r.jsonStringState}, c)
			f.RawNonASCII = true
			if c >= 0xc4 {
				f.Wide = true
			}
		}
		tags |= r.plan.raw[c]
		history = history<<8 | uint64(c)
	}
	f.Tags, r.history = uint16(tags), history
	return f.appendRun(b[:i], dst)
}

func (r *JSONStringReader) plainValue() bool {
	return r.plan.names == nil && !r.key.hashing && !r.key.recover
}

// consumeRun borrows output buffers only for this call. Common chunks
// never need a copy of the reader or a reference to container scratch.
// handled means the chunk ended or the token closed.
func (r *JSONStringReader) consumeRun(b []byte, final bool, dst []byte, v *JSONSpelling, path *uint64) (n int, handled bool) {
	if r.word.q != 0 || r.decoder.n != 0 || r.decoder.high != 0 {
		return 0, false
	}
	if path == nil && r.plainValue() {
		n = r.valueRun(b, dst)
	} else if path != nil && r.plan.names != nil && (len(b) == 0 || b[0] < 128) {
		n = r.nameRun(b, dst, v, path)
	} else {
		return 0, false
	}
	r.facts.End += n
	if n == len(b) {
		return n, !final
	}
	if b[n] != '"' || r.decoder.remaining != 0 {
		return n, false
	}
	r.facts.Closed, r.done = true, true
	r.commit()
	r.finishSpelling(v)
	return n + 1, true
}

func (r *JSONStringReader) consumeField(b []byte, final bool, field *GrammarStream, path *uint64) int {
	i := 0
	if field == nil {
		var handled bool
		i, handled = r.consumeRun(b, final, r.dest, r.spelling, path)
		if handled {
			return i
		}
	}
	return i + r.decodeField(b[i:], final, field, path)
}

func (r *JSONStringReader) observeRaw(c byte, pos int) {
	if c < 32 && r.wantMarks && r.decoder.n != 1 {
		r.marks.RawC0 |= uint32(1) << c
	}
	if r.decoder.n == 1 && r.facts.Bytes < len(r.dest) {
		r.key.changed = true
	}
	if c == '\\' && r.decoder.n != 1 {
		r.facts.Escaped = true
		r.quotePrefix = r.plan.width > 0 && pos-r.facts.Start >= r.plan.width && r.history&r.plan.mask == r.plan.before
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
}

// A contiguous suffix has no component stream, vocabulary or path.
// Runs between escapes can use the same bounded copy and UTF-8 state
// as a resumed value. Named strings still observe every decoded byte.
func (r *JSONStringReader) decodeSuffix(b []byte) {
	t := jsonSink{text: &r.jsonStringState}
	base := r.facts.End
	i := 0
	for i < len(b) {
		c := b[i]
		if c == '"' && r.decoder.n != 1 {
			r.facts.Closed = true
			break
		}
		if r.plan.names == nil && r.decoder.n == 0 && r.decoder.high == 0 && c >= ' ' && c != '\\' {
			i += r.valueRun(b[i:], r.dest)
			continue
		}
		if c == '\\' && i+1 < len(b) && r.decoder.n == 0 && r.decoder.high == 0 && r.decoder.remaining == 0 &&
			r.plan.names == nil && r.spelling == nil {
			code := b[i+1]
			if value := jsonSimpleEscapes[code]; value != 0 {
				// Only the introducer contributes raw tags. Both source
				// bytes participate in the next quote's lookbehind.
				f, p := &r.facts, r.plan
				f.Escaped = true
				f.Tags |= uint16(p.raw['\\'])
				if p.width != 0 {
					r.quotePrefix = base+i-f.Start >= p.width && r.history&p.mask == p.before
					r.history = r.history<<16 | uint64('\\')<<8 | uint64(code)
				}
				r.simple(code)
				if r.dest != nil {
					if f.Bytes < len(r.dest) {
						r.dest[f.Bytes] = value
					} else {
						f.Status |= Overflow
					}
				}
				f.Bytes++
				i += 2
				continue
			}
		}
		r.observeRaw(c, base+i)
		r.decoder.step(t, c, base+i)
		i++
	}
	r.facts.End = base + i
	r.decoder.close(t, r.facts.End)
	if !r.facts.Closed {
		r.facts.Status |= Invalid
	}
	r.commit()
	r.finishSpelling(r.spelling)
}

// The same decoder supplies text facts and any active grammar lane.
func (r *JSONStringReader) decodeField(b []byte, final bool, field *GrammarStream, path *uint64) int {
	i, base := 0, r.facts.End
	t := jsonSink{text: &r.jsonStringState}
	if field != nil && field.field.Derived.View == JSONView {
		t.stream = field
	}
	plain := field == nil && path == nil && r.plainValue()
	name := field == nil && path != nil && r.plan.names != nil
	for ; i < len(b); i++ {
		// Hand a boundary byte straight to the decoder. The run which
		// stopped there has already classified it as exceptional.
		if r.word.q == 0 && (plain || name) && r.decoder.n == 0 && r.decoder.high == 0 &&
			b[i] >= ' ' && b[i] != '\\' && b[i] != '"' {
			switch {
			case plain:
				i += r.valueRun(b[i:], r.dest)
			case b[i] >= 128:
				if !(r.key.recover && r.key.changed) {
					i += r.nameUTF(b[i:], path)
				}
			default:
				n := r.nameRun(b[i:], r.dest, r.spelling, path)
				i += n
				if n == 0 {
					name = false
				}
			}
			if i == len(b) {
				break
			}
		}
		c := b[i]
		if c == '"' && r.decoder.n != 1 {
			r.facts.Closed = true
			break
		}
		if r.word.q != 0 {
			r.word.feed(r.plan.words, c)
		}
		r.observeRaw(c, base+i)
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
		r.finishSpelling(r.spelling)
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

// readKey commits the common ASCII case directly. A suffix inherits
// the raw path, folded hash, dictionary positions and quote history.
func (p *JSONStringPlan) readKey(b, dst []byte, v *JSONSpelling, path *uint64, s *JSONStringReader) {
	x := asciiNamePrefix{folded: s.key.hash}
	if path != nil {
		x.path = *path
	}
	i := 0
	if n := p.names; n != nil {
		x.starts = n.starts | n.anchored
		prefix := b
		if v != nil && len(b) > len(v.data) {
			prefix = b[:len(v.data)]
		}
		i = p.namePrefix(prefix, &x, s.key.hashing)
		if v != nil {
			// Only units that fit the spelling budget contribute tags.
			v.Tags = byte(x.tags >> 16)
			if i == len(v.data) && i < len(b) {
				i += p.namePrefix(b[i:], &x, s.key.hashing)
			}
		}
	} else {
		// The default plan has no action table. It can still request
		// a route or a folded key hash.
		for ; i < len(b); i++ {
			c := b[i]
			if c-' ' >= 128-' ' || c == '"' || c == '\\' {
				break
			}
			x.tags |= p.raw[c]
			x.path = (x.path ^ uint64(c)) * jsonFNVPrime
			x.history = x.history<<8 | uint64(c)
			if s.key.hashing {
				x.folded = (x.folded ^ uint64(asciiLowerLUT[c])) * jsonFNVPrime
			}
		}
	}
	if path != nil {
		*path = x.path
	}
	s.key.hash = x.folded
	s.marks = JSONTextMarks{}
	f := &s.facts
	*f = JSONString{End: i, Bytes: i, Tags: uint16(x.tags), Closed: i < len(b) && b[i] == '"'}
	f.Name.Shape, f.Name.first, f.Name.FirstShape = x.shape, x.first, x.firstShape
	if v != nil {
		if i > len(v.data) {
			// Keep the same overflow signal as the streaming projection.
			v.skip, v.Overflow = true, true
		} else if !f.Closed || !p.mapping.changedOnly {
			v.n = uint8(copy(v.data[:], b[:i]))
			v.Available = f.Closed
		}
	}
	if !f.Closed {
		p.readKeySuffix(b, dst, v, path, s, &x)
		return
	}
	if n := p.names; n != nil {
		f.Name.Contains = x.first != 0
		f.Name.Exact = x.state&n.exact != 0
		if x.first == 0 {
			f.Name.FirstShape = x.shape
		}
	}
}

// Keep destinations local to this call. The incremental decoder owns
// all transformed output, including clipped recovered keys.
func (p *JSONStringPlan) readKeySuffix(b, dst []byte, v *JSONSpelling, path *uint64, s *JSONStringReader, x *asciiNamePrefix) {
	var r JSONStringReader
	r.plan, r.key, r.facts, r.wantMarks = p, s.key, s.facts, s.wantMarks
	r.state, r.starts, r.alias, r.history = x.state, x.starts, x.state, x.history
	r.spelling, r.dest = v, dst
	i := r.facts.End
	if dst != nil && copy(dst, b[:i]) < i {
		r.facts.Status |= Overflow
	}
	r.decodeField(b[i:], true, nil, path)
	s.facts, s.key, s.marks = r.facts, r.key, r.marks
}

func (p *JSONStringPlan) read(b []byte, dst []byte, boundaries bool, spelling *JSONSpelling, f *JSONString, marks bool) JSONTextMarks {
	// Stay in registers for the ordinary ASCII case. The reader and
	// pending decoder state are needed only from the first special byte.
	var state, first, starts uint64
	var shape, firstShape, tags uint32
	n := p.names
	i := 0
	if n == nil {
		if boundaries || !p.asciiTags {
			i = JSONASCIIEnd(b)
			for ; i < len(b); i++ {
				c := b[i]
				if c-' ' >= 128-' ' || c == '"' || c == '\\' {
					break
				}
			}
		} else {
			i, tags = p.rawPrefix(b)
		}
	} else {
		x := asciiNamePrefix{starts: n.starts | n.anchored}
		i = p.namePrefix(b, &x, false)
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
	r.decodeSuffix(b[i:])
	*f = r.facts
	return r.marks
}

func jsonASCIIStops(word uint64) uint64 {
	const ones = 0x0101010101010101
	return (word | (word - 0x20*ones) | ((word ^ ('"' * ones)) - ones) | ((word ^ ('\\' * ones)) - ones)) & (0x80 * ones)
}

// JSONASCIIEnd skips full ASCII words up to a quote, backslash, control
// or high byte. An incomplete last word is left for the caller. The
// first matching lane is exact even if borrows also mark later lanes.
func JSONASCIIEnd(b []byte) int {
	i := 0
	for last := len(b) - 8; i <= last; {
		word := binary.LittleEndian.Uint64(b[i : i+8])
		if mask := jsonASCIIStops(word); mask != 0 {
			return i + bits.TrailingZeros64(mask)/8
		}
		i += 8
	}
	return i
}
