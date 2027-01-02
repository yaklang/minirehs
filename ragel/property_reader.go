package ragel

import (
	"unicode"
	"unicode/utf8"
)

// PropertyLine and PropertyEvent use the same half-open coordinates. The
// former is relative to a supplied record, the latter uses message offsets.
type PropertyLine struct {
	PropertyIdentity
	NameStart, NameEnd, Delimiter int
	ValueStart, ValueEnd          int
	Hash                          uint64
	Valid, HasNUL                 bool
	ValueTags                     uint16
}

func (f *PropertyLine) Raw(line []byte) []byte   { return line[f.NameStart:f.NameEnd] }
func (f *PropertyLine) Value(line []byte) []byte { return line[f.ValueStart:f.ValueEnd] }

type PropertyEvent struct {
	PropertyLine
	Start, End, Next int
	Terminated       bool
	Status           GrammarStatus
}

func (e *PropertyEvent) Empty() bool { return e.Start == e.End }

type propertyKeyState struct {
	node, stop uint16
	bad        bool
}

func (k *propertyKeyState) reset() { *k = propertyKeyState{node: 1} }
func (k *propertyKeyState) step(p *PropertyPlan, f *PropertyLine, b byte, pos int, trim bool) {
	if b == p.tokens.delim {
		f.Delimiter = pos
		f.Valid = pos > f.NameStart && !k.bad
		f.PropertyIdentity = p.fields[k.stop].PropertyIdentity
		f.ValueStart, f.ValueEnd = pos+1, pos+1
		return
	}
	k.bad = k.bad || p.tokens.fold[b] == 0
	if trim && f.NameStart == pos {
		f.NameStart++
		f.NameEnd = f.NameStart
		return
	}
	q := p.keys
	if k.node != 0 {
		k.node = q.next[int(k.node)*q.width+int(q.class[asciiLowerLUT[b]])]
	}
	if !trim {
		f.NameEnd = pos + 1
		k.stop = q.out[k.node]
	}
}

// PropertyReader needs no name buffer. The trie node and the last
// non-padding node are the only pending dictionary state.
type PropertyReader struct {
	p            *PropertyProgram
	pos, limit   int
	key          propertyKeyState
	value        propertyValue
	line         PropertyEvent
	facts        PropertyFacts
	columns      *PropertyColumns
	active, done bool
	status       GrammarStatus
}

func (r *PropertyReader) Reset(p *PropertyProgram, start, limit int, columns *PropertyColumns) error {
	if p == nil || p.plan == nil {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	if columns != nil {
		if err := columns.Bind(p); err != nil {
			return err
		}
	}
	r.p, r.pos, r.limit, r.columns = p, start, limit, columns
	r.active, r.done, r.status = false, false, 0
	return nil
}
func (r *PropertyReader) Status() GrammarStatus {
	if r.active {
		return r.status | Partial | Pending
	}
	return r.status
}
func (r *PropertyReader) begin() {
	i := r.pos
	r.line = PropertyEvent{PropertyLine: PropertyLine{NameStart: i, NameEnd: i, Delimiter: -1}, Start: i, End: i}
	r.facts = PropertyFacts{}
	r.key.reset()
	r.active = true
	if r.columns != nil {
		r.columns.clear()
	}
}

// Next accepts arbitrary chunks and stops after one record.
func (r *PropertyReader) Next(chunk []byte, final bool, out *PropertyEvent, facts *PropertyFacts) (used int, ok bool, err error) {
	if r.p == nil || r.done || out == nil || facts == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(chunk) > int(^uint(0)>>1)-r.pos {
		return 0, false, errGrammarOffset
	}
	if !r.active {
		r.begin()
	}
	used, ok = r.read(chunk, final, nil, nil, nil)
	if ok {
		*out = r.line
		*facts = r.facts
	}
	return used, ok, nil
}

type propertyCapture struct {
	overflow     []byte
	hash         uint64
	wantHash     bool
	pending      [utf8.UTFMax]byte
	n, committed int
	origin       int
}

func (c *propertyCapture) accept(b byte, pad bool, f *PropertyLine, pos int, scratch []byte) {
	if pos < f.NameStart {
		return
	}
	b = asciiLowerLUT[b]
	// Scratch always holds the original ASCII fold for short names.
	// A canonical spelling is built only after the first non-ASCII
	// symbol or capacity crossing. The committed prefix is copied once.
	i := pos - f.NameStart
	if i < len(scratch) {
		scratch[i] = b
	}
	if c.overflow == nil && (i >= len(scratch) || b >= 128) {
		c.overflow = make([]byte, i, max(64, i*2))
		copy(c.overflow, scratch)
		c.committed = f.NameEnd - f.NameStart
		if !pad {
			c.committed = i
		}
	}
	if b >= 128 || c.n > 0 {

		c.pending[c.n] = b
		c.n++
		c.decode(f, pad, false)
	} else {
		c.appendByte(b, pad, f)
	}
}

func (c *propertyCapture) appendByte(b byte, pad bool, f *PropertyLine) {
	if c.overflow != nil {
		c.overflow = append(c.overflow, b)
		if !pad {
			c.committed = len(c.overflow)
		}
	}
	if c.wantHash {
		c.hash = (c.hash ^ uint64(b)) * 0x100000001b3
		if !pad {
			f.Hash = c.hash
		}
	}
}

func (c *propertyCapture) decode(f *PropertyLine, pad, finish bool) {
	for c.n > 0 && (finish || utf8.FullRune(c.pending[:c.n])) {
		ch, n := utf8.DecodeRune(c.pending[:c.n])
		c.n -= n
		copy(c.pending[:], c.pending[n:n+c.n])
		var buf [utf8.UTFMax]byte
		w := utf8.EncodeRune(buf[:], unicode.ToLower(ch))
		for _, b := range buf[:w] {
			c.appendByte(b, pad && c.n == 0, f)
		}
	}
}

func (c *propertyCapture) spelling(f *PropertyLine, scratch []byte) []byte {
	if c.n != 0 {
		c.decode(f, false, true)
	}
	if f.Delimiter <= 0 {
		f.Hash = 0
		return nil
	}
	n := f.NameEnd - f.NameStart
	if n > len(scratch) {
		return c.overflow[:c.committed]
	}
	return scratch[:n]
}

// InspectKey accepts one caller-delimited property. Embedded record
// terminators are data in this mode. It shares the reader's compiled
// spelling, trim, validation and identity transitions.
func (p *PropertyPlan) InspectKey(data, scratch []byte, hash bool, f *PropertyLine) []byte {
	*f = PropertyLine{Delimiter: -1}
	var k propertyKeyState
	k.reset()
	c := propertyCapture{hash: p.tokens.seed, wantHash: hash}
	for pos, b := range data {
		k.step(p, f, b, pos, p.trim[b])
		if f.Delimiter >= 0 {
			return c.spelling(f, scratch)
		}
		c.accept(b, p.trim[b], f, pos, scratch)
	}
	*f = PropertyLine{Delimiter: -1}
	return nil
}

func (r *PropertyReader) read(chunk []byte, final bool, cap *propertyCapture, scratch []byte, list *ListCursor) (used int, ok bool) {
	p := r.p.plan
	e := &r.line
	for _, b := range chunk {
		pos := r.pos
		r.pos++
		used++
		if b == p.end {
			e.Terminated = true
			break
		}
		tail := b == p.tail
		if !tail {
			e.End = r.pos
		}
		trim := p.trim[b]
		e.HasNUL = e.HasNUL || b == 0
		if e.Delimiter < 0 {
			r.key.step(p, &e.PropertyLine, b, pos, trim)
			if e.Delimiter < 0 {
				if cap != nil {
					cap.accept(b, trim, &e.PropertyLine, pos, scratch)
				}
				continue
			}
			a := &r.p.actions[e.ID]
			if a.List && list != nil && list.Attach(chunk[used:], ListBoundary{End: p.end, Tail: p.tail}) {
				return used, true
			}
			if r.columns != nil {
				r.columns.begin(r.p, e.ID)
			}
			r.value.begin(a, r.pos, r.limit, &r.facts)
			continue
		}
		e.ValueTags |= p.value[b] & e.ValueMask
		r.value.put(&r.facts, b, pos, trim, tail)
		if c := r.columns; c != nil {
			if c.action != nil {
				c.step(b)
			}
			if t := c.tokens; t != nil && t.mode != OmitToken {
				at := pos
				if cap != nil {
					at += cap.origin
				}
				t.advance(b, trim, at)
			}
		}
	}
	if !e.Terminated {
		if !final {
			return used, false
		}
		r.done = true
		r.status |= Partial
		if r.pos == e.Start {
			r.active = false
			return used, false
		}
		e.Status |= Partial
	}
	e.Next = r.pos
	if e.Delimiter < 0 {
		e.NameStart, e.NameEnd = e.Start, e.Start
		e.Hash = 0
		e.ValueStart, e.ValueEnd = e.End, e.End
	} else {
		e.ValueStart, e.ValueEnd = r.value.finish(&r.facts, e.End)
	}
	if e.Empty() {
		r.done = true
	} else if !e.Valid || e.HasNUL {
		e.Status |= Invalid | Recovered
	}
	if r.columns != nil {
		base := 0
		if cap != nil {
			base = cap.origin
		}
		if r.columns.action != nil {
			r.columns.finish(base+e.ValueStart, base+e.ValueEnd, e.Status)
		}
		if t := r.columns.tokens; t != nil && t.mode != OmitToken {
			t.finishMember(base + e.ValueEnd)
		}
	}
	r.active = false
	r.status |= e.Status | r.facts.Status
	return used, true
}

// Open may yield directly after a key when its program declares a nested
// list. The caller releases that list to finish the same record. No code
// searches for an ending before evaluating the list.
func (p *PropertyProgram) Open(data, scratch []byte, hash bool, origin, limit int, out *PropertyLine, facts *PropertyFacts, list *ListCursor, cols *PropertyColumns) (line, rest, lower []byte) {
	r := PropertyReader{p: p, limit: limit, columns: cols}
	r.begin()
	capture := propertyCapture{wantHash: hash, hash: p.plan.tokens.seed, origin: origin}
	if hash {
		r.line.Hash = capture.hash
	}
	used, _ := r.read(data, true, &capture, scratch, list)
	*out = r.line.PropertyLine
	*facts = r.facts
	if out.ID == 0 || !out.Valid {
		lower = capture.spelling(out, scratch)
	}
	if list != nil && list.Active() {
		return nil, nil, lower
	}
	if r.line.Terminated {
		rest = data[used:]
	}
	return data[:r.line.End], rest, lower
}

func (p *PropertyPlan) Split(data, scratch []byte, hash bool, out *PropertyLine) (line, rest, lower []byte) {
	var plain PropertyFacts
	return p.basic.Open(data, scratch, hash, 0, -1, out, &plain, nil, nil)
}
