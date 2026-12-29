package ragel

import (
	"encoding/binary"
	"errors"
)

// HTTPSpec binds one direction of a message. Role zero disables that
// control. A field has one value grammar. Terms maps other roles to
// case-insensitive literals over the OWS-trimmed value.
type HTTPSpec struct {
	Start                         *StartPlan
	Headers                       *HeaderPlan
	Response                      bool
	Length, Transfer, ContentType Role
	Media                         *MediaPlan
	Terms                         map[Role]*LiteralMask
	// Cookie binds a request Cookie role. A consumer may request a
	// pull cursor on that role while reading the borrowed HTTP head.
	Cookie Role
	// SetCookie and Attributes bind one response field grammar.
	SetCookie  Role
	Attributes *SetCookiePlan
	// Body rules may refer only to the committed media, BodyRole and
	// other such rules. Omit them for a framing-only plan.
	BodyRole  Role
	BodyRules []Production
	Chunks    *ChunkPlan
	// LineWindow limits line-ending telemetry, not message parsing.
	// Zero observes every physical line.
	LineWindow int
}

// HTTPPlan dispatches at the colon. A plan is immutable and never
// retains a cursor or a source buffer.
type HTTPPlan struct {
	values     *HeaderValues
	start      *StartPlan
	headers    *HeaderPlan
	response   bool
	media      *MediaPlan
	actions    []httpAction
	body       *GrammarPlan
	plainBody  HTTPBodyFacts
	cookie     Role
	attributes *SetCookiePlan
	role       Role
	chunks     *ChunkPlan
	window     int
	native     *httpPlanNative
}

type HTTPFieldKind uint8

const (
	HTTPPlain HTTPFieldKind = iota
	HTTPLength
	HTTPTransfer
	HTTPMedia
	HTTPLiterals
	HTTPSetCookie
)

type httpAction struct {
	kind  HTTPFieldKind
	terms *LiteralMask
}

func CompileHTTPPlan(s HTTPSpec) (*HTTPPlan, error) {
	if s.Start == nil || s.Headers == nil || len(s.Headers.fields) < 2 || (s.ContentType != 0) != (s.Media != nil) {
		return nil, errors.New("ragel: incomplete HTTP declaration")
	}
	p := &HTTPPlan{start: s.Start, headers: s.Headers, response: s.Response, media: s.Media, actions: make([]httpAction, len(s.Headers.fields))}
	assign := func(role Role, kind HTTPFieldKind, m *LiteralMask) bool {
		if role == 0 {
			return kind != HTTPLiterals
		}
		found := false
		for i, key := range s.Headers.fields {
			if key.Role != role {
				continue
			}
			if p.actions[i].kind != HTTPPlain {
				return false
			}
			p.actions[i] = httpAction{kind, m}
			found = true
		}
		return found
	}
	if !assign(s.Length, HTTPLength, nil) || !assign(s.Transfer, HTTPTransfer, httpTransferWords) || !assign(s.ContentType, HTTPMedia, nil) {
		return nil, errors.New("ragel: missing or ambiguous HTTP control role")
	}
	for role, m := range s.Terms {
		if m == nil || len(m.trans) == 0 || !assign(role, HTTPLiterals, m) {
			return nil, errors.New("ragel: invalid HTTP literal role")
		}
	}
	if s.LineWindow < 0 {
		return nil, errors.New("ragel: negative HTTP line window")
	}
	if s.SetCookie != 0 || s.Attributes != nil {
		if !s.Response || s.SetCookie == 0 || s.Attributes == nil || !assign(s.SetCookie, HTTPSetCookie, nil) {
			return nil, errors.New("ragel: invalid Set-Cookie declaration")
		}
		p.attributes = s.Attributes
	}
	if s.Cookie != 0 {
		for i, key := range s.Headers.fields {
			if key.Role == s.Cookie {
				if p.actions[i].kind != HTTPPlain || key.ValueMask != 0 || s.Response {
					return nil, errors.New("ragel: cookie role conflicts with field projection")
				}
				p.cookie = s.Cookie
			}
		}
		if p.cookie == 0 {
			return nil, errors.New("ragel: undeclared cookie role")
		}
	}
	p.window, p.role, p.chunks = s.LineWindow, s.BodyRole, s.Chunks
	if p.chunks == nil {
		p.chunks, _ = CompileChunkPlan(ChunkSpec{Trailers: p.headers})
	}
	if len(s.BodyRules) > 0 {
		body, err := compileSchemaGraph(Schema{Media: p.media, Grammar: Grammar{Rules: s.BodyRules}})
		if err != nil {
			return nil, err
		}
		for _, op := range body.nodes {
			switch op.op {
			case condFalse, condTrue, condRole, condChoice, condMedia:
			default:
				return nil, errors.New("ragel: body selector depends on unavailable field")
			}
		}
		body.specialize()
		p.body = body
		p.plainBody = p.evaluateBody(MediaReference{})
	}
	p.rebuildNative()
	return p, nil
}

var httpTransferWords = func() *LiteralMask {
	m, err := CompileLiteralMask([]LiteralBit{{0, "chunked"}, {1, "identity"}})
	if err != nil {
		panic(err)
	}
	return m
}()

// HTTPControl is the projection of one occurrence, including malformed
// fields with a recognized name. Never use a recovered fact to infer
// that the original framing is valid. Length stops on the first prefix
// above the supplied limit. TooLarge and InvalidLength are independent.
// Media offsets have the same origin as the enclosing field.
type HTTPControl struct {
	// ExactID is scoped to the value dictionary selected at the colon.
	// ExactKnown distinguishes a miss from a field without a subscription.
	ExactID                                 uint16
	ExactKnown                              bool
	Kind                                    HTTPFieldKind
	Status                                  GrammarStatus
	Length                                  int
	InvalidLength, TooLarge, LeadingZero    bool
	ContainsChunked, Chunked, Identity      bool
	ControlByte, DoubleSpace, TrailingSpace bool
	Lo, Hi                                  uint64
	Media                                   MediaFacts
	SetCookie                               SetCookieFacts
	// First min(64, value length) ASCII-folded media bytes. A bounded
	// prefix never limits the media or parameter classification.
	Folded [64]byte
}

// SplitStart leaves every byte after the first line untouched.
func (p *HTTPPlan) SplitStart(data []byte, out *StartLine) (line, rest []byte) {
	return p.start.Split(data, p.response, out)
}

// SplitHeader is the borrowed-buffer form of HTTPHeaderReader.Next.
// Offsets are relative to data. A negative lengthLimit means no caller
// limit. Always provide distinct field and control destinations.
func (p *HTTPPlan) SplitHeader(data, scratch []byte, hash bool, lengthLimit int, out *HeaderLine, control *HTTPControl) (line, rest, lower []byte) {
	*control = HTTPControl{}
	return p.headers.split(data, scratch, hash, out, p, lengthLimit, control, nil, nil)
}

type httpValueState struct {
	media  MediaReader
	lo, hi uint64
	state  uint16
}

// The saved state excludes the current run of optional whitespace.
// It is a constant-size checkpoint, not a buffer of delayed input.
type httpValue struct {
	exact                     *ExactWords
	node                      uint16
	action                    httpAction
	live, saved               httpValueState
	set                       SetCookieReader
	first, start, end, limit  int
	cr, ctl, space, gap, zero bool
}

func (v *httpValue) begin(p *HTTPPlan, id uint16, first, limit int, c *HTTPControl) {
	*v = httpValue{action: p.actions[id], first: first, start: first, end: first, limit: limit}
	c.Kind = v.action.kind
	if p.values != nil {
		v.exact = p.values.byID[id]
		v.node = 1
		c.ExactKnown = v.exact != nil
	}
	if c.Kind == HTTPMedia {
		v.live.media.plan = p.media
	} else if c.Kind == HTTPSetCookie {
		v.set = p.attributes.Reader()
	}
}

func (v *httpValue) put(c *HTTPControl, b byte, pos int) {
	if c.Kind == HTTPTransfer {
		// CRs are part of the line ending only when no other byte follows.
		if b == '\r' {
			v.cr = true
		} else {
			v.ctl = v.ctl || v.cr || b < 0x20
			if pos == v.first+1 {
				c.DoubleSpace = v.space && b == ' '
			}
			v.space = b == ' '
		}
	}
	padding := cookieSpace(b)
	if padding && v.start == pos {
		v.start, v.end = pos+1, pos+1
		return
	}
	// Keep the ID at the last non-padding boundary. A following byte
	// consumes intervening whitespace through the same automaton.
	if m := v.exact; m != nil {
		if v.node != 0 {
			v.node = m.next[int(v.node)*m.width+int(m.class[b])]
		}
		if !padding {
			c.ExactID = m.out[v.node]
		}
		if c.Kind == HTTPPlain {
			if !padding {
				v.end = pos + 1
			}
			return
		}
	}
	if c.Kind == HTTPPlain {
		if !padding {
			v.end = pos + 1
		}
		return
	}
	if c.Kind == HTTPSetCookie {
		v.cookiePart(&c.SetCookie, b, pos, padding)
		return
	}
	if c.Kind == HTTPLength {
		if padding {
			v.gap = true
			return
		}
		if pos == v.start {
			v.zero = b == '0'
		}
		v.end = pos + 1
		c.lengthDigit(b, v.gap, v.limit)
		return
	}
	if padding {
		if !v.gap {
			v.saved = v.live
			v.gap = true
		}
	} else {
		v.end = pos + 1
		v.gap = false
	}
	a := &v.live
	if c.Kind == HTTPMedia {
		if pos == v.start {
			v.startMedia(pos)
		}
		var dst []byte
		if pos-v.start < len(c.Folded) {
			dst = c.Folded[:]
		}
		a.media.put(b, dst)
		return
	}
	next, lo, hi := v.action.terms.Step(a.state, b)
	a.state = next
	a.lo |= lo
	a.hi |= hi
}

func (v *httpValue) startMedia(pos int) {
	v.live.media.facts = MediaFacts{Start: pos, End: pos, EssenceStart: pos, EssenceEnd: pos, SubtypeStart: pos}
}

func (v *httpValue) finish(c *HTTPControl, lineEnd int) (start, end int) {
	if v.start > lineEnd {
		v.start, v.end = lineEnd, lineEnd
	}
	n := v.end - v.start
	switch c.Kind {
	case HTTPSetCookie:
		c.SetCookie.commit(&v.set, v.end)
	case HTTPLength:
		c.finishLength(n, v.zero)
	case HTTPMedia:
		if n == 0 {
			v.startMedia(v.start)
		}
		if v.gap {
			v.live = v.saved
			if n < len(c.Folded) {
				clear(c.Folded[n:])
			}
		}
		v.live.media.finish(&c.Media)
		c.Status = c.Media.Status
	case HTTPTransfer, HTTPLiterals:
		a := &v.live
		if v.gap {
			a = &v.saved
		}
		c.Lo, c.Hi = a.lo, a.hi
		if c.Kind == HTTPTransfer {
			c.ContainsChunked = c.Lo&1 != 0
			c.Chunked = n == 7 && c.ContainsChunked
			c.Identity = n == 8 && c.Lo&2 != 0
			c.ControlByte, c.TrailingSpace = v.ctl, v.space
			if n == 0 {
				c.Status |= Invalid | Recovered
			}
		}
	}
	return v.start, v.end
}

// controlLine is reached only for the roles with additional work.
// Header grammar, presence masks, length and lexical observations share
// a single cursor. CR padding never requires a backwards scan.
func (p *HTTPPlan) controlLine(data []byte, n, limit int, f *HeaderLine, c *HTTPControl, columns *HeaderColumns) (line, rest []byte) {
	switch p.actions[f.ID].kind {
	case HTTPPlain:
		if columns != nil && columns.action != nil {
			return p.plainColumnLine(data, n, f, c, columns)
		}
	case HTTPLength:
		if columns == nil || columns.action == nil {
			return p.lengthLine(data, n, limit, f, c)
		}
		fallthrough
	default:
		return p.typedLine(data, n, limit, f, c, columns)
	}
	c.Kind = HTTPPlain
	var exact *ExactWords
	var exactID, miss uint16
	if p.values != nil {
		exact = p.values.byID[f.ID]
		c.ExactKnown = exact != nil
	}
	valTab := &p.headers.value
	end, vStart, vEnd := n, n, n
	var seen uint32
	i := n
	// Leading OWS is outside the dictionary.
	for i < len(data) && cookieSpace(data[i]) {
		b := data[i]
		if b == '\n' {
			rest = data[i+1:]
			goto plainDone
		}
		seen |= valTab[b]
		if b != '\r' {
			end = i + 1
		}
		i++
		vStart, vEnd = i, i
	}
	if exact != nil {
		miss = exact.out[0]
		node := uint16(1)
		for i < len(data) && node != 0 {
			b := data[i]
			if b == '\n' {
				rest = data[i+1:]
				goto plainDone
			}
			seen |= valTab[b]
			if b != '\r' {
				end = i + 1
			}
			node = exact.next[int(node)*exact.width+int(exact.class[b])]
			if !cookieSpace(b) {
				exactID = exact.out[node]
				vEnd = i + 1
			}
			i++
		}
	}
	for i < len(data) {
		if len(data)-i >= 8 {
			const ones = 0x0101010101010101
			word := binary.LittleEndian.Uint64(data[i:])
			if (word|(word-'!'*ones))&(0x80*ones) == 0 {
				seen |= valTab[byte(word)] | valTab[byte(word>>8)] | valTab[byte(word>>16)] | valTab[byte(word>>24)] |
					valTab[byte(word>>32)] | valTab[byte(word>>40)] | valTab[byte(word>>48)] | valTab[byte(word>>56)]
				i += 8
				end, vEnd, exactID = i, i, miss
				continue
			}
		}
		b := data[i]
		if b == '\n' {
			rest = data[i+1:]
			break
		}
		seen |= valTab[b]
		if b != '\r' {
			end = i + 1
		}
		if !cookieSpace(b) {
			vEnd, exactID = i+1, miss
		}
		i++
	}
plainDone:
	if vStart > end {
		vStart, vEnd = end, end
	}
	c.ExactID = exactID
	f.HasNUL = f.HasNUL || seen&headerNUL != 0
	f.ValueTags = uint16(seen) & f.ValueMask
	f.ValueStart, f.ValueEnd = vStart, vEnd
	return data[:end], rest
}

// Column projections carry their own per-byte state. Keep the word
// scanner and its live registers out of this loop.
func (p *HTTPPlan) plainColumnLine(data []byte, n int, f *HeaderLine, c *HTTPControl, columns *HeaderColumns) (line, rest []byte) {
	c.Kind = HTTPPlain
	var exact *ExactWords
	if p.values != nil {
		exact = p.values.byID[f.ID]
		c.ExactKnown = exact != nil
	}
	i, end := n, n
	if exact == nil && f.ValueMask == 0 {
		f.ValueTags = 0
		for ; i < len(data); i++ {
			b := data[i]
			if b == '\n' {
				rest = data[i+1:]
				break
			}
			if b == 0 {
				f.HasNUL = true
			}
			if b != '\r' {
				end = i + 1
			}
			columns.step(b)
		}
	} else {
		node := uint16(1)
		valTab := &p.headers.value
		var seen uint32
		for ; i < len(data); i++ {
			b := data[i]
			if b == '\n' {
				rest = data[i+1:]
				break
			}
			seen |= valTab[b]
			if b != '\r' {
				end = i + 1
			}
			if exact != nil {
				padding := cookieSpace(b)
				if padding && columns.live.n == 0 {
					continue
				}
				if node != 0 {
					node = exact.next[int(node)*exact.width+int(exact.class[b])]
				}
				if !padding {
					c.ExactID = exact.out[node]
				}
			}
			columns.step(b)
		}
		f.HasNUL = f.HasNUL || seen&headerNUL != 0
		f.ValueTags = uint16(seen) & f.ValueMask
	}
	// The live column excludes leading padding. Its checkpoint also
	// excludes the final gap, including CRs outside the physical line.
	f.ValueStart = min(end, i-columns.live.n)
	f.ValueEnd = f.ValueStart + columns.live.n
	if columns.gap {
		f.ValueEnd = f.ValueStart + columns.checkpoint.n
	}
	return data[:end], rest
}

func (c *HTTPControl) lengthDigit(b byte, gap bool, limit int) {
	if gap || b < '0' || b > '9' {
		c.InvalidLength = true
		return
	}
	if c.InvalidLength || c.TooLarge {
		return
	}
	const maxInt = int(^uint(0) >> 1)
	d := int(b - '0')
	if c.Length > (maxInt-d)/10 {
		c.TooLarge, c.Length = true, maxInt
	} else {
		c.Length = c.Length*10 + d
		c.TooLarge = limit >= 0 && c.Length > limit
	}
}

func (c *HTTPControl) finishLength(n int, zero bool) {
	c.LeadingZero = n > 1 && zero
	if n == 0 || c.InvalidLength {
		c.Status |= Invalid | Recovered
	}
	if c.TooLarge {
		c.Status |= Overflow
	}
}

// A decimal field needs only the trim points and two flags in addition
// to its output. Share the numeric rules with the incremental reader.
func (p *HTTPPlan) lengthLine(data []byte, n, limit int, f *HeaderLine, c *HTTPControl) (line, rest []byte) {
	c.Kind = HTTPLength
	var exact *ExactWords
	if p.values != nil {
		exact = p.values.byID[f.ID]
		c.ExactKnown = exact != nil
	}
	node := uint16(1)
	end, start, last := n, n, n
	var seen uint32
	var gap, zero bool
	for i := n; i < len(data); i++ {
		b := data[i]
		if b == '\n' {
			rest = data[i+1:]
			break
		}
		if b != '\r' {
			end = i + 1
		}
		seen |= p.headers.value[b]
		padding := cookieSpace(b)
		if padding && i == start {
			start, last = i+1, i+1
			continue
		}
		if exact != nil && node != 0 {
			node = exact.next[int(node)*exact.width+int(exact.class[b])]
		}
		if padding {
			gap = true
			continue
		}
		if exact != nil {
			c.ExactID = exact.out[node]
		}
		if i == start {
			zero = b == '0'
		}
		last = i + 1
		c.lengthDigit(b, gap, limit)
	}
	c.finishLength(last-start, zero)
	f.HasNUL = f.HasNUL || seen&headerNUL != 0
	f.ValueTags = uint16(seen) & f.ValueMask
	f.ValueStart, f.ValueEnd = min(start, end), min(last, end)
	return data[:end], rest
}

// Only typed controls need the full incremental value state.
func (p *HTTPPlan) typedLine(data []byte, n, limit int, f *HeaderLine, c *HTTPControl, columns *HeaderColumns) (line, rest []byte) {
	var v httpValue
	v.begin(p, f.ID, n, limit, c)
	end := n
	var seen uint32
	if columns == nil || columns.action == nil {
		for i := n; i < len(data); i++ {
			b := data[i]
			if b == '\n' {
				rest = data[i+1:]
				break
			}
			if b != '\r' {
				end = i + 1
			}
			seen |= p.headers.value[b]
			v.put(c, b, i)
		}
	} else {
		for i := n; i < len(data); i++ {
			b := data[i]
			if b == '\n' {
				rest = data[i+1:]
				break
			}
			if b != '\r' {
				end = i + 1
			}
			seen |= p.headers.value[b]
			v.put(c, b, i)
			columns.step(b)
		}
	}
	f.HasNUL = f.HasNUL || seen&headerNUL != 0
	f.ValueTags = uint16(seen) & f.ValueMask
	f.ValueStart, f.ValueEnd = v.finish(c, end)
	return data[:end], rest
}

// CopyMedia materializes the ASCII-lowercase spelling without repeating
// lexical analysis. raw is the original trimmed value, not the whole line.
// For long values only the uncaptured suffix needs conversion.
func (c *HTTPControl) CopyMedia(dst, raw []byte) bool {
	if c.Kind != HTTPMedia || len(raw) != c.Media.End-c.Media.Start || len(dst) < len(raw) {
		return false
	}
	n := copy(dst[:len(raw)], c.Folded[:])
	if !c.Media.Upper {
		copy(dst[n:], raw[n:])
	} else {
		for i := n; i < len(raw); i++ {
			dst[i] = asciiLowerLUT[raw[i]]
		}
	}
	return true
}

// SP and HT do not change a committed part. Remember one CR in a
// padding run: only a following non-padding byte makes it an internal
// control. A trailing run is excluded by the header grammar. Offsets
// used here are physical, independent of slice and chunk boundaries.
func (v *httpValue) cookiePart(f *SetCookieFacts, b byte, pos int, padding bool) {
	r := &v.set
	if padding {
		if b == '\r' {
			r.pos = pos
			v.gap = true
		} else {
			r.put(b, pos)
		}
		return
	}
	if v.gap {
		r.put('\r', r.pos)
		v.gap = false
	}
	v.end = pos + 1
	if b == ';' {
		f.commit(r, pos)
		r.begin(false)
	} else {
		r.put(b, pos)
	}
}

// HeaderValues binds anchored value dictionaries to the committed
// header identity. Request and response bindings are independent.
// No name comparison is needed while consuming a field.
type HeaderValues struct {
	parent *HeaderPlan
	byID   []*ExactWords
}

func (p *HeaderPlan) CompileValues(keys map[string]*ExactWords) (*HeaderValues, error) {
	if p == nil || len(p.fields) == 0 {
		return nil, errors.New("ragel: missing header plan")
	}
	v := &HeaderValues{parent: p, byID: make([]*ExactWords, len(p.fields))}
	for name, words := range keys {
		id := p.Identify([]byte(name)).ID
		if id == 0 || words == nil || len(words.out) < 2 || v.byID[id] != nil {
			return nil, errors.New("ragel: unknown, invalid or duplicate header dictionary")
		}
		v.byID[id] = words
	}
	return v, nil
}

// WithValues binds exact projections to the existing parsing order. The
// receiver and its direction-independent header table stay immutable.
// Cookie controls have their own grammar and cannot use a whole value.
func (p *HTTPPlan) WithValues(values *HeaderValues) (*HTTPPlan, error) {
	if p == nil || p.headers == nil || values == nil || values.parent != p.headers || p.values != nil {
		return nil, errors.New("ragel: invalid HTTP value binding")
	}
	for id, table := range values.byID {
		if table == nil {
			continue
		}
		if p.cookie != 0 && p.headers.fields[id].Role == p.cookie || p.actions[id].kind == HTTPSetCookie {
			return nil, errors.New("ragel: Cookie fields use pair bindings")
		}
	}
	q := *p
	q.values = values
	q.native = nil
	q.rebuildNative()
	return &q, nil
}

func (p *HTTPPlan) hasValues() bool { return p != nil && p.values != nil }
func (p *HTTPPlan) observesValue(id uint16) bool {
	return p.actions[id].kind != HTTPPlain || p.values != nil && p.values.byID[id] != nil
}
