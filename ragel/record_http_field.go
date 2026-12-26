package ragel

import "errors"

func recordHTTPNameByte(c byte) bool {
	return isAlphaASCII(c) || c >= '0' && c <= '9' || c == '-' || c == '_'
}

func recordHTTPSpace(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }

// WithRecoveredMedia derives a capture plan for selected non-token
// field spellings found in logs. Matching is on the trimmed name, using
// the same bounded key buffer as normal dispatch. Only the value's media
// projection is enabled. The field remains invalid with ID and role zero.
// The parent plan, continuations and strict HTTP grammar are unaffected.
func (p *RecordHTTPPlan) WithRecoveredMedia(names []string, media *MediaPlan) (*RecordHTTPPlan, error) {
	if p == nil || p.headers == nil || p.strict || p.recovered != nil || media == nil || media.lex.ac[1] == nil {
		return nil, errors.New("ragel: invalid recovered field projection")
	}
	keys, err := CompileFieldKeyPlan(':', names)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		nonToken := false
		for i := 0; i < len(name); i++ {
			c := name[i]
			if c < ' ' || c == 127 || c == ' ' && (i == 0 || i == len(name)-1) {
				return nil, errors.New("ragel: invalid recovered field name")
			}
			nonToken = nonToken || !cookieNameOctet(c)
		}
		if !nonToken {
			return nil, errors.New("ragel: recovered field must have a non-token name")
		}
	}
	q := *p
	q.recovered, q.recoveredMedia = keys, media
	return &q, nil
}

func (p *RecordHTTPPlan) recoverMedia(h *bodyHeader) *MediaPlan {
	n := h.NameEnd - h.NameStart
	if n <= 0 || n > len(h.name) {
		return nil
	}
	var key [32]byte
	copy(key[:], h.name[:n])
	key[n] = ':'
	if id, used := p.recovered.Prefix(key[:n+1]); id != 0 && used == n+1 {
		return p.recoveredMedia
	}
	return nil
}

type recordHTTPFieldReader struct {
	h                                           bodyHeader
	out                                         RecordHTTPLine
	project                                     RecordHTTPField
	param                                       recordHTTPParamReader
	media, tail                                 MediaReader
	list                                        recordHTTPList
	pseudo                                      bodyHeader
	startState, tokenState                      uint16
	startMask                                   uint64
	noStart, nested, padded, badName, badNumber bool
}

func (v *recordHTTPFieldReader) begin(pos int) {
	v.h.begin(pos)
	v.project = RecordHTTPField{}
	v.out = RecordHTTPLine{}
	v.startState, v.startMask, v.tokenState = 0, 0, 0
	v.noStart, v.nested, v.padded, v.badName, v.badNumber = false, false, false, false, false
}

// A field without a colon may be another start line. Activate the start
// grammar only for a complete declared method followed by SP or HTAB.
// Its prefix is already in the shared verb machine.
func (v *recordHTTPFieldReader) maybeStart(r *RecordHTTPReader, pos int, c byte) {
	if v.nested {
		r.start.consume(c)
		return
	}
	i := pos - v.h.Start
	p := r.p.start
	if i > 32 || p.verb == nil {
		v.noStart = true
		return
	}
	if chunkSpace(c) {
		if v.startMask&p.lengths[i] == 0 {
			v.noStart = true
			return
		}
		_ = r.start.Reset(p, v.h.Start, false)
		r.start.n, r.start.methodMask = i, v.startMask
		v.nested = true
		r.start.consume(c)
		return
	}
	v.startState, v.startMask, _ = p.verb.Step(v.startState, c)
	v.noStart = v.startState == 0 && v.startMask == 0
}

func (v *recordHTTPFieldReader) put(r *RecordHTTPReader, out *recordTables, pos int, c byte) {
	h := &v.h
	space := recordHTTPSpace(c)
	if h.Delimiter < 0 {
		if pos == h.Start {
			v.out.Continuation = chunkSpace(c)
		}
		if c != ':' && !space {
			v.badName = v.badName || pos != h.NameEnd || !recordHTTPNameByte(c)
		}
		h.put(r.p.headers, pos, c, space)
		if h.Delimiter < 0 {
			if !r.first && !r.p.strict && !v.noStart && (out.request == nil || !out.request.p.selected) {
				v.maybeStart(r, pos, c)
			}
			return
		}
		if !v.out.Continuation {
			v.project = r.p.fields[h.ID]
			if h.ID == 0 && h.bad && r.p.recovered != nil {
				v.project.Media = r.p.recoverMedia(h)
			}
		}
		if pos == h.Start && r.p.pseudo != nil {
			v.pseudo.begin(pos + 1)
		}
		if v.project.List != nil {
			v.list.reset(pos + 1)
		}
		if v.project.Parameter != nil {
			v.param.reset(v.project.Parameter, pos+1)
		}
		return
	}
	if h.Delimiter == h.Start && r.p.pseudo != nil && v.pseudo.Delimiter < 0 {
		v.pseudo.put(r.p.pseudo, pos, c, space)
		if v.pseudo.Delimiter >= 0 && v.pseudo.NameStart == h.Start+1 {
			v.out.PseudoID = v.pseudo.ID
		}
	}
	v.out.Control = v.out.Control || c < 0x20
	if limit := v.project.DecimalLimit; limit > 0 && !space {
		if pos != h.ValueEnd || c < '0' || c > '9' {
			v.badNumber = true
		} else if v.out.Decimal <= limit {
			v.out.Decimal = v.out.Decimal*10 + int(c-'0')
		}
	}
	if p := v.project.Token; p != nil {
		e := &v.out
		if e.TokenStart == 0 {
			var hit uint64
			v.tokenState, hit, _ = p.prefix.Step(v.tokenState, c)
			if hit != 0 {
				e.TokenStart, e.TokenEnd = pos+1, pos+1
			}
		} else if e.TokenEnd == pos && p.allowed[c] {
			e.TokenEnd++
		}
	}
	if p := v.project.List; p != nil {
		if c == ',' {
			v.list.commit(r, out, v, p)
			v.list.reset(pos + 1)
		} else {
			v.list.put(pos, c, space)
		}
	}
	if v.project.Parameter != nil {
		if h.ValueStart == pos && space {
			v.param.start = pos + 1
		} else {
			v.param.put(pos, c)
		}
	}
	if m := v.project.Media; m != nil && (!space || h.ValueStart < pos) {
		if pos == h.ValueStart {
			_ = v.media.Reset(m, pos, nil)
		}
		if space && !v.padded {
			v.tail = v.media
		}
		v.padded = space
		v.media.consume([]byte{c}, nil)
	}
	h.put(r.p.headers, pos, c, space)
}

func (v *recordHTTPFieldReader) finish(r *RecordHTTPReader, out *recordTables, end, next int, terminated bool) RecordHTTPLine {
	e := &v.out
	st := e.Status
	e.HeaderEvent = v.h.finish(end, next)
	e.Status |= st
	e.Terminated = terminated
	if !terminated {
		e.Status |= Partial
	}
	if e.Delimiter < 0 {
		e.CompactName = false
		if v.nested {
			r.start.finish()
			e.StartValid = r.start.event.RecordValid
		}
		return *e
	}
	e.SimpleName = !v.badName && e.NameEnd > e.NameStart
	e.CompactName = e.CompactName && e.SimpleName && e.NameEnd == e.Delimiter
	e.EssenceEnd = e.ValueStart
	e.Numeric = v.project.DecimalLimit > 0 && e.ValueEnd > e.ValueStart && !v.badNumber
	if v.project.Media != nil && e.ValueEnd > e.ValueStart {
		if v.padded {
			v.media = v.tail
		}
		var facts MediaFacts
		v.media.finish(&facts)
		e.ValueClass = facts.Classes
		e.EssenceEnd = facts.EssenceEnd
	}
	if v.project.Parameter != nil {
		e.Parameter = v.param.finish(e.ValueEnd)
		e.Status |= e.Parameter.Status
	}
	if p := v.project.List; p != nil {
		v.list.commit(r, out, v, p)
	}
	return *e
}

type recordHTTPList struct {
	RecordHTTPMember
	key [31]byte
}

func (l *recordHTTPList) reset(pos int) { l.Start, l.End = pos, pos }
func (l *recordHTTPList) put(pos int, c byte, space bool) {
	if space && l.Start == pos {
		l.reset(pos + 1)
		return
	}
	if i := pos - l.Start; i < len(l.key) {
		l.key[i] = c
	}
	if !space {
		l.End = pos + 1
	}
}
func (l *recordHTTPList) commit(r *RecordHTTPReader, out *recordTables, v *recordHTTPFieldReader, p *HeaderPlan) {
	n := l.End - l.Start
	if n <= 0 {
		return
	}
	if n <= len(l.key) {
		v.out.MemberClasses |= p.identify(l.key[:n]).Class
	}
	if r.f.Members >= len(out.members) {
		v.out.Status |= Overflow
		return
	}
	out.members[r.f.Members] = l.RecordHTTPMember
	r.f.Members++
}

// RecordHTTPTokenPlan selects the first possibly-empty token after a
// case-insensitive literal. No state crosses a physical field.
type RecordHTTPTokenPlan struct {
	prefix  *LiteralMask
	allowed [256]bool
}

func CompileRecordHTTPToken(prefix, alphabet string) (*RecordHTTPTokenPlan, error) {
	m, err := CompileLiteralMask([]LiteralBit{{0, prefix}})
	if err != nil {
		return nil, err
	}
	p := &RecordHTTPTokenPlan{prefix: m}
	for i := 0; i < len(alphabet); i++ {
		p.allowed[alphabet[i]] = true
	}
	return p, nil
}
