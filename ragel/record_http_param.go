package ragel

// RecordHTTPParameter is the first selected assignment in capture mode.
// ID zero means absent. The value excludes double quotes. Space reports
// SP/HTAB in a bare value, including padding before an explicit semicolon.
// These are wire facts, not MIME unescaping or acceptance decisions.
type RecordHTTPParameter struct {
	NameStart, Equal, ValueStart, ValueEnd int
	ID                                     uint16
	Role                                   Role
	Quoted, Space                          bool
	Status                                 GrammarStatus
}

// Captured labels can be separated by OWS in place of ';', even before
// the first assignment. Share the compiled MIME name dispatch and use a
// single quote-aware cursor to select an assignment. Quotes in unrelated
// parameters have quoted-pair semantics. In a selected wire value the
// first closing quote ends the raw span.
type recordHTTPParamReader struct {
	plan                       *MIMEPlan
	out                        RecordHTTPParameter
	key                        [32]byte
	start, space               int
	quote                      byte
	escaped, skip, done, value bool
}

func (r *recordHTTPParamReader) reset(p *MIMEPlan, pos int) {
	*r = recordHTTPParamReader{plan: p, start: pos, space: -1}
}

func (r *recordHTTPParamReader) put(pos int, c byte) {
	if r.done {
		return
	}
	e := &r.out
	if e.ID != 0 {
		if !r.value {
			if recordHTTPSpace(c) {
				e.ValueStart, e.ValueEnd = pos+1, pos+1
				return
			}
			r.value = true
			if c == '"' {
				e.Quoted = true
				e.ValueStart, e.ValueEnd = pos+1, pos+1
				return
			}
		}
		if e.Quoted {
			if c == '"' {
				r.done = true
			} else {
				e.ValueEnd = pos + 1
			}
		} else if c == ';' {
			e.Space = r.space >= 0
			r.done = true
		} else if !recordHTTPSpace(c) {
			e.ValueEnd = pos + 1
		} else if r.space < 0 && (c == ' ' || c == '\t') {
			r.space = pos
		}
		return
	}
	switch {
	case r.quote != 0:
		if r.escaped {
			r.escaped = false
		} else if c == '\\' {
			r.escaped = true
		} else if c == r.quote {
			r.quote = 0
		}
	case c == '"' || c == '\'':
		r.quote = c
		r.skip = true
	case c == ';' || (c == ' ' || c == '\t'):
		r.start = pos + 1
		r.skip = false
	case !r.skip:
		n := pos - r.start
		if n >= len(r.key) {
			r.skip = true
			return
		}
		r.key[n] = c
		if c == '=' {
			r.skip = true
			id, _ := r.plan.keys.Prefix(r.key[:n+1])
			if id != 0 {
				e.NameStart, e.Equal, e.ValueStart, e.ValueEnd = r.start, pos, pos+1, pos+1
				e.ID, e.Role = id, r.plan.entries[id].Role
			}
		}
	}
}

func (r *recordHTTPParamReader) finish(end int) RecordHTTPParameter {
	e := r.out
	if !r.done && e.ID != 0 {
		if e.Quoted {
			e.Status |= Partial | Invalid
		}
		e.Space = r.space >= 0 && r.space < end
		e.ValueStart, e.ValueEnd = min(end, e.ValueStart), min(end, e.ValueEnd)
	}
	return e
}

// RecordParameter projects one already-isolated capture value. When
// parsing a record, declare RecordHTTPField.Parameter instead.
func (p *MIMEPlan) RecordParameter(src []byte) RecordHTTPParameter {
	var r recordHTTPParamReader
	r.reset(p, 0)
	for i, c := range src {
		r.put(i, c)
		if r.done {
			break
		}
	}
	return r.finish(len(src))
}
