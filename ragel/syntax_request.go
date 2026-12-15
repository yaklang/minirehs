package ragel

// SyntaxScope keeps independent language claims and limits for a region.
type SyntaxScope struct {
	Languages, Alternatives SyntaxLanguage
	Status                  SyntaxStatus
	Depth                   uint8
}

// RequestHint marks a request-shaped prefix in SyntaxAll mode.
// LineEnd and HeadEnd are exclusive track offsets after the request line
// and the empty line. The first HeadEvents and HeadTokens belong to the
// head, including the request target. Whole-track counts and positions
// cover both scopes. Per-grammar details describe the final scope with
// tokens. This lexical hint never authorizes skipping bytes or establishes
// message length, framing validity, or any transport decoding.
type RequestHint struct {
	LineEnd, HeadEnd, HeadEvents uint32
	Fields, HeadTokens           uint16
	Head, Body                   SyntaxScope
}

// Recognize a narrow origin-form or asterisk-form HTTP/1 prefix from
// committed tokens. No lookahead, rescanning, retained names or values.
// Blank space in the shared lexer is a gap, so this cannot be a parser
// for deciding the boundaries of HTTP messages.
type requestPrefix struct {
	last, lineEnd uint32
	fields        uint16
	state         byte
	crlf          bool
	weak          SyntaxLanguage
}

const (
	reqTarget byte = iota + 1
	reqExtension
	reqPath
	reqSlash
	reqMajor
	reqDot
	reqMinor
	reqLineEnd
	reqStartLF
	reqHeader
	reqName
	reqValue
	reqFieldLF
	reqEmptyLF
	reqBody
)

func (r *requestPrefix) start(t syntaxToken) {
	if t.from != 0 || t.to > 32 {
		return
	}
	// Standard methods can also arrive on a case-folded track.
	// Accept uppercase extensions without maintaining a method list.
	if SyntaxToken(t).UpperIdentifier() || t.word("get") || t.word("put") || t.word("post") || t.word("delete") ||
		t.word("patch") || t.word("head") || t.word("options") || t.word("trace") {
		r.last = t.to
		r.state = reqTarget
	}
}

func requestNameToken(t syntaxToken) bool {
	switch t.key {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '`', '|', '~':
		return true
	}
	return SyntaxToken(t).ASCIIIdentifier()
}

func (r *requestPrefix) advance(t syntaxToken) bool {
	gap := t.from - r.last
	r.last = t.to
	prev := r.state
	r.state = 0
	c := t.key
	switch prev {
	case reqTarget:
		// Check the complete method length, including extension pieces.
		if gap == 1 && t.from >= 4 && (c == '/' || c == '*') {
			r.state = reqPath
		} else if gap == 0 && c == '-' && t.to < 32 {
			r.state = reqExtension
		}
	case reqExtension:
		if gap == 0 && SyntaxToken(t).UpperIdentifier() && t.to <= 32 {
			r.state = reqTarget
		}
	case reqPath:
		if gap == 0 && c != '\r' && c != '\n' {
			r.state = reqPath
		} else if gap == 1 && t.word("http") {
			r.state = reqSlash
		}
	case reqSlash:
		if gap == 0 && c == '/' {
			r.state = reqMajor
		}
	case reqMajor:
		if gap == 0 && t.number() && t.to-t.from == 1 && byte(t.hint) == '1' {
			r.state = reqDot
		}
	case reqDot:
		if gap == 0 && c == '.' {
			r.state = reqMinor
		}
	case reqMinor:
		if gap == 0 && t.number() && t.to-t.from == 1 && byte(t.hint)-'0' <= 1 {
			r.state = reqLineEnd
		}
	case reqLineEnd, reqStartLF:
		if gap == 0 && c == '\n' {
			r.lineEnd = t.to
			r.state = reqHeader
		} else if prev == reqLineEnd && gap == 0 && c == '\r' {
			r.crlf = true
			r.state = reqStartLF
		}
	case reqHeader, reqName:
		if gap != 0 {
			return false
		}
		if requestNameToken(t) {
			r.state = reqName
		} else if prev == reqName {
			if c == ':' {
				r.fields++
				r.state = reqValue
			}
		} else if r.crlf && c == '\r' {
			r.state = reqEmptyLF
		} else if !r.crlf && c == '\n' {
			return true
		}
	case reqValue:
		if c != '\n' && c != '\r' {
			r.state = reqValue
		} else if r.crlf && c == '\r' {
			r.state = reqFieldLF
		} else if !r.crlf && c == '\n' {
			r.state = reqHeader
		}
	case reqFieldLF, reqEmptyLF:
		if c == '\n' && gap == 0 {
			if prev == reqEmptyLF {
				return true
			}
			r.state = reqHeader
		}
	}
	return false
}

func (s *SyntaxState) closeRequestHead(end uint32) {
	// All tokens through the empty line have been committed. Finish the
	// current scope once, even if this is the last token in the track.
	s.end()
	v := &s.out
	r := &s.request
	r.state = reqBody
	v.Request = RequestHint{
		LineEnd: r.lineEnd, HeadEnd: end, Fields: r.fields, HeadEvents: v.Events, HeadTokens: v.Tokens,
		Head: SyntaxScope{v.Languages, v.Alternatives, v.Status, v.Depth},
	}
	j, q := &v.JavaScript, &v.SQL
	// Dotted keys, query assignments, paths and list separators can
	// jointly resemble a script. Preserve the claim as an alternative.
	// Explicit embedded syntax and stronger local relations still win.
	if j.Embedded == 0 && j.NestedCalls == 0 && j.Methods == 0 && j.Arrows == 0 && j.Substitutions == 0 && j.Blocks == 0 {
		r.weak |= v.Languages & SyntaxJavaScript
	}
	if q.Projections == 0 && q.Bindings.Mutations == 0 && q.LinkedClauses == 0 && q.Casts == 0 && q.TypedCalls == 0 {
		r.weak |= v.Languages & SyntaxSQL
	}
}

func (s *SyntaxState) startRequestBody(t syntaxToken) {
	s.request.state = 0
	s.resetParsers()
	if s.opts.Sequence {
		s.sequence.boundary()
	}
	s.upperHead, s.terminated = SyntaxToken(t).UpperIdentifier(), false
	v := &s.out
	v.Languages, v.Alternatives, v.Status, v.Depth = 0, 0, 0, 0
	v.SQL, v.Markup, v.JavaScript = SQLSyntax{}, MarkupSyntax{}, JavaScriptSyntax{}
	v.CSS, v.JSON, v.PromQL = CSSSyntax{}, JSONSyntax{}, PromQLSyntax{}
}

func (s *SyntaxState) endRequest() {
	v := &s.out
	h := v.Request.Head
	if v.Tokens > v.Request.HeadTokens {
		s.end()
		v.Request.Body = SyntaxScope{v.Languages, v.Alternatives, v.Status, v.Depth}
		v.Status |= h.Status
		v.Depth = max(v.Depth, h.Depth)
	} else {
		v.Languages = 0
	}
	v.Languages |= h.Languages &^ s.request.weak
	v.Alternatives = (v.Alternatives | h.Alternatives | s.request.weak) &^ v.Languages
	if v.Alternatives != 0 {
		v.Status |= SyntaxAmbiguous
	}
}
