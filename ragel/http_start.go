package ragel

import (
	"encoding/binary"
	"errors"
	"math/bits"
)

// StartSpec declares the record vocabulary. Method spelling in the
// declaration is canonical. Other tokens remain observable on the wire.
// Target optionally observes a literal from TargetSkip onwards; only the
// first completed occurrence is needed. TargetLimit bounds that projection.
type StartSpec struct {
	Methods                 []string
	Target                  *LiteralMask
	TargetSkip, TargetLimit int
}

type StartPlan struct {
	verb        *LiteralMask
	methods     [64]string
	lengths     [33]uint64
	target      *LiteralMask
	skip, limit int
}

func CompileStartPlan(s StartSpec) (*StartPlan, error) {
	if len(s.Methods) > 64 || s.TargetSkip < 0 || s.TargetLimit < 0 || s.TargetLimit != 0 && s.TargetSkip > s.TargetLimit {
		return nil, errors.New("ragel: invalid start declaration")
	}
	p := &StartPlan{target: s.Target, skip: s.TargetSkip, limit: s.TargetLimit}
	if len(s.Methods) == 0 {
		return p, nil
	}
	literals := make([]LiteralBit, len(s.Methods))
	unique := make(map[string]bool, len(literals))
	for i, m := range s.Methods {
		if len(m) == 0 || len(m) > 32 {
			return nil, errors.New("ragel: invalid HTTP method length")
		}
		var b [32]byte
		for j := 0; j < len(m); j++ {
			if !cookieNameOctet(m[j]) {
				return nil, errors.New("ragel: invalid HTTP method character")
			}
			b[j] = asciiLowerLUT[m[j]]
		}
		k := string(b[:len(m)])
		if unique[k] {
			return nil, errors.New("ragel: duplicate HTTP method")
		}
		unique[k] = true
		literals[i] = LiteralBit{i, m}
		p.methods[i] = m
		p.lengths[len(m)] |= 1 << i
	}
	var err error
	p.verb, err = CompileLiteralMask(literals)
	return p, err
}

// StartLine offsets Start, End and Next are absolute. All remaining
// intervals are relative to Start so a caller may slice the borrowed line.
// Primary preserves spaces in an ambiguous target. Record uses SP or HTAB
// separators and has independent method and version validity.
type StartLine struct {
	Start, End, Next                  int
	Primary, Record                   Columns
	TargetStart, TargetEnd            int
	PathStart, PathEnd                int
	QueryStart                        int // -1 if no question mark
	AuthorityStart, AuthorityEnd      int // HTTP(S) after optional userinfo, -1 if absent
	Method, RecordMethod              string
	RecordVersion                     string // canonical when recognized, empty for other spellings
	Code                              int
	Status                            GrammarStatus
	Terminated, Ambiguous, HTTP1      bool
	RecordValid, RecordLower, Unusual bool
	HasUserinfo, TargetHit            bool
}

// Supported reports the strict HTTP/1.x envelope. Capture mode can also
// accept a bare LF. No message is trusted based on this fact alone.
func (e *StartLine) Supported(wire bool) bool {
	n := e.Next - e.End
	return e.HTTP1 && e.Terminated && (n == 2 || n == 1 && !wire)
}

const startUnset = int(^uint(0) >> 1)

// StartReader recognizes exactly one line and leaves the remainder to
// the selected header plan. It holds no references to caller input.
type StartReader struct {
	plan                                       *StartPlan
	event                                      StartLine
	uri                                        targetCursor
	n, cr, marker                              int
	recordVer                                  [8]byte
	primaryVer                                 [3]byte
	codeDigits, match                          uint8
	methodState                                uint16
	methodMask                                 uint64
	response, done, badMethod, badVersion, tab bool
}

func (r *StartReader) Reset(p *StartPlan, offset int, response bool) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if offset < 0 {
		return errGrammarOffset
	}
	*r = StartReader{plan: p, response: response, marker: -1}
	e := &r.event
	e.Start = offset
	e.Primary = Columns{startUnset, startUnset, startUnset, startUnset}
	e.Record = e.Primary
	e.QueryStart, e.AuthorityStart, e.AuthorityEnd = -1, -1, -1
	r.uri.reset()
	return nil
}

func (r *StartReader) Status() GrammarStatus {
	if r.done || r.plan == nil {
		return r.event.Status
	}
	if r.n+r.cr > 0 {
		return Partial | Pending
	}
	return Partial
}

// Next consumes through the first LF. A CR run is held as a length until
// the next octet distinguishes embedded data from a line terminator.
func (r *StartReader) Next(b []byte, final bool, out *StartLine) (used int, ok bool, err error) {
	return r.next(b, final, out, nil, nil)
}

func (r *StartReader) next(b []byte, final bool, out *StartLine, raw *httpAtoms, feed httpFeed) (used int, ok bool, err error) {
	if r.plan == nil || out == nil || r.done {
		return 0, false, errGrammarLifecycle
	}
	if len(b) > startUnset-r.event.Start-r.n-r.cr {
		return 0, false, errGrammarOffset
	}
	// Deferred CRs have already crossed the wire cursor. Their later
	// syntactic reduction must not emit them again.
	base := r.event.Start + r.n + r.cr
	for used < len(b) {
		if raw == nil && feed == nil && r.cr == 0 && len(b)-used >= 8 && r.canSkip() {
			// Once URI shape and literal projections are settled, word-at-a-time
			// scanning still observes both separators, CR and LF.
			x := binary.LittleEndian.Uint64(b[used:])
			m := r.plan.target
			if (x-0x2121212121212121)&^x&0x8080808080808080 == 0 && (r.response || m == nil || m.single < 0 || firstColumnMask(x^(uint64(m.single)*0x0101010101010101)) == 0) {
				r.n += 8
				used += 8
				continue
			}
		}
		c := b[used]
		if feed != nil {
			feed.startByte(base+used, c)
		}
		if raw != nil {
			raw.put(c)
		}
		used++
		if c == '\n' {
			r.event.Terminated = true
			r.finish()
			*out = r.event
			return used, true, nil
		}
		if c == '\r' {
			r.cr++
			continue
		}
		for r.cr > 0 {
			r.consume('\r')
			r.cr--
		}
		r.consume(c)
	}
	if !final {
		return used, false, nil
	}
	r.finish()
	*out = r.event
	return used, true, nil
}

// Line projects a complete record with no framing bytes. Embedded CR
// and LF are retained as data, e.g. for a field inside a decoded value.
func (p *StartPlan) Line(b []byte, response bool, out *StartLine) {
	var r StartReader
	_ = r.Reset(p, 0, response)
	for _, c := range b {
		r.consume(c)
	}
	r.finish()
	*out = r.event
}

// Split is the borrowed contiguous adapter. The rest is nil only when no
// line terminator was supplied.
func (p *StartPlan) Split(b []byte, response bool, out *StartLine) (line, rest []byte) {
	var r StartReader
	_ = r.Reset(p, 0, response)
	_, _, _ = r.Next(b, true, out)
	if out.Terminated {
		rest = b[out.Next:]
	}
	return b[:out.End], rest
}

func (r *StartReader) canSkip() bool {
	if r.response {
		return r.codeDigits >= 3 && r.n > r.event.Primary.Tail
	}
	return r.event.Primary.End == startUnset && r.n > r.event.Primary.Start && r.event.Record.End == startUnset &&
		r.uri.query >= 0 && (r.plan.target == nil || r.plan.target.single >= 0 && r.uri.state == 0 || r.uri.hit != 0 || r.plan.limit != 0 && r.n-r.event.Primary.Start >= r.plan.limit)
}

func (r *StartReader) method(n int) string {
	if uint(n) >= uint(len(r.plan.lengths)) {
		return ""
	}
	m := r.methodMask & r.plan.lengths[n]
	if m == 0 {
		return ""
	}
	return r.plan.methods[bits.TrailingZeros64(m)]
}

func (r *StartReader) methodByte(i int, c byte) {
	e := &r.event
	if !cookieNameOctet(c) {
		r.badMethod = true
	}
	if e.Record.HeadEnd == startUnset {
		if c >= 'a' && c <= 'z' {
			e.RecordLower = true
		}
		if c != '\t' && r.plan.verb != nil && i < 32 {
			r.methodState, r.methodMask, _ = r.plan.verb.Step(r.methodState, c)
		}
	}
}

// Before any SP or HTAB, a nonempty method followed by SP closes
// the same column in both grammars. The space can also start a marker.
func (r *StartReader) finishMethod(n int) {
	e := &r.event
	e.Method = r.method(n)
	e.RecordMethod = e.Method
	e.Primary.separator(n, startUnset)
	e.Record = e.Primary
	r.match = 1
}

func (r *StartReader) consume(c byte) {
	i := r.n
	r.n++
	e := &r.event
	if r.response {
		if c == ' ' {
			e.Primary.separator(i, startUnset)
		}
		if i >= e.Primary.Start && r.codeDigits < 3 {
			if c < '0' || c > '9' {
				r.codeDigits = 4
				e.Code = 0
				return
			}
			e.Code = 10*e.Code + int(c-'0')
			r.codeDigits++
		}
		return
	}
	if e.Primary.HeadEnd == startUnset && c != ' ' {
		r.methodByte(i, c)
	}
	if c == ' ' || c == '\t' {
		if e.Record.HeadEnd == startUnset {
			if c == ' ' && i > 0 {
				r.finishMethod(i)
				r.uri.reset()
				return
			}
			e.RecordMethod = r.method(i)
		}
		if c == '\t' && (e.Record.End == startUnset || i == e.Record.Tail) {
			r.tab = true
		}
		e.Record.separator(i, startUnset)
		if c == ' ' {
			e.Primary.separator(i, startUnset)
			if e.Primary.HeadEnd > 0 && i < e.Primary.Start {
				r.uri.reset()
			}
			r.match = 1
		} else {
			r.match = 0
		}
	} else if r.match != 0 {
		if c == " HTTP/"[r.match] {
			r.match++
			if r.match == 6 {
				r.marker = i - 5
				r.match = 0
			}
		} else {
			r.match = 0
		}
	}
	if e.Primary.End != startUnset {
		if k := i - e.Primary.End - 6; uint(k) < 3 {
			r.primaryVer[k] = c
		}
	}
	if k := i - e.Record.Tail; k >= 0 && !r.badVersion {
		if k < 5 {
			r.badVersion = asciiLowerLUT[c] != "http/"[k]
		} else {
			r.badVersion = (c < '0' || c > '9') && c != '.'
		}
		if k < 8 {
			r.recordVer[k] = c
		}
	}
	start := e.Primary.Start
	if e.Primary.HeadEnd == startUnset || e.Primary.HeadEnd == 0 {
		start = 0
	}
	if i >= start {
		r.uri.push(r.plan, i-start, c)
	}
}

func (r *StartReader) finish() {
	r.done = true
	e := &r.event
	n := r.n
	e.End = e.Start + n
	e.Next = e.End + r.cr
	if e.Terminated {
		e.Next++
	} else {
		e.Status |= Partial
	}
	if r.cr > 1 {
		e.Status |= Invalid | Recovered
	}
	e.Primary = capColumns(e.Primary, n)
	if r.response {
		e.Record = e.Primary
		if r.codeDigits != 3 {
			e.Code = 0
			e.Status |= Invalid | Recovered
		}
		return
	}
	e.Record = capColumns(e.Record, n)
	a, b := e.Primary, e.Record
	e.TargetStart, e.TargetEnd = a.Start, n
	if a.HeadEnd == 0 || a.HeadEnd == n {
		e.TargetStart = 0
		e.Ambiguous = true
	} else if a.End < n && r.marker == a.End && n-a.End <= 9 {
		e.TargetEnd = a.End
		e.Ambiguous = a.Start == a.End
	} else {
		e.Ambiguous = true
		if r.marker > a.End {
			e.TargetEnd = r.marker
		}
	}
	r.uri.commit(e, r.plan)
	if e.Ambiguous || r.badMethod {
		e.Status |= Invalid | Recovered
	}
	if n >= 10 && b.HeadEnd >= 3 && b.Start < b.End && n-b.Tail >= 6 && !r.badVersion && e.RecordMethod != "" {
		e.RecordValid = true
		e.Unusual = r.tab || b.Start-b.HeadEnd != 1 || b.Tail-b.End != 1
	}
	if !r.badVersion {
		switch n - b.Tail {
		case 8:
			if r.recordVer[5] == '1' && r.recordVer[6] == '.' {
				switch r.recordVer[7] {
				case '0':
					e.RecordVersion = "HTTP/1.0"
				case '1':
					e.RecordVersion = "HTTP/1.1"
				}
			}
		case 6:
			switch r.recordVer[5] {
			case '2':
				e.RecordVersion = "HTTP/2"
			case '3':
				e.RecordVersion = "HTTP/3"
			}
		}
	}
	e.HTTP1 = !e.Ambiguous && !r.badMethod && a.HeadEnd <= 32 && a.Start-a.HeadEnd == 1 &&
		n-a.End == 9 && r.primaryVer[0] == '1' && r.primaryVer[1] == '.' && (r.primaryVer[2] == '0' || r.primaryVer[2] == '1')
}

// targetCursor records the first query delimiter, the optional absolute
// form and its host. A slash in a query never starts an authority path.
// The final line grammar clips tentative offsets before publishing them.
type targetCursor struct {
	query, colon, authEnd, user, path, hit int
	state                                  uint16
	phase                                  uint8
	http                                   bool
}

func (u *targetCursor) reset() {
	*u = targetCursor{query: -1, colon: -1, authEnd: -1, user: -1, path: -1, http: true}
}

func (u *targetCursor) push(p *StartPlan, i int, c byte) {
	if m := p.target; m != nil && i >= p.skip && u.hit == 0 && (p.limit == 0 || i < p.limit) && (u.state != 0 || m.single < 0 || int(c) == m.single) {
		var lo, hi uint64
		u.state, lo, hi = m.Step(u.state, c)
		if lo|hi != 0 {
			u.hit = i + 1
		}
	}
	if u.query >= 0 {
		return
	}
	if c == '?' {
		u.query = i
		return
	}
	switch u.phase {
	case 0:
		if c == ':' && i > 0 {
			u.colon = i
			u.phase = 1
			u.http = u.http && (i == 4 || i == 5)
			return
		}
		if !isAlphaASCII(c) && (i == 0 || (c < '0' || c > '9') && c != '+' && c != '-' && c != '.') {
			u.phase = 4
			return
		}
		u.http = u.http && i < 5 && asciiLowerLUT[c] == "https"[i]
	case 1, 2:
		if c != '/' {
			u.phase = 4
			return
		}
		u.phase++
	case 3:
		if c == '/' {
			u.path = i
			u.phase = 5
		}
		if u.authEnd < 0 {
			if c == '/' || c == '#' {
				u.authEnd = i
			} else if c == '@' {
				u.user = i
			}
		}
	}
}

func (u *targetCursor) commit(e *StartLine, p *StartPlan) {
	base, n := e.TargetStart, e.TargetEnd-e.TargetStart
	e.TargetHit = u.hit != 0 && u.hit <= n && (p.limit == 0 || n <= p.limit)
	end := n
	if u.query >= 0 && u.query < n {
		e.QueryStart = base + u.query + 1
		end = u.query
	}
	e.PathStart, e.PathEnd = base, base+end
	if u.phase != 3 && u.phase != 5 || u.colon > end-3 {
		return
	}
	if u.path >= 0 && u.path < end {
		e.PathStart += u.path
	} else {
		// Use the slash already present on the wire, even when a proxy URI
		// has no path. It must keep its original byte offset.
		e.PathStart = base + u.colon + 1
		e.PathEnd = e.PathStart + 1
	}
	if u.http && n-u.colon > 3 {
		if u.authEnd >= 0 && u.authEnd < end {
			end = u.authEnd
		}
		e.AuthorityStart = base + u.colon + 3
		e.AuthorityEnd = base + end
		if u.user >= 0 && u.user < end {
			e.AuthorityStart = base + u.user + 1
			e.HasUserinfo = true
		}
	}
}
