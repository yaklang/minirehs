package ragel

import "errors"

// RecordHTTPSpec composes a start line with physical header fields. In
// capture mode the first line can itself be a field. An LF LF separator
// is provisional until EOF because a later CRLF CRLF takes precedence.
// StrictCRLF requires a start line and never accepts LF-only framing.
// Pseudo selects names following an initial colon. Head observes literals
// across physical lines of the committed head, excluding the separator.
// Target observes the raw request target before and after its first '?'
// with independent automaton state for the two components.
type RecordHTTPSpec struct {
	Start, Alternate *RowPlan
	Headers, Pseudo  *PropertyPlan
	Head, Target     *LiteralMask
	Fields           []RecordHTTPField
	StrictCRLF       bool
}

// RecordHTTPField enables projections only after name dispatch. DecimalLimit
// stops accumulation after the first value exceeding the limit, while still
// checking all digits. Media observes the trimmed value. Parameter selects
// the first unquoted, declared assignment in a captured field. List selects
// comma-separated names, including unknown names.
type RecordHTTPField struct {
	Role         Role
	DecimalLimit int
	Media        *MediaPlan
	Parameter    *MIMEPlan
	List         *PropertyPlan
	Token        *RecordHTTPTokenPlan
}

type RecordHTTPPlan struct {
	start, alternate *RowPlan
	headers, pseudo  *PropertyPlan
	head, target     *LiteralMask
	fields           []RecordHTTPField
	recovered        *FieldKeyPlan
	recoveredMedia   *MediaPlan
	strict           bool
}

func CompileRecordHTTPPlan(s RecordHTTPSpec) (*RecordHTTPPlan, error) {
	if s.Start == nil || s.Headers == nil || s.Headers.keys == nil || s.Pseudo != nil && s.Pseudo.keys == nil {
		return nil, errors.New("ragel: missing HTTP record plan")
	}
	p := &RecordHTTPPlan{start: s.Start, alternate: s.Alternate, headers: s.Headers, pseudo: s.Pseudo, head: s.Head, target: s.Target,
		strict: s.StrictCRLF, fields: make([]RecordHTTPField, len(s.Headers.fields))}
	for _, f := range s.Fields {
		if f.Token != nil && f.Token.prefix == nil || f.Parameter != nil && f.Parameter.keys == nil ||
			f.List != nil && f.List.keys == nil || f.Media != nil && f.Media.lex.ac[1] == nil ||
			f.DecimalLimit < 0 || f.DecimalLimit > (startUnset-9)/10 ||
			f.DecimalLimit == 0 && f.Media == nil && f.Parameter == nil && f.List == nil && f.Token == nil {
			return nil, errors.New("ragel: invalid HTTP record projection")
		}
		found := false
		for i := 1; i < len(p.fields); i++ {
			if s.Headers.fields[i].Role != f.Role {
				continue
			}
			if p.fields[i] != (RecordHTTPField{}) {
				return nil, errors.New("ragel: duplicate HTTP record projection")
			}
			p.fields[i] = f
			found = true
		}
		if !found {
			return nil, errors.New("ragel: unknown HTTP record role")
		}
	}
	return p, nil
}

// RecordHTTPLine embeds absolute wire spans. SimpleName accepts only
// alphanumerics, '_' and '-' after trimming. StartValid reports an
// unseparated request line in field position. MemberClasses includes
// recognized items even when the caller's member budget is exhausted.
// MemberEnd is the cumulative retained item count through this field.
// TokenStart:TokenEnd is the first selected suffix token, zero if absent.
type RecordHTTPLine struct {
	PropertyEvent
	// EssenceEnd is the trimmed end before the first media parameter.
	// Request projections additionally expose the pseudo-value start
	// (zero for a missing second colon), extra vocabulary and fold facts.
	EssenceEnd, PseudoStart                                int
	FoldFirst                                              byte // first non-space byte of a continuation
	ExtraID                                                uint16
	CompactName, PseudoExact, FoldHit, FoldContent         bool
	Parameter                                              RecordHTTPParameter
	ValueClass, MemberClasses                              Class
	Decimal, MemberEnd                                     int
	TokenStart, TokenEnd                                   int
	PseudoID                                               uint16
	SimpleName, Continuation, StartValid, Control, Numeric bool
}

// RecordHTTPMember is a nonempty trimmed item in a list-valued field.
type RecordHTTPMember struct {
	Start, End int
}

// RecordHTTPFacts describes the committed prefix. Lines and Members
// count only initialized entries of the caller's tables. The start line
// is excluded from Lines iff HasStart. HeadEnd and BodyStart are absolute.
// A capture can have a body in the already-consumed prefix (BodyStart <
// Next) when the provisional LF separator wins. No source is retained.
// AuthorityStart:AuthorityEnd covers a captured absolute HTTP target
// through the first path or query separator, including userinfo and
// fragment spelling. Zero denotes absence. First retains the URI view.
// PathLo/Hi use the raw pre-query target, including any absolute prefix.
// QueryLo/Hi exclude the question mark. Check First.Matched first.
type RecordHTTPFacts struct {
	First                                 RowFacts
	HeadEnd, BodyStart, Next              int
	Lines, Members                        int
	AuthorityStart, AuthorityEnd          int
	HeadLo, HeadHi                        uint64
	PathLo, PathHi, QueryLo, QueryHi      uint64
	AuthorityUser                         bool
	HasStart, Separated, BareBreak, HasCR bool
	Status                                GrammarStatus
}

// RecordHTTPReader owns one line cursor. Only two CRs, a possible
// separator and the first provisional LF checkpoint survive a feed.
// The caller provides bounded metadata tables, not a message buffer.
type RecordHTTPReader struct {
	p                                      *RecordHTTPPlan
	out                                    recordTables
	f, lf                                  RecordHTTPFacts
	start                                  RowReader
	field                                  recordHTTPFieldReader
	line, cr, lfPos                        int
	headState, targetState                 uint16
	response, first, pending, nextCR, done bool
}

func (r *RecordHTTPReader) Reset(p *RecordHTTPPlan, base int, response bool, lines []RecordHTTPLine, members []RecordHTTPMember) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if base < 0 {
		return errGrammarOffset
	}
	*r = RecordHTTPReader{p: p, out: recordTables{lines: lines, members: members}, first: true, response: response, line: base,
		f: RecordHTTPFacts{Next: base, HeadEnd: base, BodyStart: base}}
	a := p.start
	if response && p.alternate != nil {
		a = p.alternate
	}
	_ = r.start.Reset(a, base)
	r.field.begin(base)
	return nil
}

func (r *RecordHTTPReader) Done() bool { return r.done }

func (r *RecordHTTPReader) Status() GrammarStatus {
	s := r.f.Status
	if !r.done && r.lf.Separated {
		return r.lf.Status | Partial | Pending
	}
	if r.p != nil && !r.done {
		s |= Partial
		if r.line < r.f.Next {
			s |= Pending
		}
	}
	return s
}

func (r *RecordHTTPReader) Facts() RecordHTTPFacts {
	f := r.f
	// A later CRLF separator may still supersede the LF checkpoint.
	if !r.done && r.lf.Separated {
		f = r.lf
		f.Next = r.f.Next
	}
	f.Status = r.Status()
	return f
}

// Feed consumes through the first definitive separator, or EOF. Keep
// the suffix for the selected body decoder. With capture framing an LF
// checkpoint is resolved by final=true or a later definitive separator.
func (r *RecordHTTPReader) Feed(src []byte, final bool) (used int, err error) {
	return r.feed(src, final, &r.out)
}

// Output slices are kept separate from the line state. A contiguous
// read can then lend stack tables to the incremental engine, without
// storing them alongside references to the compiled dictionaries.
type recordTables struct {
	request *requestRecordState
	capture *RecordHTTPCapture
	lines   []RecordHTTPLine
	members []RecordHTTPMember
}

func (r *RecordHTTPReader) feed(src []byte, final bool, out *recordTables) (used int, err error) {
	if r.p == nil || r.done {
		return 0, errGrammarLifecycle
	}
	if len(src) > startUnset-r.f.Next {
		return 0, errGrammarOffset
	}
	for _, c := range src {
		pos := r.f.Next
		r.f.Next++
		used++
		if r.pending {
			if !r.nextCR && (r.cr > 0 || out.request != nil && out.request.mode != RequestFields) && c == '\r' {
				r.nextCR = true
				continue
			}
			if out.request != nil && c == '\n' && (out.capture == nil || r.nextCR && r.cr > 0) {
				end := r.lfPos
				if r.cr > 0 {
					end--
				}
				// Only a second CR or an empty preceding line can make
				// the two CRLF closures disagree about this field.
				if out.capture != nil && (r.cr > 1 || !r.first && end == r.line) {
					r.closeCapture(out, true)
				}
				r.commit(out, r.lfPos, true, false)
				if !r.nextCR {
					r.f.BareBreak = true
					r.f.Status |= Invalid | Recovered
				}
				r.separate(end)
				return used, nil
			}
			if r.nextCR && r.cr > 0 && c == '\n' {
				r.commit(out, r.lfPos-1, true, true)
				r.separate(r.lfPos - 1)
				return used, nil
			}
			lf := !r.p.strict && !r.lf.Separated && !r.nextCR && c == '\n'
			r.commit(out, r.lfPos, true, false)
			if out.request != nil && c == '\n' {
				// The request owns this physical blank. Only the
				// capture may still need a later CRLF separator.
				r.freezeRequest(out)
			}
			if lf {
				r.lf = r.f
				r.lf.BareBreak = true
				r.lf.Status |= Invalid | Recovered
				if r.cr != 0 {
					r.lf.HasCR = true
					if r.p.head != nil {
						_, lo, hi := r.p.head.Step(r.headState, '\r')
						r.lf.HeadLo |= lo
						r.lf.HeadHi |= hi
					}
				}
				r.lf.HeadEnd, r.lf.BodyStart, r.lf.Separated = r.lfPos, r.f.Next, true
			}
			r.advance(out)
		}
		if c == '\n' {
			r.pending, r.lfPos = true, pos
		} else if c == '\r' {
			// One CR may be framing and one may be stripped at the
			// end of a captured field. Older bytes are irrevocable.
			if r.cr == 2 {
				r.f.BareBreak = true
				r.f.Status |= Invalid | Recovered
				r.put(out, pos-2, '\r')
			} else {
				r.cr++
			}
		} else {
			r.flushCR(out, pos)
			r.put(out, pos, c)
		}
	}
	if final {
		if r.lf.Separated {
			next := r.f.Next
			r.f = r.lf
			r.f.Next = next
		} else {
			if r.pending {
				r.commit(out, r.lfPos, true, false)
				r.advance(out)
			}
			if r.line < r.f.Next || r.first {
				r.commit(out, r.f.Next, false, false)
			}
			r.f.HeadEnd, r.f.BodyStart = r.f.Next, r.f.Next
			r.f.Status |= Partial
			if r.p.strict {
				r.f.Status |= Invalid
			}
		}
		r.done = true
	}
	return used, nil
}

func (r *RecordHTTPReader) separate(end int) {
	r.f.HeadEnd, r.f.BodyStart, r.f.Separated = end, r.f.Next, true
	r.done = true
}

func (r *RecordHTTPReader) advance(out *recordTables) {
	if r.cr > 0 {
		r.mark('\r')
	}
	r.mark('\n')
	r.cr = 0
	if r.nextCR {
		r.cr = 1
	}
	r.pending, r.nextCR = false, false
	r.line = r.lfPos + 1
	if r.f.Lines < len(out.lines) {
		r.field.begin(r.line)
	}
}

func (r *RecordHTTPReader) mark(c byte) {
	if c == '\r' {
		r.f.HasCR = true
	}
	if r.p.head != nil {
		var lo, hi uint64
		r.headState, lo, hi = r.p.head.Step(r.headState, c)
		r.f.HeadLo |= lo
		r.f.HeadHi |= hi
	}
}

func (r *RecordHTTPReader) flushCR(out *recordTables, pos int) {
	if r.cr != 0 {
		r.f.BareBreak = true
		r.f.Status |= Invalid | Recovered
		for r.cr > 0 {
			r.put(out, pos-r.cr, '\r')
			r.cr--
		}
	}
}

func (r *RecordHTTPReader) put(out *recordTables, pos int, c byte) {
	r.mark(c)
	if r.first && !out.request.fieldsFirst() {
		r.start.put(c, nil)
		if out.request != nil {
			out.request.start(&r.start, pos, c)
		}
		e := &r.start.facts
		if i := r.start.n - 1; e.AlternateLabel != "" && i >= e.Either.Start && i < e.Either.End {
			u := &r.start.loc
			if c == '@' && u.phase == 3 && u.query < 0 {
				r.f.AuthorityUser = true
			}
			if m := r.p.target; m != nil {
				if u.query >= 0 && i-e.Primary.Start == u.query {
					r.targetState = 0
				} else {
					var lo, hi uint64
					if x := out.request; u.query < 0 && x.sharedPath(m, e.Start+e.Either.Start, pos) {
						// PathReader has already stepped this exact machine
						// at the same offset. Keep both words of its output.
						r.targetState = x.path.ac
						hit := m.output[r.targetState>>m.outputShift]
						lo, hi = hit[0], hit[1]
					} else {
						r.targetState, lo, hi = m.Step(r.targetState, c)
					}
					if u.query < 0 {
						r.f.PathLo |= lo
						r.f.PathHi |= hi
					} else {
						r.f.QueryLo |= lo
						r.f.QueryHi |= hi
					}
				}
			}
		}
		if r.p.strict || r.response || len(out.lines) == 0 || out.request.ownsStart() {
			return
		}
	} else if r.f.Lines >= len(out.lines) {
		return
	}
	r.field.put(r, out, pos, c)
	if out.request != nil {
		out.request.field(&r.field, pos, c)
	}
}

func (r *RecordHTTPReader) commit(out *recordTables, end int, terminated, sep bool) {
	// The separator is outside the head. Capture mode then removes a
	// single terminal CR from each line, including the final fragment.
	if sep && !r.first && end == r.line {
		return
	}
	n := r.cr
	if sep {
		n--
	}
	if terminated && r.cr != 1 {
		r.f.BareBreak = true
		r.f.Status |= Invalid | Recovered
	}
	next := end
	if terminated {
		next = r.lfPos + 1
	}
	if n > 0 {
		end--
		n--
	}
	held := r.cr
	r.cr = n
	r.flushCR(out, end)
	r.cr = held
	if r.first && out.request.fieldsFirst() {
		r.f.First = RowFacts{Start: r.line, End: end, Next: next, Terminated: terminated}
		if !terminated {
			r.f.First.Status = Partial
		}
		r.first = false
	}
	if r.first {
		r.start.pad = next - end
		if terminated {
			r.start.pad--
		}
		r.start.facts.Terminated = terminated
		r.start.commit(&r.f.First)
		if out.request != nil {
			out.request.endStart(&r.start)
		}
		e, u := &r.f.First, &r.start.loc
		if e.Matched && !e.Irregular && u.eligible && (u.phase == 3 || u.phase == 5) {
			base := e.Start + e.Either.Start
			end := e.Start + e.Either.End
			if u.path >= 0 && u.path < end-base {
				end = base + u.path
			}
			if u.query >= 0 && u.query < end-base {
				end = base + u.query
			}
			if u.colon >= 0 && u.colon+3 <= end-base {
				r.f.AuthorityStart, r.f.AuthorityEnd = base+u.colon+3, end
			}
		}
		r.first = false
		if r.p.strict || r.response || r.f.First.Matched || out.request.ownsStart() {
			r.f.HasStart = true
			r.f.Status |= r.f.First.Status
			return
		}
	}
	if r.f.Lines >= len(out.lines) {
		r.f.Status |= Overflow
		return
	}
	e := r.field.finish(r, out, end, next, terminated)
	if x := out.request; x != nil && x.mode == RequestPseudo && e.PseudoExact && e.PseudoID != 0 && e.PseudoID == x.p.pseudoPath {
		x.endTarget()
	}
	e.MemberEnd = r.f.Members
	out.lines[r.f.Lines] = e
	r.f.Lines++
	r.f.Status |= e.Status
}

// Read is the contiguous zero-base projection. Feed and Read execute
// the same cursor. The body is always src[f.BodyStart:], even if an LF
// checkpoint required more input to resolve separator precedence.
func (p *RecordHTTPPlan) Read(src []byte, response bool, lines []RecordHTTPLine, members []RecordHTTPMember) RecordHTTPFacts {
	var r RecordHTTPReader
	_ = r.Reset(p, 0, response, nil, nil)
	out := recordTables{lines: lines, members: members}
	_, _ = r.feed(src, true, &out)
	return r.f
}
