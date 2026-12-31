package ragel

import (
	"errors"
	"math/bits"
	"unicode/utf8"
)

// ReferenceSpec describes two projections of the same reference. Scheme
// expressions are whole tokens. Tolerant selects the classes that may also
// use separator aliases and whitespace between letters of the scheme.
// An exact scheme and its raw delimiter offsets are never reconstructed
// from a tolerant projection.
type ReferenceSpec struct {
	Schemes                     []string
	Tolerant                    uint64
	Separators                  string
	MaxSeparators, MaxAuthority int
	Host                        *HostPlan
	Query                       *LiteralMask
	Components                  *ReferenceComponents
}

// ReferencePlan is immutable. A reference is scoped to one input view.
type ReferencePlan struct {
	scheme          *ASCIIClassifier
	host            *HostPlan
	words           *LiteralMask
	components      *ReferenceComponents
	query           *referenceQueryPlan
	aliases         []rune
	kinds           [256]byte
	tolerant        uint64
	maxSep, maxAuth int
}

const (
	refSpace byte = 1 << iota
	refControl
	refReject
	refDelim
	refSep
	refHigh
)

func CompileReferencePlan(s ReferenceSpec) (*ReferencePlan, error) {
	if s.Host == nil || s.MaxSeparators < 1 || s.MaxSeparators > 255 || s.MaxAuthority < 1 || s.MaxAuthority > 512 || s.Tolerant>>len(s.Schemes) != 0 || len(s.Separators) > 128 || !utf8.ValidString(s.Separators) || s.Query != nil && len(s.Query.trans) == 0 {
		return nil, errors.New("ragel: invalid reference projections or bounds")
	}
	dfa, err := CompileASCIIClassifier(s.Schemes, 1024)
	if err != nil {
		return nil, err
	}
	p := &ReferencePlan{scheme: dfa, host: s.Host, words: s.Query, tolerant: s.Tolerant, maxSep: s.MaxSeparators, maxAuth: s.MaxAuthority}
	if s.Components != nil {
		c := *s.Components
		if c.Schemes == 0 || c.Schemes>>len(s.Schemes) != 0 || c.Terms != nil && len(c.Terms.trans) == 0 || c.Extension != nil && len(c.Extension.next) < 2 {
			return nil, errors.New("ragel: invalid reference component projection")
		}
		p.components = &c
	}
	for _, r := range s.Separators {
		if r < 128 || r == utf8.RuneError {
			return nil, errors.New("ragel: expected non-ASCII separator")
		}
		p.aliases = append(p.aliases, r)
	}
	for c := 0; c < 256; c++ {
		if c == ' ' || c == '\r' || c == '\n' || c == '\t' {
			p.kinds[c] |= refSpace
		}
		if c <= ' ' || c == 127 || c == '<' || c == '>' || c == '"' || c == '\'' || c == 96 {
			p.kinds[c] |= refControl
		}
		if c == '{' || c == '}' || c == '|' {
			p.kinds[c] |= refReject
		}
		if c == '/' || c == '\\' {
			p.kinds[c] |= refSep | refDelim
		}
		if c == '?' || c == '#' {
			p.kinds[c] |= refDelim
		}
		if c >= 128 {
			p.kinds[c] |= refHigh
		}
	}
	p.query = p.compileQuery()
	return p, nil
}

// ReferenceFacts preserves half-open offsets. The tolerant authority
// occupies [Start,End); Host is the component following the last '@'.
// The exact spelling has an independent [Direct,Limit), even when an
// encoded separator shortens the tolerant authority. -1 denotes absence.
// Host data is complete only when Status does not contain Overflow.
type ReferenceFacts struct {
	Components                                                ComponentFacts
	Scheme                                                    uint64
	Begin, Colon, Start, End, At                              int
	Direct, Limit, DirectAt                                   int
	Count                                                     uint8
	Relative, Space, Leading, Upper, Gapped, Changed, Encoded bool
	Dirty, DirectDirty, PathSpace                             bool
	LeadingDot                                                bool
	Status                                                    GrammarStatus
	User, Host                                                HostFacts
	Tail                                                      ReferenceTail
	ats                                                       [8]uint64
}

// NextAt returns an absolute separator offset, bounded by the authority.
// The bit index is only available for the first MaxAuthority bytes.
func (f *ReferenceFacts) NextAt(from int) int {
	at := max(from-f.Start, 0)
	if at >= 512 {
		return -1
	}
	i := at >> 6
	b := f.ats[i] & (^uint64(0) << uint(at&63))
	for b == 0 {
		i++
		if i >= len(f.ats) {
			return -1
		}
		b = f.ats[i]
	}
	return f.Start + 64*i + bits.TrailingZeros64(b)
}

// ReferenceTail records offsets relative to the first tail byte. Query and
// Fragment use the first '?' and '#', also in an unusual order. Amp and
// Equal are relative to the tail, not the query. LastSlash and PrevSlash
// refer to the path before the first question mark.
type ReferenceTail struct {
	Query, Fragment, Amp, Equal, Backslash, Slash, Dot int
	LastSlash, PrevSlash, PathDot, QueryFragment       int
	Terms                                              [2]uint64
}

func emptyReferenceTail() ReferenceTail {
	return ReferenceTail{Query: -1, Fragment: -1, Amp: -1, Equal: -1, Backslash: -1, Slash: -1, Dot: -1, LastSlash: -1, PrevSlash: -1, PathDot: -1, QueryFragment: -1}
}

const (
	referenceBegin byte = iota
	referenceScheme
	referenceSeparator
	referenceAuthority
	referenceTail
	referenceQuery
	referenceStop
)

// ReferenceReader stores at most six lookahead bytes, one label and the
// fixed authority delimiter set. It never retains slices from a Feed.
type ReferenceReader struct {
	endpoint              *endpointMember // optional address subscriber shares the host events
	capture               *[512]byte
	component             componentCursor
	plan                  *ReferencePlan
	f                     ReferenceFacts
	host                  HostReader
	n, rawSlashes, queued int
	dfa, terms            uint16
	pending               [6]byte
	phase                 byte
	closed, extra         bool
	leading               byte
}

func (p *ReferencePlan) Start() ReferenceReader {
	return ReferenceReader{plan: p, dfa: 1, f: ReferenceFacts{
		Colon: -1, Start: -1, End: -1, At: -1, Direct: -1, Limit: -1, DirectAt: -1, Tail: emptyReferenceTail(),
	}}
}

func (p *ReferencePlan) Read(b []byte) ReferenceFacts {
	s := p.Start()
	s.Feed(b, true)
	return s.f
}

// Facts returns a snapshot by value. Offsets are final only after EOF.
func (s *ReferenceReader) Facts() ReferenceFacts {
	f := s.f
	if !s.closed {
		f.Status |= Partial
		if s.component.pending != 0 {
			f.Components.Escapes |= Pending
		}
	}
	return f
}

// ReadTail projects a standalone path/query spelling, without assuming
// the presence of an authority.
func (p *ReferencePlan) ReadTail(b []byte) ReferenceTail {
	s := p.Start()
	for i, c := range b {
		s.tail(c, i)
	}
	return s.f.Tail
}

// Feed consumes only new input. Partial and Pending describe an open
// record. An invalid token fails locally. It never consumes another field.
func (s *ReferenceReader) Feed(chunk []byte, final bool) GrammarStatus {
	if s.closed {
		return s.f.Status | Invalid
	}
	if s.plan == nil {
		return Invalid
	}
	for j := 0; j < len(chunk); j++ {
		if s.phase >= referenceQuery {
			if s.phase == referenceQuery {
				s.feedQuery(chunk[j:])
			}
			break
		}
		c := chunk[j]
		s.advance(c)
	}
	if !final {
		st := s.f.Status | Partial
		if s.queued != 0 || s.phase <= referenceSeparator {
			st |= Pending
		}
		return st
	}
	s.closed = true
	f := &s.f
	if s.phase == referenceSeparator && s.queued != 0 {
		s.flush(s.n)
	}
	if s.phase < referenceAuthority || s.phase == referenceStop {
		f.Status |= Invalid
		return f.Status
	}
	if f.Limit < 0 && f.Direct >= 0 {
		f.Limit = s.n
	}
	if s.phase == referenceAuthority {
		s.flush(s.n)
		f.End = s.n
	}
	if s.component.plan != nil {
		s.component.finish(&f.Components)
	}
	f.Host = s.host.Finish()
	return f.Status
}

// advance is shared by the standalone reader and enclosing grammars.
// It consumes the byte already fetched by the outer cursor.
func (s *ReferenceReader) advance(c byte) {
	if s.phase >= referenceQuery {
		if s.phase == referenceQuery {
			s.feedQuery([]byte{c})
		}
		return
	}
	i := s.n
	s.n++
	if s.phase >= referenceSeparator {
		if s.leading != 0 {
			s.network(c, i)
		}
		if s.f.Direct >= 0 && i >= s.f.Direct {
			s.direct(c, i)
		}
	}
	switch s.phase {
	case referenceBegin, referenceScheme:
		s.prefix(c, i)
	case referenceSeparator:
		s.separator(c, i)
	case referenceAuthority, referenceTail:
		s.body(c, i)
	}
}

func (s *ReferenceReader) prefix(c byte, i int) {
	f := &s.f
	if s.phase == referenceBegin {
		if s.plan.kinds[c]&refSpace != 0 {
			f.Space = f.Space || c == ' '
			f.Leading = f.Leading || c != ' '
			return
		}
		f.Begin = i
		if !isAlphaASCII(c) {
			f.Relative = true
			if i == 0 && s.plan.kinds[c]&refSep != 0 {
				s.leading = c
			}
			s.phase = referenceSeparator
			s.separator(c, i)
			return
		}
		s.phase = referenceScheme
	}
	if c == ':' {
		f.Colon = i
		f.Scheme = s.plan.scheme.output[s.dfa]
		if f.Scheme == 0 || f.Gapped && f.Scheme&s.plan.tolerant == 0 {
			s.phase = referenceStop
			return
		}
		s.phase = referenceSeparator
		return
	}
	if s.plan.kinds[c]&refSpace != 0 {
		f.Gapped = true
		return
	}
	if c >= 'A' && c <= 'Z' {
		f.Upper = true
	}
	s.dfa = s.plan.scheme.next[s.dfa][c]
	if s.dfa == 0 {
		s.phase = referenceStop
	}
}

func (s *ReferenceReader) separator(c byte, i int) {
	f := &s.f
	if s.extra {
		s.pending[s.queued] = c
		s.queued++
		if s.queued <= 3 && c != '/' {
			s.flush(i + 1)
			return
		}
		if s.queued == 6 {
			s.extra = false
			if s.plan.maxSep < 2 {
				s.f.Status |= Overflow
				s.phase = referenceStop
				return
			}
			f.Changed = true
			f.Count = 2
			s.queued = 0
			for j := 3; j < 6; j++ {
				if s.phase == referenceSeparator {
					s.separator(s.pending[j], i-5+j)
				} else {
					s.body(s.pending[j], i-5+j)
				}
			}
		}
		return
	}
	if s.queued > 0 {
		if c&0xc0 != 0x80 {
			s.flush(i)
			s.body(c, i)
			return
		}
		s.pending[s.queued] = c
		s.queued++
		if !utf8.FullRune(s.pending[:s.queued]) {
			return
		}
		r, _ := utf8.DecodeRune(s.pending[:s.queued])
		for _, a := range s.plan.aliases {
			if r == a {
				f.Changed = true
				s.queued = 0
				s.bump()
				return
			}
		}
		s.flush(i + 1)
		return
	}
	if f.Colon >= 0 && i == f.Colon+1 && f.Scheme&s.plan.tolerant != 0 && isAlphaASCII(c) {
		s.extra = true
		s.pending[0] = c
		s.queued = 1
		return
	}
	k := s.plan.kinds[c]
	if k&refSep != 0 {
		if c == '/' && i == f.Begin+s.rawSlashes || c == '/' && !f.Relative && i == f.Colon+1+s.rawSlashes {
			s.rawSlashes++
			if s.rawSlashes == 2 {
				if !f.Relative && f.Begin == 0 && !f.Gapped {
					f.Direct = i + 1
					s.startComponents()
				}
				if f.Relative && f.Space {
					f.Leading = true
				}
			}
		}
		if c == '\\' {
			f.Changed = true
		}
		s.bump()
		return
	}
	if k&refHigh != 0 && c >= 0xc2 && c <= 0xf4 && len(s.plan.aliases) > 0 {
		s.pending[0] = c
		s.queued = 1
		return
	}
	if f.Count > 0 && k&refSpace != 0 && c != ' ' {
		f.Changed = true
		return
	}
	// A lone ordinary slash starts a path. Avoid scanning its contents
	// when neither of the authority projections is active.
	if f.Relative && f.Count < 2 && !f.Changed {
		s.phase = referenceStop
		return
	}
	s.begin(i)
	s.body(c, i)
}

func (s *ReferenceReader) bump() {
	if int(s.f.Count) >= s.plan.maxSep {
		s.f.Status |= Overflow
		s.phase = referenceStop
		return
	}
	s.f.Count++
}

func (s *ReferenceReader) begin(i int) {
	s.phase = referenceAuthority
	s.f.Start = i
	s.host = s.plan.host.Start()
}

func (s *ReferenceReader) flush(end int) {
	from := end - s.queued
	n := s.queued
	s.queued = 0
	if s.phase == referenceSeparator {
		s.begin(from)
	}
	for j := 0; j < n; j++ {
		s.emit(s.pending[j], from+j)
	}
}

// network recognizes a network-path reference and its authority boundary
// separately from the tolerant separator run. State 1 skips an empty
// user-info prefix; state 2 is an outstanding backslash.
func (s *ReferenceReader) network(c byte, i int) {
	switch s.leading {
	case '/':
		if c == '/' {
			s.leading = 1
		} else if c == '\\' {
			s.leading = 2
		} else {
			s.leading = 0
		}
	case '\\':
		if c == '@' {
			s.leading = 1
		} else if c == '\\' {
			s.leading = 2
		} else {
			s.leading = 0
		}
	case 2:
		if c == '@' {
			s.leading = 1
		} else {
			s.leading = 0
		}
	case 1:
		if c == '/' && i == 2 && s.rawSlashes == 2 {
			s.leading = 0
			return
		}
		if c == '/' || c == '\\' || c == '@' {
			return
		}
		s.leading = 0
		s.f.Direct = i
	}
}
func (s *ReferenceReader) direct(c byte, i int) {
	f := &s.f
	if s.component.plan != nil {
		s.component.step(&f.Components, c, i, f.Tail.Query >= 0)
	}
	if f.Limit < 0 {
		if c == '/' || c == '?' || c == '#' {
			f.Limit = i
		} else if c == '@' {
			f.DirectAt = i
		}
	}
	if c == ' ' && f.Limit >= 0 && i > f.Limit {
		f.PathSpace = true
	} else if s.plan.kinds[c]&refControl != 0 || c == '\\' {
		f.DirectDirty = true
	}
}

func (s *ReferenceReader) body(c byte, i int) {
	f := &s.f
	if f.Relative && s.phase == referenceAuthority {
		if s.queued == 2 {
			a := s.pending[1]
			if a == '2' && c|32 == 'f' || a == '5' && c|32 == 'c' {
				s.phase = referenceTail
				f.End = i - 2
				f.Encoded = true
				f.Changed = true
			}
			s.flush(i)
		} else if s.queued == 1 {
			if c == '2' || c == '5' {
				s.pending[1] = c
				s.queued++
				return
			}
			s.flush(i)
		}
		if c == '%' && s.phase == referenceAuthority {
			s.pending[0] = c
			s.queued = 1
			return
		}
	}
	s.emit(c, i)
}

func (s *ReferenceReader) emit(c byte, i int) {
	f := &s.f
	k := s.plan.kinds[c]
	if k&(refControl|refReject) != 0 {
		f.Dirty = true
	}
	if s.phase == referenceAuthority {
		if k&refDelim != 0 {
			f.End = i
			s.phase = referenceTail
		} else {
			at := i - f.Start
			if at >= s.plan.maxAuth {
				f.Status |= Overflow
				return
			}
			if s.capture != nil {
				s.capture[at] = c
			}
			if c == '@' {
				f.ats[at>>6] |= 1 << uint(at&63)
				if f.At < 0 {
					f.User = s.host.Finish()
				} else {
					f.User = HostFacts{}
				}
				f.At = i
				s.host = s.plan.host.Start()
				if s.endpoint != nil {
					*s.endpoint = endpointMember{}
				}
			} else if at == 0 && c == '.' && f.Count == 0 && !f.Relative {
				f.LeadingDot = true
			} else {
				s.host.push(c)
				if s.endpoint != nil {
					s.endpoint.consume(&resolvedHost, c)
				}
			}
			return
		}
	}
	s.tail(c, i-f.End)
}

func (s *ReferenceReader) tail(c byte, i int) {
	t := &s.f.Tail
	if t.Query >= 0 && s.plan.words != nil {
		state, lo, hi := s.plan.words.Step(s.terms, c)
		s.terms = state
		t.Terms[0] |= lo
		t.Terms[1] |= hi
	}
	// A closed exact component guarantees that Direct and Limit are
	// fixed. A standalone tail has no component observer.
	if c == '?' && t.Query < 0 && s.component.closed && s.plan.query != nil {
		s.phase = referenceQuery
		id := s.component.term >> s.component.plan.Terms.outputShift
		s.terms = id << s.plan.query.shift
	}
	t.mark(c, i)
}

func (t *ReferenceTail) mark(c byte, i int) {
	switch c {
	case '?':
		if t.Query < 0 {
			t.Query = i
		}
	case '#':
		if t.Fragment < 0 {
			t.Fragment = i
		}
		if t.Query >= 0 && t.QueryFragment < 0 {
			t.QueryFragment = i
		}
	case '/':
		if t.Query < 0 {
			t.PrevSlash, t.LastSlash = t.LastSlash, i
		}
		if i > 0 && t.Slash < 0 {
			t.Slash = i
		}
	case '\\':
		if i > 0 && t.Backslash < 0 {
			t.Backslash = i
		}
	case '.':
		if t.Query < 0 && t.Fragment < 0 {
			t.PathDot = i
		}
		if i > 0 && t.Dot < 0 {
			t.Dot = i
		}
	case '&':
		if t.Amp < 0 {
			t.Amp = i
		}
	case '=':
		if t.Equal < 0 {
			t.Equal = i
		}
	}
}
