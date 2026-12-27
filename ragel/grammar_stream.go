package ragel

import (
	"errors"
	"math/bits"
)

// GrammarStatus describes one field. Partial and Pending are transient.
// Invalid and Recovered can coexist. Overflow never supplies negative
// evidence for an unfinished projection.
type GrammarStatus uint8

const (
	Partial GrammarStatus = 1 << iota
	Pending
	Invalid
	Recovered
	Overflow
)

type GrammarView uint8

const (
	RawView GrammarView = iota
	PercentView
	FormView
	JSONView
)

type GrammarEventKind uint8

const (
	GrammarWord GrammarEventKind = iota + 1
	GrammarGroup
	GrammarCall
)

// GrammarSpan is half-open in both the message and the current view.
// Start and End are field-relative. RawStart and RawEnd are absolute.
type GrammarSpan struct {
	RawStart, RawEnd int
	Start, End       int
}

// GrammarEvent is emitted for the first occurrence of a word per view and
// each completed group. Head is the callee for calls. Body excludes the
// delimiters. No event borrows the consumed bytes.
type GrammarEvent struct {
	GrammarSpan
	Head, Body GrammarSpan
	Role       Role
	Kind       GrammarEventKind
	View       GrammarView
	Word       WordID
	Class      Class
	Open       byte
	Depth      uint8
}

// ViewFacts describes one spelling. Boundaries reuse the MorphBound bits.
// Bytes counts observed bytes in this view, after any transformation.
type ViewFacts struct {
	Words                uint64
	Classes              Class
	Mask                 [4]uint64
	Boundaries           uint32
	Bytes, Atoms, Groups int
	View                 GrammarView
	Status               GrammarStatus
}

func (f ViewFacts) Has(id WordID) bool       { return f.Words&idBit(uint64(id)) != 0 }
func (f ViewFacts) ContainsByte(b byte) bool { return f.Mask[b>>6]&(uint64(1)<<(b&63)) != 0 }

// FieldFacts is a value snapshot. A clear bit in Known means that the
// corresponding production has no answer, for example a disabled view.
type FieldFacts struct {
	Raw, Derived     ViewFacts
	RawStart, RawEnd int
	Known, Facts     uint64
	Role             Role
	Active           Projection
	Status           GrammarStatus
}

func (f *FieldFacts) Get(id FactID) (value, known bool) {
	bit := idBit(uint64(id))
	return f.Facts&bit != 0, f.Known&bit != 0
}

type GrammarStats struct {
	Fields, RawBytes, DerivedBytes int
	Events, Dropped, Recoveries    int
	MaxDepth                       int
}

type grammarTruth uint8

const (
	notEvaluated grammarTruth = iota
	unavailable
	matched
	unmatched
)

func grammarBool(b bool) grammarTruth {
	if b {
		return matched
	}
	return unmatched
}

type grammarGroup struct {
	raw, rawBody, pos int
	head              GrammarSpan
	open              byte
}
type wordState struct {
	ac                       [2]uint16
	prevIdent, right, suffix uint64
}

type grammarLane struct {
	wordState
	rawStarts            [64]int
	last                 byte
	lastKind             byte
	haveIdent            bool
	identStart, identRaw int
	groups               [maxGrammarDepth]grammarGroup
	depth                int
	quote                byte
	escape               bool
	stopped              bool
}

type grammarEscape struct {
	start, firstAt int
	first          byte
	n              byte
}

// GrammarStream belongs to one message. No method retains input chunks.
// The observer must not call back into this stream. Reset releases prior
// exports and all message budgets. Use one stream per concurrent message.
type GrammarStream struct {
	grammarEval
	observe   func(GrammarEvent)
	listeners *flowFold
	stats     GrammarStats

	raw, derived grammarLane
	escape       grammarEscape
	json         jsonDecoder
	active       bool
}

type grammarEval struct {
	media            MediaReference
	plan             *GrammarPlan
	field            FieldFacts
	prior, uncertain uint64
	evaluated        [maxGrammarNodes]grammarTruth
	truncated        bool
}

var (
	errGrammarLifecycle = errors.New("ragel: invalid grammar stream lifecycle")
	errGrammarOffset    = errors.New("ragel: invalid or overflowing input offset")
)

// Reset prepares a new message. Passing a nil plan releases the observer.
func (s *GrammarStream) Reset(p *GrammarPlan, observe func(GrammarEvent)) {
	if p == nil {
		observe = nil
	}
	*s = GrammarStream{grammarEval: grammarEval{plan: p}, observe: observe}
}
func (s *GrammarStream) Stats() GrammarStats { return s.stats }

// Begin isolates all lexical, derived and structural state. Only positive
// exported facts and explicit uncertainty can pass a field boundary.
func (s *GrammarStream) Begin(role Role, rawStart int) error {
	if s.plan == nil || s.active {
		return errGrammarLifecycle
	}
	if rawStart < 0 {
		return errGrammarOffset
	}
	s.active = true
	s.truncated = false
	s.field = FieldFacts{Role: role, RawStart: rawStart, RawEnd: rawStart, Active: s.plan.start.forRole(role)}
	s.raw.begin()
	s.escape = grammarEscape{}
	s.json = jsonDecoder{}
	clear(s.evaluated[:len(s.plan.nodes)])
	for _, tr := range s.plan.triggers {
		switch s.eval(tr.node) {
		case matched:
			s.field.Active |= tr.enable
		case unavailable:
			s.field.Status |= Invalid
		}
	}
	switch s.field.Active & grammarDecoders {
	case 0:
	case ProjectPercent:
		s.derived.begin()
		s.field.Derived.View = PercentView
	case ProjectForm:
		s.derived.begin()
		s.field.Derived.View = FormView
	case ProjectJSON:
		s.derived.begin()
		s.field.Derived.View = JSONView
	default:
		// Ambiguous transport. Raw evidence survives unchanged.
		s.field.Status |= Invalid | Recovered
		s.field.Active &^= grammarDecoders
		s.stats.Recoveries++
	}
	return nil
}

// begin only clears live state. No inactive history or group can be
// accessed before it is overwritten in the current field.
func (l *grammarLane) begin() {
	l.ac = [2]uint16{}
	l.prevIdent, l.right, l.suffix = 0, 0, 0
	l.last, l.lastKind, l.quote = 0, 0, 0
	l.haveIdent, l.escape, l.stopped = false, false, false
	l.depth = 0
}

// Status reports whether more bytes could change a pending boundary,
// escape or group. No EOF or field commit is implied by an empty Feed.
func (s *GrammarStream) Status() GrammarStatus {
	st := s.field.Status | s.field.Raw.Status | s.field.Derived.Status
	if s.active {
		st |= Partial
		if s.raw.pending() || s.escape.n != 0 || s.json.pending() || s.field.Derived.View != RawView && s.derived.pending() {
			st |= Pending
		}
	}
	return st
}
func (l *grammarLane) pending() bool { return l.right|l.suffix != 0 || l.depth != 0 || l.quote != 0 }

// Feed accepts any bytes, including an empty chunk. A transport error
// cannot terminate the baseline lexer or cause a restart of the field.
func (s *GrammarStream) Feed(chunk []byte) error {
	if !s.active {
		return errGrammarLifecycle
	}
	if len(chunk) > int(^uint(0)>>1)-s.field.RawEnd {
		return errGrammarOffset
	}
	for _, b := range chunk {
		s.acceptByte(b)
	}
	s.stats.RawBytes += len(chunk)
	return nil
}

// acceptByte is shared by framed streams that have already validated
// offsets. They charge raw bytes at commit or at chunk boundaries.
func (s *GrammarStream) acceptByte(b byte) {
	pos := s.field.RawEnd
	s.field.RawEnd++
	s.raw.consume(s, &s.field.Raw, b, pos, pos+1)
	if s.field.Derived.View != RawView && !s.derived.stopped {
		if s.field.Derived.View == JSONView {
			s.json.step(jsonSink{stream: s}, b, pos)
		} else {
			s.decode(b, pos)
		}
	}
}

func (s *GrammarStream) derive(b byte, start, end int) {
	if s.derived.stopped {
		return
	}
	v := &s.field.Derived
	if s.stats.DerivedBytes >= s.plan.limits.DerivedBytes {
		s.derived.stopped = true
		s.truncated = true
		v.Status |= Overflow
		v.Boundaries |= MorphBoundTruncation
		s.escape.n = 0
		return
	}
	s.stats.DerivedBytes++
	if s.listeners != nil {
		s.listeners.put(b)
	}
	s.derived.consume(s, v, b, start, end)
}

// decode retains at most '%' and one hex digit. Invalid prefixes are
// emitted literally before processing the current byte, including a new '%'.
func (s *GrammarStream) decode(b byte, pos int) {
	e := &s.escape
	if e.n != 0 {
		if h := unhexByte(b); h >= 0 {
			if e.n == 1 {
				e.first, e.firstAt = b, pos
				e.n = 2
				return
			}
			e.n = 0
			s.field.Derived.Boundaries |= MorphBoundDecodeDelta | MorphBoundEncEscape
			s.derive(byte(unhexByte(e.first)<<4|h), e.start, pos+1)
			return
		}
		s.flushEscape()
		if s.derived.stopped {
			return
		}
	}
	if b == '%' {
		e.start = pos
		e.n = 1
		return
	}
	if b == '+' && s.field.Derived.View == FormView {
		b = ' '
		s.field.Derived.Boundaries |= MorphBoundDecodeDelta
	}
	s.derive(b, pos, pos+1)
}

func (s *GrammarStream) flushEscape() {
	e := &s.escape
	if e.n == 0 {
		return
	}
	n := e.n
	e.n = 0
	s.field.Derived.Status |= Invalid | Recovered
	s.field.Derived.Boundaries |= MorphBoundUnparseable
	s.stats.Recoveries++
	s.derive('%', e.start, e.start+1)
	if n == 2 {
		s.derive(e.first, e.firstAt, e.firstAt+1)
	}
}

// End commits the field. Message facts cannot be read until the next
// Begin. A truncated derived lane cannot confirm a suffix or a right edge.
func (s *GrammarStream) End() (FieldFacts, error) {
	return s.endView(RawView)
}

func (s *GrammarStream) endView(alias GrammarView) (FieldFacts, error) {
	if !s.active {
		return FieldFacts{}, errGrammarLifecycle
	}
	f := &s.field
	s.raw.finish(s, &f.Raw, f.RawEnd)
	if alias != RawView {
		f.Derived = f.Raw
		f.Derived.View = alias
	} else if f.Derived.View != RawView {
		if f.Derived.View == JSONView {
			if !s.derived.stopped {
				s.json.close(jsonSink{stream: s}, f.RawEnd)
			}
		} else {
			s.flushEscape()
		}
		if !s.derived.stopped {
			s.derived.finish(s, &f.Derived, f.RawEnd)
		}
	}
	s.commit()
	s.prior |= f.Facts & s.plan.exports
	s.uncertain = (s.uncertain | (s.plan.exports &^ f.Known)) &^ s.prior
	s.stats.Fields++
	s.active = false
	f.Status = s.Status()
	return *f, nil
}
func (s *grammarEval) commit() {
	f := &s.field
	for _, r := range s.plan.rules {
		switch s.eval(r.node) {
		case matched:
			f.Facts |= r.bit
			f.Known |= r.bit
		case unmatched:
			f.Known |= r.bit
		}
	}
}

func (s *grammarEval) eval(id uint8) grammarTruth {
	if z := s.evaluated[id]; z != notEvaluated {
		return z
	}
	x := &s.plan.nodes[id]
	f := &s.field
	t := unavailable
	switch x.op {
	case condFalse:
		t = unmatched
	case condTrue:
		t = matched
	case condRole:
		t = grammarBool(uint64(f.Role) == x.arg)
	case condPrior:
		if s.uncertain&x.arg == 0 {
			t = grammarBool(s.prior&x.arg != 0)
		}
	case condMedia:
		if s.media.Status == 0 {
			t = grammarBool(s.media.Classes&Class(x.arg) != 0)
		}
	case condWord:
		t = grammarBool(f.Raw.Words&x.arg != 0)
	case condClass:
		t = grammarBool(uint64(f.Raw.Classes)&x.arg != 0)
	case condBound:
		t = grammarBool(uint64(f.Raw.Boundaries)&x.arg != 0)
	case condDerivedWord, condDerivedClass, condDerivedBound:
		if f.Derived.View != RawView {
			var mask uint64
			switch x.op {
			case condDerivedWord:
				mask = f.Derived.Words
			case condDerivedClass:
				mask = uint64(f.Derived.Classes)
			case condDerivedBound:
				mask = uint64(f.Derived.Boundaries)
			}
			if mask&x.arg != 0 || !s.truncated {
				t = grammarBool(mask&x.arg != 0)
			}
		}
	case condChoice:
		switch s.eval(x.cond) {
		case matched:
			t = s.eval(x.yes)
		case unmatched:
			t = s.eval(x.no)
		}
	}
	s.evaluated[id] = t
	return t
}

func (s *GrammarStream) emit(v *ViewFacts, e GrammarEvent) {
	if s.observe == nil {
		return
	}
	if s.stats.Events >= s.plan.limits.Events {
		s.stats.Dropped++
		v.Status |= Overflow
		return
	}
	e.Role = s.field.Role
	e.View = v.View
	s.stats.Events++
	s.observe(e)
}

func grammarIdent(b byte) bool {
	return b >= '0' && b <= '9' || isAlphaASCII(b) || b == '_' || b >= 128
}

func (l *grammarLane) consume(s *GrammarStream, v *ViewFacts, b byte, start, end int) {
	lex := &s.plan.lex
	ident := grammarIdent(b)
	if l.right != 0 {
		if !ident {
			l.accept(s, v, l.right, start)
		}
		l.right = 0
	}
	i := v.Bytes
	l.lastKind = observeGrammarByte(v, b, i, ident, l.lastKind)
	if s.field.Active&ProjectGroups != 0 {
		l.structure(s, v, b, start, end)
	}
	if lex.ids != 0 {
		l.rawStarts[i&63] = start
		direct := l.wordState.step(lex, b, i, ident, v.Words)
		v.Bytes++
		if direct != 0 {
			l.accept(s, v, direct, end)
		}
	} else {
		v.Bytes++
	}
	l.last = b
}

func observeGrammarByte(v *ViewFacts, b byte, i int, ident bool, lastKind byte) byte {
	v.Mask[b>>6] |= 1 << (b & 63)
	if b < 128 {
		v.Boundaries |= morphASCIIBound[b]
		kind := morphASCIIKind[b]
		if i == 0 || kind != lastKind || !ident && kind != morphKindWhitespace {
			v.Atoms++
		}
		if i > 0 && kind != lastKind {
			v.Boundaries |= MorphBoundTypeChange
		}
		if kind == morphKindWhitespace && lastKind == kind {
			v.Boundaries |= MorphBoundWhitespaceRun
		}
		if kind == morphKindAlpha && lastKind == morphKindDigit {
			v.Boundaries |= MorphBoundNumIdent
		}
		lastKind = kind
	} else {
		if lastKind != 255 {
			v.Atoms++
			if i > 0 {
				v.Boundaries |= MorphBoundTypeChange
			}
		}
		lastKind = 255
	}
	return lastKind
}

func (l *wordState) step(lex *grammarLexicon, b byte, i int, ident bool, seen uint64) uint64 {
	var hits uint64
	// Exact and ASCII-folded machines have independent states. Keep
	// their indices constant and avoid copying the pair for every byte.
	if m := lex.ac[0]; m != nil {
		l.ac[0], hits, _ = m.Step(l.ac[0], b)
	}
	if m := lex.ac[1]; m != nil {
		var folded uint64
		l.ac[1], folded, _ = m.Step(l.ac[1], b)
		hits |= folded
	}
	hits &^= seen
	l.suffix = hits & lex.modes[WordSuffix]
	direct := hits & lex.modes[WordContains]
	for q := hits &^ (l.suffix | direct); q != 0; q &= q - 1 {
		k := bits.TrailingZeros64(q)
		bit := uint64(1) << k
		width := int(lex.size[k])
		if lex.modes[WordBoundary]&bit != 0 {
			if l.prevIdent&(uint64(1)<<(width-1)) == 0 {
				l.right |= bit
			}
		} else if i+1 == width {
			if lex.modes[WordExact]&bit != 0 {
				l.suffix |= bit
			} else {
				direct |= bit
			}
		}
	}
	l.prevIdent <<= 1
	if ident {
		l.prevIdent |= 1
	}
	return direct
}

func (l *grammarLane) accept(s *GrammarStream, v *ViewFacts, mask uint64, end int) {
	lex := &s.plan.lex
	mask &^= v.Words
	v.Words |= mask
	v.Classes |= lex.classify(mask)
	if s.observe == nil {
		return
	}
	for mask != 0 {
		k := bits.TrailingZeros64(mask)
		i := v.Bytes - int(lex.size[k])
		s.emit(v, GrammarEvent{Kind: GrammarWord, Word: WordID(k + 1), Class: lex.classes[k],
			GrammarSpan: GrammarSpan{RawStart: l.rawStarts[i&63], RawEnd: end, Start: i, End: v.Bytes}})
		mask &= mask - 1
	}
}

func (l *grammarLane) finish(s *GrammarStream, v *ViewFacts, end int) {
	if pending := l.right | l.suffix; pending != 0 {
		l.accept(s, v, pending, end)
	}
	if l.quote != 0 || l.depth != 0 {
		v.Status |= Invalid | Recovered
		v.Boundaries |= MorphBoundUnparseable
		s.stats.Recoveries++
	}
	v.Boundaries |= MorphBoundEOF
}

// structure consumes the same symbol as the word automaton. Only live
// openers keep a frame. A malformed closer abandons local structure
// without resetting the word history or replaying any prefix.
func (l *grammarLane) structure(s *GrammarStream, v *ViewFacts, b byte, start, end int) {
	i := v.Bytes
	if l.quote != 0 {
		if l.escape {
			l.escape = false
		} else if b == '\\' {
			l.escape = true
		} else if b == l.quote {
			l.quote = 0
		}
		return
	}
	if grammarIdent(b) {
		if !l.haveIdent {
			l.identStart, l.identRaw = i, start
		}
		l.haveIdent = true
		return
	}
	head := l.haveIdent
	l.haveIdent = false
	switch b {
	case '"', '\'', 96:
		l.quote = b
	case '(', '[', '{':
		if l.depth >= s.plan.limits.Depth {
			v.Status |= Overflow | Recovered
			v.Boundaries |= MorphBoundTruncation
			s.stats.Recoveries++
			l.depth = 0
			return
		}
		frame := grammarGroup{raw: start, rawBody: end, pos: i, open: b}
		if head && b == '(' {
			frame.head = GrammarSpan{l.identRaw, start, l.identStart, i}
		}
		l.groups[l.depth] = frame
		l.depth++
		s.stats.MaxDepth = max(s.stats.MaxDepth, l.depth)
	case ')', ']', '}':
		want := b - 2
		if b == ')' {
			want = '('
		}
		if l.depth == 0 || l.groups[l.depth-1].open != want {
			l.depth = 0
			v.Status |= Invalid | Recovered
			v.Boundaries |= MorphBoundUnparseable
			s.stats.Recoveries++
			return
		}
		l.depth--
		frame := &l.groups[l.depth]
		v.Groups++
		ev := GrammarEvent{Kind: GrammarGroup, Open: want, Depth: uint8(l.depth + 1), Head: frame.head,
			GrammarSpan: GrammarSpan{frame.raw, end, frame.pos, i + 1},
			Body:        GrammarSpan{frame.rawBody, start, frame.pos + 1, i}}
		if ev.Head.End != 0 {
			ev.Kind = GrammarCall
			ev.Start = ev.Head.Start
			ev.RawStart = ev.Head.RawStart
		}
		s.emit(v, ev)
	}
}
