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
	Truncated
	Ambiguous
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
	GrammarIdentifier
	GrammarArguments
	GrammarRelation
	GrammarNumber
	GrammarOperator
	GrammarArithmetic
	GrammarAssignment
	GrammarComparison
	GrammarMember
	GrammarGrouped
	GrammarQuoted
	// GrammarEncodedUnit is a transport escape in operand position.
	// An operator between two actual operands keeps its declared meaning.
	GrammarEncodedUnit
)

// GrammarSpan is half-open in both the message and the current view.
// Start and End are field-relative. RawStart and RawEnd are absolute.
type GrammarSpan struct {
	RawStart, RawEnd int
	Start, End       int
}

// GrammarEvent reports the first occurrence of each word per view. Active
// islands retain every occurrence and the labels of the local identifier. Head is the callee for calls. Body excludes the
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
	Rule       FactID
	Quoted     bool
	Comment    bool
	// Also identifies the derived spelling while it still shares the raw prefix.
	Also                     GrammarView
	Field, Node, Left, Right int
	Value                    Constant
	Operator                 GrammarSpan
	Op                       Operation
	Gap                      GapFlags
}

// ViewFacts describes one spelling. Boundaries reuse the MorphBound bits.
// Bytes counts observed bytes in this view, after any transformation.
type ViewFacts struct {
	Terminal    TerminalFacts
	HasTerminal bool
	Words       uint64
	Islands     uint64
	Surface     SurfaceFacts
	Expr        ExpressionFacts
	Classes     Class
	Mask        [4]uint64
	Boundaries  uint32
	// Transform records problems in the decoder independently of incomplete syntax.
	Transform GrammarStatus
	// Delivery records dropped output independently of reduction status.
	Delivery             GrammarStatus
	Bytes, Atoms, Groups int
	View                 GrammarView
	Status               GrammarStatus
}

func (f ViewFacts) Has(id WordID) bool       { return f.Words&idBit(uint64(id)) != 0 }
func (f ViewFacts) ContainsByte(b byte) bool { return f.containsByte(b) }

// Read the live mask directly on the byte path. A value receiver can
// materialize a complete ViewFacts copy even when the call is inlined.
func (f *ViewFacts) containsByte(b byte) bool { return f.Mask[b>>6]&(uint64(1)<<(b&63)) != 0 }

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
	// MatcherSteps counts input symbols delivered to a shared lexicon.
	MatcherSteps, JoinedBytes, IslandStarts int
	// FramingSteps counts dispatch-vocabulary steps of the enclosing
	// machine. MatcherSteps counts independent and embedded text programs.
	FramingSteps int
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
	word              WordID
}
type wordState struct {
	ac                       [2]uint16
	prevIdent, right, suffix uint64
}

type grammarLane struct {
	// These are value states. Fork copies a prefix, never a pointer back
	// into the original lane or into a borrowed input buffer.
	terminal  flowFold
	aggregate rollupState
	wordState
	rawStarts [64]int
	lastKind  byte
	haveIdent bool
	candidate grammarHead
	surfaceCursor
	expr                 exprCursor
	identStart, identRaw int
	groups               [maxGrammarDepth]grammarGroup
	depth                int
	stopped              bool
}

type grammarEscape struct {
	start, firstAt int
	first          byte
	high           byte
	digit          int8
	unbound        bool
	n              byte
}

// GrammarStream belongs to one message. No method retains input chunks.
// The observer must not call back into this stream. Reset releases prior
// exports and all message budgets. Use one stream per concurrent message.
type GrammarStream struct {
	guard *ASCIIClassifier
	check uint16
	grammarEval
	observe   func(GrammarEvent)
	tree      []GrammarEvent
	listeners *flowField
	sequence  *GramSequence
	stats     GrammarStats

	raw, derived   grammarLane
	escape         grammarEscape
	json           jsonDecoder
	active         bool
	joined         bool
	terminalActive bool
	derivedDirty   bool
	leanSurface    bool
	wideNative     *wideNativeState
	surfNative     *surfaceNativeState
}

type grammarEval struct {
	media MediaReference
	plan  *GrammarPlan
	// Reserve the delivery header beside the committed facts. A framing
	// cursor fills the header at emission; grammar-only users read the body.
	field            MachineField
	prior, uncertain uint64
	evaluated        [maxGrammarNodes]grammarTruth
	truncated        bool
}

func clearDirtyView(v *ViewFacts) {
	if v.HasTerminal {
		v.Terminal = TerminalFacts{}
		v.HasTerminal = false
	}
	v.Words, v.Islands = 0, 0
	v.Surface = SurfaceFacts{}
	if v.Expr.Activations != 0 || v.Expr.Numbers != 0 || v.Expr.Status != 0 {
		v.Expr = ExpressionFacts{}
	} else {
		v.Expr.State = Unsubscribed
	}
	v.Classes = 0
	v.Mask = [4]uint64{}
	v.Boundaries = 0
	v.Transform, v.Delivery, v.Status = 0, 0, 0
	v.Bytes, v.Atoms, v.Groups = 0, 0, 0
	v.View = RawView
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
	s.guard, s.check = nil, 0
	s.observe = observe
	s.tree = nil
	s.listeners = nil
	s.sequence = nil
	s.stats = GrammarStats{}
	s.escape = grammarEscape{}
	s.json = jsonDecoder{}
	s.active, s.joined, s.terminalActive = false, false, false
	s.media = MediaReference{}
	s.plan = p
	s.prior, s.uncertain = 0, 0
	s.truncated = false
	if s.derivedDirty {
		s.field.Derived = ViewFacts{}
		s.derivedDirty = false
	}
	s.field.Raw = ViewFacts{}
	s.field.RawStart, s.field.RawEnd = 0, 0
	s.field.Known, s.field.Facts = 0, 0
	s.field.Role, s.field.Active, s.field.Status = 0, 0, 0
	s.field.Scope = Scope{}
	s.field.Ordinal = 0
	s.field.Discontinuous = false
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
	s.guard, s.check = nil, 1
	if s.sequence != nil {
		s.sequence.begin(role, rawStart)
	}
	s.active = true
	s.truncated = false
	s.joined = false
	active := s.plan.start.forRole(role)
	f := &s.field.FieldFacts
	f.RawStart, f.RawEnd = rawStart, rawStart
	f.Known, f.Facts = 0, 0
	f.Role, f.Active, f.Status = role, active, 0
	r := &f.Raw
	if r.HasTerminal {
		r.Terminal = TerminalFacts{}
		r.HasTerminal = false
	}
	r.Words, r.Islands = 0, 0
	if s.plan.surface != nil || r.Surface.Committed {
		r.Surface = SurfaceFacts{}
	}
	if s.plan.expr != nil || r.Expr.State != Unsubscribed {
		if r.Expr.Activations != 0 || r.Expr.Numbers != 0 || r.Expr.Status != 0 {
			r.Expr = ExpressionFacts{}
		} else {
			r.Expr.State = Unsubscribed
		}
	}
	r.Classes = 0
	r.Mask = [4]uint64{}
	r.Boundaries = 0
	r.Transform, r.Delivery, r.Status = 0, 0, 0
	r.Bytes, r.Atoms, r.Groups = 0, 0, 0
	r.View = RawView
	if s.derivedDirty {
		clearDirtyView(&f.Derived)
		s.derivedDirty = false
	}
	sel := s.plan.selection
	s.terminalActive = s.listeners == nil && s.plan.terminal != nil && (sel == nil || sel.role == role)
	if len(s.plan.triggers) != 0 || len(s.plan.rules) != 0 {
		clear(s.evaluated[:len(s.plan.nodes)])
		for _, tr := range s.plan.triggers {
			switch s.eval(tr.node) {
			case matched:
				f.Active |= tr.enable
			case unavailable:
				f.Status |= Invalid
			}
		}
	}
	s.raw.begin(s)
	if s.plan.expr != nil && f.Active&(ProjectIslands|ProjectExpression) != 0 {
		r.Expr.State = Dormant
	}
	switch f.Active & grammarDecoders {
	case 0:
	case ProjectPercent:
		f.Derived.View = PercentView
		s.escape = grammarEscape{}
	case ProjectForm:
		f.Derived.View = FormView
		s.escape = grammarEscape{}
	case ProjectJSON:
		f.Derived.View = JSONView
		s.json = jsonDecoder{}
	default:
		// Ambiguous transport. Raw evidence survives unchanged.
		f.Status |= Invalid | Recovered
		f.Active &^= grammarDecoders
		s.stats.Recoveries++
	}
	if s.escape.n != 0 || s.escape.unbound {
		s.escape = grammarEscape{}
	}
	if f.Derived.View != RawView {
		s.derivedDirty = true
		f.Derived.Expr.State = r.Expr.State
		s.joined = f.Active&(ProjectIslands|ProjectExpression) != 0 || s.listeners != nil
		// Fork overwrites the whole lane. Joined readers can only ask if
		// a view is stopped. Pending syntax is shared with the raw lane.
		if s.joined {
			s.derived.stopped = false
		} else {
			s.derived.begin(s)
		}
	}
	return nil
}

func (s *GrammarStream) beginFraming(role Role, rawStart int) {
	s.guard, s.check = nil, 1
	s.active = true
	s.truncated = false
	s.joined = false
	s.terminalActive = false
	f := &s.field.FieldFacts
	f.RawStart, f.RawEnd = rawStart, rawStart
	f.Known, f.Facts = 0, 0
	f.Role, f.Active, f.Status = role, 0, 0
	r := &f.Raw
	if r.HasTerminal {
		r.Terminal = TerminalFacts{}
		r.HasTerminal = false
	}
	r.Words, r.Islands = 0, 0
	if r.Surface.Committed {
		r.Surface = SurfaceFacts{}
	}
	if r.Expr.State != Unsubscribed {
		if r.Expr.Activations != 0 || r.Expr.Numbers != 0 || r.Expr.Status != 0 {
			r.Expr = ExpressionFacts{}
		} else {
			r.Expr.State = Unsubscribed
		}
	}
	r.Classes = 0
	r.Mask = [4]uint64{}
	r.Boundaries = 0
	r.Transform, r.Delivery, r.Status = 0, 0, 0
	r.Bytes, r.Atoms, r.Groups = 0, 0, 0
	r.View = RawView
	if s.derivedDirty {
		clearDirtyView(&f.Derived)
		s.derivedDirty = false
	}
	if len(s.plan.rules) != 0 {
		clear(s.evaluated[:len(s.plan.nodes)])
	}
	if s.escape.n != 0 || s.escape.unbound {
		s.escape = grammarEscape{}
	}
	l := &s.raw
	l.ac = [2]uint16{}
	l.prevIdent, l.right, l.suffix = 0, 0, 0
	l.last, l.lastKind, l.quote = 0, 0, 0
	l.haveIdent, l.escape, l.stopped = false, false, false
	l.depth = 0
	l.expr.pending, l.expr.number.active, l.expr.top = false, false, 0
}

func (s *GrammarStream) beginProbed(role Role, rawStart int, pr *edgeProbe) {
	s.beginProbedHint(role, rawStart, pr, false)
}

func (s *GrammarStream) beginProbedHint(role Role, rawStart int, pr *edgeProbe, skipDerivedClear bool) {
	s.guard, s.check = pr.guard, 1
	if s.sequence != nil {
		s.sequence.begin(role, rawStart)
	}
	s.active = true
	s.truncated = false
	s.joined = false
	f := &s.field.FieldFacts
	f.RawStart, f.RawEnd = rawStart, rawStart
	f.Known, f.Facts = 0, 0
	f.Role, f.Active, f.Status = role, pr.active, 0
	r := &f.Raw
	if r.HasTerminal {
		r.Terminal = TerminalFacts{}
		r.HasTerminal = false
	}
	r.Words, r.Islands = 0, 0
	r.Surface = SurfaceFacts{}
	if s.plan.expr != nil || r.Expr.State != Unsubscribed {
		if r.Expr.Activations != 0 || r.Expr.Numbers != 0 || r.Expr.Status != 0 {
			r.Expr = ExpressionFacts{}
		} else {
			r.Expr.State = Unsubscribed
		}
	}
	r.Classes = 0
	r.Mask = [4]uint64{}
	r.Boundaries = 0
	r.Transform, r.Delivery, r.Status = 0, 0, 0
	r.Bytes, r.Atoms, r.Groups = 0, 0, 0
	r.View = RawView
	if s.derivedDirty {
		if skipDerivedClear {
			f.Derived.Status, f.Derived.Transform, f.Derived.Boundaries = 0, 0, 0
		} else {
			clearDirtyView(&f.Derived)
		}
		s.derivedDirty = false
	}
	s.terminalActive = s.listeners == nil && s.plan.terminal != nil
	if pr.hasRules {
		clear(s.evaluated[:len(s.plan.nodes)])
	}
	s.raw.begin(s)
	if s.plan.expr != nil && pr.active&(ProjectIslands|ProjectExpression) != 0 {
		r.Expr.State = Dormant
	}
	switch pr.derivedView {
	case RawView:
		if s.escape.n != 0 || s.escape.unbound {
			s.escape = grammarEscape{}
		}
	case JSONView:
		f.Derived.View = JSONView
		s.json = jsonDecoder{}
		if s.escape.n != 0 || s.escape.unbound {
			s.escape = grammarEscape{}
		}
		s.derivedDirty = true
		f.Derived.Expr.State = r.Expr.State
		s.joined = pr.active&(ProjectIslands|ProjectExpression) != 0 || s.listeners != nil
		if s.joined {
			s.derived.stopped = false
		} else {
			s.derived.begin(s)
		}
	default:
		f.Derived.View = pr.derivedView
		s.escape = grammarEscape{}
		s.derivedDirty = true
		f.Derived.Expr.State = r.Expr.State
		s.joined = pr.active&(ProjectIslands|ProjectExpression) != 0 || s.listeners != nil
		if s.joined {
			s.derived.stopped = false
		} else {
			s.derived.begin(s)
		}
	}
}

// begin only clears live state. No inactive history or group can be
// accessed before it is overwritten in the current field.
func (l *grammarLane) begin(s *GrammarStream) {
	if t := s.plan.terminal; s.terminalActive {
		l.terminal.resetProjection(t)
		l.aggregate.reset(t.rollup)
	}
	l.ac = [2]uint16{}
	l.prevIdent, l.right, l.suffix = 0, 0, 0
	l.last, l.lastKind, l.quote = 0, 0, 0
	l.haveIdent, l.escape, l.stopped = false, false, false
	l.depth = 0
	if s.plan.surface != nil || s.field.Active&projectStruct != 0 {
		l.candidate = grammarHead{}
		st := &l.surfaceState
		st.window = syntaxWindowAccum{}
		st.seen = false
		st.utf8 = 0
		st.leading = 0
		if st.dirtyParens {
			st.levels = [8]int{}
			st.counts = [8]int{}
			st.dirtyParens = false
		}
		st.previous = 0
		st.line, st.block, st.pending, st.maybeLine, st.tail, st.infix, st.priorMarker = false, false, false, false, false, false, false
		if s.plan.expr != nil {
			l.expr.reset()
		}
	}
}

func (l *grammarLane) forkTo(dst *grammarLane, s *GrammarStream) {
	if s.terminalActive {
		dst.terminal = l.terminal
		l.aggregate.forkTo(&dst.aggregate)
	}
	dst.wordState = l.wordState
	if s.emitting() {
		dst.rawStarts = l.rawStarts
	}
	dst.lastKind = l.lastKind
	dst.haveIdent = l.haveIdent
	dst.candidate = l.candidate
	dst.surfaceCursor = l.surfaceCursor
	if s.plan.expr != nil {
		dst.expr.top, dst.expr.groups = l.expr.top, l.expr.groups
		if l.expr.top > 0 {
			copy(dst.expr.stack[:l.expr.top], l.expr.stack[:l.expr.top])
		}
		dst.expr.value = l.expr.value
		dst.expr.number = l.expr.number
		dst.expr.pending = l.expr.pending
		dst.expr.token = l.expr.token
		dst.expr.symbol = l.expr.symbol
		dst.expr.gap = l.expr.gap
		dst.expr.quote = l.expr.quote
		dst.expr.headRef, dst.expr.bodyRef = l.expr.headRef, l.expr.bodyRef
	}
	dst.identStart, dst.identRaw = l.identStart, l.identRaw
	if l.depth > 0 {
		copy(dst.groups[:l.depth], l.groups[:l.depth])
	}
	dst.depth = l.depth
	dst.stopped = l.stopped
}

// Status reports whether more bytes could change a pending boundary,
// escape or group. No EOF or field commit is implied by an empty Feed.
func (s *GrammarStream) Status() GrammarStatus {
	st := s.field.Status | s.field.Raw.Status | s.field.Derived.Status | s.field.Raw.Delivery | s.field.Derived.Delivery
	if s.active {
		st |= Partial
		if s.raw.pending() || s.escape.n != 0 || s.json.pending() || !s.joined && s.field.Derived.View != RawView && s.derived.pending() {
			st |= Pending
		}
	}
	return st
}
func (l *grammarLane) pending() bool {
	return l.right|l.suffix != 0 || l.depth != 0 || l.quote != 0 || l.expr.pending || l.expr.number.active || l.expr.top != 0
}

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

// acceptRaw commits the shared prefix once and reports if the caller
// should deliver a distinct spelling. Framed streams have validated
// offsets. They charge raw bytes at commit or at chunk boundaries.
// An enclosing string decoder may own the transport lane. The remaining
// paths commit both spellings directly without a second view dispatch.
func (s *GrammarStream) acceptRaw(b byte)  { s.acceptSymbol(b, true) }
func (s *GrammarStream) acceptByte(b byte) { s.acceptSymbol(b, false) }
func (s *GrammarStream) acceptSymbol(b byte, transported bool) {
	if g := s.sequence; g != nil && g.active {
		g.put(b)
	}
	if s.guard != nil && s.check != 0 {
		s.check = s.guard.next[s.check][b]
	}
	pos := s.field.RawEnd
	if v := s.listeners; v != nil {
		if v.effective == nil {
			if v.actions.plan != nil {
				v.putActionByte(b)
			}
			if v.grams.plan != nil {
				v.grams.push(b)
			}
		} else if s.field.Derived.View == RawView {
			v.effective.submit(b, pos, pos+1)
		}
		if v.stride.p != nil && v.stride.consumed < v.stride.size {
			v.stride.accept(b)
		}
	}
	s.field.RawEnd++
	if s.joined {
		view := s.field.Derived.View
		fork := b == '%' && view != JSONView || b == '+' && view == FormView || view == JSONView && (b == '\\' || b < 32 || b == '"')
		if !fork && s.stats.DerivedBytes < s.plan.limits.DerivedBytes {
			if s.listeners != nil {
				if s.listeners.effective != nil {
					s.listeners.effective.submit(b, pos, pos+1)
				}
				s.listeners.raw.put(b)
			}
			s.stats.JoinedBytes++
			s.stats.DerivedBytes++
			s.raw.consume(s, &s.field.Raw, b, pos, pos+1)
			if !transported && view == JSONView && (b >= 128 || s.json.remaining != 0) {
				s.json.rawUTF(jsonSink{stream: s}, b)
			}
			return
		}
		// Copy the finite automaton state at the first transformation. Prefix
		// events were attributed to both views. No input prefix is retained.
		s.joined = false
		if s.listeners != nil {
			s.listeners.fork()
		}
		s.raw.forkTo(&s.derived, s)
		s.aliasRaw(view)
	}
	if s.listeners != nil && s.listeners.effectiveOnly && s.field.Derived.View != RawView && !transported {
		if s.escape.n != 0 {
			s.escape.digit = int8(unhexByte(b))
		}
		s.field.Raw.Bytes++
		if s.derived.stopped && !s.gramDecoderActive() {
			return
		}
		if s.field.Derived.View == JSONView {
			s.json.step(jsonSink{stream: s}, b, pos)
			return
		}
		if s.escape.n == 0 && b != '%' && (b != '+' || s.field.Derived.View != FormView) {
			s.derive(b, pos, pos+1)
			return
		}
		s.decode(b, pos)
		return
	}
	if s.listeners != nil {
		s.listeners.raw.put(b)
	}
	if s.escape.n != 0 {
		// The raw lexer and the decoder consume the same classification.
		s.escape.digit = int8(unhexByte(b))
	}
	s.raw.consume(s, &s.field.Raw, b, pos, pos+1)
	if transported || s.field.Derived.View == RawView || s.derived.stopped && !s.gramDecoderActive() {
		return
	}
	if s.field.Derived.View == JSONView {
		s.json.step(jsonSink{stream: s}, b, pos)
		return
	}
	if s.escape.n == 0 && b != '%' && (b != '+' || s.field.Derived.View != FormView) {
		s.derive(b, pos, pos+1)
		return
	}
	s.decode(b, pos)
}

// Ending a full derived lane does not retire a live position-index
// subscriber. Continue the same two-symbol decoder without emitting
// grammar events or charging an unobserved byte to the derived lane.
func (s *GrammarStream) gramDecoderActive() bool {
	if s.listeners == nil || s.field.Derived.View != PercentView {
		return false
	}
	g := &s.listeners.grams
	return s.listeners.effective == nil && g.plan != nil && g.plan.percent && g.plan.indexLimit > g.plan.limit && g.indexStatus == 0
}

// Literal code points have the same byte spelling in both views. Keep
// errors from the transport validator separate from the shared lexer.
func (s *GrammarStream) aliasRaw(view GrammarView) {
	v := &s.field.Derived
	r := &s.field.Raw
	st, transform, boundaries := v.Status, v.Transform, v.Boundaries
	if r.HasTerminal || v.HasTerminal {
		v.Terminal = r.Terminal
		v.HasTerminal = r.HasTerminal
	}
	v.Words, v.Islands = r.Words, r.Islands
	v.Surface = r.Surface
	if r.Expr.Activations != 0 || r.Expr.Numbers != 0 || r.Expr.Status != 0 ||
		v.Expr.Activations != 0 || v.Expr.Numbers != 0 || v.Expr.Status != 0 {
		v.Expr = r.Expr
	} else {
		v.Expr.State = r.Expr.State
	}
	v.Classes = r.Classes
	v.Mask = r.Mask
	v.Boundaries = r.Boundaries | boundaries
	v.Transform = r.Transform | transform
	v.Delivery = r.Delivery
	v.Bytes, v.Atoms, v.Groups = r.Bytes, r.Atoms, r.Groups
	v.View = view
	v.Status = r.Status | st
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
		v.Transform |= Overflow | Truncated
		v.Boundaries |= MorphBoundTruncation
		s.escape.n = 0
		return
	}
	s.stats.DerivedBytes++
	if s.listeners != nil {
		if s.listeners.effective != nil {
			s.listeners.effective.submit(b, start, end)
		}
		s.listeners.decoded.put(b)
	}
	s.derived.consume(s, v, b, start, end)
}

// decode retains at most '%' and one hex digit. Invalid prefixes are
// emitted literally before processing the current byte, including a new '%'.
func (s *GrammarStream) decode(b byte, pos int) {
	e := &s.escape
	if e.n != 0 {
		if h := e.digit; h >= 0 {
			if e.n == 1 {
				e.first, e.firstAt, e.high = b, pos, byte(h)<<4
				e.n = 2
				return
			}
			e.n = 0
			if !s.derived.stopped {
				s.field.Derived.Boundaries |= MorphBoundDecodeDelta | MorphBoundEncEscape
			}
			if s.listeners != nil && s.listeners.effective == nil && s.listeners.grams.plan != nil {
				s.listeners.grams.encoded(e.high | byte(h))
			}
			s.derive(e.high|byte(h), e.start, pos+1)
			return
		}
		if s.derived.stopped {
			e.n = 0
		} else {
			s.flushEscape()
		}
		if s.derived.stopped && !s.gramDecoderActive() {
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
	s.field.Derived.Transform |= Invalid | Recovered
	s.field.Derived.Boundaries |= MorphBoundUnparseable
	s.stats.Recoveries++
	s.derive('%', e.start, e.start+1)
	if n == 2 {
		s.derive(e.first, e.firstAt, e.firstAt+1)
	}
}

// rejectLocal marks an interrupted production without discarding the
// measurements accumulated before its boundary. Invalid syntax must not
// make a complete value in any alias of this field.
func (s *GrammarStream) rejectLocal() {
	s.field.Status |= Invalid | Recovered
	s.field.Raw.Status |= Invalid | Recovered
	if s.field.Derived.View != RawView {
		s.field.Derived.Status |= Invalid | Recovered
	}
	s.stats.Recoveries++
}

// End commits the field. Message facts cannot be read until the next
// Begin. A truncated derived lane cannot confirm a suffix or a right edge.
func (s *GrammarStream) End() (FieldFacts, error) {
	if !s.active {
		return FieldFacts{}, errGrammarLifecycle
	}
	s.commitView()
	return s.field.FieldFacts, nil
}

// Caller owns the field and has established that it is open. Commit in
// place so the machine needn't copy a field snapshot into a temporary.
func (s *GrammarStream) commitView() {
	alias := RawView
	if s.joined {
		alias = s.field.Derived.View
	}
	f := &s.field.FieldFacts
	if s.guard != nil && s.guard.output[s.check] == 0 {
		f.Raw.Status |= Invalid | Recovered
		s.stats.Recoveries++
	}
	if !(s.listeners != nil && s.listeners.effectiveOnly && alias == RawView && f.Derived.View != RawView) {
		s.raw.finish(s, &f.Raw, f.RawEnd)
	}
	if alias != RawView {
		if alias == JSONView && s.json.pending() {
			s.json.close(jsonSink{stream: s}, f.RawEnd)
		}
		s.aliasRaw(alias)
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
	if f.Raw.Status&(Overflow|Truncated) != 0 && f.Raw.Expr.State != Unsubscribed {
		f.Raw.Expr.State = Uncertain
	}
	if f.Derived.Status&(Overflow|Truncated) != 0 && f.Derived.Expr.State != Unsubscribed {
		f.Derived.Expr.State = Uncertain
	}
	// Missing evidence must be visible to the caller. An omitted
	// notification cannot change a completed numeric reduction.
	f.Raw.Status |= f.Raw.Delivery
	f.Derived.Status |= f.Derived.Delivery
	if len(s.plan.rules) != 0 || s.plan.exports != 0 {
		s.commit()
		s.prior |= f.Facts & s.plan.exports
		s.uncertain = (s.uncertain | (s.plan.exports &^ f.Known)) &^ s.prior
	}
	if g := s.sequence; g != nil && g.active {
		g.close()
	}
	s.stats.Fields++
	s.active = false
	f.Status = s.Status()
}
func (s *grammarEval) commit() {
	f := &s.field.FieldFacts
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
	f := &s.field.FieldFacts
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

var identClass = func() (a [256]bool) {
	for i := range a {
		b := byte(i)
		a[i] = b >= '0' && b <= '9' || isAlphaASCII(b) || b == '_' || b >= 128
	}
	return
}()

func grammarIdent(b byte) bool { return identClass[b] }

const (
	laneSlow uint8 = iota
	lanePlainAlpha
	lanePlainDigit
	lanePlainSpace
	lanePlainPunct
	lanePlainArg
)

type laneByteOp struct {
	win              uint64
	surfFlags        uint16
	lexAlpha         uint8
	kind             uint8
	ident            bool
	counted          bool
	trim             bool
	hasExprOp        bool
	fastInQuote      bool
	lookaheadPunct   bool
	lookaheadPercent bool
	total0           int8
	total1           int8
	totalsMore       uint8
	islandGap        uint8
	exprGap          GapFlags
}

func (p *GrammarPlan) noTwoByteToken(b, nextB, prevLast byte) bool {
	t := p.surface
	if len(t.LineOpen) == 2 && b == t.LineOpen[0] && nextB == t.LineOpen[1] && (t.ExceptBeforeLine == 0 || prevLast != t.ExceptBeforeLine) {
		return false
	}
	if len(t.BlockOpen) == 2 && b == t.BlockOpen[0] && nextB == t.BlockOpen[1] {
		return false
	}
	if ep := p.expr; ep != nil {
		if ep.numeric[b] == numPoint && ep.numeric[nextB] == numDigit {
			return false
		}
		if tail := ep.ops[b].tail; tail != nil && tail[nextB] != (opChoices{}) {
			return false
		}
	}
	return true
}

func (p *GrammarPlan) compileLaneOps() {
	t := p.surface
	j := p.lex.combined
	for i := 0; i < 256; i++ {
		b := byte(i)
		op := laneByteOp{
			ident:  grammarIdent(b),
			total0: -1,
			total1: -1,
		}
		if j != nil {
			op.lexAlpha = j.alpha[b]
		}
		if t == nil {
			p.laneOps[i] = op
			continue
		}
		if t.Syntax {
			op.win = syntaxWindowTable[b]
		}
		op.surfFlags = t.Flags[b]
		op.counted = t.Counted[b]
		op.trim = t.Trim[b]
		if mask := t.Totals[b]; mask != 0 {
			b0 := bits.TrailingZeros8(mask)
			op.total0 = int8(b0)
			mask &= mask - 1
			if mask != 0 {
				b1 := bits.TrailingZeros8(mask)
				op.total1 = int8(b1)
				op.totalsMore = mask & (mask - 1)
			}
		}
		op.islandGap = gapBit(b)
		op.fastInQuote = b < 128 && t.paren[b] == 0 && t.flags[b]&surfaceQuote == 0 && b != t.Escape
		if op.fastInQuote &&
			b != '(' && b != '[' && b != '{' && b != ')' && b != ']' && b != '}' &&
			(p.islands == nil || p.islands.groups[b] == nil) {
			noCommentHead := (len(t.LineOpen) == 0 || b != t.LineOpen[0]) && (len(t.BlockOpen) == 0 || b != t.BlockOpen[0])
			if op.ident && !op.trim && noCommentHead {
				if b >= '0' && b <= '9' {
					op.kind = lanePlainDigit
				} else {
					op.kind = lanePlainAlpha
				}
			} else if !op.ident && (p.expr == nil || (b != p.expr.open && b != p.expr.close)) {
				isArg := p.expr != nil && b == p.expr.argument && b != 0
				if (op.islandGap != 0 || b < 32 || b == 127) && noCommentHead && !isArg {
					g := GapSpace
					if b == '\n' || b == '\r' {
						g = GapLine
					} else if b != ' ' && b != '\t' {
						g = GapControl
					}
					op.exprGap = g
					op.kind = lanePlainSpace
				} else if op.islandGap == 0 && b >= 32 && b != 127 {
					if isArg {
						if noCommentHead && p.expr.numeric[b] != numPoint {
							op.kind = lanePlainArg
						}
					} else {
						if p.expr != nil {
							c := p.expr.ops[b].opChoices
							op.hasExprOp = c.before.code != 0 || c.after.code != 0
						}
						if b == '%' {
							if noCommentHead && (p.expr == nil || (p.expr.numeric[b] != numPoint && p.expr.ops[b].tail == nil)) {
								op.lookaheadPercent = true
							}
						} else if noCommentHead && (p.expr == nil || (p.expr.numeric[b] != numPoint && p.expr.ops[b].tail == nil)) {
							op.kind = lanePlainPunct
						} else {
							op.lookaheadPunct = true
						}
					}
				}
			}
		}
		p.laneOps[i] = op
	}
	if p.surface != nil && p.lex.ids == 0 {
		p.surfaceNative = buildSurfacePlanNative(p.surface, &p.laneOps)
	}
}

func (l *grammarLane) consume(s *GrammarStream, v *ViewFacts, b byte, start, end int) {
	l.consumeLookahead(s, v, b, start, end, false, 0)
}

func (l *grammarLane) consumeLookahead(s *GrammarStream, v *ViewFacts, b byte, start, end int, hasNext bool, nextB byte) {
	if s.terminalActive {
		l.terminal.projectWord(b)
		// A derived spelling may diverge first. Only the raw DFA can
		// prove that neither fold has a consumer for any suffix.
		if d := s.plan.selection; d != nil && l == &s.raw && !d.live[l.terminal.forms.stateID(l.terminal.state)] {
			s.terminalActive = false
		} else if l.aggregate.histogram {
			l.aggregate.wide[b]++
			l.aggregate.out.Width++
		} else if l.aggregate.plan != nil {
			l.aggregate.put(b)
		}
	}
	lex := &s.plan.lex
	op := &s.plan.laneOps[b]
	ident := op.ident
	if l.right != 0 {
		if !ident {
			l.accept(s, v, l.right, start)
		}
		l.right = 0
	}
	i := v.Bytes
	bit := uint64(1) << (b & 63)
	mask := &v.Mask[b>>6]
	seen := *mask&bit != 0
	l.surfaceState.seen = seen
	*mask |= bit
	step := shapeStep[l.lastKind&31][b]
	v.Atoms += int(step.add)
	v.Boundaries |= step.bound
	l.lastKind = step.kind

	if t := s.plan.surface; t != nil || s.field.Active&projectStruct != 0 {
		st := &l.surfaceState
		fastKind := op.kind
		if fastKind == lanePlainArg {
			if l.expr.top == 0 {
				fastKind = lanePlainPunct
			} else {
				fastKind = laneSlow
			}
		}
		if fastKind == laneSlow && hasNext && op.lookaheadPunct && l.quote == 0 && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending && !l.expr.number.active && s.escape.n != 2 && s.plan.noTwoByteToken(b, nextB, l.last) {
			fastKind = lanePlainPunct
		}
		if fastKind != laneSlow && !st.pending && !st.line && !st.block && !st.infix && (st.utf8 == 0 || st.utf8 == 12) && !l.escape && !l.expr.pending && !l.expr.number.active && s.escape.n != 2 {
			st.previous = l.last
			v.Surface.Flags |= op.surfFlags
			if t.Syntax {
				st.window.cur += op.win
				if i&31 == 31 {
					if i >= 63 {
						st.window.consider(i + 1)
					}
					st.window.prev, st.window.cur = st.window.cur, 0
				}
			}
			if op.total0 >= 0 {
				v.Surface.Totals[op.total0]++
				if op.total1 >= 0 {
					v.Surface.Totals[op.total1]++
					for m := op.totalsMore; m != 0; m &= m - 1 {
						v.Surface.Totals[bits.TrailingZeros8(m)]++
					}
				}
			}
			if op.trim {
				if v.Surface.Trimmed == 0 {
					st.leading++
				}
			} else {
				v.Surface.Trimmed = i + 1 - st.leading
			}
			if op.counted {
				v.Surface.Count++
				if !seen {
					v.Surface.Distinct++
				}
			}
			if v.Words&t.Interior != 0 {
				st.priorMarker = true
			}
			if l.quote == 0 {
				st.maybeLine = false
				active := s.field.Active
				switch fastKind {
				case lanePlainAlpha:
					if !l.haveIdent && active&projectStruct != 0 {
						if active&(ProjectIslands|ProjectExpression) != 0 {
							l.candidate = grammarHead{valid: true}
						}
						l.identStart, l.identRaw = i, start
						l.haveIdent = true
					}
				case lanePlainDigit:
					if !l.haveIdent {
						if v.Expr.State != Unsubscribed {
							l.expr.number.start(GrammarSpan{start, end, i, i + 1}, b, false)
							l.candidate.valid = false
						} else if active&projectStruct != 0 {
							if active&(ProjectIslands|ProjectExpression) != 0 {
								l.candidate = grammarHead{valid: false}
							}
							l.identStart, l.identRaw = i, start
							l.haveIdent = true
						}
					}
				case lanePlainSpace:
					if active&projectStruct != 0 {
						if l.haveIdent && (v.Expr.State != Unsubscribed || active&ProjectIslands != 0) {
							l.endIdentifier(s, v, start)
						}
						l.haveIdent = false
						if v.Expr.State != Unsubscribed {
							l.expr.addGap(s, v, op.exprGap, end-start != 1)
						}
						if active&(ProjectIslands|ProjectExpression) != 0 && l.candidate.valid {
							if op.islandGap != 0 {
								l.candidate.gaps |= op.islandGap
							} else {
								l.candidate.valid = false
							}
						}
					}
				case lanePlainPunct:
					if active&projectStruct != 0 {
						if l.haveIdent && (v.Expr.State != Unsubscribed || active&ProjectIslands != 0) {
							l.endIdentifier(s, v, start)
						}
						l.haveIdent = false
						l.candidate.valid = false
						if v.Expr.State != Unsubscribed {
							if op.hasExprOp {
								l.expr.operation(s, v, s.plan.expr.ops[b].opChoices, GrammarSpan{start, end, i, i + 1})
							} else if l.expr.top != 0 {
								l.expr.boundary(s, v)
							} else {
								l.expr.value = exprOperand{}
								l.expr.gap = 0
							}
						}
					}
				}
			}
		} else {
			l.structure(s, v, b, start, end)
		}
	}
	if lex.ids != 0 {
		if s.plan.framing {
			s.stats.FramingSteps++
		} else {
			s.stats.MatcherSteps++
		}
		if s.emitting() {
			l.rawStarts[i&63] = start
		}
		seen := v.Words
		if s.field.Active&ProjectIslands != 0 {
			seen = 0
		}
		var hits, direct uint64
		if j := lex.combined; j != nil {
			q := j.next[int(l.ac[0])+int(op.lexAlpha)]
			l.ac[0] = q & 32767
			if q >= 32768 {
				hits = j.hits[(q&32767)>>(j.shift&15)]
			}
		} else {
			hits = l.wordState.advancePair(lex, b)
		}
		if hits == 0 {
			l.suffix = 0
			l.pushIdent(ident)
		} else {
			direct = l.wordState.matchOutputs(lex, i, ident, seen, hits)
		}
		v.Bytes++
		if direct != 0 {
			l.accept(s, v, direct, end)
		}
	} else {
		v.Bytes++
	}
	l.last = b
}

// Row 0 represents a new field. Non-ASCII is a single run class.
// Compile the scalar reference transition once per class and byte.
type shapeDelta struct {
	bound           uint32
	kind, add, slot byte
}

var morphKindRaw = func() (a [256]byte) {
	for i := 0; i < 128; i++ {
		a[i] = morphASCIIKind[i]
	}
	for i := 128; i < 256; i++ {
		a[i] = 255
	}
	return
}()

var shapeStep = func() (a [32][256]shapeDelta) {
	for prev := range a {
		last := byte(prev)
		if last == 31 {
			last = 255
		}
		pos := 1
		if last == 0 {
			pos = 0
		}
		for i := range a[prev] {
			var v ViewFacts
			k := observeGrammarByte(&v, byte(i), pos, grammarIdent(byte(i)), last)
			a[prev][i] = shapeDelta{v.Boundaries, k, byte(v.Atoms), k & 31}
		}
	}
	return
}()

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

func (l *wordState) pushIdent(ident bool) {
	l.prevIdent <<= 1
	if ident {
		l.prevIdent |= 1
	}
}
func (l *wordState) advanceJoint(m *jointLex, b byte) uint64 {
	q := m.next[int(l.ac[0])+int(m.alpha[b])]
	l.ac[0] = q & 32767
	if q < 32768 {
		return 0
	}
	return m.hits[(q&32767)>>(m.shift&15)]
}
func (l *wordState) advancePair(lex *grammarLexicon, b byte) uint64 {
	var hits uint64
	if m := lex.ac[0]; m != nil {
		l.ac[0], hits, _ = m.Step(l.ac[0], b)
	}
	if m := lex.ac[1]; m != nil {
		var folded uint64
		l.ac[1], folded, _ = m.Step(l.ac[1], b)
		hits |= folded
	}

	return hits
}
func (l *wordState) step(lex *grammarLexicon, b byte, i int, ident bool, seen uint64) uint64 {
	var hits uint64
	if j := lex.combined; j != nil {
		hits = l.advanceJoint(j, b)
	} else {
		hits = l.advancePair(lex, b)
	}
	return l.matchOutputs(lex, i, ident, seen, hits)
}

func (l *wordState) matchOutputs(lex *grammarLexicon, i int, ident bool, seen, hits uint64) uint64 {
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
	l.pushIdent(ident)
	return direct
}

func (l *grammarLane) accept(s *GrammarStream, v *ViewFacts, mask uint64, end int) {
	lex := &s.plan.lex
	islands := s.field.Active&ProjectIslands != 0
	if !islands {
		mask &^= v.Words
	}
	v.Words |= mask
	v.Classes |= lex.classify(mask)
	if !s.emitting() && !islands {
		return
	}
	for mask != 0 {
		k := bits.TrailingZeros64(mask)
		i := v.Bytes - int(lex.size[k])
		if islands && l.haveIdent && l.candidate.valid && l.identStart == i && lex.modes[WordBoundary]&(1<<k) != 0 {
			l.candidate.word = WordID(k + 1)
		}
		if s.emitting() {
			s.emit(v, GrammarEvent{Kind: GrammarWord, Word: WordID(k + 1), Class: lex.classes[k], Quoted: islands && l.quote != 0, Comment: l.surfaceState.block || l.surfaceState.line,
				GrammarSpan: GrammarSpan{RawStart: l.rawStarts[i&63], RawEnd: end, Start: i, End: v.Bytes}})
		}
		mask &= mask - 1
	}
}

func (l *grammarLane) finish(s *GrammarStream, v *ViewFacts, end int) {
	if s.plan.terminal != nil {
		if f := s.listeners; f != nil {
			fold := &f.raw
			if v.View != RawView && f.alias == RawView {
				fold = &f.decoded
			}
			if fold.forms != nil && fold.word != nil && fold.roll != nil {
				v.Terminal, v.HasTerminal = fold.endColumn(v.Bytes, fold.roll, &v.Mask)
			}
		} else if d := s.plan.selection; s.terminalActive && (d == nil || s.raw.terminal.forms.outOff(s.raw.terminal.state)&d.forms != 0) {
			v.Terminal, v.HasTerminal = l.terminal.endColumn(v.Bytes, &l.aggregate, &v.Mask)
		}
	}
	if pending := l.right | l.suffix; pending != 0 {
		l.accept(s, v, pending, end)
	}
	if s.field.Active&(ProjectIslands|ProjectExpression) != 0 && l.haveIdent {
		l.endIdentifier(s, v, end)
	}
	if v.Expr.State != Unsubscribed {
		if !l.expr.pending && !l.expr.number.active && l.expr.top == 0 {
			l.expr.groups = 0
			l.expr.value = exprOperand{}
			l.expr.gap = 0
		} else {
			l.expr.finish(s, v)
		}
	}
	if l.quote != 0 || l.depth != 0 {
		v.Status |= Invalid | Recovered
		v.Boundaries |= MorphBoundUnparseable
		s.stats.Recoveries++
	}
	if t := s.plan.surface; t != nil {
		l.finishSurface(t, v)
	}
	v.Boundaries |= MorphBoundEOF
}

// structure consumes the same symbol as the word automaton. Only live
// openers keep a frame. A malformed closer abandons local structure
// without resetting the word history or replaying any prefix.
func (l *grammarLane) structure(s *GrammarStream, v *ViewFacts, b byte, start, end int) {
	if t := s.plan.surface; t != nil {
		wasQuote := l.quote != 0
		if l.surface(t, v, b) {
			if v.Expr.State != Unsubscribed {
				l.expr.masked(s, v, l, b, end, wasQuote)
			}
			return
		}
		if s.field.Active&projectStruct == 0 {
			return
		}
	} else if l.quote != 0 {
		if l.escape {
			l.escape = false
		} else if b == '\\' {
			l.escape = true
		} else if b == l.quote {
			l.quote = 0
		}
		return
	}
	l.structureSymbol(s, v, b, start, end)
}
func (l *grammarLane) structureSymbol(s *GrammarStream, v *ViewFacts, b byte, start, end int) {
	i := v.Bytes
	islands := s.field.Active&ProjectIslands != 0
	if v.Expr.State != Unsubscribed {
		if l.haveIdent && !grammarIdent(b) {
			l.endIdentifier(s, v, start)
		}
		if l.expr.symbolStep(s, v, l, b, start, end) {
			l.candidate.valid = false
			return
		}
	}
	if grammarIdent(b) {
		if !l.haveIdent {
			if islands || s.field.Active&ProjectExpression != 0 {
				l.candidate = grammarHead{valid: b < '0' || b > '9'}
			}
			l.identStart, l.identRaw = i, start
		}
		l.haveIdent = true
		return
	}
	if !islands && s.field.Active&ProjectGroups == 0 {
		if l.haveIdent {
			l.endIdentifier(s, v, start)
		}
		if l.candidate.valid {
			if gap := gapBit(b); gap != 0 {
				l.candidate.gaps |= gap
			} else {
				l.candidate.valid = false
			}
		}
		l.haveIdent = false
		return
	}
	head := l.haveIdent
	var seq *islandTable
	if islands {
		if head {
			l.endIdentifier(s, v, start)
		}
		h := &l.candidate
		if h.valid {
			if gap := gapBit(b); gap != 0 {
				h.gaps |= gap
				return
			}
			t := s.plan.islands.groups[b]
			if t != nil && i-h.span.End <= t.width && h.gaps&^t.gap == 0 {
				seq = t
			}
			h.valid = false
		}
	}
	l.haveIdent = false
	switch b {
	case '"', '\'', 96:
		if s.plan.surface == nil {
			l.quote = b
		}
	case '(', '[', '{':
		if islands && seq == nil && l.depth == 0 && s.field.Active&ProjectGroups == 0 {
			return
		}
		if l.depth >= s.plan.limits.Depth {
			v.Status |= Overflow | Recovered
			v.Boundaries |= MorphBoundTruncation
			s.stats.Recoveries++
			l.depth = 0
			return
		}
		frame := grammarGroup{raw: start, rawBody: end, pos: i, open: b}
		if seq != nil {
			frame.head = l.candidate.span
			frame.word = l.candidate.word
			s.stats.IslandStarts++
		} else if !islands && head && b == '(' {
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
		if islands && l.depth == 0 && s.field.Active&ProjectGroups == 0 {
			return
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
			if islands {
				if v.Expr.State != Unsubscribed && l.expr.value.kind == GrammarCall {
					ev.Left, ev.Right = l.expr.headRef, l.expr.bodyRef
					ev.Gap = l.expr.value.gaps
				}
				ref := s.completeIsland(v, ev, frame.word)
				if v.Expr.State != Unsubscribed && l.expr.value.kind == GrammarCall {
					l.expr.value.ref = ref
				}
				return
			}
			ev.Kind = GrammarCall
			ev.Start = ev.Head.Start
			ev.RawStart = ev.Head.RawStart
		}
		s.emit(v, ev)
	}
}
