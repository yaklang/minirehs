package ragel

// JavaScriptValue is a local expression shape. It carries no binding,
// data-flow or execution information.
type JavaScriptValue uint8

const (
	ScriptUnknown JavaScriptValue = iota
	ScriptName
	ScriptMember
	ScriptIndex
	ScriptCall
	ScriptConstructor
	ScriptNumber
	ScriptLiteral
	ScriptString
	ScriptTemplate
	ScriptArray
	ScriptObject
	ScriptFunction
	ScriptExpression
	ScriptSpread
	ScriptRegExp
	ScriptValueKinds
)

// JavaScriptInvocation records a call-shaped opening in one syntax
// track. From includes a direct new keyword. TargetFrom:TargetTo omits
// that keyword and any whitespace before Open. To is exclusive or zero
// for an unclosed list. Header marks a likely parameter declaration,
// including method syntax. Check this flag before counting invocations.
//
// Parent is the one-based enclosing list, zero at top level. Argument
// is its zero-based slot at the opening, also through nested containers.
// A call used as the next callee has its own independent list. Depth
// includes non-call delimiters. Recovered denotes local parse uncertainty.
type JavaScriptInvocation struct {
	From, TargetFrom, TargetTo, Open, To                uint32
	Parent, Argument, Arguments                         uint16
	Target                                              JavaScriptValue
	Depth                                               uint8
	Constructor, Header, Embedded, Attribute, Recovered bool
}

// JavaScriptArgument covers the first through last observed token in a
// nonempty slot. Owner indexes Invocations from one. Index starts at
// zero. Nested spans can precede their enclosing argument in the sample.
type JavaScriptArgument struct {
	From, To     uint32
	Owner, Index uint16
	Kind         JavaScriptValue
}

const (
	MaxJavaScriptInvocations = 64
	MaxJavaScriptArguments   = 128
)

// JavaScriptRelationSet samples lists in opening order and arguments
// in reduction order, retaining only spans with a sampled owner.
// Count includes unclosed lists. Complete includes completed Headers.
// Arguments counts nonempty slots reduced by a comma or closing
// delimiter, including those of headers and unclosed lists. All totals
// and opening positions continue after the samples fill. Adjacent
// argument pairs belong to one owner and never bridge empty slots.
// Kinds includes the first argument. FirstKinds counts slot zero only.
type JavaScriptRelationSet struct {
	Invocations                                                  [MaxJavaScriptInvocations]JavaScriptInvocation
	Args                                                         [MaxJavaScriptArguments]JavaScriptArgument
	Count, Complete, Headers, Constructors, Nested, Embedded     uint16
	Members, Computed, Chained, Recovered                        uint16
	Arguments, Retained, Strings, Functions, Containers, Invoked uint16
	MaxArguments                                                 uint16
	Patterns                                                     uint16
	AttributeCalls, Adjacent, KindChanges                        uint16
	Kinds, FirstKinds, Targets                                   [ScriptValueKinds]uint16
	Openings                                                     SyntaxPositions
}

type scriptRelationFrame struct {
	owner, slot uint16
	// End is the last meaningful argument token. Comments are transparent.
	from, end, calleeFrom, calleeEnd, newAt uint32
	kind, callee, compound                  JavaScriptValue
	previous                                JavaScriptValue
	function, loop, iteration               bool
}

func (f *scriptRelationFrame) add(a, b uint32, kind JavaScriptValue) {
	if f.end == 0 {
		f.from = a
	}
	f.end = b
	f.kind = kind
}

func (f *scriptRelationFrame) clearValue() {
	*f = scriptRelationFrame{owner: f.owner, slot: f.slot}
}

type scriptRelationState struct {
	out       JavaScriptRelationSet
	frames    [MaxSyntaxDepth + 1]scriptRelationFrame
	pending   uint16
	attribute bool
}

func (r *scriptRelationState) reset() {
	// Frames above the root are initialized on push. Recovery and
	// pattern recognition can each occur without an invocation.
	if r.out.Count != 0 || r.out.Recovered != 0 || r.out.Patterns != 0 {
		r.out = JavaScriptRelationSet{}
	}
	r.region(false)
}

func (r *scriptRelationState) region(attr bool) {
	r.frames[0] = scriptRelationFrame{}
	r.pending = 0
	r.attribute = attr
}

func (r *scriptRelationState) atom(p *scriptParser, role SyntaxRole, a, b uint32) {
	f := &r.frames[p.depth]
	k := ScriptExpression
	switch role {
	case RoleIdentifier:
		k = ScriptName
	case RoleMember:
		k = ScriptMember
	case RoleCall:
		k = ScriptCall
	case RoleLiteral:
		k = ScriptLiteral
		if p.quote == 96 {
			k = ScriptTemplate
		} else if p.quote != 0 {
			k = ScriptString
		}
	case RoleArray:
		k = ScriptArray
	case RoleObject:
		k = ScriptObject
	}
	switch {
	case f.calleeEnd == b && f.callee != ScriptUnknown:
		// A closing delimiter already supplied its more precise kind.
		k = f.callee
	case role == RoleMember && f.calleeEnd != 0:
		// Keep the whole receiver, including a constructor keyword.
	case role == RoleIdentifier && f.calleeEnd == a && (f.callee == ScriptName || f.callee == ScriptMember):
		// A dollar sign is a distinct shared token but can form
		// part of the same identifier.
		k = f.callee
	default:
		f.calleeFrom = p.subject
	}
	f.callee, f.calleeEnd = k, b
	f.add(a, b, k)
}

func (r *scriptRelationState) keyword(p *scriptParser, t syntaxToken) {
	f := &r.frames[p.depth]
	if t.key == wordKey("for") {
		f.loop = true
	}
	if t.key == wordKey("new") {
		f.newAt = t.from + 1
	}
	if t.key == wordKey("function") {
		f.function = true
		f.compound = ScriptFunction
	}
	f.add(t.from, t.to, ScriptExpression)
}

func (r *scriptRelationState) operator(p *scriptParser, x syntaxToken) {
	f := &r.frames[p.depth]
	f.add(x.from, x.to, ScriptExpression)
	if f.compound == 0 {
		f.compound = ScriptExpression
	}
	f.newAt = 0
	r.pending = 0
}

func (r *scriptRelationState) finishSlot(f *scriptRelationFrame, more bool) {
	a := &r.out
	var previous JavaScriptValue
	if f.end > f.from {
		kind := f.kind
		if f.compound != 0 {
			kind = f.compound
		}
		a.Arguments++
		a.Kinds[kind]++
		if f.slot == 0 {
			a.FirstKinds[kind]++
		}
		if f.previous != ScriptUnknown {
			a.Adjacent++
			if f.previous != kind {
				a.KindChanges++
			}
		}
		previous = kind
		if f.owner <= MaxJavaScriptInvocations {
			a.Invocations[f.owner-1].Arguments++
			if a.Retained < MaxJavaScriptArguments {
				a.Args[a.Retained] = JavaScriptArgument{From: f.from, To: f.end, Kind: kind, Owner: f.owner, Index: f.slot}
				a.Retained++
			}
		}
		switch kind {
		case ScriptString, ScriptTemplate:
			a.Strings++
		case ScriptArray, ScriptObject:
			a.Containers++
		case ScriptFunction:
			a.Functions++
		case ScriptCall, ScriptConstructor:
			a.Invoked++
		}
		a.MaxArguments = max(a.MaxArguments, f.slot+1)
	} else if more && f.owner <= MaxJavaScriptInvocations {
		a.Invocations[f.owner-1].Recovered = true
	}
	if more {
		f.slot++
	}
	f.clearValue()
	f.previous = previous
}

// Only the next significant token can identify a method header. A
// nested opening or separator consumes this opportunity.
func (r *scriptRelationState) next(p *scriptParser, t syntaxToken) {
	if t.key == '\r' || t.key == '\n' {
		return
	}
	if i := r.pending; i != 0 {
		if t.key == '{' {
			r.out.Headers++
			if i <= MaxJavaScriptInvocations {
				r.out.Invocations[i-1].Header = true
			}
		}
		r.pending = 0
	}
	f := &r.frames[p.depth]
	switch t.key {
	case ',':
		if p.kind == jsInvoke {
			r.finishSlot(f, true)
		} else {
			f.clearValue()
		}
	case ';':
		if p.kind != jsInvoke {
			f.clearValue()
		}
	case ':':
		if p.kind == jsInvoke {
			if f.compound == 0 {
				f.compound = ScriptExpression
			}
		} else {
			f.clearValue()
		}
	case '.':
		if f.end == 0 {
			f.add(t.from, t.to, ScriptSpread)
			f.compound = ScriptSpread
		}
	}
}

func (r *scriptRelationState) push(p *scriptParser, t syntaxToken, kind byte) {
	f, h := &r.frames[p.depth], &r.frames[p.depth+1]
	*h = scriptRelationFrame{owner: f.owner, slot: f.slot, iteration: f.loop && kind == jsParen}
	f.loop = false
	if kind != jsInvoke {
		return
	}
	a := &r.out
	a.Count++
	a.Openings.add(t.from, t.to)
	start, end := f.calleeFrom, f.calleeEnd
	if end <= start || end > t.from {
		start, end = p.subject, t.from
	}
	q := JavaScriptInvocation{From: start, TargetFrom: start, TargetTo: end, Open: t.from, Depth: p.depth + 1, Target: f.callee, Parent: f.owner, Argument: f.slot, Embedded: p.embedded, Attribute: r.attribute, Header: f.function}
	if f.newAt != 0 && f.newAt <= start {
		q.Constructor = true
		q.From = f.newAt - 1
	}
	if a.Count <= MaxJavaScriptInvocations {
		a.Invocations[a.Count-1] = q
	}
	h.owner, h.slot = a.Count, 0
	if q.Constructor {
		a.Constructors++
	}
	if q.Parent != 0 {
		a.Nested++
	}
	if q.Embedded {
		a.Embedded++
	}
	if q.Attribute {
		a.AttributeCalls++
	}
	a.Targets[q.Target]++
	switch q.Target {
	case ScriptMember:
		a.Members++
	case ScriptIndex:
		a.Computed++
	case ScriptCall, ScriptConstructor:
		a.Chained++
	}
}

func (r *scriptRelationState) pop(p *scriptParser, t syntaxToken) {
	f, h := &r.frames[p.depth-1], &r.frames[p.depth]
	switch p.kind {
	case jsInvoke:
		r.finishSlot(h, false)
		a := &r.out
		a.Complete++
		if h.owner <= MaxJavaScriptInvocations {
			a.Invocations[h.owner-1].To = t.to
		}
		if f.function {
			a.Headers++
		} else if f.newAt == 0 {
			r.pending = h.owner
		}
		f.callee, f.calleeEnd = ScriptCall, t.to
		if f.newAt != 0 {
			f.callee, f.calleeFrom = ScriptConstructor, f.newAt-1
		}
		f.newAt = 0
		f.function = false
	case jsIndex:
		f.callee, f.calleeEnd = ScriptIndex, t.to
	case jsBlock:
		if f.compound == ScriptFunction || p.depth >= 2 && r.frames[p.depth-1].owner != 0 {
			f.add(p.start, t.to, ScriptObject)
		} else {
			f.clearValue()
		}
	}
}

func (r *scriptRelationState) recovery(p *scriptParser) {
	f := &r.frames[p.depth]
	r.out.Recovered++
	if f.owner > 0 && f.owner <= MaxJavaScriptInvocations {
		r.out.Invocations[f.owner-1].Recovered = true
	}
}

// JavaScriptRelations borrows the outer observation until reset. It
// returns nil for unfinished streams or disabled observers.
func (s *SyntaxState) JavaScriptRelations() *JavaScriptRelationSet {
	if s == nil || !s.done || !s.opts.JavaScriptRelations || s.scriptRelations == nil {
		return nil
	}
	return &s.scriptRelations.out
}

func (sc *Scratch) JavaScriptRelations(track TrackKind) *JavaScriptRelationSet {
	if sc.TrackSyntax(track) == nil {
		return nil
	}
	return sc.trackPtr(track).grammar.JavaScriptRelations()
}

// FieldJavaScriptRelations uses offsets in the declared field view.
func (s *SyntaxState) FieldJavaScriptRelations() *JavaScriptRelationSet {
	f := s.FieldSyntax()
	if f == nil || f.Summary == nil {
		return nil
	}
	if f.Summary == &s.out {
		return s.JavaScriptRelations()
	}
	return s.fieldTarget().JavaScriptRelations()
}

func (sc *Scratch) FieldJavaScriptRelations() *JavaScriptRelationSet {
	if sc.FieldSyntax() == nil {
		return nil
	}
	return sc.rawTrack.grammar.FieldJavaScriptRelations()
}
