package ragel

import "errors"

// FlowKind selects the transport framing at Reset. It never selects a
// domain policy. Payloads and framed fields share the same grammar.
type FlowKind uint8

const (
	FlowPayload FlowKind = iota
	FlowCookie
	FlowQuery
	FlowForm
	flowKinds
)

// FlowPart describes a physical production. Its logical role is declared
// separately. A bare component has no value, even when the next pair does.
type FlowPart uint8

const (
	FlowContent FlowPart = iota
	FlowCookieName
	FlowCookieValue
	FlowQueryName
	FlowQueryValue
	FlowFormName
	FlowFormValue
	flowParts
)

// FlowBinding binds one production to a role and optional projections.
// An omitted projection is unknown, including when its result would be
// zero. Forms run on the same bytes as the baseline lexer.
type FlowBinding struct {
	Part  FlowPart
	Role  Role
	Forms *ASCIIClassifier
}

type FlowSchema struct {
	Grammar   Schema
	Bindings  []FlowBinding
	MaxFields int
}

type flowRoute struct {
	role  Role
	forms *ASCIIClassifier
}

// FlowPlan is immutable. Dispatch does not search for a registration at
// run time. Multiple physical parts can share a single role and its DFA.
type FlowPlan struct {
	fields    [flowParts]flowRoute
	grammar   *GrammarPlan
	maxFields int
}

func CompileFlow(spec FlowSchema) (*FlowPlan, error) {
	if spec.MaxFields < 0 {
		return nil, errors.New("ragel: negative field budget")
	}
	p := &FlowPlan{maxFields: spec.MaxFields}
	if p.maxFields == 0 {
		p.maxFields = 1024
	}
	g, err := CompileSchema(spec.Grammar)
	if err != nil {
		return nil, err
	}
	p.grammar = g
	var seen [flowParts]bool
	for _, b := range spec.Bindings {
		if b.Part >= flowParts || seen[b.Part] || b.Forms != nil && len(b.Forms.next) < 2 {
			return nil, errors.New("ragel: invalid flow binding")
		}
		seen[b.Part] = true
		p.fields[b.Part] = flowRoute{role: b.Role, forms: b.Forms}
	}
	return p, nil
}

// FlowIdentity belongs to a single physical field. Parent distinguishes
// adjacent pairs even if a name or value is empty. Ordinals are zero based.
type FlowIdentity struct {
	Part            FlowPart
	Ordinal, Parent int
	Bare            bool
}

// FlowSink only receives committed facts. It cannot borrow input or
// restart a parser through FlowOutput. It must not reenter the cursor.
type FlowSink interface{ CommitField(FlowOutput) }

// FlowOutput is borrowed until CommitField returns. All values obtained
// through its accessors are independent snapshots. Copy the facts needed
// for ranking or evidence before the next physical field.
type FlowOutput struct{ field *flowField }

func (o FlowOutput) Identity() FlowIdentity {
	if o.field == nil {
		return FlowIdentity{}
	}
	return o.field.id
}
func (o FlowOutput) Facts() FieldFacts {
	if o.field == nil {
		return FieldFacts{Status: Invalid}
	}
	return o.field.stream.field
}

// SharedPrefix returns the number of logical derived octets inherited
// from the raw track. These still count toward the declared view budget.
func (o FlowOutput) SharedPrefix() int {
	if o.field == nil {
		return 0
	}
	if o.Alias() {
		return o.field.stream.field.Raw.Bytes
	}
	return max(0, o.field.forkAt)
}

func (o FlowOutput) Alias() bool { return o.field != nil && o.field.alias != RawView }
func (o FlowOutput) Forms(view GrammarView) (uint64, bool) {
	l := o.track(view)
	if l == nil || l.forms == nil {
		return 0, false
	}
	return l.forms.output[l.state], true
}

func (o FlowOutput) track(view GrammarView) *flowFold {
	f := o.field
	if f == nil {
		return nil
	}
	if view == RawView {
		return &f.raw
	}
	if f.stream.field.Derived.View != view || f.stream.derived.stopped {
		return nil
	}
	if f.alias != RawView {
		return &f.raw
	}
	return &f.decoded
}

// FlowStats counts logical field input and materialized transforms.
// WireBytes includes framing. An identity or shared prefix is charged
// once to the raw lane and never counted as a second lexical pass.
type FlowStats struct {
	// UnboundBytes counts field octets retained only by the baseline
	// morphology on exhaustion. No complete field is inferred from them.
	UnboundBytes                                             int
	WireBytes, Fields, FieldBytes, DerivedBytes, SharedBytes int
	DerivedStarts, Events, Dropped, Recoveries               int
}

type flowFold struct {
	forms *ASCIIClassifier
	state uint16
}

func (r *flowFold) reset(p *flowRoute) {
	r.forms = p.forms
	r.state = 1
}
func (r *flowFold) put(b byte) {
	if r.forms != nil && r.state != 0 {
		r.state = r.forms.next[r.state][b]
	}
}
