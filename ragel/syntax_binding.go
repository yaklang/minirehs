package ragel

// CallSite identifies a completed local invocation. From includes the
// receiver of a member call. Open is the opening parenthesis and To is
// exclusive. No name or literal is stored.
type CallSite struct {
	From, Open, To uint32
}

func (v *JavaScriptSyntax) call(start, open, end uint32) {
	// Calls finish inside-out. At a close, the previous completed call
	// is the last argument call, if any. Comparing with the opening
	// parenthesis excludes the receiver in a chained call.
	prev := v.LastCall
	v.ArgumentCall = CallSite{}
	if open < prev.From && prev.To < end {
		v.ArgumentCall = prev
		v.NestedCalls++
	}
	v.LastCall = CallSite{start, open, end}
}

// CallContext identifies the owner of a completed embedded expression.
// A URI context is recognized only for an explicit script scheme at the
// beginning of a resource value. No URL is fetched or evaluated.
type CallContext uint8

const (
	CallHandler CallContext = iota + 1
	CallScriptURI
	CallScriptBody
	CallStyleAttr
	CallStyleBody
)

// EmbeddedCall is a local containment edge on a single track. [From,To)
// includes the callee. Open is the offset of its opening parenthesis.
// [ParentFrom,ParentTo) is the attribute content or raw element body.
// For a URI the parent starts after the colon. The edge says nothing
// about the validity of an enclosing document or execution of the call.
type EmbeddedCall struct {
	From, Open, To       uint32
	ParentFrom, ParentTo uint32
	Context              CallContext
	Depth                uint8
}

// CallBindings counts all calls whose immediate containers have ended.
// The first Count (at most four) are retained in completion order. Child
// parser errors and budgets are reported separately by the child grammar.
type CallBindings struct {
	Handler, ScriptURI, ScriptBody, StyleAttr, StyleBody uint16
	Count                                                uint8
	Calls                                                [4]EmbeddedCall
}

func (p *markupParser) addCall(s *SyntaxState, from, open, to uint32, depth uint8) {
	if from < p.childFrom || from >= open || open >= to {
		return
	}
	v := &s.out.Markup.Bindings
	if s.opts.HTMLAttributes && p.mode != markRaw && p.childCalls == 0 {
		s.htmlAttributes.current.FirstCall = CallSite{from, open, to}
	}
	i := int(v.Count) + int(p.childCalls)
	if i < len(v.Calls) {
		v.Calls[i] = EmbeddedCall{From: from, Open: open, To: to, ParentFrom: p.childFrom, Depth: depth}
	}
	p.childCalls++
}

func (p *markupParser) endCalls(s *SyntaxState, end uint32, complete bool) {
	n := p.childCalls
	p.childCalls = 0
	v := &s.out.Markup.Bindings
	start := int(v.Count)
	stop := min(len(v.Calls), start+int(n))
	if !complete {
		clear(v.Calls[start:stop])
		return
	}
	var context CallContext
	switch {
	case p.child == SyntaxCSS && p.mode == markRaw:
		context = CallStyleBody
		v.StyleBody += n
	case p.child == SyntaxCSS:
		context = CallStyleAttr
		v.StyleAttr += n
	case p.mode == markRaw:
		context = CallScriptBody
		v.ScriptBody += n
	case p.attrKind == attrResource:
		context = CallScriptURI
		v.ScriptURI += n
	default:
		context = CallHandler
		v.Handler += n
	}
	for i := start; i < stop; i++ {
		v.Calls[i].Context = context
		v.Calls[i].ParentTo = end
	}
	v.Count = uint8(stop)
}
