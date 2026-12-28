package ragel

import "bytes"

// MarkupEventRule associates an attribute name with the tag names on which it is active.
type MarkupEventRule struct {
	Attr string
	Tags []string
}

// MarkupComponentSpec configures declarative component state-to-sink binding checks.
type MarkupComponentSpec struct {
	ViewStartTag  string // e.g. "<template>"
	ViewTagName   string // e.g. "template"
	ViewDirLeft   string // e.g. "v"
	ViewDirRight  string // e.g. "html"
	ViewBlocked   []string
	ScriptTag     string // e.g. "script"
	ExportKw      string // e.g. "export"
	DefaultKw     string // e.g. "default"
	ConstKw       string // e.g. "const"
	AwaitKw       string // e.g. "await"
	PromiseObj    string // e.g. "Promise"
	AllMethod     string // e.g. "all"
	ThisKw        string // e.g. "this"
	ReturnKw      string // e.g. "return"
	FunctionKw    string // e.g. "function"
	HookFn        string // e.g. "useState"
	FetchFn       string // e.g. "fetch"
	ThenFn        string // e.g. "then"
	JSONFn        string // e.g. "json"
	MapFn         string // e.g. "map"
	RawSinkAttr   string // e.g. "dangerouslySetInnerHTML"
	RawSinkProp   string // e.g. "__html"
	VarClassifier *ASCIIClassifier
	VarMask       uint64
}

// MarkupFlowSpec configures declarative script source-to-sink dataflow checks.
type MarkupFlowSpec struct {
	Sanitizers        []string
	WindowObj         string
	DocumentObj       string
	LocationObj       string
	GlobalReceivers   []string
	MessageEventAttr  string
	AddListenerFn     string
	MessageEventName  string
	MessageDataProp   string
	FunctionKw        string
	ConstKw           string
	NewKw             string
	SourcePairs       [][2]string
	SourceBodyObj     string
	SourceBodyMid     string
	SourceBodyLeaf    string
	SourceCallPairs   [][2]string
	URLSearchObj      string
	URLSearchGet      string
	URLSearchProp     string
	URLObj            string
	URLParamsProp     string
	SinkProps         []string
	NavObj            string
	NavProp           string
	NavMethods        []string
	DomWriteMethods   []string
	EvalFuncs         []string
	CtorEvalFunc      string
	PostMsgFn         string
	SelectorObjs      []string
	InsertMethods     []string
	HTMLMethod        string
	AdjHTMLMethod     string
	FetchFn           string
	ActionCalls       []string
	EvalInterpCall    string
	DynCtorProp       string
	InputNamePrefixes []string
	InputNameSuffixes []string
	MsgURLKeys        []string
	SchemePrefix      string
	InlineActiveTags  []string
	InlineStyleExpr   string
	InlineURLTags     []string
}

// MarkupRegionSpec configures bounded HTML region + embedded script scanning inside Minirehs.
type MarkupRegionSpec struct {
	MaxBytes            int
	MaxScriptBytes      int
	MaxTags             int
	ComponentScriptPlan *ScriptPlan
	LocalScriptPlan     *ScriptPlan
	PrefixWords         []string // e.g. import, export, function, const
	DoctypePrefix       string   // e.g. <!doctype html>
	HiddenTags          []string // e.g. pre, code, template, noscript
	RawTextTags         []string // e.g. script, style, textarea, title, iframe, xmp
	InlineScriptTag     string   // e.g. script
	ScriptMimeTypes     []string // e.g. module, text/javascript, application/javascript
	ContainerTags       []string
	FocusTags           []string
	EventRules          []MarkupEventRule
	DisableAttr         string
	FocusAttr           string
	DestAttr            string
	TypeAttr            string
	StyleAttr           string
	TemplateRootAttrs   []string
	NoBindingAttrs      []string
	Component           MarkupComponentSpec
	Flow                MarkupFlowSpec
}

// MarkupRegionPlan locates the first actionable markup/component/script region inside a bounded track.
type MarkupRegionPlan struct {
	maxBytes       int
	maxScriptBytes int
	maxTags        int
	spec           MarkupRegionSpec
}

// CompileMarkupRegionPlan compiles a declarative MarkupRegionSpec.
func CompileMarkupRegionPlan(spec MarkupRegionSpec) *MarkupRegionPlan {
	p := &MarkupRegionPlan{
		maxBytes:       spec.MaxBytes,
		maxScriptBytes: spec.MaxScriptBytes,
		maxTags:        spec.MaxTags,
		spec:           spec,
	}
	if p.maxBytes <= 0 {
		p.maxBytes = 8192
	}
	if p.maxScriptBytes <= 0 {
		p.maxScriptBytes = 4096
	}
	if p.maxTags <= 0 {
		p.maxTags = 192
	}
	return p
}

// EvalTrack inspects ctx's raw track for an active markup region and returns (start, end) offsets.
func (p *MarkupRegionPlan) EvalTrack(ctx *ActionCtx) (int, int) {
	if p == nil || ctx == nil || ctx.Track() != TrackRaw {
		return 0, 0
	}
	b := ctx.trackBuf
	if len(b) < 16 || len(b) > p.maxBytes || (ctx.Stats().Freq['('] == 0 && ctx.Stats().Freq['='] == 0) {
		return 0, 0
	}
	if !p.hasRegionPrefix(b) {
		return 0, 0
	}
	return p.EvalBytes(b)
}

// EvalBytes locates an active markup/component/script region in raw and returns (start, end).
func (p *MarkupRegionPlan) EvalBytes(raw []byte) (int, int) {
	if p == nil || len(raw) < 16 || len(raw) > p.maxBytes {
		return 0, 0
	}
	b := mrSkipWS(raw)
	if !p.hasRegionPrefix(b) || bytes.IndexByte(b, 0) >= 0 {
		return 0, 0
	}
	if p.evalComponent(b) {
		return len(raw) - len(b), len(raw)
	}
	if len(b) == 0 || b[0] != '<' {
		return 0, 0
	}
	if p.spec.DoctypePrefix != "" && lineSliceHasPrefixFold(b, p.spec.DoctypePrefix) {
		b = b[len(p.spec.DoctypePrefix):]
	}
	var hidden [16][]byte
	depth := 0
	var unbound []byte
	unboundDepth := 0
	for n := 0; n < p.maxTags; n++ {
		i := 0
		for i < len(b) && b[i] != '<' {
			if (b[i] == 0x60 || b[i] == '~') && i+2 < len(b) && b[i+1] == b[i] && b[i+2] == b[i] {
				return 0, 0
			}
			i++
		}
		if i == len(b) {
			break
		}
		b = b[i:]
		from := len(raw) - len(b)
		if len(b) >= 4 && b[0] == '<' && b[1] == '!' && b[2] == '-' && b[3] == '-' {
			off := 4
			for ; off+2 < len(b) && !(b[off] == '-' && b[off+1] == '-' && b[off+2] == '>'); off++ {
			}
			if off+2 >= len(b) {
				break
			}
			b = b[off+3:]
			continue
		}
		if len(b) >= 2 && b[0] == '<' && b[1] == '/' {
			name, tail := mrTakeName(b[2:])
			tail = mrSkipWS(tail)
			if len(name) == 0 || len(tail) == 0 || tail[0] != '>' {
				break
			}
			if depth > 0 && sqlEqFoldBytes(name, hidden[depth-1]) {
				depth--
			} else if depth == 0 && unbound != nil && sqlEqFoldBytes(name, unbound) {
				unboundDepth--
				if unboundDepth == 0 {
					unbound = nil
				}
			}
			b = tail[1:]
			continue
		}
		tag, tail, ok := p.readTag(b)
		if !ok || tag.openValue || tag.pendingTag {
			break
		}
		b = tail
		if depth == 0 && p.isActionableEvent(&tag) {
			return from, len(raw) - len(b)
		}
		if depth == 0 && !tag.selfClosing && (tag.noBinding || tag.templateRoot || unbound != nil) && taInFoldList(tag.name, p.spec.ContainerTags) {
			if unbound != nil {
				if sqlEqFoldBytes(tag.name, unbound) {
					unboundDepth++
				}
			} else if tag.noBinding {
				unbound, unboundDepth = tag.name, 1
			} else if tag.templateRoot {
				if end := p.interpolationEnd(&tag, b); end > 0 {
					return from, len(raw) - len(b) + end
				}
			}
		}
		if taInFoldList(tag.name, p.spec.HiddenTags) {
			if depth == len(hidden) {
				return 0, 0
			}
			hidden[depth] = tag.name
			depth++
			continue
		}
		if taInFoldList(tag.name, p.spec.RawTextTags) {
			body, after, closed := mrRawBody(b, tag.name)
			if !closed {
				return 0, 0
			}
			if depth == 0 && p.isInlineScript(&tag) && p.evalScriptAction(body) {
				return from, len(raw) - len(after)
			}
			b = after
		}
	}
	return 0, 0
}

// EvalComponentBytes exposes component binding evaluation for unit tests.
func (p *MarkupRegionPlan) EvalComponentBytes(b []byte) bool {
	if p == nil {
		return false
	}
	return p.evalComponent(b)
}

// EvalScriptActionBytes exposes inline script source-to-sink evaluation for callers.
func (p *MarkupRegionPlan) EvalScriptActionBytes(b []byte) bool {
	if p == nil {
		return false
	}
	return p.evalScriptAction(b)
}

func (p *MarkupRegionPlan) hasRegionPrefix(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	if b[0] == '<' {
		return true
	}
	for _, w := range p.spec.PrefixWords {
		if len(b) >= len(w) && taEqExact(b[:len(w)], w) {
			return true
		}
	}
	return false
}

// --- Tag reader ---

type mrTag struct {
	name, dest, kind, style, event  []byte
	openValue, selfClosing          bool
	pendingTag, disabled, autofocus bool
	ambiguousEvent                  bool
	templateRoot, noBinding         bool
}

func mrSkipWS(b []byte) []byte {
	for len(b) > 0 && trimWSLUT[b[0]] {
		b = b[1:]
	}
	return b
}

func mrTakeName(b []byte) ([]byte, []byte) {
	i := 0
	for i < len(b) && (sqlIsNameByte(b[i]) || b[i] == '-' || b[i] == ':') {
		i++
	}
	return b[:i], b[i:]
}

func (p *MarkupRegionPlan) isTagEvent(tag, attr []byte) bool {
	for i := range p.spec.EventRules {
		r := &p.spec.EventRules[i]
		if sqlEqFold(attr, r.Attr) {
			return taInFoldList(tag, r.Tags)
		}
	}
	return false
}

func (p *MarkupRegionPlan) readTag(b []byte) (t mrTag, rest []byte, ok bool) {
	if len(b) < 3 || b[0] != '<' || !sqlIsAlpha(b[1]) {
		return
	}
	s := &p.spec
	t.name, b = mrTakeName(b[1:])
	for n := 0; n < 24; n++ {
		left := mrSkipWS(b)
		if len(left) == 0 {
			t.pendingTag = true
			return t, nil, false
		}
		if left[0] == '>' {
			return t, left[1:], true
		}
		if left[0] == '/' && len(left) > 1 && left[1] == '>' {
			t.selfClosing = true
			return t, left[2:], true
		}
		solidus := n == 0 && left[0] == '/'
		if solidus {
			left = mrSkipWS(left[1:])
		} else if len(left) == len(b) {
			return
		}
		k, next := mrTakeName(left)
		event := p.isTagEvent(t.name, k)
		if len(k) == 0 || solidus && !event {
			return
		}
		if s.DisableAttr != "" && sqlEqFold(k, s.DisableAttr) {
			t.disabled = true
		} else if s.FocusAttr != "" && sqlEqFold(k, s.FocusAttr) {
			t.autofocus = true
		} else if taInFoldList(k, s.TemplateRootAttrs) {
			t.noBinding = t.noBinding || t.templateRoot
			t.templateRoot = true
		} else if taInFoldList(k, s.NoBindingAttrs) {
			t.noBinding = true
		}
		b = next
		next = mrSkipWS(next)
		if len(next) == 0 || next[0] != '=' {
			t.ambiguousEvent = t.ambiguousEvent || event
			continue
		}
		b = mrSkipWS(next[1:])
		if len(b) == 0 {
			return
		}
		var val []byte
		if b[0] == '"' || b[0] == '\'' {
			j := bytes.IndexByte(b[1:], b[0])
			if j < 0 {
				t.openValue = true
				val, b = b[1:], nil
			} else {
				val, b = b[1:j+1], b[j+2:]
			}
		} else {
			j := 0
			for j < len(b) && !trimWSLUT[b[j]] && b[j] != '>' {
				if b[j] == '<' || !event && (b[j] == '"' || b[j] == '\'') {
					return
				}
				j++
			}
			if j == 0 {
				return
			}
			val, b = b[:j], b[j:]
			if event && j > 1 && val[j-1] == '/' && len(b) > 0 && b[0] == '>' {
				val = val[:j-1]
				t.selfClosing = true
			}
		}
		var prior []byte
		switch {
		case event:
			t.ambiguousEvent = t.ambiguousEvent || t.event != nil
			t.event = val
		case s.TypeAttr != "" && sqlEqFold(k, s.TypeAttr):
			prior, t.kind = t.kind, val
		case s.DestAttr != "" && sqlEqFold(k, s.DestAttr):
			prior, t.dest = t.dest, val
		case s.StyleAttr != "" && sqlEqFold(k, s.StyleAttr):
			prior, t.style = t.style, val
		}
		if prior != nil {
			return
		}
		if t.openValue {
			return t, nil, false
		}
	}
	return
}

func mrRawBody(b, name []byte) ([]byte, []byte, bool) {
	for i := 0; i < len(b); i++ {
		if b[i] != '<' || i+2+len(name) >= len(b) || b[i+1] != '/' || !sqlEqFoldBytes(b[i+2:i+2+len(name)], name) {
			continue
		}
		tail := mrSkipWS(b[i+2+len(name):])
		if len(tail) > 0 && tail[0] == '>' {
			return b[:i], tail[1:], true
		}
	}
	return nil, nil, false
}

func (p *MarkupRegionPlan) isInlineScript(t *mrTag) bool {
	return p.spec.InlineScriptTag != "" && sqlEqFold(t.name, p.spec.InlineScriptTag) &&
		!t.selfClosing && t.dest == nil &&
		(t.kind == nil || taInFoldList(t.kind, p.spec.ScriptMimeTypes))
}

func (p *MarkupRegionPlan) isActionableEvent(t *mrTag) bool {
	return t.event != nil && !t.ambiguousEvent && !t.disabled &&
		(!taInFoldList(t.name, p.spec.FocusTags) || t.autofocus) &&
		(p.evalActionCall(t.event) || p.evalScriptAction(t.event))
}

func (p *MarkupRegionPlan) interpolationEnd(t *mrTag, b []byte) int {
	i := bytes.IndexByte(b, '<')
	if i < 8 || i > 768 || i+2 > len(b) || b[i+1] != '/' {
		return 0
	}
	name, rest := mrTakeName(b[i+2:])
	rest = mrSkipWS(rest)
	body := sqlTrimScalar(b[:i])
	if len(rest) == 0 || rest[0] != '>' || !sqlEqFoldBytes(name, t.name) ||
		len(body) < 8 || body[0] != '{' || body[1] != '{' || body[len(body)-2] != '}' || body[len(body)-1] != '}' {
		return 0
	}
	if p.spec.LocalScriptPlan == nil {
		return 0
	}
	sc := mrScript{b: sqlTrimScalar(body[2 : len(body)-2])}
	if !sc.lex(p.spec.LocalScriptPlan) {
		return 0
	}
	fl := &p.spec.Flow
	dyn := fl.DynCtorProp != "" && sc.property(0, fl.DynCtorProp, fl.DynCtorProp) &&
		sc.kind(3) == '(' && sc.kind(4) == ScriptQuotedToken && sc.kind(5) == ')' && sc.callEndsAt(6, sc.n)
	evalCall := fl.EvalInterpCall != "" && sc.word(0, fl.EvalInterpCall) && sc.n == 4 &&
		sc.callEndsAt(1, 4) && sc.kind(2) == ScriptQuotedToken && p.evalActionCall(sc.text(2))
	if !dyn && !evalCall {
		return 0
	}
	return len(b) - len(rest) + 1
}

// --- Component binding ---

func (p *MarkupRegionPlan) evalComponent(b []byte) bool {
	cs := &p.spec.Component
	if p.spec.ComponentScriptPlan == nil || len(b) < 64 || len(b) > p.maxScriptBytes {
		return false
	}
	view := cs.ViewStartTag != "" && len(b) >= len(cs.ViewStartTag) && taEqExact(b[:len(cs.ViewStartTag)], cs.ViewStartTag)
	if !view {
		matched := false
		for _, w := range p.spec.PrefixWords {
			if len(b) > len(w) && taEqExact(b[:len(w)], w) && b[len(w)] == ' ' {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	var tokens [240]ScriptToken
	r := p.spec.ComponentScriptPlan.Start(tokens[:])
	facts := r.Feed(b, true)
	if facts.Status != 0 || facts.Count == 0 {
		return false
	}
	cc := mrComp{b: b, t: tokens[:facts.Count], n: facts.Count}
	if view {
		return p.evalViewBinding(&cc)
	}
	return p.evalStateBinding(&cc)
}

type mrComp struct {
	b []byte
	t []ScriptToken
	n int
}

func (c *mrComp) kind(i int) byte {
	if i < 0 || i >= c.n {
		return 0
	}
	return c.t[i].Kind
}

func (c *mrComp) idBytes(i int) []byte {
	if c.kind(i) != ScriptIdentifierToken {
		return nil
	}
	t := c.t[i]
	return c.b[t.Start:t.End]
}

func (c *mrComp) idEq(i int, lit string) bool {
	b := c.idBytes(i)
	return len(b) > 0 && taEqExact(b, lit)
}

func (c *mrComp) closeAt(i int) int {
	switch c.kind(i) {
	case '(', '[', '{':
		return int(c.t[i].Mate)
	}
	return -1
}

func (p *MarkupRegionPlan) compResponseEnd(c *mrComp, i int) int {
	cs := &p.spec.Component
	if !c.idEq(i, cs.FetchFn) || c.kind(i-1) == '.' || c.kind(i+1) != '(' || c.closeAt(i+1) != i+3 ||
		(c.kind(i+2) != ScriptQuotedToken && c.kind(i+2) != ScriptIdentifierToken) {
		return -1
	}
	i += 4
	if c.kind(i) != '.' || !c.idEq(i+1, cs.ThenFn) || c.kind(i+2) != '(' {
		return -1
	}
	last := c.closeAt(i + 2)
	i += 3
	param := c.idBytes(i)
	if c.kind(i) == '(' && c.closeAt(i) == i+2 {
		param = c.idBytes(i + 1)
		i += 2
	}
	if len(param) == 0 || c.kind(i+1) != ScriptArrowToken || !bytes.Equal(c.idBytes(i+2), param) ||
		c.kind(i+3) != '.' || !c.idEq(i+4, cs.JSONFn) || c.kind(i+5) != '(' || c.closeAt(i+5) != i+6 || last != i+7 {
		return -1
	}
	return last + 1
}

func (p *MarkupRegionPlan) evalStateBinding(c *mrComp) bool {
	cs := &p.spec.Component
	for i := 0; i < c.n; i++ {
		if !c.idEq(i, cs.ConstKw) || c.kind(i+1) != '[' || c.closeAt(i+1) != i+5 || c.kind(i+3) != ',' ||
			c.kind(i+6) != '=' || !c.idEq(i+7, cs.HookFn) || c.kind(i+8) != '(' {
			continue
		}
		state, setter := c.idBytes(i+2), c.idBytes(i+4)
		if len(state) == 0 || len(setter) == 0 || bytes.Equal(state, setter) {
			continue
		}
		end := -1
		for j := i - 1; j >= 0; j-- {
			if c.kind(j) == '{' && c.closeAt(j) > i {
				if c.kind(j-1) == ')' || c.kind(j-1) == ScriptArrowToken {
					end = c.closeAt(j)
				}
				break
			}
		}
		bound := false
		for j := c.closeAt(i+8) + 1; j < end; j++ {
			if c.idEq(j, cs.FunctionKw) || c.idEq(j, cs.ExportKw) {
				break
			}
			if c.idEq(j, cs.FetchFn) {
				k := p.compResponseEnd(c, j)
				if k > 0 && c.kind(k) == '.' && c.idEq(k+1, cs.ThenFn) && c.kind(k+2) == '(' && bytes.Equal(c.idBytes(k+3), setter) &&
					c.closeAt(k+2) == k+4 && c.kind(k+5) == ';' {
					bound = true
					j = k + 4
					continue
				}
			}
			if bytes.Equal(c.idBytes(j), setter) || bytes.Equal(c.idBytes(j), state) && c.kind(j-1) != '.' && c.kind(j+1) == '=' {
				break
			}
			if c.idEq(j, cs.ReturnKw) {
				if bound && p.evalRenderBinding(c, j+1, state) {
					return true
				}
				break
			}
		}
	}
	return false
}

func (p *MarkupRegionPlan) evalRenderBinding(c *mrComp, i int, state []byte) bool {
	cs := &p.spec.Component
	end := c.closeAt(i)
	if c.kind(i) != '(' || c.kind(i+1) != '<' || end <= i+1 {
		return false
	}
	var item []byte
	until := -1
	for j := i + 1; j < end; j++ {
		if bytes.Equal(c.idBytes(j), state) && c.kind(j-1) == '{' && c.kind(j+1) == '.' && c.idEq(j+2, cs.MapFn) && c.kind(j+3) == '(' {
			until = c.closeAt(j + 3)
			k := j + 4
			item = c.idBytes(k)
			if c.kind(k) == '(' && c.closeAt(k) == k+2 {
				item = c.idBytes(k + 1)
				k += 2
			}
			if len(item) == 0 || c.kind(k+1) != ScriptArrowToken || c.kind(k+2) != '(' || c.kind(k+3) != '<' || c.closeAt(k+2) != until-1 {
				return false
			}
			j = k + 2
			continue
		}
		if c.kind(j) == ScriptArrowToken || c.idEq(j, cs.FunctionKw) {
			return false
		}
		if !c.idEq(j, cs.RawSinkAttr) || c.kind(j-2) != '<' || len(c.idBytes(j-1)) == 0 ||
			c.kind(j+1) != '=' || c.kind(j+2) != '{' || c.kind(j+3) != '{' || !c.idEq(j+4, cs.RawSinkProp) || c.kind(j+5) != ':' {
			continue
		}
		v := c.idBytes(j + 6)
		if !bytes.Equal(v, state) && (j >= until || len(v) == 0 || !bytes.Equal(v, item)) {
			continue
		}
		k := j + 7
		for c.kind(k) == '.' && len(c.idBytes(k+1)) > 0 {
			k += 2
		}
		if c.closeAt(j+3) == k && c.closeAt(j+2) == k+1 && c.kind(k+2) == '/' && c.kind(k+3) == '>' && k+3 < end {
			return true
		}
	}
	return false
}

func (p *MarkupRegionPlan) evalViewBinding(c *mrComp) bool {
	cs := &p.spec.Component
	end := c.n - 4
	if c.kind(end) != '<' || c.kind(end+1) != '/' || !c.idEq(end+2, cs.ScriptTag) || c.kind(end+3) != '>' {
		return false
	}
	var slots [8][]byte
	n := 0
	script := -1
	inTag := false
	for i := 3; i < end; i++ {
		switch c.kind(i) {
		case '<':
			if c.kind(i+1) == '/' && c.idEq(i+2, cs.ViewTagName) && c.kind(i+3) == '>' {
				script = i + 4
				break
			}
			if c.kind(i+1) == '!' || taInExactList(c.idBytes(i+1), cs.ViewBlocked) {
				return false
			}
			inTag = c.kind(i+1) == ScriptIdentifierToken
		case '>':
			inTag = false
		case ScriptIdentifierToken:
			if !inTag || !c.idEq(i, cs.ViewDirLeft) || c.kind(i+1) != '-' || !c.idEq(i+2, cs.ViewDirRight) || c.kind(i+3) != '=' || c.kind(i+4) != ScriptQuotedToken {
				continue
			}
			t := c.t[i+4]
			if c.t[i].Start == 0 || !trimWSLUT[c.b[c.t[i].Start-1]] || n == len(slots) {
				return false
			}
			name, member, dot := taTakeOperand(c.b[t.Start+1:t.End-1], '.')
			if cs.VarClassifier != nil && cs.VarClassifier.Classify(name)&cs.VarMask != 0 && len(name) <= 24 &&
				(!dot || (cs.VarClassifier.Classify(member)&cs.VarMask != 0 && len(member) <= 24)) {
				slots[n] = name
				n++
			}
		}
		if script >= 0 {
			break
		}
	}
	if n == 0 || script < 0 || c.kind(script) != '<' || !c.idEq(script+1, cs.ScriptTag) || c.kind(script+2) != '>' ||
		!c.idEq(script+3, cs.ExportKw) || !c.idEq(script+4, cs.DefaultKw) || c.kind(script+5) != '{' {
		return false
	}
	block := c.closeAt(script + 5)
	if block != end-1 && !(block == end-2 && c.kind(block+1) == ';') {
		return false
	}
	for i := script + 6; i < block; i++ {
		if !c.idEq(i, cs.ConstKw) {
			continue
		}
		if p.evalAssignedResponse(c, i+1, slots[:n], block) {
			return true
		}
	}
	return false
}

func (p *MarkupRegionPlan) evalAssignedResponse(c *mrComp, i int, props [][]byte, end int) bool {
	cs := &p.spec.Component
	var names [8][]byte
	n := 0
	batch := c.kind(i) == '['
	if batch {
		i++
	}
	for {
		id := c.idBytes(i)
		if n == len(names) || len(id) == 0 {
			return false
		}
		names[n] = id
		n++
		i++
		if !batch || c.kind(i) != ',' {
			break
		}
		i++
	}
	if batch {
		if c.kind(i) != ']' {
			return false
		}
		i++
	}
	if c.kind(i) != '=' || !c.idEq(i+1, cs.AwaitKw) {
		return false
	}
	i += 2
	if batch {
		if !c.idEq(i, cs.PromiseObj) || c.kind(i+1) != '.' || !c.idEq(i+2, cs.AllMethod) || c.kind(i+3) != '(' || c.kind(i+4) != '[' {
			return false
		}
		i += 5
	}
	for j := 0; j < n; j++ {
		if j > 0 {
			if c.kind(i) != ',' {
				return false
			}
			i++
		}
		i = p.compResponseEnd(c, i)
		if i < 0 {
			return false
		}
	}
	if batch {
		if c.kind(i) == ',' {
			i++
		}
		if c.kind(i) != ']' || c.kind(i+1) != ')' {
			return false
		}
		i += 2
	}
	if c.kind(i) != ';' {
		return false
	}
	for i++; i+4 < end && c.idEq(i, cs.ThisKw) && c.kind(i+1) == '.' && c.kind(i+3) == '='; i += 6 {
		if c.kind(i+5) != ';' {
			return false
		}
		propID := c.idBytes(i + 2)
		rhsID := c.idBytes(i + 4)
		for _, prop := range props {
			if !bytes.Equal(prop, propID) {
				continue
			}
			for _, name := range names[:n] {
				if bytes.Equal(name, rhsID) {
					return true
				}
			}
		}
	}
	return false
}

// --- Script action & source-to-sink dataflow ---

type mrScript struct {
	b []byte
	t [96]ScriptToken
	n int
}

func (sc *mrScript) lex(plan *ScriptPlan) bool {
	r := plan.Start(sc.t[:])
	r.StopUnsupported = true
	f := r.Feed(sc.b, true)
	sc.n = f.Count
	return f.Status == 0 && sc.n > 0
}

func (sc *mrScript) kind(i int) byte {
	if i < 0 || i >= sc.n {
		return 0
	}
	return sc.t[i].Kind
}

func (sc *mrScript) text(i int) []byte {
	if i < 0 || i >= sc.n {
		return nil
	}
	t := sc.t[i]
	if t.Kind == ScriptQuotedToken {
		return sc.b[t.Start+1 : t.End-1]
	}
	return sc.b[t.Start:t.End]
}

func (sc *mrScript) word(i int, w string) bool {
	return w != "" && sc.kind(i) == ScriptIdentifierToken && sqlEqFold(sc.text(i), w)
}

func (sc *mrScript) wordIn(i int, list []string) bool {
	return sc.kind(i) == ScriptIdentifierToken && taInFoldList(sc.text(i), list)
}

func (sc *mrScript) property(i int, obj, prop string) bool {
	return sc.word(i, obj) && sc.kind(i+1) == '.' && sc.word(i+2, prop)
}

func (sc *mrScript) endExpr(i int) int {
	for ; i < sc.n; i++ {
		switch sc.kind(i) {
		case ';', ',', ')', '}', ']':
			return i
		case '(', '{', '[':
			i = int(sc.t[i].Mate)
		}
	}
	return i
}

func (sc *mrScript) callEndsAt(open, n int) bool {
	if sc.kind(open) != '(' {
		return false
	}
	closeIdx := int(sc.t[open].Mate)
	return closeIdx == n-1 || closeIdx == n-2 && sc.kind(n-1) == ';'
}

func (p *MarkupRegionPlan) evalActionCall(b []byte) bool {
	if p.spec.LocalScriptPlan == nil {
		return false
	}
	sc := mrScript{b: b}
	if !sc.lex(p.spec.LocalScriptPlan) {
		return false
	}
	i := 0
	if p.spec.Flow.WindowObj != "" && sc.word(0, p.spec.Flow.WindowObj) && sc.kind(1) == '.' {
		i += 2
	}
	z := sc.n
	if sc.kind(z-1) == ';' {
		z--
	}
	return sc.wordIn(i, p.spec.Flow.ActionCalls) && sc.kind(i+1) == '(' && int(sc.t[i+1].Mate) == z-1 && i+2 < z-1
}

func (p *MarkupRegionPlan) evalScriptAction(b []byte) bool {
	if p.spec.LocalScriptPlan == nil || len(b) < 10 || len(b) > p.maxScriptBytes {
		return false
	}
	sc := mrScript{b: b}
	if !sc.lex(p.spec.LocalScriptPlan) {
		return false
	}
	if p.evalFlow(&sc) {
		return true
	}
	fl := &p.spec.Flow
	for i := 0; i < sc.n; i++ {
		if !sc.word(i, fl.FetchFn) || sc.kind(i+1) != '(' || sc.kind(i+2) != ScriptQuotedToken || sc.kind(i+3) != '+' {
			continue
		}
		if _, ok := taNetworkRef(sc.text(i + 2)); !ok {
			continue
		}
		if i > 0 && sc.kind(i-1) == '.' && !sc.word(i-2, fl.WindowObj) {
			continue
		}
		end := sc.endExpr(i + 2)
		if end <= int(sc.t[i+1].Mate) && p.evalInput(&sc, i+4, end, -1) {
			return true
		}
	}
	return false
}

func (p *MarkupRegionPlan) evalMessageParam(sc *mrScript) (param, from, to int) {
	fl := &p.spec.Flow
	i := 0
	if sc.word(0, fl.WindowObj) && sc.kind(1) == '.' {
		i = 2
	}
	switch {
	case sc.word(i, fl.MessageEventAttr) && sc.kind(i+1) == '=':
		i += 2
	case sc.word(i, fl.AddListenerFn) && sc.kind(i+1) == '(' && sc.kind(i+2) == ScriptQuotedToken && sqlEqFold(sc.text(i+2), fl.MessageEventName) && sc.kind(i+3) == ',':
		i += 4
	default:
		return -1, 0, 0
	}
	fn := sc.word(i, fl.FunctionKw)
	if fn {
		i++
	}
	if sc.kind(i) == '(' && sc.kind(i+1) == ScriptIdentifierToken && sc.kind(i+2) == ')' {
		param = i + 1
		i += 3
	} else if !fn && sc.kind(i) == ScriptIdentifierToken {
		param = i
		i++
	} else {
		return -1, 0, 0
	}
	if !fn {
		if sc.kind(i) != ScriptArrowToken {
			return -1, 0, 0
		}
		i++
	}
	if sc.kind(i) == '{' {
		return param, i + 1, int(sc.t[i].Mate)
	}
	if fn {
		return -1, 0, 0
	}
	return param, i, sc.endExpr(i)
}

func (p *MarkupRegionPlan) evalInput(sc *mrScript, a, z, param int) bool {
	fl := &p.spec.Flow
	for i := a; i < z; i++ {
		if sc.kind(i) != ScriptIdentifierToken {
			continue
		}
		if sc.wordIn(i, fl.Sanitizers) {
			return false
		}
		if i+2 >= z || sc.kind(i+1) != '.' {
			continue
		}
		if param >= 0 && sc.word(i+2, fl.MessageDataProp) && bytes.Equal(sc.text(param), sc.text(i)) {
			return true
		}
		if sc.kind(i-1) == '.' && !sc.word(i-2, fl.WindowObj) && !sc.word(i-2, fl.DocumentObj) {
			continue
		}
		for _, sp := range fl.SourcePairs {
			if sc.word(i, sp[0]) && sc.word(i+2, sp[1]) {
				return true
			}
		}
		if fl.SourceBodyObj != "" && sc.word(i, fl.SourceBodyObj) && sc.word(i+2, fl.SourceBodyMid) &&
			i+4 < z && sc.kind(i+3) == '.' && sc.word(i+4, fl.SourceBodyLeaf) {
			return true
		}
		if sc.kind(i+3) == '(' {
			for _, cp := range fl.SourceCallPairs {
				if sc.word(i, cp[0]) && sc.word(i+2, cp[1]) {
					return true
				}
			}
		}
	}
	return p.evalBoundQueryValue(sc, a, z)
}

func (p *MarkupRegionPlan) evalBoundQueryValue(sc *mrScript, a, z int) bool {
	fl := &p.spec.Flow
	if a < 16 || !sc.word(0, fl.ConstKw) || sc.kind(1) != ScriptIdentifierToken || sc.kind(2) != '=' ||
		!sc.word(3, fl.NewKw) || !sc.word(4, fl.URLSearchObj) || sc.kind(5) != '(' {
		return false
	}
	loc := 6
	if sc.word(loc, fl.WindowObj) && sc.kind(loc+1) == '.' {
		loc += 2
	}
	if !sc.property(loc, fl.LocationObj, fl.URLSearchProp) || int(sc.t[5].Mate) != loc+3 {
		return false
	}
	i := loc + 4
	if sc.kind(i) != ';' || !sc.word(i+1, fl.ConstKw) || sc.kind(i+2) != ScriptIdentifierToken || sc.kind(i+3) != '=' ||
		sc.kind(i+4) != ScriptIdentifierToken || !bytes.Equal(sc.text(i+4), sc.text(1)) || sc.kind(i+5) != '.' ||
		!sc.word(i+6, fl.URLSearchGet) || sc.kind(i+7) != '(' || sc.kind(i+8) != ScriptQuotedToken ||
		sc.kind(i+9) != ')' || sc.kind(i+10) != ';' || a < i+11 {
		return false
	}
	for j := i + 11; j < a; j++ {
		switch sc.kind(j) {
		case ';', '{', '}':
			return false
		}
	}
	for j := a; j < z; j++ {
		if sc.kind(j) == ScriptIdentifierToken && bytes.Equal(sc.text(j), sc.text(i+2)) &&
			(j == a || sc.kind(j-1) == '+') && (j+1 == z || sc.kind(j+1) == '+') {
			return true
		}
	}
	return false
}

func (p *MarkupRegionPlan) evalInputName(b []byte) bool {
	fl := &p.spec.Flow
	for _, pref := range fl.InputNamePrefixes {
		if len(b) <= len(pref) || !lineSliceHasPrefixFold(b, pref) {
			continue
		}
		name := b[len(pref):]
		if name[0] == '_' {
			name = name[1:]
		}
		return taInFoldList(name, fl.InputNameSuffixes)
	}
	return false
}

func (p *MarkupRegionPlan) evalNamedHTMLInput(sc *mrScript, a, z int) bool {
	if z != a+1 || sc.kind(a) != ScriptIdentifierToken || !p.evalInputName(sc.text(a)) {
		return false
	}
	for i := 0; i < a; i++ {
		if sc.kind(i) == ScriptIdentifierToken && sqlEqFoldBytes(sc.text(i), sc.text(a)) {
			return false
		}
	}
	return true
}

func (p *MarkupRegionPlan) evalLiteralActiveHTML(sc *mrScript, a, z int) bool {
	if z != a+1 || sc.kind(a) != ScriptQuotedToken {
		return false
	}
	s := sqlTrimScalar(sc.text(a))
	if len(s) < 8 || s[0] != '<' || s[len(s)-1] != '>' {
		return false
	}
	if p.evalInlineBrowserAction(s) {
		return true
	}
	t, _, ok := p.readTag(s)
	if !ok || t.pendingTag || t.openValue {
		return false
	}
	return taInFoldList(t.name, p.spec.Flow.InlineActiveTags) && len(t.dest) > 0
}

func (p *MarkupRegionPlan) evalInlineBrowserAction(b []byte) bool {
	b = sqlTrimScalar(b)
	if len(b) > 2 && (b[0] == '"' || b[0] == '\'') && b[1] == '>' {
		b = mrSkipWS(b[2:])
	}
	if len(b) < 10 || b[0] != '<' || b[len(b)-1] != '>' {
		return false
	}
	t, tail, ok := p.readTag(b)
	if !ok || t.pendingTag || t.openValue || t.disabled || t.ambiguousEvent {
		return false
	}
	tail = sqlTrimScalar(tail)
	fl := &p.spec.Flow
	if sqlEqFold(t.name, p.spec.InlineScriptTag) {
		closeLen := len(p.spec.InlineScriptTag) + 3
		if p.isInlineScript(&t) && len(tail) > closeLen &&
			tail[len(tail)-closeLen] == '<' && tail[len(tail)-closeLen+1] == '/' &&
			sqlEqFold(tail[len(tail)-closeLen+2:len(tail)-1], p.spec.InlineScriptTag) && tail[len(tail)-1] == '>' {
			return p.evalActionCall(tail[:len(tail)-closeLen])
		}
		return false
	}
	if len(tail) > 0 && (t.selfClosing || len(tail) != len(t.name)+3 || tail[0] != '<' || tail[1] != '/' ||
		!sqlEqFoldBytes(tail[2:len(tail)-1], t.name)) {
		return false
	}
	if p.isActionableEvent(&t) {
		return true
	}
	if taInFoldList(t.name, fl.InlineURLTags) {
		u := sqlTrimScalar(t.dest)
		if fl.SchemePrefix != "" && lineSliceHasPrefixFold(u, fl.SchemePrefix) && p.evalActionCall(u[len(fl.SchemePrefix):]) {
			return true
		}
	}
	if len(t.style) > 0 && fl.InlineStyleExpr != "" {
		col := bytes.IndexByte(t.style, ':')
		if col >= 1 {
			prop := sqlTrimScalar(t.style[:col])
			expr := sqlTrimScalar(mrWithoutTerminator(sqlTrimScalar(mrSkipWS(t.style[col+1:]))))
			name, rest := mrTakeName(prop)
			if len(name) > 0 && sqlIsAlpha(name[0]) && len(rest) == 0 &&
				lineSliceHasPrefixFold(expr, fl.InlineStyleExpr) && expr[len(expr)-1] == ')' &&
				p.evalActionCall(expr[len(fl.InlineStyleExpr):len(expr)-1]) {
				return true
			}
		}
	}
	return false
}

func mrWithoutTerminator(b []byte) []byte {
	if len(b) > 0 && b[len(b)-1] == ';' {
		return b[:len(b)-1]
	}
	return b
}

func (p *MarkupRegionPlan) evalFlow(sc *mrScript) bool {
	fl := &p.spec.Flow
	param, a, z := p.evalMessageParam(sc)
	if param < 0 {
		a, z = 0, sc.n
	}
	for i := a; i < z; i++ {
		if sc.kind(i) != ScriptIdentifierToken {
			continue
		}
		// computedCall: global[input](...)
		if !(i > 0 && sc.kind(i-1) == '.') && sc.wordIn(i, fl.GlobalReceivers) && sc.kind(i+1) == '[' {
			j := int(sc.t[i+1].Mate)
			if j+2 < z && sc.kind(j+1) == '(' && int(sc.t[j+1].Mate) < z && p.evalInput(sc, i+2, j, param) {
				return true
			}
		}
		// Assignment sinks
		if (sc.kind(i+1) == '=' || sc.kind(i+1) == ScriptAppendToken) && i+2 < z {
			j := sc.endExpr(i + 2)
			if sc.kind(i-1) == '.' && sc.wordIn(i, fl.SinkProps) &&
				(p.evalInput(sc, i+2, j, param) || p.evalNamedHTMLInput(sc, i+2, j) || p.evalLiteralActiveHTML(sc, i+2, j)) {
				return true
			}
			if (sc.word(i, fl.NavObj) || sc.property(i-2, fl.NavObj, fl.NavProp)) && p.evalInput(sc, i+2, j, param) {
				return true
			}
		}
		if sc.kind(i+1) != '(' {
			continue
		}
		start, stop := i+2, int(sc.t[i+1].Mate)
		if start >= stop || stop > z {
			continue
		}
		end := sc.endExpr(start)
		// selectorInsertion: ($|jQuery)(input).(appendTo|...)(str)
		if sc.kind(i-1) == '.' && sc.kind(i-2) == ')' && i+3 < z && sc.wordIn(i, fl.InsertMethods) {
			open := int(sc.t[i-2].Mate)
			if sc.wordIn(open-1, fl.SelectorObjs) && sc.kind(open-2) != '.' &&
				sc.kind(i+2) == ScriptQuotedToken && sc.kind(i+3) == ')' && p.evalInput(sc, open+1, i-2, param) {
				return true
			}
		}
		if sc.word(i, fl.HTMLMethod) && sc.kind(i-1) == '.' && sc.kind(i-2) == ')' && end == stop {
			open := int(sc.t[i-2].Mate)
			if sc.wordIn(open-1, fl.SelectorObjs) && sc.kind(open-2) != '.' && p.evalInput(sc, start, end, param) {
				return true
			}
		}
		if sc.kind(i-1) == '.' && sc.word(i, fl.AdjHTMLMethod) && end < stop && p.evalInput(sc, end+1, stop, param) {
			return true
		}
		if sc.kind(i-1) == '.' && sc.word(i-2, fl.DocumentObj) && sc.wordIn(i, fl.DomWriteMethods) &&
			(p.evalInput(sc, start, end, param) || p.evalNamedHTMLInput(sc, start, end)) {
			return true
		}
		if sc.kind(i-1) == '.' && sc.word(i-2, fl.NavObj) && sc.wordIn(i, fl.NavMethods) && p.evalInput(sc, start, end, param) {
			return true
		}
		if sc.wordIn(i, fl.EvalFuncs) || (sc.word(i, fl.CtorEvalFunc) && sc.word(i-1, fl.NewKw)) {
			if p.evalInput(sc, start, end, param) || p.evalLocationParam(sc, start, end) {
				return true
			}
		}
		if sc.word(i, fl.PostMsgFn) && end+2 == stop && sc.kind(end+1) == ScriptQuotedToken && len(sc.text(end+1)) == 1 && sc.text(end + 1)[0] == '*' {
			if p.evalInput(sc, start, end, param) || p.evalScriptMessage(sc, start, end) {
				return true
			}
		}
	}
	return false
}

func (p *MarkupRegionPlan) evalLocationParam(sc *mrScript, a, z int) bool {
	fl := &p.spec.Flow
	if !sc.word(a, fl.NewKw) || !sc.word(a+1, fl.URLObj) || sc.kind(a+2) != '(' {
		return false
	}
	i := a + 3
	if sc.word(i, fl.WindowObj) && sc.kind(i+1) == '.' {
		i += 2
	}
	if !sc.word(i, fl.LocationObj) || sc.kind(i+1) != ')' || sc.kind(i+2) != '.' || !sc.property(i+3, fl.URLParamsProp, fl.URLSearchGet) {
		return false
	}
	return z == i+9 && sc.kind(i+6) == '(' && sc.kind(i+7) == ScriptQuotedToken && sc.kind(i+8) == ')'
}

func (p *MarkupRegionPlan) evalScriptMessage(sc *mrScript, start, end int) bool {
	fl := &p.spec.Flow
	if sc.kind(start) != '{' || int(sc.t[start].Mate) != end-1 {
		return false
	}
	for i := start + 1; i < end-1; {
		if (sc.kind(i) != ScriptIdentifierToken && sc.kind(i) != ScriptQuotedToken) || sc.kind(i+1) != ':' {
			return false
		}
		z := sc.endExpr(i + 2)
		if z == i+3 && sc.kind(i+2) == ScriptQuotedToken && taInFoldList(sc.text(i), fl.MsgURLKeys) {
			v := sqlTrimScalar(sc.text(i + 2))
			if fl.SchemePrefix != "" && lineSliceHasPrefixFold(v, fl.SchemePrefix) && bytes.IndexByte(v, '(') >= 0 && v[len(v)-1] == ')' {
				return true
			}
		}
		i = z + 1
	}
	return false
}
