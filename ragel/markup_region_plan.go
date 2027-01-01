package ragel

import "bytes"

// MarkupEventRule associates an attribute name with the tag names on which it is active.
type MarkupEventRule struct {
	Attr string
	Tags []string
}

// Generic lexical flags on a ClassifiedScriptToken (domain-neutral).
const (
	TokFlagPrevSpace uint8 = 1 << iota
	TokFlagQuoteStar
	TokFlagQuoteNetRef
	TokFlagQuoteVarPair
	TokFlagQuoteSchemeCall
	TokFlagQuoteActiveHTML
	TokFlagQuoteActionCall
)

// ClassifiedScriptToken is a domain-neutral, zero-slice token fact produced by
// lexing a script or template fragment against a caller-supplied ASCIIClassifier.
type ClassifiedScriptToken struct {
	Kind        byte
	Flags       uint8
	Mate        int16
	IdentID     uint16 // case-sensitive interned ID (1..N; 0 for non-identifiers)
	FoldIdentID uint16 // case-insensitive interned ID (1..N; 0 for non-identifiers)
	QuoteSeg0ID uint16 // case-sensitive interned ID of first '.'-segment when TokFlagQuoteVarPair
	WordBits    uint64 // caller ASCIIClassifier mask for identifier or unquoted string content
}

// ClassifiedScript holds a bounded stack-allocated sequence of classified tokens.
type ClassifiedScript struct {
	Tokens [240]ClassifiedScriptToken
	Count  int
	IsView bool
}

// Kind returns the token kind at index i, or 0 if out of range.
func (s *ClassifiedScript) Kind(i int) byte {
	if i < 0 || i >= s.Count {
		return 0
	}
	return s.Tokens[i].Kind
}

// HasWord reports whether token i is an identifier whose WordBits overlap mask.
func (s *ClassifiedScript) HasWord(i int, mask uint64) bool {
	return s.Kind(i) == ScriptIdentifierToken && s.Tokens[i].WordBits&mask != 0
}

// QuoteHasWord reports whether token i is a quoted literal whose WordBits overlap mask.
func (s *ClassifiedScript) QuoteHasWord(i int, mask uint64) bool {
	return s.Kind(i) == ScriptQuotedToken && s.Tokens[i].WordBits&mask != 0
}

// AnyWord reports whether token i is an identifier or quoted literal matching mask.
func (s *ClassifiedScript) AnyWord(i int, mask uint64) bool {
	k := s.Kind(i)
	return (k == ScriptIdentifierToken || k == ScriptQuotedToken) && s.Tokens[i].WordBits&mask != 0
}

// CloseAt returns the matching closing bracket index for '(', '[', '{' at i, or -1.
func (s *ClassifiedScript) CloseAt(i int) int {
	switch s.Kind(i) {
	case '(', '[', '{':
		return int(s.Tokens[i].Mate)
	}
	return -1
}

// EndExpr advances from i over balanced brackets until the next expression delimiter.
func (s *ClassifiedScript) EndExpr(i int) int {
	for ; i < s.Count; i++ {
		switch s.Kind(i) {
		case ';', ',', ')', '}', ']':
			return i
		case '(', '{', '[':
			i = int(s.Tokens[i].Mate)
		}
	}
	return i
}

// CallEndsAt reports whether an opening '(' at open closes at n-1 (or before a trailing ';').
func (s *ClassifiedScript) CallEndsAt(open, n int) bool {
	if s.Kind(open) != '(' {
		return false
	}
	closeIdx := int(s.Tokens[open].Mate)
	return closeIdx == n-1 || closeIdx == n-2 && s.Kind(n-1) == ';'
}

// MarkupRegionSpec configures generic bounded HTML/markup scanning and structured
// token classification inside Minirehs. All domain policy lives in the caller's
// ClassifiedScript callbacks (which receive integer token facts, never raw []byte).
type MarkupRegionSpec struct {
	MaxBytes            int
	MaxScriptBytes      int
	MaxTags             int
	ComponentScriptPlan *ScriptPlan
	LocalScriptPlan     *ScriptPlan
	ComponentWords      *ASCIIClassifier
	FlowWords           *ASCIIClassifier
	VarClassifier       *ASCIIClassifier
	VarMask             uint64
	PrefixWords         []string
	ViewStartTag        string
	DoctypePrefix       string
	HiddenTags          []string
	RawTextTags         []string
	InlineScriptTag     string
	ScriptMimeTypes     []string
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
	InlineActiveTags    []string
	InlineURLTags       []string
	SchemePrefix        string
	StyleExprPrefix     string
	EvalComponent       func(ClassifiedScript) bool
	EvalScript          func(ClassifiedScript) bool
	EvalActionCall      func(ClassifiedScript) bool
	EvalInterpolation   func(ClassifiedScript) bool
}

// MarkupRegionPlan locates the first matching markup/component/script region inside a bounded track.
type MarkupRegionPlan struct {
	maxBytes       int
	maxScriptBytes int
	maxTags        int
	firstByteMask  [4]uint64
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
	p.firstByteMask['<'>>6] |= uint64(1) << ('<' & 63)
	for _, w := range spec.PrefixWords {
		if len(w) > 0 {
			c := w[0]
			p.firstByteMask[c>>6] |= uint64(1) << (c & 63)
		}
	}
	return p
}

// EvalTrack inspects ctx's raw track for a matching markup region and returns (start, end) offsets.
func (p *MarkupRegionPlan) EvalTrack(ctx *ActionCtx) (int, int) {
	if p == nil || ctx == nil || ctx.Track() != TrackRaw {
		return 0, 0
	}
	b := ctx.trackBuf
	if len(b) < 16 || len(b) > p.maxBytes {
		return 0, 0
	}
	st := ctx.Stats()
	if st.RawByteMask[0]&((uint64(1)<<'(')|(uint64(1)<<'=')) == 0 && st.Freq['('] == 0 && st.Freq['='] == 0 {
		return 0, 0
	}
	var b0 byte
	if st.BytesTotal == len(b) && st.RawTrim.TrimLen > 0 {
		b0 = st.RawTrim.FirstByte
	} else {
		tb := mrSkipWS(b)
		if len(tb) == 0 {
			return 0, 0
		}
		b0 = tb[0]
	}
	if p.firstByteMask[b0>>6]&(uint64(1)<<(b0&63)) == 0 {
		return 0, 0
	}
	return p.EvalBytes(b)
}

// EvalBytes locates a matching markup/component/script region in raw and returns (start, end).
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

// EvalComponentBytes exposes component evaluation for unit tests.
func (p *MarkupRegionPlan) EvalComponentBytes(b []byte) bool {
	if p == nil {
		return false
	}
	return p.evalComponent(b)
}

// EvalScriptActionBytes exposes inline script evaluation for callers.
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

// --- Generic tag reader ---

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
	if p.spec.LocalScriptPlan == nil || p.spec.EvalInterpolation == nil {
		return 0
	}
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
	var cs ClassifiedScript
	if !p.lexLocal(sqlTrimScalar(body[2:len(body)-2]), &cs, mrLexInterp) {
		return 0
	}
	if !p.spec.EvalInterpolation(cs) {
		return 0
	}
	return len(b) - len(rest) + 1
}

// --- Generic classified script lexing & interning ---

type mrLexMode uint8

const (
	mrLexCall mrLexMode = iota
	mrLexFlow
	mrLexInterp
)

func (p *MarkupRegionPlan) evalComponent(b []byte) bool {
	if p.spec.ComponentScriptPlan == nil || p.spec.EvalComponent == nil || len(b) < 64 || len(b) > p.maxScriptBytes {
		return false
	}
	view := p.spec.ViewStartTag != "" && len(b) >= len(p.spec.ViewStartTag) && taEqExact(b[:len(p.spec.ViewStartTag)], p.spec.ViewStartTag)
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
	var rawToks [240]ScriptToken
	r := p.spec.ComponentScriptPlan.Start(rawToks[:])
	facts := r.Feed(b, true)
	if facts.Status != 0 || facts.Count == 0 {
		return false
	}
	var cs ClassifiedScript
	cs.Count = facts.Count
	cs.IsView = view
	var exactSpans [240][2]uint16
	exactN := 0
	internExact := func(start, end uint16) uint16 {
		seg := b[start:end]
		for k := 0; k < exactN; k++ {
			sp := exactSpans[k]
			if int(sp[1]-sp[0]) == len(seg) && bytes.Equal(b[sp[0]:sp[1]], seg) {
				return uint16(k + 1)
			}
		}
		if exactN < len(exactSpans) {
			exactSpans[exactN] = [2]uint16{start, end}
			exactN++
			return uint16(exactN)
		}
		return 0
	}
	cls := p.spec.ComponentWords
	vcls := p.spec.VarClassifier
	vmask := p.spec.VarMask
	for i := 0; i < facts.Count; i++ {
		rt := rawToks[i]
		ct := ClassifiedScriptToken{Kind: rt.Kind, Mate: int16(rt.Mate)}
		if rt.Start > 0 && trimWSLUT[b[rt.Start-1]] {
			ct.Flags |= TokFlagPrevSpace
		}
		switch rt.Kind {
		case ScriptIdentifierToken:
			seg := b[rt.Start:rt.End]
			if cls != nil {
				ct.WordBits = cls.Classify(seg)
			}
			ct.IdentID = internExact(uint16(rt.Start), uint16(rt.End))
		case ScriptQuotedToken:
			if vcls != nil && rt.End > rt.Start+2 {
				qStart := rt.Start + 1
				seg := b[qStart : rt.End-1]
				name, member, dot := taTakeOperand(seg, '.')
				if len(name) > 0 && len(name) <= 24 && vcls.Classify(name)&vmask != 0 &&
					(!dot || (len(member) > 0 && len(member) <= 24 && vcls.Classify(member)&vmask != 0)) {
					ct.Flags |= TokFlagQuoteVarPair
					ct.QuoteSeg0ID = internExact(qStart, uint16(int(qStart)+len(name)))
				}
			}
		}
		cs.Tokens[i] = ct
	}
	return p.spec.EvalComponent(cs)
}

func (p *MarkupRegionPlan) lexLocal(b []byte, cs *ClassifiedScript, mode mrLexMode) bool {
	if p.spec.LocalScriptPlan == nil {
		return false
	}
	var rawToks [96]ScriptToken
	r := p.spec.LocalScriptPlan.Start(rawToks[:])
	r.StopUnsupported = true
	facts := r.Feed(b, true)
	if facts.Status != 0 || facts.Count == 0 {
		return false
	}
	cs.Count = facts.Count
	cs.IsView = false
	var exactSpans [96][2]uint16
	var foldSpans [96][2]uint16
	exactN, foldN := 0, 0
	internExact := func(start, end uint16) uint16 {
		seg := b[start:end]
		for k := 0; k < exactN; k++ {
			sp := exactSpans[k]
			if int(sp[1]-sp[0]) == len(seg) && bytes.Equal(b[sp[0]:sp[1]], seg) {
				return uint16(k + 1)
			}
		}
		exactSpans[exactN] = [2]uint16{start, end}
		exactN++
		return uint16(exactN)
	}
	internFold := func(start, end uint16) uint16 {
		seg := b[start:end]
		for k := 0; k < foldN; k++ {
			sp := foldSpans[k]
			if int(sp[1]-sp[0]) == len(seg) && sqlEqFoldBytes(b[sp[0]:sp[1]], seg) {
				return uint16(k + 1)
			}
		}
		foldSpans[foldN] = [2]uint16{start, end}
		foldN++
		return uint16(foldN)
	}
	cls := p.spec.FlowWords
	for i := 0; i < facts.Count; i++ {
		rt := rawToks[i]
		ct := ClassifiedScriptToken{Kind: rt.Kind, Mate: int16(rt.Mate)}
		switch rt.Kind {
		case ScriptIdentifierToken:
			seg := b[rt.Start:rt.End]
			if cls != nil {
				ct.WordBits = cls.Classify(seg)
			}
			ct.IdentID = internExact(uint16(rt.Start), uint16(rt.End))
			ct.FoldIdentID = internFold(uint16(rt.Start), uint16(rt.End))
		case ScriptQuotedToken:
			seg := b[rt.Start+1 : rt.End-1]
			if cls != nil {
				ct.WordBits = cls.Classify(seg)
			}
			if len(seg) == 1 && seg[0] == '*' {
				ct.Flags |= TokFlagQuoteStar
			}
			if mode == mrLexFlow {
				if _, ok := taNetworkRef(seg); ok {
					ct.Flags |= TokFlagQuoteNetRef
				}
				trimmed := sqlTrimScalar(seg)
				if p.spec.SchemePrefix != "" && lineSliceHasPrefixFold(trimmed, p.spec.SchemePrefix) &&
					bytes.IndexByte(trimmed, '(') >= 0 && trimmed[len(trimmed)-1] == ')' {
					ct.Flags |= TokFlagQuoteSchemeCall
				}
				if len(trimmed) >= 8 && trimmed[0] == '<' && trimmed[len(trimmed)-1] == '>' && p.isQuotedActiveMarkup(trimmed) {
					ct.Flags |= TokFlagQuoteActiveHTML
				}
			} else if mode == mrLexInterp {
				if p.evalActionCall(seg) {
					ct.Flags |= TokFlagQuoteActionCall
				}
			}
		}
		cs.Tokens[i] = ct
	}
	return true
}

func (p *MarkupRegionPlan) evalActionCall(b []byte) bool {
	if p.spec.EvalActionCall == nil {
		return false
	}
	var cs ClassifiedScript
	if !p.lexLocal(b, &cs, mrLexCall) {
		return false
	}
	return p.spec.EvalActionCall(cs)
}

func (p *MarkupRegionPlan) evalScriptAction(b []byte) bool {
	if p.spec.EvalScript == nil || len(b) < 10 || len(b) > p.maxScriptBytes {
		return false
	}
	var cs ClassifiedScript
	if !p.lexLocal(b, &cs, mrLexFlow) {
		return false
	}
	return p.spec.EvalScript(cs)
}

func (p *MarkupRegionPlan) isQuotedActiveMarkup(s []byte) bool {
	if p.evalInlineTagAction(s) {
		return true
	}
	t, _, ok := p.readTag(s)
	if !ok || t.pendingTag || t.openValue {
		return false
	}
	return taInFoldList(t.name, p.spec.InlineActiveTags) && len(t.dest) > 0
}

func (p *MarkupRegionPlan) evalInlineTagAction(b []byte) bool {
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
	if taInFoldList(t.name, p.spec.InlineURLTags) {
		u := sqlTrimScalar(t.dest)
		if p.spec.SchemePrefix != "" && lineSliceHasPrefixFold(u, p.spec.SchemePrefix) && p.evalActionCall(u[len(p.spec.SchemePrefix):]) {
			return true
		}
	}
	if len(t.style) > 0 && p.spec.StyleExprPrefix != "" {
		col := bytes.IndexByte(t.style, ':')
		if col >= 1 {
			prop := sqlTrimScalar(t.style[:col])
			expr := sqlTrimScalar(mrWithoutTerminator(sqlTrimScalar(mrSkipWS(t.style[col+1:]))))
			name, rest := mrTakeName(prop)
			if len(name) > 0 && sqlIsAlpha(name[0]) && len(rest) == 0 &&
				lineSliceHasPrefixFold(expr, p.spec.StyleExprPrefix) && expr[len(expr)-1] == ')' &&
				p.evalActionCall(expr[len(p.spec.StyleExprPrefix):len(expr)-1]) {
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
