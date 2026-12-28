package ragel

import (
	"errors"
	"math/bits"
)

// SyntaxLanguage selects independent, local grammars. It does not imply
// that a document is valid, executable, or dangerous.
type SyntaxLanguage uint8

const (
	SyntaxSQL SyntaxLanguage = 1 << iota
	SyntaxHTML
	SyntaxJavaScript
	SyntaxCSS
	SyntaxXML
	SyntaxJSON
	SyntaxPromQL
	// SyntaxTokens selects the shared lexer alone. SyntaxAll selects
	// every grammar. Both can feed the same token reducer.
	SyntaxTokens
	SyntaxAll = SyntaxSQL | SyntaxHTML | SyntaxJavaScript | SyntaxCSS | SyntaxXML | SyntaxJSON | SyntaxPromQL
)

// Zero languages disables collection. Nonzero languages select defaults
// of 8192 bytes, 1024 tokens and 16 levels per track. The limits affect
// the optional grammar only, never the program's other matches.
type SyntaxOptions struct {
	Languages     SyntaxLanguage
	IncludeBase64 bool
	Field         FieldEncoding
	// InnerLanguages optionally projects local structure inside bounded
	// container values. See SyntaxState.InnerSyntax. Parent events and
	// language decisions are unchanged. Zero disables this observer.
	InnerLanguages SyntaxLanguage
	// XMLAttributes adds quoted values to InnerSyntax for an explicit
	// SyntaxXML parent. Mixed HTML/XML input keeps its existing grammar.
	// It has no effect without InnerLanguages.
	XMLAttributes bool
	// XMLContent records direct text leaves and CDATA sections in an
	// explicit SyntaxXML track. It does not run a nested grammar.
	XMLContent bool
	// HTMLAttributes links valued attributes to their opening tags and
	// embedded calls. Only the HTML dialect produces these ranges.
	HTMLAttributes bool
	// ResourceRelations links resource references to HTML element roles
	// and CSS calls in the outer grammar. It never fetches a resource.
	ResourceRelations bool
	// MarkupRelations retains explicit HTML/XML container, sibling and
	// text ownership. It does not infer a browser DOM or execute code.
	MarkupRelations bool
	// JavaScriptRelations links local call targets, arguments and
	// enclosing invocations in standalone and embedded JavaScript.
	// It observes the outer parser only. See also the alternative
	// interpretation from SyntaxState.StandaloneJavaScript.
	JavaScriptRelations bool
	// SQLRelations retains bounded operator, operand and scope ranges
	// for the SQL grammar. It does not apply to InnerLanguages.
	SQLRelations bool
	// Sequence collects token and role transitions on each outer
	// track. It does not enable any additional grammar.
	Sequence bool
	// FieldProfile collects byte statistics on the declared field view
	// only. With FieldIdentity it describes the original bytes.
	FieldProfile bool
	// FieldGrams collects a bounded byte and word sketch for each
	// field interpretation. It implies FieldProfile. See FieldView.
	FieldGrams bool
	// FieldAlternatives requests additional, independent decoders of
	// the original field. For example, 1<<FieldPercent | 1<<FieldForm
	// keeps both readings of '+'. This implies FieldProfile. A decoder
	// already selected by Field is observed once. See FieldView.
	FieldAlternatives FieldSet
	// Footprint records where token and grammar roles overlap in a
	// bounded grid. It does not enable any additional grammar.
	Footprint                     bool
	MaxBytes, MaxTokens, MaxDepth int
	// MaxFieldEdits bounds source mapping runs per decoder, not the
	// number of substitutions. Zero uses MaxSyntaxEdits. Larger budgets
	// allocate storage on demand and reuse it on Reset.
	MaxFieldEdits int
	// SuffixStart also observes this raw byte offset through the end
	// of the field with independent grammar and decoder state. A positive
	// offset requires Languages and FieldAlternatives and must precede
	// MaxBytes. Zero disables the observer. See SuffixView.
	SuffixStart int
	// LocalField restricts this region's syntax and reducer to the declared
	// field view with deferred span tokenization (like SetLocalFieldTokenPlan),
	// even when another region in the same RegionScanner batch uses full tracks.
	LocalField bool
	// Vocabulary supplies an optional immutable ASCII dictionary for HTML/CSS
	// tag, attribute, value, property, scheme, and suffix classifications.
	Vocabulary *SyntaxVocabulary
}

const (
	MaxSyntaxBytes    = 1 << 24
	MaxSyntaxTokens   = 65535
	MaxSyntaxDepth    = 32
	MaxSyntaxEvidence = 8
)

var errSyntaxLimits = errors.New("ragel: invalid syntax languages or budget")

func (o SyntaxOptions) limits() (SyntaxOptions, error) {
	if o.FieldAlternatives&^AllFieldEncodings != 0 || o.MaxFieldEdits < 0 || o.MaxFieldEdits > MaxFieldEditRuns {
		return SyntaxOptions{}, errSyntaxLimits
	}
	if o.FieldAlternatives != 0 || o.FieldGrams {
		o.FieldProfile = true
	}
	o.XMLContent = o.XMLContent && o.Languages == SyntaxXML
	o.HTMLAttributes = o.HTMLAttributes && o.Languages&SyntaxHTML != 0
	o.ResourceRelations = o.ResourceRelations && o.Languages&(SyntaxHTML|SyntaxCSS) != 0
	o.MarkupRelations = o.MarkupRelations && o.Languages&(SyntaxHTML|SyntaxXML) != 0
	o.JavaScriptRelations = o.JavaScriptRelations && o.Languages&SyntaxJavaScript != 0
	if o.SQLRelations && o.Languages&SyntaxSQL == 0 {
		return SyntaxOptions{}, errSyntaxLimits
	}
	if o.InnerLanguages&^SyntaxAll != 0 || o.InnerLanguages != 0 && (o.Languages == 0 || o.Languages == SyntaxTokens) {
		return SyntaxOptions{}, errSyntaxLimits
	}
	if o.Languages&^SyntaxAll != 0 && o.Languages != SyntaxTokens || o.Field > FieldHTMLReferences || o.MaxBytes < 0 || o.MaxTokens < 0 || o.MaxDepth < 0 || o.MaxBytes > MaxSyntaxBytes || o.MaxTokens > MaxSyntaxTokens || o.MaxDepth > MaxSyntaxDepth {
		return SyntaxOptions{}, errSyntaxLimits
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = 8192
	}
	if o.SuffixStart < 0 || o.SuffixStart > 0 && (o.Languages == 0 || o.FieldAlternatives == 0 || o.SuffixStart >= o.MaxBytes) {
		return SyntaxOptions{}, errSyntaxLimits
	}
	if o.MaxTokens == 0 {
		o.MaxTokens = 1024
	}
	if o.MaxDepth == 0 {
		o.MaxDepth = 16
	}
	return o, nil
}

// SyntaxStatus is a bit set. A complete local expression can coexist
// with an unfinished outer container. Zero indicates no supporting event.
type SyntaxStatus uint16

const (
	SyntaxComplete SyntaxStatus = 1 << iota
	SyntaxPartial
	SyntaxAmbiguous
	SyntaxError
	SyntaxTruncated
	SyntaxByteLimit
	SyntaxTokenLimit
	SyntaxDepthLimit
)

func (s SyntaxStatus) Incomplete() bool {
	return s&(SyntaxTruncated|SyntaxByteLimit|SyntaxTokenLimit|SyntaxDepthLimit) != 0
}

// SyntaxRole describes a lexical or structural event. Span coordinates
// are in the reported track, not necessarily the transport input.
type SyntaxRole uint8

const (
	RoleUnknown SyntaxRole = iota
	RoleKeyword
	RoleIdentifier
	RoleLiteral
	RoleOperator
	RoleDelimiter
	RoleExpression
	RoleClause
	RoleComment
	RoleCall
	RoleMember
	RoleTagName
	RoleTagOpen
	RoleTagClose
	RoleElement
	RoleAttributeName
	RoleAttributeValue
	RoleText
	RoleProperty
	RoleValue
	RoleDeclaration
	RoleSelector
	RoleKey
	RoleObject
	RoleArray
	RoleRecovery
	RoleReference
	RoleStatement
	RoleTerm
	RoleArgument
	RoleArguments
	RoleParameter
	RoleAttribute
	RoleQuotedAttributeValue
	RoleTagEmpty
	RolePair
	RoleStringContent
	RoleEscape
	RoleEntity
	RoleRawText
	RoleScriptElement
	RoleStyleElement
	RoleContent
	RoleBlock
	RoleRule
	RoleSyntax
	RoleCDATA
	RoleDoctype
	RoleMatcher
	RoleDuration
	RoleGrouping
	SyntaxRoles
)

// SyntaxEvent records a half-open interval. Parents can finish after
// their children. Evidence retains bounded high-value examples, not a tree.
type SyntaxEvent struct {
	From, To uint32
	Language SyntaxLanguage
	Role     SyntaxRole
	Depth    uint8
}

type SyntaxSummary struct {
	Bytes                                        uint64
	Processed                                    uint32
	Tokens, Words, Numbers, Separators, Newlines uint16
	Status                                       SyntaxStatus
	Languages                                    SyntaxLanguage
	// Alternatives retains weaker, competing parses. Their local
	// roles and counts remain available for downstream projection.
	Alternatives SyntaxLanguage
	Depth        uint8
	Retained     uint8
	Events       uint32
	Tabs         uint32 // horizontal tabs within the byte budget, zero on token exhaustion
	Evidence     [MaxSyntaxEvidence]SyntaxEvent
	Roles        [SyntaxRoles]uint32
	Positions    SyntaxPositions
	Relations    SyntaxRelations
	SQL          SQLSyntax
	Markup       MarkupSyntax
	JavaScript   JavaScriptSyntax
	CSS          CSSSyntax
	JSON         JSONSyntax
	PromQL       PromQLSyntax
	Request      RequestHint
}

type SyntaxState struct {
	opts            SyntaxOptions
	field           *syntaxFieldState
	alternatives    *fieldAlternatives
	inner           *innerState
	relations       *sqlRelationState
	xmlContent      *xmlContentState
	htmlAttributes  *htmlAttributeState
	resources       *resourceState
	markupRelations *markupRelationState
	scriptRelations *scriptRelationState
	scriptBranch    *scriptBranch
	sequence        *sequenceState
	profile         *fieldProfileState
	footprint       *SyntaxFootprint
	observe         func(SyntaxEvent)
	reduce          TokenReducer
	lexReduce       LexicalReducer
	editOwner       *FieldSyntax
	syntaxProgress
	containers  [MaxSyntaxDepth]jsonLevel
	elements    [MaxSyntaxDepth]markupFrame
	scriptStack [MaxSyntaxDepth]scriptFrame
	styleStack  [MaxSyntaxDepth]styleFrame
	sqlStack    [MaxSyntaxDepth]sqlFrame
}

// Value state copied when a decoder diverges. Observer buffers belong
// to the destination and only active frames of the stacks are live.
type syntaxProgress struct {
	registers             TokenRegisters
	lex                   syntaxLexer
	bytes                 uint64
	done                  bool
	fieldOnly             bool
	upperHead, terminated bool
	weakEvidence          uint8
	tokLen                uint8
	openLen               uint8
	tokRaw                [24]byte
	openBuf               [24]byte
	punctBuf              [1]byte
	decCursor             uint32
	request               requestPrefix
	out                   SyntaxSummary
	previous              [7]SyntaxEvent
	metrics               metricParser
	sql                   sqlParser
	markup                markupParser
	js                    scriptParser
	css                   styleParser
	json                  jsonParser
}

// NewSyntaxState creates an independent, chunkable observer for one
// field. The optional observer receives events synchronously in completion
// order. Do not reenter the state from that callback.
func NewSyntaxState(opts SyntaxOptions, observe func(SyntaxEvent)) (*SyntaxState, error) {
	o, err := opts.limits()
	if err != nil || o.Languages == 0 {
		return nil, errSyntaxLimits
	}
	s := &SyntaxState{opts: o, observe: observe}
	s.prepareObservers(o)
	s.Reset()
	return s, nil
}

// Reset drops the previous summary and any partial lexical token.
func (s *SyntaxState) Reset() {
	// A push initializes its entire stack entry. No level is reachable
	// after the parser's depth is reset, so do not clear dormant stacks.
	s.lex = syntaxLexer{limit: uint32(s.opts.MaxBytes)}
	if s.reduce != nil || s.lexReduce != nil {
		s.registers = TokenRegisters{}
	}
	s.prepareField()
	s.prepareAlternatives()
	if s.opts.InnerLanguages != 0 {
		s.inner.reset()
	}
	s.bytes, s.done = 0, false
	s.upperHead, s.terminated = false, false
	s.tokLen, s.openLen, s.decCursor = 0, 0, 0
	s.request = requestPrefix{}
	s.out = SyntaxSummary{}
	s.weakEvidence = 0
	if s.opts.FieldProfile {
		if s.profile == nil {
			s.profile = new(fieldProfileState)
		}
		// With alternatives the declared decoder inherits the raw
		// prefix on its first change, or the final profile at EOF.
		if s.opts.FieldAlternatives == 0 || s.opts.Field == FieldIdentity {
			s.profile.reset(s.opts.FieldGrams)
		}
	}
	if s.opts.Sequence {
		*s.sequence = sequenceState{}
	}
	if s.opts.Footprint {
		*s.footprint = SyntaxFootprint{}
	}
	s.resetParsers()
}

func (s *SyntaxState) resetParsers() {
	// A confirmed HTTP envelope also restarts the language summaries
	// at the body. Head offsets cannot describe operands in that body.
	if s.opts.SQLRelations {
		s.relations.reset()
	}
	if s.opts.XMLContent {
		s.xmlContent.out = XMLContentSet{}
	}
	if s.opts.HTMLAttributes {
		s.htmlAttributes.reset()
	}
	if s.opts.ResourceRelations {
		s.resources.reset()
	}
	if s.opts.MarkupRelations {
		s.markupRelations.reset()
	}
	if s.opts.JavaScriptRelations {
		s.scriptRelations.reset()
		if s.scriptBranch != nil {
			s.scriptBranch.active = false
		}
	}
	s.previous = [7]SyntaxEvent{}
	s.metrics = metricParser{}
	s.sql = sqlParser{}
	s.markup = markupParser{}
	s.js = scriptParser{}
	s.css = styleParser{}
	s.json = jsonParser{}
}

func (s *SyntaxState) full() bool { return s.out.Status&SyntaxTokenLimit != 0 }

func (s *SyntaxState) token(t syntaxToken) {
	v := &s.out
	if int(v.Tokens) >= s.opts.MaxTokens {
		v.Status |= SyntaxTokenLimit | SyntaxPartial
		return
	}
	v.Tokens++
	v.Processed = t.to
	if v.Tokens == 1 {
		s.upperHead = SyntaxToken(t).UpperIdentifier()
		if s.opts.Languages == SyntaxAll {
			s.request.start(t)
		}
	} else if s.request.state == reqBody {
		s.startRequestBody(t)
	}
	if s.opts.Sequence {
		s.sequence.token(t)
	}
	if s.opts.Footprint {
		s.footprint.token(t)
	}
	if t.key != '\r' && t.key != '\n' {
		s.terminated = t.key == ';'
	}
	switch {
	case t.name():
		v.Words++
	case t.number():
		v.Numbers++
	case t.key == '\n' || t.key == '\r':
		v.Newlines++
	default:
		v.Separators++
	}
	v.Positions.add(t.from, t.to)
	if s.reduce != nil {
		s.reduce(&s.registers, SyntaxToken(t))
	}
	if s.lexReduce != nil {
		raw, _ := s.curTokenBytes(t)
		s.lexReduce(&s.registers, SyntaxToken(t), raw, !s.editOwner.hasEditOverlap(t.from, t.to))
	}
	if s.opts.Languages != SyntaxTokens {
		if s.opts.InnerLanguages != 0 {
			s.inner.observe(s, t)
		}
		s.consume(t)
		if s.opts.HTMLAttributes && s.htmlAttributes != nil && s.htmlAttributes.out.RootClosed && t.from >= s.htmlAttributes.out.RootTagEnd {
			s.htmlAttributes.observeTail(s, t)
		}
		if s.request.state != 0 && v.Tokens > 1 && s.request.advance(t) {
			s.closeRequestHead(t.to)
		}
	}
	s.tokLen = 0
}

func (s *SyntaxState) curTokenBytes(t syntaxToken) ([]byte, bool) {
	if s.tokLen >= 1 && int(s.tokLen) <= len(s.tokRaw) && uint32(s.tokLen) == t.to-t.from {
		return s.tokRaw[:s.tokLen], true
	}
	if t.to == t.from+1 && t.key < 256 {
		s.punctBuf[0] = byte(t.key)
		return s.punctBuf[:1], true
	}
	return nil, false
}

func (s *SyntaxState) setTokenFromBuf(t syntaxToken, buf []byte) {
	n := t.to - t.from
	if n > 0 && int(n) <= len(s.tokRaw) && int(t.to) <= len(buf) {
		copy(s.tokRaw[:n], buf[t.from:t.to])
		s.tokLen = uint8(n)
		return
	}
	s.tokLen = 0
}

func (s *SyntaxState) setTokenFromBatch(t syntaxToken, batch []byte) {
	n := int(t.to - t.from)
	if n <= 0 || n > len(s.tokRaw) {
		s.tokLen = 0
		return
	}
	end := s.decCursor + uint32(len(batch))
	if t.to > end {
		s.tokLen = 0
		return
	}
	if t.from >= s.decCursor {
		copy(s.tokRaw[:n], batch[t.from-s.decCursor:t.to-s.decCursor])
		s.tokLen = uint8(n)
		return
	}
	openStart := s.decCursor - uint32(s.openLen)
	if t.from < openStart {
		s.tokLen = 0
		return
	}
	off := int(t.from - openStart)
	head := copy(s.tokRaw[:n], s.openBuf[off:s.openLen])
	if head < n {
		copy(s.tokRaw[head:n], batch[:n-head])
	}
	s.tokLen = uint8(n)
}

func (s *SyntaxState) pushBatchBytes(batch []byte) {
	m := len(batch)
	if m == 0 {
		return
	}
	capBuf := len(s.openBuf)
	if m >= capBuf {
		copy(s.openBuf[:], batch[m-capBuf:])
		s.openLen = uint8(capBuf)
	} else {
		total := int(s.openLen) + m
		if total > capBuf {
			drop := total - capBuf
			copy(s.openBuf[:], s.openBuf[drop:s.openLen])
			s.openLen -= uint8(drop)
		}
		copy(s.openBuf[s.openLen:], batch)
		s.openLen += uint8(m)
	}
	s.decCursor += uint32(m)
}

func (s *SyntaxState) finish(l *syntaxLexer, n uint64, partial bool) *SyntaxSummary {
	if s.done {
		return &s.out
	}
	s.done = true
	v := &s.out
	v.Bytes = n
	if n > uint64(l.limit) {
		v.Status |= SyntaxByteLimit | SyntaxPartial
	}
	if partial {
		v.Status |= SyntaxTruncated | SyntaxPartial
	}
	if !s.cut() && l.key != 0 {
		s.token(l.finish(uint32(n)))
	}
	l.key = 0
	if !s.full() {
		v.Tabs = l.tabs
		v.Processed = min(uint32(min(n, uint64(MaxSyntaxBytes))), l.limit)
	}
	if v.Request.HeadEnd == 0 {
		s.end()
	} else {
		s.endRequest()
	}
	if s.opts.Footprint {
		s.footprint.extend(v.Processed)
	}
	return v
}

// A local depth limit stops just one grammar. A truncated track or
// token budget affects all observers sharing this lexer.
func (s *SyntaxState) cut() bool {
	return s.out.Status&(SyntaxByteLimit|SyntaxTokenLimit|SyntaxTruncated) != 0
}

func (s *SyntaxState) event(lang SyntaxLanguage, role SyntaxRole, from, to uint32, depth uint8) {
	v := &s.out
	e := SyntaxEvent{From: from, To: to, Role: role, Language: lang, Depth: depth}
	v.Events++
	v.Roles[role]++
	if s.opts.Sequence {
		s.sequence.event(e)
	}
	structural := structuralRole(role)
	if s.opts.Footprint {
		s.footprint.event(e, structural)
	}
	if structural && role != RoleRecovery {
		s.relate(e)
	}
	if v.Retained < MaxSyntaxEvidence {
		v.Evidence[v.Retained] = e
		if !structural {
			s.weakEvidence |= 1 << v.Retained
		}
		v.Retained++
	} else if structural {
		// Prefer a completed relation to an isolated lexical item.
		// Retain the earliest qualifying prefix and the most recent end.
		i := MaxSyntaxEvidence - 1
		// Only structural events replace retained entries. The lowest
		// set bit identifies the first remaining lexical slot. The mask
		// follows the evidence across decoder forks and HTTP scopes.
		if avail := s.weakEvidence; avail != 0 {
			i = bits.TrailingZeros8(avail)
			s.weakEvidence = avail & (avail - 1)
		}
		v.Evidence[i] = e
	}
	if s.observe != nil {
		s.observe(e)
	}
}
func structuralRole(r SyntaxRole) bool {
	switch r {
	case RoleExpression, RoleClause, RoleCall, RoleMember, RoleElement, RoleDeclaration, RoleObject, RoleArray, RoleRecovery, RolePair, RoleStatement, RoleAttribute, RoleRule, RoleStyleElement, RoleScriptElement:
		return true
	}
	return false
}

// SyntaxPositions summarizes the sorted, non-overlapping token spans.
// Positional differences use token ends. Whitespace is excluded from
// Covered. The upper bounds on tokens and bytes keep even the full pair
// distance (below 2^55) and sum of squared gaps within uint64.
type SyntaxPositions struct {
	First, FirstEnd, Last, Covered, MaxGap uint32
	Count                                  uint16
	PairDistance, GapSquares               uint64
	sum                                    uint64
}

func (p *SyntaxPositions) add(from, to uint32) {
	if p.Count == 0 {
		p.First = from
		p.FirstEnd = to
	} else {
		gap := to - p.Last
		p.GapSquares += uint64(gap) * uint64(gap)
		p.MaxGap = max(p.MaxGap, gap)
		p.PairDistance += uint64(p.Count)*uint64(to) - p.sum
	}
	p.sum += uint64(to)
	p.Last = to
	p.Covered += to - from
	p.Count++
}

// MeanDistance returns the mean absolute distance in bytes between
// distinct token ends. Empty and singleton sequences have distance zero.
func (p *SyntaxPositions) MeanDistance() float64 {
	n := float64(p.Count)
	if n < 2 {
		return 0
	}
	return 2 * float64(p.PairDistance) / (n * (n - 1))
}

// GapVariance is the population variance of adjacent end distances.
func (p *SyntaxPositions) GapVariance() float64 {
	if p.Count < 3 {
		return 0
	}
	n := float64(p.Count - 1)
	mean := float64(p.Last-p.FirstEnd) / n
	return max(0, float64(p.GapSquares)/n-mean*mean)
}
