package ragel

import "strings"

// MarkupSyntax summarizes a single shared HTML/XML observer. XML can
// be requested explicitly or selected by an XML declaration. In mixed
// mode unknown root names are tentatively XML and carry the ambiguous
// flag. Request a single dialect when the container supplies a type.
// Tag positions cover the markup including attributes, never their
// children. LeafBody retains the first nonempty XML element bodies
// without child elements, up to its fixed capacity. These half-open
// ranges preserve whitespace and any entity or CDATA spelling. No entity is
// expanded, no resource is resolved, and no document tree is created.
type MarkupSyntax struct {
	Status                                                               SyntaxStatus
	Language                                                             SyntaxLanguage
	Depth                                                                uint8
	Opened, Closed, Empty, Elements, Attributes, Valued, Quoted, Numeric uint16
	Entities, TextRuns, Comments, Declarations, Recoveries               uint16
	OpenEntities, Doctypes, CDATA                                        uint16
	Scripts, Styles, ScriptAttrs, StyleAttrs, URIAttrs, DataScripts      uint16
	QuotedBytes, TextBytes, EmbeddedBytes                                uint32
	Tags                                                                 SyntaxPositions
	LeafCount                                                            uint16
	LeafBody                                                             [4][2]uint32
	Bindings                                                             CallBindings
	ScriptURIs                                                           uint16
}

type markupFrame struct {
	key        uint64
	from, body uint32
}

type markupParser struct {
	tag, attr                                                              uint64
	from, last, nameFrom, attrFrom, valueFrom, valueEnd, textFrom, textEnd uint32
	entityFrom, entityEnd, beforeEntity                                    uint32
	depth, mode, tagKind, attrKind, quote, entity                          byte
	self, closing, dataScript, numeric, opaque, xml                        bool
	child                                                                  SyntaxLanguage
	childFrom                                                              uint32
	childCalls                                                             uint16
	scheme                                                                 bool
	rawName                                                                uint64
	jsonScript                                                             bool
	rawPrefix                                                              uint8
	rawLess, rawSlash, rawWord                                             syntaxToken
	declQuote, tail                                                        byte
	brackets                                                               uint16
	cdata                                                                  byte
	knownName, doctype                                                     bool
	children                                                               uint32
}

const (
	markText byte = iota
	markLess
	markClose
	markName
	markBetween
	markAttribute
	markEquals
	markValue
	markQuoted
	markBare
	markBang
	markDash
	markComment
	markDecl
	markInstruction
	markRaw
	markCDATA
)
const (
	htmlOther byte = iota
	htmlVoid
	htmlScript
	htmlStyle
	htmlText
)
const (
	attrOther byte = iota
	attrHandler
	attrStyle
	attrResource
	attrType
)

var htmlKinds = map[uint64]byte{
	wordKey("area"): htmlVoid, wordKey("base"): htmlVoid, wordKey("br"): htmlVoid,
	wordKey("col"): htmlVoid, wordKey("embed"): htmlVoid, wordKey("hr"): htmlVoid,
	wordKey("img"): htmlVoid, wordKey("input"): htmlVoid, wordKey("link"): htmlVoid,
	wordKey("meta"): htmlVoid, wordKey("param"): htmlVoid, wordKey("source"): htmlVoid,
	wordKey("track"): htmlVoid, wordKey("wbr"): htmlVoid,
	wordKey("script"): htmlScript, wordKey("style"): htmlStyle,
	wordKey("textarea"): htmlText, wordKey("title"): htmlText,
}

// This is a dialect hint for untyped fragments only. Element names
// alone cannot settle the distinction between serialized XML and HTML.
var htmlRoots map[uint64]bool

func init() {
	names := make(map[uint64]bool)
	for k := range htmlKinds {
		names[k] = true
	}
	for _, w := range strings.Fields(`html head body address article aside footer header hgroup main nav section search
		blockquote dd div dl dt figcaption figure li menu ol p pre ul a abbr b bdi bdo cite code data
		dfn em i kbd mark q rp rt ruby s samp small span strong sub sup time u var audio map video
		iframe object picture fencedframe svg math canvas noscript del ins caption colgroup table h1 h2 h3 h4 h5 h6
		tbody td tfoot th thead tr button datalist fieldset form label legend meter optgroup option
		output progress select details dialog summary slot template font center frame frameset`) {
		var l syntaxLexer
		for i := 0; i < len(w); i++ {
			l.push(w[i], uint32(i), nil)
		}
		names[l.finish(uint32(len(w))).folded()] = true
	}
	htmlRoots = names
}

func markupAttribute(key uint64, n uint32) byte {
	switch key {
	case wordKey("style"):
		return attrStyle
	case wordKey("href"), wordKey("src"), wordKey("action"), wordKey("poster"), wordKey("formaction"):
		return attrResource
	case wordKey("type"):
		return attrType
	}
	// An on… prefix denotes a candidate handler attribute, not
	// executable code. The child observer must supply its own evidence.
	if n > 2 && (key&lexNumber != 0 && key&lexLongEvent != 0 ||
		key&lexNumber == 0 && n <= 10 && ((key&^lexWord)>>(6*(n-2))) == (1<<12|15<<6|14)) {
		return attrHandler
	}
	return attrOther
}

func markNameChar(t syntaxToken) bool {
	return t.key&lexWord != 0 || t.key == '-' || t.key == ':' || t.key == '.'
}

func (p *markupParser) lang(s *SyntaxState) SyntaxLanguage {
	if p.xml || s.opts.Languages&SyntaxHTML == 0 {
		return SyntaxXML
	}
	return SyntaxHTML
}

func (p *markupParser) emit(s *SyntaxState, r SyntaxRole, from, to uint32) {
	if from < to {
		s.event(p.lang(s), r, from, to, p.depth)
	}
}

func (p *markupParser) recover(s *SyntaxState, from, to uint32) {
	v := &s.out.Markup
	v.Recoveries++
	v.Status |= SyntaxError
	p.emit(s, RoleRecovery, from, to)
}

func (p *markupParser) span(s *SyntaxState, t syntaxToken) bool {
	if t.key == '&' {
		p.entity = 1
		p.entityFrom = t.from
		p.beforeEntity = p.textEnd
	} else if p.entity != 0 && p.entityEnd == t.from {
		switch {
		case p.entity == 1 && t.key == '#':
			p.entity = 2
		case p.entity < 3 && t.key&lexWord != 0:
			p.entity = 3
		case p.entity == 3 && t.key == ';':
			s.out.Markup.Entities++
			if p.mode == markText {
				p.textEnd = p.beforeEntity
				p.flushText(s)
			}
			p.emit(s, RoleEntity, p.entityFrom, t.to)
			p.entity = 0
			return true
		default:
			p.entity = 0
		}
	} else {
		p.entity = 0
	}
	p.entityEnd = t.to
	return false
}

func (p *markupParser) flushText(s *SyntaxState) {
	if p.textEnd > p.textFrom {
		v := &s.out.Markup
		v.TextRuns++
		v.TextBytes += p.textEnd - p.textFrom
		if s.opts.MarkupRelations && p.depth > 0 {
			s.markupRelations.text(p.depth, p.textFrom, p.textEnd)
		}
		p.emit(s, RoleText, p.textFrom, p.textEnd)
	}
	p.textFrom, p.textEnd = 0, 0
	p.entity = 0
}

func (p *markupParser) beginTag(s *SyntaxState, t syntaxToken) {
	p.flushText(s)
	p.mode = markName
	p.nameFrom = t.from
	p.tag = t.folded()
	p.knownName = htmlRoots[p.tag]
	if !p.xml && s.out.Markup.Tags.Count == 0 && s.opts.Languages&(SyntaxHTML|SyntaxXML) == SyntaxHTML|SyntaxXML &&
		!p.knownName {
		p.xml = true
		s.out.Markup.Status |= SyntaxAmbiguous
	}
	if p.lang(s) == SyntaxXML {
		p.tag = t.key
	}
	p.opaque = t.key&lexNumber != 0
	p.dataScript, p.jsonScript, p.self = false, false, false
	p.emit(s, RoleDelimiter, p.from, t.from)
	if s.opts.HTMLAttributes && p.from == 0 && p.lang(s) == SyntaxHTML {
		s.htmlAttributes.startRootTag(s, t)
	}
}

func (p *markupParser) nameEnd(s *SyntaxState) {
	p.emit(s, RoleTagName, p.nameFrom, p.last)
	if s.opts.MarkupRelations && !p.closing {
		s.markupRelations.begin(p, &s.out.Markup)
	}
	if s.opts.HTMLAttributes && !p.closing && p.lang(s) == SyntaxHTML {
		s.htmlAttributes.beginTag(s, p, &s.out.Markup)
	}
	if s.opts.ResourceRelations && !p.closing && p.lang(s) == SyntaxHTML {
		s.resources.beginTag(p.from, &s.out.Markup)
	}
	if s.opts.XMLContent && !p.closing && p.depth < MaxSyntaxDepth {
		s.xmlContent.frames[p.depth] = xmlContentFrame{
			nameEnd: p.last, recoveries: s.out.Markup.Recoveries, ambiguous: p.opaque || p.tag&lexNumber != 0,
		}
	}
	p.tagKind = htmlOther
	if p.lang(s) == SyntaxHTML && !p.opaque {
		p.tagKind = htmlKinds[p.tag]
	}
	p.mode = markBetween
}

func (p *markupParser) attrNameEnd(s *SyntaxState) {
	v := &s.out.Markup
	p.emit(s, RoleAttributeName, p.attrFrom, p.last)
	p.attrKind = attrOther
	if p.lang(s) == SyntaxHTML && p.attr != 0 {
		p.attrKind = markupAttribute(p.attr, p.last-p.attrFrom)
	}
	v.Attributes++
	p.valueEnd = p.last
	p.mode = markEquals
}

func (p *markupParser) childStart(s *SyntaxState, lang SyntaxLanguage, from uint32) {
	p.child = lang & s.opts.Languages
	p.childFrom = from
	if p.child != 0 {
		s.startEmbedded(p.child, p.mode != markRaw)
	}
}
func (p *markupParser) childEnd(s *SyntaxState, end uint32, complete bool) {
	if p.child != 0 {
		if p.childCalls != 0 {
			p.endCalls(s, end, complete)
		}
		s.out.Markup.EmbeddedBytes += end - p.childFrom
		s.endEmbedded(p.child, end, complete)
	}
	p.child = 0
}

func (p *markupParser) startValue(s *SyntaxState, t syntaxToken) {
	v := &s.out.Markup
	nameEnd := p.valueEnd
	p.valueFrom, p.valueEnd = t.from, t.from
	p.mode = markBare
	p.quote = 0
	p.numeric = false
	if t.key == '\'' || t.key == '"' {
		p.quote = byte(t.key)
		p.valueFrom, p.valueEnd = t.to, t.to
		p.mode = markQuoted
		p.emit(s, RoleDelimiter, t.from, t.to)
		if s.opts.XMLAttributes && s.opts.Languages == SyntaxXML &&
			s.opts.InnerLanguages != 0 && s.inner.kind == 0 {
			s.inner.begin(InnerXMLAttribute, t.to)
			s.inner.attribute = XMLAttributeSpan{TagFrom: p.from, NameFrom: p.attrFrom, NameTo: nameEnd, From: t.to, Depth: p.depth + 1}
		}
	}
	if s.opts.HTMLAttributes && p.lang(s) == SyntaxHTML {
		s.htmlAttributes.beginValue(s, p, nameEnd, p.valueFrom)
	}
	if s.opts.ResourceRelations && p.lang(s) == SyntaxHTML {
		s.resources.beginValue(s, p, nameEnd)
	}
	switch p.attrKind {
	case attrHandler:
		v.ScriptAttrs++
		p.childStart(s, SyntaxJavaScript, p.valueFrom)
	case attrStyle:
		v.StyleAttrs++
		p.childStart(s, SyntaxCSS, p.valueFrom)
	case attrResource:
		v.URIAttrs++
		p.scheme = false
	}
}

func (p *markupParser) valueToken(s *SyntaxState, t syntaxToken) {
	p.span(s, t)
	if s.opts.HTMLAttributes && p.lang(s) == SyntaxHTML {
		s.htmlAttributes.valueToken(s, p, t)
	}
	if s.opts.ResourceRelations && p.lang(s) == SyntaxHTML {
		s.resources.value.token(s, t, s.opts.Vocabulary)
	}
	first := p.valueEnd == p.valueFrom
	p.numeric = first && t.number()
	if p.attrKind == attrResource && p.child == 0 {
		if p.scheme && t.key == ':' && t.from == p.valueEnd {
			p.scheme = false
			s.out.Markup.ScriptURIs++
			if s.opts.HTMLAttributes {
				s.htmlAttributes.current.Kind = HTMLAttributeScriptURI
			}
			p.childStart(s, SyntaxJavaScript, t.to)
			p.valueEnd = t.to
			return
		}
		p.scheme = first && (t.word("javascript") || t.word("livescript"))
	}
	if p.tagKind == htmlScript && p.attrKind == attrType && (t.word("json") || t.word("ld") || t.word("template") || t.word("plain")) {
		p.dataScript = true
		if t.word("json") {
			p.jsonScript = true
		}
	}
	p.valueEnd = t.to
	if p.child != 0 {
		s.stepEmbedded(p.child, t)
	}
}

func (p *markupParser) endValue(s *SyntaxState, end uint32) {
	v := &s.out.Markup
	if s.opts.MarkupRelations {
		s.markupRelations.value(p)
	}
	if s.opts.HTMLAttributes && p.lang(s) == SyntaxHTML {
		s.htmlAttributes.endValue(s, p, end)
	}
	if s.opts.ResourceRelations && p.lang(s) == SyntaxHTML {
		s.resources.endValue(s)
	}
	p.childEnd(s, end, true)
	v.Valued++
	if p.numeric && p.valueEnd == end {
		v.Numeric++
	}
	if p.quote != 0 {
		v.Quoted++
		v.QuotedBytes += end - p.valueFrom
		if p.lang(s) == SyntaxXML {
			p.emit(s, RoleAttributeValue, p.valueFrom-1, end+1)
		} else {
			p.emit(s, RoleAttributeValue, p.valueFrom, end)
			p.emit(s, RoleQuotedAttributeValue, p.valueFrom-1, end+1)
		}
		p.emit(s, RoleDelimiter, end, end+1)
		end++
	} else {
		p.emit(s, RoleAttributeValue, p.valueFrom, end)
		if p.lang(s) == SyntaxXML {
			p.recover(s, p.valueFrom, end)
		}
	}
	p.emit(s, RoleAttribute, p.attrFrom, end)
	p.entity = 0
	p.mode = markBetween
}

func (p *markupParser) finishTag(s *SyntaxState, t syntaxToken) {
	v := &s.out.Markup
	p.mode = markText
	tag := p.tag
	v.Tags.add(p.from, t.to)
	v.Language = p.lang(s)
	if s.opts.HTMLAttributes && !p.closing && v.Language == SyntaxHTML {
		s.htmlAttributes.finishTag(p, v, t.to)
	}
	if s.opts.ResourceRelations && !p.closing && v.Language == SyntaxHTML {
		s.resources.commit(p, v, t.to)
	}
	if p.opaque {
		v.Status |= SyntaxAmbiguous
	}
	if p.closing {
		v.Closed++
		p.emit(s, RoleDelimiter, t.from, t.to)
		p.emit(s, RoleTagClose, p.from, t.to)
		matched := p.depth
		for matched > 0 && s.elements[matched-1].key != tag {
			matched--
		}
		if matched != p.depth || matched == 0 {
			p.recover(s, p.from, t.to)
			if matched == 0 {
				return
			}
			v.Status |= SyntaxPartial
		}
		p.depth = matched - 1
		elem := s.elements[p.depth]
		if s.opts.MarkupRelations {
			s.markupRelations.close(p, v, t.to)
		}
		v.Elements++
		v.Status |= SyntaxComplete
		role := RoleElement
		if p.tagKind == htmlScript {
			role = RoleScriptElement
		}
		if p.tagKind == htmlStyle {
			role = RoleStyleElement
		}
		if p.lang(s) == SyntaxXML {
			if p.children&(1<<p.depth) == 0 && elem.body < p.from {
				if s.opts.XMLContent && !s.xmlContent.frames[p.depth].mixed {
					s.xmlContent.record(s, p.depth, InnerXMLText, elem.body, p.from)
				}
				if int(v.LeafCount) < len(v.LeafBody) {
					v.LeafBody[v.LeafCount] = [2]uint32{elem.body, p.from}
				}
				v.LeafCount++
			}
			p.emit(s, RoleContent, elem.body, p.from)
		}
		p.emit(s, role, elem.from, t.to)
		return
	}
	if p.depth != 0 {
		p.children |= 1 << (p.depth - 1)
	}
	if s.opts.MarkupRelations {
		s.markupRelations.open(p, v, t.to)
	}
	if p.self {
		p.emit(s, RoleDelimiter, t.from-1, t.to)
		p.emit(s, RoleTagEmpty, p.from, t.to)
	} else {
		p.emit(s, RoleDelimiter, t.from, t.to)
		p.emit(s, RoleTagOpen, p.from, t.to)
	}
	if p.self || p.tagKind == htmlVoid {
		v.Empty++
		v.Elements++
		v.Status |= SyntaxComplete
		p.emit(s, RoleElement, p.from, t.to)
		return
	}
	v.Opened++
	if int(p.depth) == s.opts.MaxDepth {
		v.Status |= SyntaxPartial | SyntaxDepthLimit
		return
	}
	s.elements[p.depth] = markupFrame{tag, p.from, t.to}
	p.children &^= 1 << p.depth
	p.depth++
	v.Depth = max(p.depth, v.Depth)
	if p.tagKind != htmlScript && p.tagKind != htmlStyle && p.tagKind != htmlText {
		return
	}
	p.mode = markRaw
	p.rawName = tag
	child := SyntaxLanguage(0)
	if p.tagKind == htmlStyle {
		v.Styles++
		child = SyntaxCSS
	} else if p.tagKind == htmlScript {
		v.Scripts++
		child = SyntaxJavaScript
		if p.dataScript {
			v.DataScripts++
			child = 0
			if p.jsonScript && !s.json.begun {
				child = SyntaxJSON
			}
		}
	}
	p.childStart(s, child, t.to)
}

// Raw-text elements admit an end tag only for their own name. Buffer
// three tokens so that '<' in an expression need not rewind the lexer.
func (p *markupParser) spillRaw(s *SyntaxState) {
	if p.child != 0 {
		if p.rawPrefix > 0 {
			s.stepEmbedded(p.child, p.rawLess)
		}
		if p.rawPrefix > 1 {
			s.stepEmbedded(p.child, p.rawSlash)
		}
		if p.rawPrefix > 2 {
			s.stepEmbedded(p.child, p.rawWord)
		}
	}
	p.rawPrefix = 0
}

func (p *markupParser) raw(s *SyntaxState, t syntaxToken) {
	switch p.rawPrefix {
	case 1:
		if t.key == '/' && t.from == p.rawLess.to {
			p.rawSlash, p.rawPrefix = t, 2
			return
		}
	case 2:
		if t.folded() == p.rawName && t.from == p.rawSlash.to {
			p.rawWord, p.rawPrefix = t, 3
			return
		}
	case 3:
		if t.key == '>' {
			if s.opts.MarkupRelations {
				s.markupRelations.rawBody(p, p.rawLess.from)
			}
			p.childEnd(s, p.rawLess.from, true)
			p.emit(s, RoleRawText, p.childFrom, p.rawLess.from)
			p.from = p.rawLess.from
			p.closing, p.self = true, false
			p.emit(s, RoleDelimiter, p.from, p.rawSlash.to)
			p.emit(s, RoleTagName, p.rawWord.from, p.rawWord.to)
			p.rawPrefix = 0
			p.finishTag(s, t)
			return
		}
		if t.key == '\r' || t.key == '\n' {
			return
		}
	}
	p.spillRaw(s)
	if t.key == '<' {
		p.rawLess, p.rawPrefix = t, 1
		return
	}
	if p.child != 0 {
		s.stepEmbedded(p.child, t)
	}
}

func (p *markupParser) declaration(s *SyntaxState, t syntaxToken) {
	c := t.key
	if p.mode == markCDATA {
		if c == '>' && p.tail == 2 && p.last == t.from {
			p.emit(s, RoleCDATA, p.from, t.to)
			if s.opts.XMLContent && p.depth > 0 && s.xmlContent.cdata && t.to >= p.from+12 {
				s.xmlContent.record(s, p.depth-1, InnerCDATA, p.from+9, t.to-3)
			}
			s.out.Markup.CDATA++
			p.mode = markText
		}
		if c == ']' {
			if p.last != t.from {
				p.tail = 0
			}
			p.tail = min(2, p.tail+1)
		} else {
			p.tail = 0
		}
		return
	}
	if p.mode == markDecl && p.last == t.from {
		switch {
		case t.from == p.from+2 && c == '[':
			p.cdata = 1
		case p.cdata == 1 && t.word("cdata"):
			p.cdata = 2
			if s.opts.XMLContent {
				s.xmlContent.cdata = t.hint&hintLowerCase == 0 && t.from == p.from+3
			}
		case p.cdata == 2 && c == '[':
			p.mode, p.brackets = markCDATA, 0
			if s.opts.Languages&SyntaxXML != 0 {
				p.xml = true
			}
			return
		case t.from == p.from+2 && t.word("doctype"):
			p.doctype = true
			s.out.Markup.Doctypes++
			p.emit(s, RoleDoctype, t.from, t.to)
		default:
			p.cdata = 0
		}
	}
	if p.mode == markComment {
		if c == '>' && p.tail == 2 && p.last == t.from {
			p.emit(s, RoleComment, p.from, t.to)
			s.out.Markup.Comments++
			p.mode = markText
		}
		if c == '-' {
			if p.last != t.from {
				p.tail = 0
			}
			p.tail = min(2, p.tail+1)
		} else {
			p.tail = 0
		}
		return
	}
	if p.declQuote != 0 {
		if uint64(p.declQuote) == c {
			p.declQuote = 0
		}
		return
	}
	switch c {
	case '"', '\'':
		p.declQuote = byte(c)
	case '[':
		p.brackets++
	case ']':
		if p.brackets != 0 {
			p.brackets--
		}
	case '>':
		if p.brackets == 0 && (p.mode != markInstruction || p.tail == '?' && p.last == t.from) {
			s.out.Markup.Declarations++
			p.emit(s, RoleDeclaration, p.from, t.to)
			p.mode = markText
		}
	}
	p.tail = 0
	if c == '?' {
		p.tail = '?'
	}
}

func (p *markupParser) step(s *SyntaxState, t syntaxToken) bool {
	if s.out.Markup.Status&SyntaxDepthLimit != 0 {
		return true
	}
	// Before the first tag only '<' and entity references can
	// consume a standalone token. Keep the adjacency cursor live.
	if p.mode == markText && p.depth == 0 && s.out.Markup.Tags.Count == 0 &&
		t.key != '<' && t.key != '&' && p.entity == 0 {
		p.last = t.to
		return false
	}
	result := p.advance(s, t)
	p.last = t.to
	return result
}

func (p *markupParser) advance(s *SyntaxState, t syntaxToken) bool {
	c := t.key
	space := c == '\n' || c == '\r'
	switch p.mode {
	case markRaw:
		p.raw(s, t)
		return true
	case markQuoted:
		if c == uint64(p.quote) {
			p.endValue(s, t.from)
		} else {
			p.valueToken(s, t)
		}
		return true
	case markBare:
		if t.from == p.last && !space && c != '>' && c != '<' {
			p.valueToken(s, t)
			return true
		}
		p.endValue(s, p.last)
	case markName:
		if t.from == p.last && markNameChar(t) {
			p.tag = (p.tag ^ t.key) * 1099511628211
			p.opaque = true
			if s.opts.HTMLAttributes && p.from == 0 && p.lang(s) == SyntaxHTML {
				s.htmlAttributes.contRootTag(s, t)
			}
			return true
		}
		p.nameEnd(s)
	case markAttribute:
		if t.from == p.last && markNameChar(t) {
			p.attr = 0
			if p.lang(s) == SyntaxHTML {
				if s.opts.HTMLAttributes {
					s.htmlAttributes.contAttr(s, t)
				}
				if s.opts.ResourceRelations {
					s.resources.contAttr(s, t)
				}
			}
			return true
		}
		p.attrNameEnd(s)
	case markLess, markClose:
		if t.from == p.last {
			switch {
			case t.name():
				p.beginTag(s, t)
				return true
			case p.mode == markLess && c == '/':
				p.closing, p.mode = true, markClose
				return true
			case p.mode == markLess && (c == '!' || c == '?'):
				if s.opts.XMLContent && p.depth > 0 {
					s.xmlContent.frames[p.depth-1].mixed = true
				}
				p.flushText(s)
				p.brackets, p.tail, p.declQuote = 0, 0, 0
				p.cdata, p.doctype = 0, false
				p.mode = markBang
				if c == '?' {
					p.mode = markInstruction
					if s.opts.Languages&SyntaxXML != 0 {
						p.xml = true
					}
				}
				return true
			}
		}
		// A '<' separated from the next token may be a comparison.
		if s.opts.XMLContent && p.depth > 0 {
			s.xmlContent.frames[p.depth-1].mixed = true
		}
		if p.depth == 0 {
			s.stepStandalone(syntaxToken{key: '<', from: p.from, to: p.from + 1})
		}
		p.mode = markText
	case markBang, markDash:
		if t.from == p.last && c == '-' {
			if p.mode == markBang {
				p.mode = markDash
			} else {
				p.mode = markComment
			}
			return true
		}
		p.mode = markDecl
		fallthrough
	case markComment, markDecl, markInstruction, markCDATA:
		p.declaration(s, t)
		return true
	}
	if c == '<' {
		if p.mode != markText {
			p.recover(s, p.from, t.from)
			s.out.Markup.Status |= SyntaxPartial
		}
		p.mode, p.from, p.closing = markLess, t.from, false
		return true
	}
	if p.mode == markText {
		if p.depth == 0 && s.out.Markup.Tags.Count == 0 {
			// Standalone entity references occur in editors and quoted
			// documents. Never expand them. A plain ampersand in a query
			// cannot close a reference without the terminating semicolon.
			if c == '&' || p.entity != 0 {
				p.span(s, t)
			}
			return false
		}
		if p.span(s, t) {
			return true
		}
		if p.textEnd == 0 {
			p.textFrom = t.from
		}
		p.textEnd = t.to
		return true
	}
	if space {
		return true
	}
	if p.mode == markEquals {
		if c == '=' {
			p.emit(s, RoleSyntax, t.from, t.to)
			p.mode = markValue
			return true
		}
		p.emit(s, RoleAttribute, p.attrFrom, p.valueEnd)
		if p.lang(s) == SyntaxXML {
			p.recover(s, p.attrFrom, p.valueEnd)
		}
		p.mode = markBetween
	}
	if p.mode == markValue {
		if c != '>' {
			p.startValue(s, t)
			if p.mode == markBare {
				p.valueToken(s, t)
			}
			return true
		}
		p.recover(s, p.attrFrom, t.from)
	}
	switch {
	case c == '>':
		if p.self && p.last != t.from {
			p.recover(s, p.from, t.to)
			p.self = false
		}
		p.finishTag(s, t)
	case c == '/' && !p.closing:
		p.self = true
	case t.name() && !p.closing:
		if p.self {
			p.recover(s, p.from, t.from)
			p.self = false
		}
		p.mode, p.attrFrom, p.attr = markAttribute, t.from, t.folded()
		if p.lang(s) == SyntaxHTML {
			if s.opts.HTMLAttributes {
				s.htmlAttributes.beginAttr(s, t)
			}
			if s.opts.ResourceRelations {
				s.resources.beginAttr(s, t)
			}
		}
	default:
		if s.opts.HTMLAttributes && p.lang(s) == SyntaxHTML && !p.closing && p.mode == markBetween && p.depth == 0 && !s.htmlAttributes.rootFirstAttr {
			s.htmlAttributes.rootGapToken(t)
		}
		p.recover(s, t.from, t.to)
	}
	return true
}

func (p *markupParser) finish(s *SyntaxState) {
	v := &s.out.Markup
	if p.mode == markRaw {
		p.spillRaw(s)
		p.childEnd(s, s.out.Processed, false)
		p.emit(s, RoleRawText, p.childFrom, s.out.Processed)
	} else if p.child != 0 {
		p.childEnd(s, s.out.Processed, false)
	}
	if !s.cut() {
		switch p.mode {
		case markName:
			p.nameEnd(s)
		case markAttribute:
			p.attrNameEnd(s)
		case markText:
			if p.entity == 3 && p.entityFrom == s.out.Request.HeadEnd && p.entityEnd == s.out.Processed &&
				p.entityEnd-p.entityFrom >= 3 && p.entityEnd-p.entityFrom <= 33 && p.lang(s) == SyntaxHTML {
				// A stand-alone "&name" can be a legacy named reference or
				// an unfinished identifier. Do not certify a complete entity.
				v.OpenEntities++
				v.Status |= SyntaxAmbiguous | SyntaxPartial
				p.emit(s, RoleEntity, p.entityFrom, p.entityEnd)
			}
			p.flushText(s)
		case markDecl:
			if p.doctype {
				p.emit(s, RoleDeclaration, p.from, s.out.Processed)
			}
		case markLess:
			if p.depth == 0 {
				s.stepStandalone(syntaxToken{key: '<', from: p.from, to: p.from + 1})
			}
		}
	}
	if p.depth != 0 || p.mode != markText && p.mode != markLess || s.cut() && v.Tags.Count != 0 {
		v.Status |= SyntaxPartial
	}
	if v.Entities > 0 && v.Tags.Count == 0 {
		v.Status |= SyntaxAmbiguous
	}
	local := v.Tags.Count > 0 || v.Declarations > 0 || v.Comments > 0 || v.Doctypes > 0 || v.CDATA > 0 || v.Entities > 0 || v.OpenEntities > 0
	if !local && p.knownName && p.mode >= markName && p.mode <= markBare {
		local = true
		v.Status |= SyntaxAmbiguous
	}
	// In untyped text, a single unknown angle-bracketed word can
	// equally be a generic type. Keep the role and mark uncertainty.
	if p.xml && s.opts.Languages&SyntaxHTML != 0 && v.Elements == 0 && v.Closed == 0 && v.Declarations == 0 && v.CDATA == 0 {
		local = false
	}
	if local {
		v.Language = p.lang(s)
		s.out.Languages |= v.Language
	} else if v.Status != 0 {
		v.Status |= SyntaxAmbiguous
	}
	s.out.Status |= v.Status
	s.out.Depth = max(s.out.Depth, v.Depth)
}
