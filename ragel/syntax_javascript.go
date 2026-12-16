package ragel

// JavaScriptSyntax describes local syntax, not execution. Embedded
// counts only regions with a script context, independent of whether
// their contents formed a complete expression. The limited grammar
// does not resolve bindings, regular expressions or automatic semicolon
// insertion. Anchors are disjoint operators and opening delimiters.
type JavaScriptSyntax struct {
	Status                                                                                          SyntaxStatus
	Depth                                                                                           uint8
	Embedded, EmbeddedRelations, Keywords, Identifiers, Literals, Strings, Templates, Substitutions uint16
	Calls, Members, Arguments, Groups, Blocks, Arrays, Expressions, Statements                      uint16
	Objects, Pairs, Methods, PropertyWrites                                                         uint16
	Operators, Assignments, Arrows, Escapes, Comments, Recoveries                                   uint16
	// NestedCalls counts completed invocations with at least one
	// completed invocation in their arguments. ArgumentCall is the
	// last one inside LastCall, or zero when it has none.
	NestedCalls            uint16
	LastCall, ArgumentCall CallSite
	Longest                uint32
	Anchors                SyntaxPositions
}

type scriptFrame struct {
	start, open, subject, expression, statement       uint32
	pair                                              uint32
	role                                              SyntaxRole
	close, kind                                       byte
	hasExpr, hasStmt, expect, member, binary, control bool
}

type scriptParser struct {
	scriptFrame
	wait, op                                                                               syntaxToken
	end, quoteStart, fragment, escapeAt, dollar, commentAt                                 uint32
	depth, quote, comment                                                                  byte
	active, embedded, escaped, star, strong, called, property, operator, terminal, partial bool
	method, propertyWrite, stringArg, interpolation, object                                bool
}

const (
	jsParen byte = iota + 1
	jsInvoke
	jsBlock
	jsArray
	jsIndex
	jsInterpolation
	jsObject
)

const (
	jsName byte = iota
	jsKeyword
	jsControl
	jsLiteral
	jsThis
)

var jsKinds = map[uint64]byte{
	wordKey("if"): jsControl, wordKey("for"): jsControl, wordKey("while"): jsControl, wordKey("switch"): jsControl, wordKey("catch"): jsControl,
	wordKey("let"): jsKeyword, wordKey("const"): jsKeyword, wordKey("var"): jsKeyword, wordKey("new"): jsKeyword,
	wordKey("function"): jsKeyword, wordKey("return"): jsKeyword, wordKey("class"): jsKeyword, wordKey("else"): jsKeyword,
	wordKey("async"): jsKeyword, wordKey("await"): jsKeyword, wordKey("typeof"): jsKeyword, wordKey("throw"): jsKeyword,
	wordKey("import"): jsKeyword, wordKey("export"): jsKeyword, wordKey("yield"): jsKeyword, wordKey("instanceof"): jsKeyword,
	wordKey("true"): jsLiteral, wordKey("false"): jsLiteral, wordKey("null"): jsLiteral, wordKey("undefined"): jsLiteral,
	wordKey("this"): jsThis, wordKey("super"): jsThis,
}

// A single pending token suffices to capture the receiver or callee
// before the first anchor. Ordinary unstructured text stays dormant.
// The primary view constructs its context only once the first
// expression starts. A fork already has its own context and stack.
func (p *scriptParser) candidate(host *SyntaxState, view *scriptContext, t syntaxToken) {
	replay := false
	if !p.active {
		// Retain the opener until the next token distinguishes a
		// comment from a path or a URI scheme separator.
		comment := p.wait.key == '/' && p.wait.to == t.from && (t.key == '/' || t.key == '*')
		if !comment {
			switch t.key {
			case '/':
				if p.wait.key == ':' && p.wait.to == t.from {
					p.wait = syntaxToken{}
					return
				}
				p.wait = t
				return
			case '(', '[', '{', '.', '=', 96:
			default:
				if !t.name() || lookupKeyword(t.key).js == jsName {
					p.wait = t
					return
				}
			}
		}
		p.active = true
		replay = comment || p.wait.name() || p.wait.number()
	}
	if view == nil {
		primary := host.scriptContext()
		view = &primary
	}
	if replay {
		p.step(view, p.wait)
	}
	p.step(view, t)
}

func (p *scriptParser) emit(s *scriptContext, role SyntaxRole, from, to uint32) {
	if from < to && s.host != nil {
		s.host.event(SyntaxJavaScript, role, from, to, p.depth)
	}
}
func (p *scriptParser) recover(s *scriptContext, from, to uint32) {
	v := s.out
	if s.scriptRelations != nil {
		s.scriptRelations.recovery(p)
	}
	v.Recoveries++
	v.Status |= SyntaxError
	p.emit(s, RoleRecovery, from, to)
	p.partial = true
}

func (p *scriptParser) begin(at uint32) {
	if !p.hasStmt {
		p.statement = at
		p.hasStmt = true
	}
	if !p.hasExpr {
		p.expression = at
		p.hasExpr = true
	}
}

func (p *scriptParser) receive(s *scriptContext, role SyntaxRole, a, b uint32) {
	v := s.out
	if p.member {
		v.Members++
		p.property = true
		p.emit(s, RoleMember, p.subject, b)
		p.member = false
		role = RoleMember
	} else {
		if p.role == RoleIdentifier && role == RoleIdentifier && !p.expect {
			p.hasExpr = false
		}
		p.subject = a
	}
	p.begin(a)
	p.end, p.role, p.expect = b, role, false
	if s.scriptRelations != nil {
		s.scriptRelations.atom(p, role, a, b)
	}
}

func (p *scriptParser) reduce(s *scriptContext, statement bool, end uint32) {
	v := s.out
	if p.hasExpr && !p.expect && !p.member {
		if p.pair != 0 {
			v.Pairs++
			p.emit(s, RolePair, p.pair-1, p.end)
		}
		if p.binary {
			v.Expressions++
			p.emit(s, RoleExpression, p.expression, p.end)
		}
		if p.kind == jsInvoke {
			v.Arguments++
		}
		v.Longest = max(v.Longest, p.end-p.expression)
	} else if p.expect || p.member {
		p.partial = true
	}
	p.hasExpr, p.binary, p.expect, p.member = false, false, false, false
	p.pair = 0
	if statement {
		if p.hasStmt {
			p.emit(s, RoleStatement, p.statement, end)
			v.Statements++
		}
		p.hasStmt, p.control = false, false
	}
	p.role = RoleUnknown
}

func (p *scriptParser) push(s *scriptContext, t syntaxToken, kind, close byte) {
	v := s.out
	if int(p.depth) >= s.maxDepth {
		v.Status |= SyntaxDepthLimit | SyntaxPartial
		return
	}
	start := t.from
	if kind == jsInvoke || kind == jsIndex {
		start = p.subject
	}
	if kind == jsInterpolation {
		start = p.quoteStart
	}
	p.emit(s, RoleDelimiter, t.from, t.to)
	v.Anchors.add(t.from, t.to)
	if s.scriptRelations != nil {
		s.scriptRelations.push(p, t, kind)
	}
	s.scriptStack[p.depth] = p.scriptFrame
	p.depth++
	v.Depth = max(v.Depth, p.depth)
	p.scriptFrame = scriptFrame{start: start, open: t.from, kind: kind, close: close}
	p.end = t.to
}

func (p *scriptParser) pop(s *scriptContext, t syntaxToken) {
	if p.depth == 0 || p.close != byte(t.key) {
		p.recover(s, t.from, t.to)
		return
	}
	v := s.out
	start, open, kind := p.start, p.open, p.kind
	if s.scriptRelations != nil {
		s.scriptRelations.pop(p, t)
	}
	p.reduce(s, kind == jsBlock, p.end)
	p.depth--
	p.scriptFrame = s.scriptStack[p.depth]
	p.emit(s, RoleDelimiter, t.from, t.to)
	role := RoleExpression
	switch kind {
	case jsInvoke:
		p.method = p.method || p.role == RoleMember
		if p.role == RoleMember {
			v.Methods++
		}
		role = RoleCall
		p.called = true
		v.Calls++
		v.call(start, open, t.to)
		if p.embedded {
			s.host.markup.addCall(s.host, start, open, t.to, p.depth)
		}
		p.emit(s, RoleArguments, open, t.to)
	case jsIndex:
		role = RoleMember
		p.property = true
		v.Members++
	case jsBlock:
		role = RoleBlock
		v.Blocks++
	case jsObject:
		role = RoleObject
		v.Objects++
		p.object = true
	case jsArray:
		role = RoleArray
		v.Arrays++
	case jsInterpolation:
		v.Substitutions++
		p.interpolation = true
		p.emit(s, RoleExpression, open, t.to)
		p.quote, p.quoteStart, p.fragment = 96, start, t.to
		p.end = t.to
		return
	default:
		v.Groups++
	}
	p.emit(s, role, start, t.to)
	p.control = false
	if role == RoleBlock {
		p.end = t.to
		p.reduce(s, true, t.to)
	} else {
		p.receive(s, role, start, t.to)
	}
}

func (p *scriptParser) stringToken(s *scriptContext, t syntaxToken) {
	v := s.out
	c := t.key
	if p.escaped {
		p.escaped = false
		if t.from == p.escapeAt+1 {
			p.emit(s, RoleEscape, p.escapeAt, min(t.from+1, t.to))
			return
		}
	}
	if p.dollar != 0 {
		prev := p.dollar
		p.dollar = 0
		if c == '{' && t.from == prev {
			p.emit(s, RoleLiteral, p.fragment, prev-1)
			p.push(s, syntaxToken{key: c, from: prev - 1, to: t.to}, jsInterpolation, '}')
			p.quote = 0
			return
		}
	}
	switch {
	case c == '\\':
		v.Escapes++
		p.escapeAt, p.escaped = t.from, true
	case c == '$' && p.quote == 96:
		p.dollar = t.to
	case c == uint64(p.quote):
		v.Strings++
		if p.kind == jsInvoke {
			p.stringArg = true
		}
		v.Literals++
		if p.quote == 96 {
			v.Templates++
		}
		p.emit(s, RoleLiteral, p.fragment, t.from)
		p.emit(s, RoleDelimiter, t.from, t.to)
		p.emit(s, RoleLiteral, p.quoteStart, t.to)
		p.receive(s, RoleLiteral, p.quoteStart, t.to)
		p.quote = 0
	case (c == '\r' || c == '\n') && p.quote != 96:
		p.recover(s, p.quoteStart, t.from)
		p.quote = 0
	}
}

func (p *scriptParser) opEnd(s *scriptContext) {
	x := p.op
	p.op = syntaxToken{}
	v := s.out
	if x.key == '=' && x.to == x.from+1 {
		v.Assignments++
		p.propertyWrite = p.propertyWrite || p.role == RoleMember
		if p.role == RoleMember {
			v.PropertyWrites++
		}
	}
	v.Operators++
	if s.scriptRelations != nil {
		s.scriptRelations.operator(p, x)
	}
	v.Anchors.add(x.from, x.to)
	p.emit(s, RoleOperator, x.from, x.to)
	p.operator = true
	p.binary = p.hasExpr
	p.expect = true
	p.role = RoleOperator
	p.end = x.to
}

func (p *scriptParser) step(s *scriptContext, t syntaxToken) {
	v := s.out
	if v.Status&SyntaxDepthLimit != 0 {
		return
	}
	c := t.key
	if p.quote != 0 {
		p.stringToken(s, t)
		return
	}
	if p.comment != 0 {
		if p.comment == '/' {
			if c == '\n' || c == '\r' {
				p.emit(s, RoleComment, p.commentAt, t.from)
				p.comment = 0
			}
		} else {
			if p.star && c == '/' && p.end == t.from {
				p.emit(s, RoleComment, p.commentAt, t.to)
				p.comment = 0
			}
			p.star = c == '*'
			p.end = t.to
		}
		return
	}
	if x := p.op; x.key != 0 {
		if t.from == x.to {
			switch {
			case x.key == '/' && (c == '/' || c == '*'):
				p.op = syntaxToken{}
				p.commentAt, p.comment = x.from, byte(c)
				p.star = false
				v.Comments++
				return
			case x.key == '=' && c == '>' && x.to == x.from+1:
				v.Arrows++
				p.strong = true
				p.op.to = t.to
				p.opEnd(s)
				if s.scriptRelations != nil {
					s.scriptRelations.frames[p.depth].compound = ScriptFunction
				}
				return
			case x.key == '?' && c == '.':
				p.op = syntaxToken{}
				p.member = p.hasExpr
				p.emit(s, RoleDelimiter, x.from, t.to)
				return
			case c == '=' && x.to-x.from < 3 || c == x.key && (c == '&' || c == '|' || c == '?' || c == '+' || c == '-') && x.to == x.from+1:
				p.op.to = t.to
				return
			}
		}
		p.opEnd(s)
	}
	if s.scriptRelations != nil {
		s.scriptRelations.next(p, t)
	}
	switch c {
	case '\r', '\n':
		return
	case '\'', '"', 96:
		p.quote = byte(c)
		p.quoteStart, p.fragment = t.from, t.to
		p.emit(s, RoleDelimiter, t.from, t.to)
	case '(', '[', '{':
		kind, close := byte(jsParen), byte(')')
		if c == '{' {
			kind, close = jsBlock, '}'
		}
		if c == '[' {
			kind, close = jsArray, ']'
		}
		if !p.control && (p.role == RoleIdentifier || p.role == RoleMember || p.role == RoleCall || p.role == RoleExpression || p.role == RoleLiteral) {
			if c == '(' {
				kind = jsInvoke
			}
			if c == '[' {
				kind = jsIndex
			}
		}
		p.push(s, t, kind, close)
	case ')', ']', '}':
		p.pop(s, t)
	case '.':
		p.emit(s, RoleDelimiter, t.from, t.to)
		if p.hasExpr && !p.expect {
			p.member = true
			v.Anchors.add(t.from, t.to)
		}
	case ',', ';', ':':
		// A key followed by a colon refines an unresolved brace.
		// Keep nested values in a child frame until their own close.
		if c == ':' && (p.kind == jsBlock || p.kind == jsObject) && p.hasExpr && !p.binary && p.pair == 0 &&
			(p.role == RoleIdentifier || p.role == RoleLiteral) {
			p.kind = jsObject
			p.pair = p.expression + 1
			p.emit(s, RoleKey, p.expression, p.end)
			p.emit(s, RoleDelimiter, t.from, t.to)
			p.hasExpr, p.hasStmt, p.expect = false, false, true
			p.role = RoleDelimiter
			p.end = t.to
			return
		}
		if c == ';' {
			p.terminal = true
		}
		p.reduce(s, c == ';', t.to)
		p.emit(s, RoleDelimiter, t.from, t.to)
		p.end = t.to
	case '+', '-', '*', '/', '%', '<', '>', '=', '!', '?', '|', '&', '^', '~':
		p.op = t
	default:
		switch {
		case t.name() || c == '$':
			kind := lookupKeyword(c).js
			if p.member {
				kind = jsName
			}
			switch kind {
			case jsControl, jsKeyword:
				v.Keywords++
				if s.scriptRelations != nil {
					s.scriptRelations.keyword(p, t)
				}
				p.strong = true
				p.control = kind == jsControl
				p.emit(s, RoleKeyword, t.from, t.to)
				p.role = RoleKeyword
				p.hasExpr = false
				if !p.hasStmt {
					p.hasStmt = true
					p.statement = t.from
				}
				p.end = t.to
			case jsLiteral:
				v.Literals++
				p.emit(s, RoleLiteral, t.from, t.to)
				p.receive(s, RoleLiteral, t.from, t.to)
			case jsThis:
				p.emit(s, RoleSyntax, t.from, t.to)
				p.receive(s, RoleIdentifier, t.from, t.to)
			default:
				v.Identifiers++
				p.emit(s, RoleIdentifier, t.from, t.to)
				p.receive(s, RoleIdentifier, t.from, t.to)
			}
		case t.number():
			// A decimal or protocol version is not a dotted property.
			p.member = false
			v.Literals++
			p.emit(s, RoleLiteral, t.from, t.to)
			p.receive(s, RoleLiteral, t.from, t.to)
			if s.scriptRelations != nil {
				f := &s.scriptRelations.frames[p.depth]
				f.kind, f.callee = ScriptNumber, ScriptNumber
			}
		default:
			p.recover(s, t.from, t.to)
		}
	}
}

func (p *scriptParser) finish(s *scriptContext, end uint32, complete bool) {
	if !p.active {
		return
	}
	v := s.out
	if complete && v.Status&SyntaxDepthLimit == 0 {
		if p.op.key != 0 {
			p.opEnd(s)
		}
		if p.comment == '/' {
			p.emit(s, RoleComment, p.commentAt, end)
			p.comment = 0
		}
	}
	if !complete || p.depth != 0 || p.quote != 0 || p.comment != 0 || p.expect || p.member {
		p.partial = true
	} else {
		p.reduce(s, true, p.end)
	}
	relation := p.called || p.property || p.operator
	if p.embedded && relation {
		v.EmbeddedRelations++
	}
	switch {
	case p.embedded && relation, p.strong && (relation || p.terminal || p.partial || p.object),
		p.method, p.called && p.terminal && p.stringArg, p.propertyWrite && p.terminal, p.interpolation:
		if s.host != nil {
			s.host.out.Languages |= SyntaxJavaScript
		}
	case relation || p.strong || p.embedded || p.member || p.depth != 0:
		v.Status |= SyntaxAmbiguous
	default:
		return
	}
	if p.partial {
		v.Status |= SyntaxPartial
	} else if relation || p.strong {
		v.Status |= SyntaxComplete
	}
}
