package ragel

import "strings"

// SQLSyntax describes local relations. A recognized clause in a quoted
// example has no implication for execution or intent. Counts are bounded
// by MaxSyntaxTokens. Positions include disjoint tokens except comments;
// Anchors include only the keywords and operators within them.
type SQLSyntax struct {
	Status                                                                     SyntaxStatus
	Depth                                                                      uint8
	Keywords, Identifiers, Literals, QuotedNames, Comments, Operators          uint16
	Clauses, LinkedClauses, Comparisons, BooleanLinks, Calls, QualifiedNames   uint16
	Groups, Lists, Terminators, Transitions, Recoveries, Statements, Arguments uint16
	Projections, Aliases, Casts, TypedCalls, PrefixClauses, BrokenScopes       uint16
	Longest                                                                    uint32
	Positions, Anchors                                                         SyntaxPositions
	Bindings                                                                   SQLBindings
	Flow                                                                       SQLValueFlow
	Pairs                                                                      SQLComparisonFlow
}

// Save the containing operand and comparison while reducing a nested
// expression. All offsets are in this one field, in this one track.
type sqlFrame struct {
	start, clauseAt, statementAt, termAt, exprAt, left, comparisonAt uint32
	kind                                                             SyntaxRole
	clause, previous, statement                                      byte
	hasOperand, expect, compared, hasTerm, hasExpr, linked           bool
	alias, casting                                                   bool
	function, facts                                                  byte
	nested, literalLeft                                              bool
	sourceAt, sourceEnd                                              uint32
	flow                                                             sqlFlowFrame
	pair                                                             sqlComparisonFrame
}

type sqlParser struct {
	sqlFrame
	depth                     uint8
	quote                     byte
	escaped, closed           bool
	startQuote, quoteEnd, end uint32
	pending                   syntaxToken
	run                       uint32
	role                      SyntaxRole
	callClass                 byte
	callRole, sigil           byte
	sigEnd                    uint32
	integerEnd, fractionAt    uint32
	joinAt, beforeJoin        uint32
	implicitName, nonValue    bool
	comparisonPrefix          byte
	beforeJoinRole            SyntaxRole
}

const (
	sqlSelect byte = iota + 1
	sqlSource
	sqlPredicate
	sqlJoin
	sqlList
	sqlMutation
	sqlCombine
	sqlLogical
	sqlComparison
	sqlModifier
	sqlLiteral
	sqlFunction
	sqlCast
	sqlWith
)

// Only words representable by the shared lexer can be table keys.
// No language-specific matching pass over the input is necessary.
var sqlWords = func() map[uint64]byte {
	m := make(map[uint64]byte)
	for kind, words := range map[byte]string{
		sqlSelect:     "select",
		sqlSource:     "from into",
		sqlPredicate:  "where having on",
		sqlJoin:       "join",
		sqlList:       "order group limit offset returning values set",
		sqlMutation:   "update delete insert merge alter create drop truncate replace",
		sqlCombine:    "union intersect except",
		sqlLogical:    "and or",
		sqlComparison: "is like in between regexp ilike rlike",
		sqlModifier:   "as distinct all by not inner outer left right cross asc desc with exists case when then else end",
		sqlLiteral:    "true false null",
		sqlFunction:   "count sum avg min max coalesce nullif substring trim upper lower charlength extract position concat round abs length substr",
		sqlCast:       "cast convert",
	} {
		for _, w := range strings.Fields(words) {
			m[wordKey(w)] = kind
		}
	}
	return m
}()

func sqlLinked(prev, cur byte) bool {
	switch cur {
	case sqlSelect:
		return prev == sqlCombine || prev == sqlSource
	case sqlSource:
		return prev == sqlSelect || prev == sqlMutation
	case sqlPredicate:
		return prev == sqlSource || prev == sqlJoin || prev == sqlList || prev == sqlPredicate
	case sqlJoin:
		return prev == sqlSource || prev == sqlPredicate || prev == sqlJoin
	case sqlList:
		return prev == sqlSelect || prev == sqlSource || prev == sqlPredicate || prev == sqlList || prev == sqlMutation
	case sqlCombine:
		return prev != 0 && prev != sqlCombine
	}
	return false
}

func (p *sqlParser) emit(s *SyntaxState, role SyntaxRole, a, b uint32) {
	s.event(SyntaxSQL, role, a, b, p.depth)
}

func (p *sqlParser) closeTerm(s *SyntaxState) bool {
	bound := false
	if p.compared && !p.expect {
		s.out.SQL.Comparisons++
		bound = p.closeComparison(s)
		p.compareOperands(&s.out.SQL.Bindings)
		if p.literalLeft && p.role == RoleLiteral {
			s.out.SQL.Bindings.LiteralComparisons++
		}
		s.out.SQL.Status |= SyntaxComplete
		p.emit(s, RoleExpression, p.comparisonAt, p.end)
		p.linked = true
	}
	p.compared = false
	if p.hasTerm && !p.expect {
		switch {
		case p.clause == sqlSelect:
			p.projectTerm(&s.out.SQL.Flow)
			p.emit(s, RoleTerm, p.termAt, p.end)
		case p.clause == sqlSource || p.clause == sqlJoin:
			// A qualified or aliased relation spans all of its names.
			if (p.termAt < p.left || p.role == RoleExpression) && !p.target() {
				p.emit(s, RoleReference, p.termAt, p.end)
			}
		case p.kind == RoleCall:
			if p.role == RoleIdentifier && p.left == p.termAt && p.clause == 0 && !p.flow.wrapped {
				p.flow.columns++
			}
			p.emit(s, RoleArgument, p.termAt, p.end)
			s.out.SQL.Arguments++
		}
	}
	p.hasTerm = false
	p.flow.root = 0
	p.flow.wrapped = false
	p.facts &^= sqlTermFacts
	p.resetComparison(s)
	return bound
}

func (p *sqlParser) closeClause(s *SyntaxState) {
	p.closeTerm(s)
	if p.clause == 0 {
		return
	}
	v := &s.out.SQL
	if p.hasOperand && !p.expect {
		if s.opts.SQLRelations {
			s.relations.closeClause(p)
		}
		v.Clauses++
		if sqlLinked(p.previous, p.clause) {
			v.LinkedClauses++
		}
		v.Status |= SyntaxComplete
		if p.hasExpr && p.clause == sqlSelect {
			p.emit(s, RoleExpression, p.exprAt, p.end)
		}
		// A source can own subsequent joins, filters and ordering
		// clauses. Keep one pending span at this scope.
		switch {
		case p.clause == sqlMutation && (p.statement == sqlTable || p.statement == sqlView || p.statement == sqlDDL):
			p.emit(s, RoleDeclaration, p.clauseAt, p.end)
		case p.target(), p.clause == sqlMutation && (p.statement == sqlInsert || p.statement == sqlUpdate):
			// The operation owns the target and the following values
			// or query. Its end is known only at statement close.
		case p.clause == sqlSource:
			if p.previous == sqlSelect && p.flow.named {
				v.Flow.SourcedComputations += p.flow.pending
			}
			p.sourceAt, p.sourceEnd = p.clauseAt, p.end
		default:
			p.emit(s, RoleClause, p.clauseAt, p.end)
			if p.sourceEnd != 0 && (p.clause == sqlJoin || p.clause == sqlPredicate || p.clause == sqlList) {
				p.sourceEnd = p.end
			}
		}
		p.previous = p.clause
	} else {
		p.previous = 0
		v.Status |= SyntaxPartial
		if p.end > p.clauseAt {
			p.emit(s, RoleRecovery, p.clauseAt, p.end)
			v.Recoveries++
		}
	}
	if p.clause != sqlSelect || p.previous != sqlSelect {
		p.flow.pending = 0
	}
	p.flow.named = false
	p.clause = 0
	p.hasOperand, p.hasExpr, p.linked, p.alias = false, false, false, false
}

func (p *sqlParser) closeSource(s *SyntaxState) {
	if p.sourceEnd != 0 {
		if s.opts.SQLRelations {
			s.relations.scope(p.depth, SQLSource, p.sourceAt, p.sourceEnd)
		}
		p.emit(s, RoleClause, p.sourceAt, p.sourceEnd)
		p.sourceEnd = 0
	}
}

func (p *sqlParser) closeStatement(s *SyntaxState) {
	p.closeClause(s)
	p.closeSource(s)
	if p.statement == sqlWith {
		// A finished subquery supplies local evidence, but a WITH clause
		// ending there still lacks its outer statement. Do not classify a
		// sentence starting with "with" as a broken query.
		if p.alias && p.role == RoleExpression {
			s.out.SQL.Status |= SyntaxPartial
			s.out.SQL.Recoveries++
			p.emit(s, RoleRecovery, p.statementAt, p.end)
		}
		return
	}
	if p.statement != 0 && p.previous != 0 && !p.expect {
		if p.statement == sqlInsert || p.statement == sqlUpdate {
			p.emit(s, RoleClause, p.statementAt, p.end)
		}
		p.emit(s, RoleStatement, p.statementAt, p.end)
		if s.opts.SQLRelations {
			s.relations.scope(p.depth, SQLStatement, p.statementAt, p.end)
		}
		s.out.SQL.Statements++
	}
}

func (p *sqlParser) lex(s *SyntaxState, role SyntaxRole, start, end uint32) {
	v := &s.out.SQL
	v.Positions.add(start, end)
	if role == RoleKeyword || role == RoleOperator {
		v.Anchors.add(start, end)
	}
	p.emit(s, role, start, end)
	if p.role == RoleUnknown {
		p.run = start
	} else {
		v.Transitions++
	}
	p.role, p.end = role, end
	p.comparisonPrefix = 0
	p.callClass = 0
	p.callRole = 0
	p.beforeJoin = 0
	p.implicitName = false
	p.nonValue = false
	v.Longest = max(v.Longest, end-p.run)
}

func (p *sqlParser) accept(start uint32) {
	if !p.hasTerm {
		p.hasTerm = true
		p.termAt = start
	}
	if !p.hasExpr {
		p.hasExpr = true
		p.exprAt = start
	}
	p.expect, p.hasOperand = false, true
	p.left = start
}

func (p *sqlParser) operand(s *SyntaxState, role SyntaxRole, start, end uint32) {
	v := &s.out.SQL
	if p.compared && !p.expect {
		p.literalLeft = false
	}
	// In a projection or a source, a name following an operand can
	// introduce a binding. Keep its lexical span and the containing
	// term, but don't claim another field read for the binding name.
	implicit := false
	if role == RoleIdentifier && p.hasTerm && !p.expect &&
		(p.clause == sqlSelect || p.clause == sqlSource || p.clause == sqlJoin) {
		switch p.role {
		case RoleIdentifier, RoleCall, RoleLiteral, RoleParameter, RoleExpression:
			implicit = true
		}
	}
	if implicit && p.clause == sqlSelect && p.pair.left != RoleUnknown {
		// A bare projection alias closes the value just as AS does.
		// It cannot become the left operand of another comparison.
		p.comparisonBoundary(s)
		p.pair.current = RoleExpression
	} else {
		p.pair.operand(role, p.role == RoleMember)
	}
	binding := p.alias && !p.casting
	if p.clause == sqlSource && !p.hasOperand && role == RoleIdentifier && !p.flow.wrapped {
		p.flow.named = true
	}
	if p.alias {
		if role == RoleIdentifier {
			if p.casting {
				v.Casts++
			} else {
				v.Aliases++
			}
		}
		p.alias = false
	}
	// Adjacent unconstrained names are common in prose. They are not
	// evidence of an indefinitely long contiguous expression.
	if p.role == RoleIdentifier && role == RoleIdentifier && !p.expect {
		p.role = RoleUnknown
	}
	at := start
	if p.role == RoleMember && role == RoleIdentifier {
		at = p.left
		v.QualifiedNames++
		if p.clause == sqlSource || p.clause == sqlJoin {
			v.Bindings.QualifiedSources++
		}
		p.emit(s, RoleMember, at, end)
	}
	p.accept(at)
	switch role {
	case RoleLiteral, RoleParameter:
		v.Literals++
	case RoleIdentifier:
		v.Identifiers++
		if !binding && !implicit && p.statement != sqlWith && p.kind != RoleDeclaration {
			p.emit(s, RoleReference, at, end)
		}
	}
	p.lex(s, role, start, end)
	p.implicitName = implicit
	p.nonValue = binding || implicit && (p.clause == sqlSource || p.clause == sqlJoin)
}

func (p *sqlParser) flushQuote(s *SyntaxState) {
	q := p.quote
	p.quote = 0
	p.closed = false
	if q == '\'' {
		p.operand(s, RoleLiteral, p.startQuote, p.quoteEnd)
	} else {
		s.out.SQL.QuotedNames++
		p.operand(s, RoleIdentifier, p.startQuote, p.quoteEnd)
	}
}

func (p *sqlParser) operator(s *SyntaxState, t syntaxToken, comparison bool) {
	p.flow.wrap()
	v := &s.out.SQL
	v.Operators++
	if !comparison {
		p.literalLeft = false
		p.pair.current = RoleExpression
	}
	switch p.role {
	case RoleIdentifier, RoleLiteral, RoleParameter, RoleCall, RoleExpression:
		if comparison {
			if p.compared {
				// The lexical stream may still be inside a CASE term.
				// Preserve the local side through its bookkeeping.
				pair := p.pair
				p.pair.current = RoleExpression
				p.closeTerm(s)
				p.flow.wrap()
				p.pair = pair
			}
			p.startComparison(s, t)
			p.comparisonAt = p.left
			p.compared = true
			p.literalLeft = p.role == RoleLiteral && p.hasTerm && p.left == p.termAt
		}
		p.expect = true
	default:
		if comparison {
			p.pair.current = RoleExpression
			v.Status |= SyntaxPartial
		}
	}
	p.lex(s, RoleOperator, t.from, t.to)
	if comparison && p.compared && t.word("is") {
		p.comparisonPrefix = sqlIs
	}
}

// A join modifier may also be a function name. Defer its boundary
// until JOIN. An intervening token clears the pending start in lex.
func (p *sqlParser) joinWord(s *SyntaxState, t syntaxToken, kind byte) bool {
	if !p.hasOperand || p.expect || (p.clause != sqlSource && p.clause != sqlJoin && p.clause != sqlPredicate) {
		return false
	}
	switch {
	case kind == sqlJoin && p.role == RoleKeyword && p.beforeJoin != 0:
		// Close the preceding source just before the first modifier.
		p.end, p.role = p.beforeJoin, p.beforeJoinRole
		return false
	case kind == sqlModifier && (t.word("left") || t.word("right") || t.word("inner") || t.word("outer") || t.word("cross")),
		kind == 0 && (t.word("full") || t.word("natural")):
		from, end := p.joinAt, p.beforeJoin
		if p.role != RoleKeyword || end == 0 {
			from, end = t.from, p.end
			p.beforeJoinRole = p.role
		}
		s.out.SQL.Keywords++
		p.lex(s, RoleKeyword, t.from, t.to)
		p.joinAt, p.beforeJoin = from, end
		return true
	case p.clause == sqlJoin && (t.word("on") || t.word("using")):
		// A join owns its predicate. End the relation now and keep the
		// outer span through the final condition or USING list.
		p.closeTerm(s)
		p.clause = sqlPredicate
		if s.opts.SQLRelations {
			s.relations.clause(p.depth, p.clause, t)
		}
		p.hasOperand, p.hasExpr, p.alias, p.linked = false, false, false, false
		s.out.SQL.Keywords++
		p.lex(s, RoleKeyword, t.from, t.to)
		return true
	}
	return false
}

func (p *sqlParser) step(s *SyntaxState, t syntaxToken) {
	v := &s.out.SQL
	if v.Status&SyntaxDepthLimit != 0 {
		return
	}
	c := t.key
	// Delay a possible closing quote by one token for doubled quotes.
	if p.quote != 0 {
		switch p.quote {
		case '\n':
			if c != '\n' && c != '\r' {
				return
			}
			p.emit(s, RoleComment, p.startQuote, t.from)
			p.quote = 0
		case '*':
			if c == '/' && p.quoteEnd == t.from {
				p.emit(s, RoleComment, p.startQuote, t.to)
				p.quote = 0
			}
			p.quoteEnd = 0
			if c == '*' {
				p.quoteEnd = t.to
			}
			return
		default:
			switch {
			case p.closed:
				if c == uint64(p.quote) && p.quoteEnd == t.from {
					p.closed = false
					return
				}
				p.flushQuote(s)
			case p.escaped:
				p.escaped = false
				if p.quoteEnd == t.from {
					return
				}
				fallthrough
			default:
				if c == '\\' {
					p.escaped = true
					p.quoteEnd = t.to
				}
				if c == uint64(p.quote) {
					p.closed = true
					p.quoteEnd = t.to
				}
				return
			}
		}
	}
	if c == '@' || p.sigil != 0 {
		p.variable(&v.Bindings, t)
	}
	if x := p.pending; x.key != 0 {
		p.pending = syntaxToken{}
		if x.to == t.from {
			if x.key == '-' && c == '-' || x.key == '/' && c == '*' {
				p.quote = '\n'
				if c == '*' {
					p.quote = '*'
				}
				p.startQuote = x.from
				p.quoteEnd = 0
				v.Comments++
				return
			}
			if (x.key == '<' || x.key == '>' || x.key == '!' || x.key == '=') && (c == '=' || x.key == '<' && c == '>') {
				if c == '>' {
					x.key = '!' // <> and != share a comparison class
				}
				x.to = t.to
				p.operator(s, x, true)
				return
			}
		}
		p.operator(s, x, x.key != '-' && x.key != '/')
	}
	if p.comparisonPrefix != 0 && c != '\r' && c != '\n' && c != '-' && c != '/' && p.continueComparison(s, t) {
		return
	}
	// A lexer word cannot be punctuation. Only after pending operators,
	// sigils, comparison prefixes and quotes are resolved can an ordinary
	// identifier take the direct operand path.
	if c&lexWord == 0 {
		p.symbol(s, t)
		return
	}
	if t.number() {
		start := p.left
		p.operand(s, RoleLiteral, t.from, t.to)
		if p.fractionAt != 0 && p.fractionAt == t.from {
			p.pair.current = RoleLiteral
			if s.opts.SQLRelations {
				f := &s.relations.frames[p.depth]
				f.decimalFrom, f.decimalTo = start, t.to
			}
		} else {
			p.integerEnd = t.to
		}
		return
	}
	word := t.folded()
	if !sqlWordAnchor(word) {
		p.operand(s, RoleIdentifier, t.from, t.to)
		return
	}
	p.keyword(s, t, word)
}

func (p *sqlParser) symbol(s *SyntaxState, t syntaxToken) {
	v, c := &s.out.SQL, t.key
	switch c {
	case '\r', '\n':
		return
	case '\'', '"', 96:
		p.startQuote, p.quote = t.from, byte(c)
		return
	case '-', '/', '<', '>', '!', '=':
		p.pending = t
		return
	case '+', '%', '|', '&', '^', ':':
		p.operator(s, t, false)
		return
	case '*':
		if (p.clause == sqlSelect || p.kind == RoleCall) && !p.hasTerm || p.role == RoleMember {
			start := t.from
			if p.role == RoleMember {
				start = p.left
				v.QualifiedNames++
			}
			p.emit(s, RoleReference, start, t.to)
			v.Operators++
			p.operand(s, RoleOperator, t.from, t.to)
			p.left = start
		} else {
			p.operator(s, t, false)
		}
		return
	case '(':
		if int(p.depth) == s.opts.MaxDepth {
			v.Status |= SyntaxDepthLimit | SyntaxPartial
			return
		}
		kind, start := RoleExpression, t.from
		cast := p.callClass == sqlCast
		if p.definitionList() {
			kind = RoleDeclaration
		} else if p.role == RoleIdentifier || cast || p.role == RoleKeyword && p.callRole == sqlSliceFn {
			kind, start = RoleCall, p.left
			if p.implicitName {
				// An opening parenthesis resolves a possible bare alias
				// as a callee (for example, a lateral table function).
				p.emit(s, RoleReference, start, p.end)
			}
			if p.callClass != 0 {
				v.TypedCalls++
			}
		}
		function := p.callRole
		nonValue := p.nonValue || cast || p.statement == sqlDDL || p.kind == RoleDeclaration
		if p.clause == sqlSource && kind == RoleCall && p.left == p.termAt {
			p.flow.named = false
		}
		inherited := kind == RoleExpression && p.predicateScope()
		if s.opts.SQLRelations {
			s.relations.push(p.depth, inherited)
		}
		p.lex(s, RoleDelimiter, t.from, t.to)
		s.sqlStack[p.depth] = p.sqlFrame
		p.depth++
		v.Depth = max(v.Depth, p.depth)
		p.sqlFrame = sqlFrame{kind: kind, start: start, casting: cast, function: function}
		p.pair.inherited = inherited
		p.flow.nonValue = nonValue
		return
	case ')':
		if p.depth == 0 {
			v.Recoveries++
			if v.Keywords > 0 || v.Comparisons > 0 {
				v.Status |= SyntaxError
			}
			p.emit(s, RoleRecovery, t.from, t.to)
			p.role = RoleUnknown
			p.expect, p.compared = false, false
			return
		}
		start, kind, compound := p.start, p.kind, p.casting || p.statement == sqlSelect
		valid := !p.expect && (p.hasOperand || kind == RoleCall)
		if valid && kind == RoleCall {
			p.closeCall(&v.Bindings)
		}
		facts, nested := p.resultFacts(), p.nested || kind == RoleCall
		p.closeStatement(s)
		if valid && s.opts.SQLRelations {
			switch {
			case kind == RoleCall:
				s.relations.scope(p.depth, SQLCall, start, t.to)
			case kind == RoleExpression && p.statement == sqlSelect:
				s.relations.scope(p.depth, SQLSubquery, start, t.to)
			case kind == RoleExpression:
				s.relations.scope(p.depth, SQLGroup, start, t.to)
			}
		}
		columns, nonValue := p.flow.columns, p.flow.nonValue
		p.lex(s, RoleDelimiter, t.from, t.to)
		p.depth--
		p.sqlFrame = s.sqlStack[p.depth]
		if valid {
			p.facts |= facts
			p.nested = p.nested || nested
			p.accept(start)
			v.Groups++
			if kind == RoleCall {
				if compound {
					// A conversion or a query directly inside this frame
					// (as in ANY (SELECT ...)) is a compound operand.
					// Comparisons inside it stay in their own scope.
					p.pair.current = RoleExpression
				} else {
					p.pair.call()
				}
				v.Calls++
				if !nonValue {
					p.projectCall(&v.Flow, start, columns)
				}
			} else {
				p.pair.current = RoleExpression
			}
			p.emit(s, kind, start, t.to)
			p.role = kind
		} else {
			v.Status |= SyntaxPartial
			p.pair.current = RoleExpression
			p.role = RoleUnknown
		}
		return
	case ',':
		if p.hasOperand {
			v.Lists++
		}
		p.closeTerm(s)
		p.expect = true
		p.lex(s, RoleDelimiter, t.from, t.to)
		return
	case ';':
		p.closeStatement(s)
		v.Terminators++
		p.sqlFrame = sqlFrame{kind: p.kind, start: p.start}
		if s.opts.SQLRelations {
			s.relations.frames[p.depth] = sqlRelationFrame{}
		}
		p.comparisonPrefix = 0
		p.emit(s, RoleDelimiter, t.from, t.to)
		p.role = RoleUnknown
		return
	case '.':
		// The shared lexer separates a decimal point from the digits.
		// Keep both lexical events, then restore a single comparison
		// operand only for two contiguous digit runs. Do not join an
		// identifier, quoted literal, expression or second dot.
		if p.role == RoleLiteral && p.pair.current == RoleLiteral && p.integerEnd == t.from {
			p.fractionAt = t.to
		}
		if p.role != RoleIdentifier {
			p.flow.wrap()
			p.pair.current = RoleExpression
		}
		p.expect = p.role == RoleIdentifier
		p.lex(s, RoleDelimiter, t.from, t.to)
		if p.expect {
			p.role = RoleMember
		}
		return
	case '?':
		p.operand(s, RoleParameter, t.from, t.to)
		return
	}
	p.flow.wrap()
	p.pair.current = RoleExpression
	p.role = RoleUnknown
	p.expect, p.compared = false, false
}

func (p *sqlParser) keyword(s *SyntaxState, t syntaxToken, word uint64) {
	v := &s.out.SQL
	tag := lookupKeyword(word)
	kind := tag.sql
	if p.role == RoleMember {
		kind = 0
	} else if p.definition(s, t, word) || p.joinWord(s, t, kind) {
		return
	}
	switch kind {
	case 0:
		// A window specification or filter takes the preceding
		// invocation out of the direct projection. Its own parentheses
		// are not a second invocation supplying column arguments.
		modifier := p.role == RoleCall && (t.word("over") || t.word("filter") || t.word("within") || t.word("ignore") || t.word("respect") || t.word("collate"))
		p.operand(s, RoleIdentifier, t.from, t.to)
		if modifier {
			p.flow.wrap()
			p.nonValue = true
		}
		p.callRole = tag.role
	case sqlFunction, sqlCast:
		if kind == sqlCast {
			p.accept(t.from)
			p.lex(s, RoleKeyword, t.from, t.to)
			v.Keywords++
		} else {
			p.operand(s, RoleIdentifier, t.from, t.to)
		}
		p.callClass = kind
		p.callRole = tag.role
	case sqlLiteral:
		p.operand(s, RoleLiteral, t.from, t.to)
	case sqlLogical:
		// The legacy term stream divides boolean operands, while a
		// direct argument must occupy the complete comma-delimited item.
		p.flow.wrap()
		bound := p.closeTerm(s)
		if bound && s.opts.SQLRelations {
			f := &s.relations.frames[p.depth]
			f.linkStart, f.linkSize = t.from, uint8(t.to-t.from)
		}
		if p.linked && p.hasOperand && !p.expect {
			v.BooleanLinks++
		}
		p.linked = false
		p.operator(s, t, false)
		p.pair = sqlComparisonFrame{inherited: p.pair.inherited, linked: bound}
	case sqlComparison:
		p.operator(s, t, true)
	default:
		if kind == sqlModifier && t.word("not") && !p.expect && p.hasTerm &&
			p.pair.current == p.role && p.pair.left == RoleUnknown && p.role != RoleUnknown && p.role != RoleExpression {
			if s.opts.SQLRelations {
				f := &s.relations.frames[p.depth]
				f.leftEnd, f.opStart = p.end, t.from
			}
			v.Keywords++
			p.lex(s, RoleKeyword, t.from, t.to)
			p.comparisonPrefix = sqlNotPattern
			return
		}
		if kind != sqlModifier {
			switch kind {
			case sqlSelect:
				// AS introduces a query for a table or view. An unfinished
				// AS still reports partial until the SELECT actually arrives.
				if p.clause == sqlMutation && (p.statement == sqlView || p.statement == sqlTable) && p.alias {
					p.expect, p.alias = false, false
				}
				v.Projections++
				if p.depth > 0 {
					v.Bindings.Subqueries++
				}
			case sqlMutation:
				v.Bindings.Mutations++
			case sqlCombine:
				v.Bindings.Sets++
			case sqlSource:
				// INSERT INTO and DELETE FROM have no operand between
				// the two keywords. The following source still needs one.
				if p.clause == sqlMutation &&
					(p.statement == sqlInsert && t.word("into") || p.statement == sqlDelete && t.word("from")) {
					p.hasOperand = true
				}
				if t.word("into") {
					v.Bindings.Targets++
				} else {
					v.Bindings.Sources++
				}
			}
			if v.Positions.Count == 0 && (kind == sqlSelect || kind == sqlMutation || kind == sqlSource || kind == sqlPredicate || kind == sqlJoin) {
				v.PrefixClauses++
			}
			p.closeClause(s)
			if kind != sqlSource || !t.word("from") {
				p.flow.pending = 0
			}
			if kind == sqlCombine || kind == sqlMutation || kind == sqlSource || kind == sqlSelect {
				p.closeSource(s)
			}
			if (p.statement == 0 || p.statement == sqlWith) && (kind == sqlSelect || kind == sqlMutation) {
				if p.statement == 0 {
					p.statementAt = t.from
				}
				p.statement = sqlStatement(kind, t)
				p.hasExpr = false
				p.alias = false
			}
			p.clause, p.clauseAt = kind, t.from
			if s.opts.SQLRelations {
				s.relations.clause(p.depth, kind, t)
			}
			if kind == sqlJoin && p.beforeJoin != 0 {
				p.clauseAt = p.joinAt
			}
			p.hasOperand = kind == sqlCombine
			p.expect = false
		} else if t.word("with") && p.role == RoleUnknown && p.statement == 0 && p.clause == 0 {
			// Retain the prefix in this frame. A contained query has its
			// own statement start. WITH alone doesn't make a statement.
			p.statement, p.statementAt = sqlWith, t.from
		} else if t.word("as") && p.hasOperand && !p.expect {
			if p.clause == sqlSelect || p.casting {
				p.comparisonBoundary(s)
			}
			p.alias = true
			p.expect = true
		} else if s.opts.SQLRelations && t.word("not") && p.pair.current == RoleUnknown && p.pair.left == RoleUnknown {
			// Preserve this lexical cue without resolving dialect-specific
			// precedence or changing which atoms were observed.
			s.relations.frames[p.depth].prefixNot = true
		} else if t.word("case") || t.word("when") {
			p.flow.wrap()
			if t.word("when") {
				p.comparisonBoundary(s)
			} else {
				p.pair.current = RoleExpression
			}
		} else if t.word("then") || t.word("else") || t.word("end") {
			p.comparisonBoundary(s)
			if t.word("end") {
				p.pair.current = RoleExpression
			}
		}
		v.Keywords++
		p.lex(s, RoleKeyword, t.from, t.to)
		if kind == sqlModifier && (t.word("left") || t.word("right")) {
			p.left = t.from
			p.callRole = sqlSliceFn
		}
	}
}

func (p *sqlParser) finish(s *SyntaxState) {
	v := &s.out.SQL
	if v.Status&SyntaxDepthLimit == 0 {
		if p.closed && !s.cut() {
			p.flushQuote(s)
		}
		if p.quote == '\n' && !s.cut() {
			p.emit(s, RoleComment, p.startQuote, s.out.Processed)
			p.quote = 0
		}
		if p.pending.key != 0 && !s.cut() {
			p.operator(s, p.pending, p.pending.key != '-' && p.pending.key != '/')
		}
		if p.depth > 0 || p.quote != 0 || p.expect || s.cut() {
			v.Status |= SyntaxPartial
			v.BrokenScopes = uint16(p.depth)
			if !s.cut() {
				if p.quote != 0 {
					p.emit(s, RoleRecovery, p.startQuote, s.out.Processed)
				} else if p.depth > 0 {
					// A closed inner clause is evidence even when no
					// matching parenthesis was seen in this fragment.
					if !p.expect {
						p.closeClause(s)
						p.closeSource(s)
					}
					p.emit(s, RoleRecovery, p.start, s.out.Processed)
				}
			}
		} else {
			p.closeStatement(s)
		}
	}
	// A standalone projection can be a valid statement and also
	// ordinary text. Record the ambiguity independently of the match.
	if v.LinkedClauses != 0 || v.Casts > 0 || v.Clauses > 0 && (v.Operators > 0 || v.Keywords > 1 || v.QualifiedNames > 0 || v.Calls > 0 || v.Terminators > 0) || v.BooleanLinks > 0 {
		s.out.Languages |= SyntaxSQL
	} else if v.Projections > 0 && (v.PrefixClauses > 0 || v.Aliases > 0 || v.Keywords > 1 || v.TypedCalls > 0) ||
		v.PrefixClauses > 0 && (v.Comparisons > 0 || v.Keywords > 1 || v.Calls > 0) ||
		v.TypedCalls > 0 && (v.Calls > 0 || v.BrokenScopes > 0) ||
		v.Aliases > 0 && (v.Calls > 0 || v.QualifiedNames > 0 || v.Literals > 0) {
		v.Status |= SyntaxAmbiguous
		s.out.Languages |= SyntaxSQL
	} else if v.Clauses > 0 || v.Comparisons > 0 || v.Keywords > 0 {
		v.Status |= SyntaxAmbiguous
		if v.Statements > 0 && v.Identifiers+v.Literals == 1 {
			s.out.Languages |= SyntaxSQL
		}
	} else {
		v.Status &= SyntaxDepthLimit
	}
	s.out.Depth = max(s.out.Depth, v.Depth)
	s.out.Status |= v.Status
}
