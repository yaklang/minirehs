package ragel

// SQLComparisonFlow counts comparisons between two direct operands.
// Column denotes an identifier, possibly qualified. Value denotes a
// literal. No names or values are retained and the order of the two
// sides is immaterial. A literal pair says nothing about equality.
// Arithmetic, chains of comparisons and multi-value tests are excluded.
type SQLComparisonFlow struct {
	ColumnValues, ColumnPairs, ColumnParameters uint16
	ColumnCalls, CallValues, LiteralPairs       uint16
	// Scoped counts the subset in WHERE, HAVING and ON, including
	// grouping parentheses. Calls and nested queries have their own
	// scope. Linked counts a pair directly after another pair and
	// AND or OR in the same frame.
	Scoped, Linked uint16
}

type sqlComparisonFrame struct {
	left, current     SyntaxRole
	inherited, linked bool
}

const (
	sqlNotPattern byte = iota + 1
	sqlIs
	sqlIsNot
	sqlIsDistinct
	sqlIsNotDistinct
)

// FROM belongs to the binary operator only after IS [NOT] DISTINCT.
// Do not start a source clause there. The next lexical event clears the
// pending state, including when entering a nested group.
func (p *sqlParser) continueComparison(s *SyntaxState, t syntaxToken) bool {
	if p.comparisonPrefix == sqlNotPattern {
		// NOT was a keyword. Resume the preceding atom only for
		// operators that admit an infix negation.
		if t.word("like") || t.word("ilike") || t.word("rlike") || t.word("regexp") {
			p.role = p.pair.current
			p.operator(s, t, true)
			return true
		}
		p.comparisonPrefix = 0
		return false
	}
	var next byte
	switch {
	case p.comparisonPrefix == sqlIs && t.word("not"):
		next = sqlIsNot
	case p.comparisonPrefix == sqlIs && t.word("distinct"):
		next = sqlIsDistinct
	case p.comparisonPrefix == sqlIsNot && t.word("distinct"):
		next = sqlIsNotDistinct
	case p.comparisonPrefix >= sqlIsDistinct && t.word("from"):
		// Even without a source clause this is a SQL operator. A
		// right operand is still required to count a comparison.
		s.out.Languages |= SyntaxSQL
	default:
		if p.comparisonPrefix >= sqlIsDistinct || t.word("not") {
			p.pair.current = RoleExpression
			s.out.SQL.Status |= SyntaxPartial
		}
		p.comparisonPrefix = 0
		return false
	}
	if s.opts.SQLRelations {
		s.relations.identity(p, t.to)
	}
	s.out.SQL.Keywords++
	p.lex(s, RoleKeyword, t.from, t.to)
	p.comparisonPrefix = next
	return true
}

// Only a complete atom can occupy a side of a direct comparison.
// RoleExpression persists through later atoms until a term boundary.
func (f *sqlComparisonFrame) operand(role SyntaxRole, member bool) {
	if f.current != RoleUnknown && !(member && f.current == RoleIdentifier && role == RoleIdentifier) {
		f.current = RoleExpression
		return
	}
	f.current = role
}

func (f *sqlComparisonFrame) call() {
	if f.current == RoleIdentifier || f.current == RoleUnknown {
		f.current = RoleCall
	} else {
		f.current = RoleExpression
	}
}

func (p *sqlParser) predicateScope() bool {
	return p.clause == sqlPredicate || p.clause == 0 && p.pair.inherited
}

func (p *sqlParser) startComparison(s *SyntaxState, t syntaxToken) {
	// The legacy comparison counter also handles incomplete operators.
	// This projection requires a whole left operand and a binary test.
	if p.pair.left != RoleUnknown || p.pair.current != p.role || p.expect ||
		p.kind == RoleDeclaration || p.clause != 0 && p.clause != sqlSelect && p.clause != sqlPredicate ||
		t.key == '!' && t.to-t.from == 1 || t.word("in") || t.word("between") {
		p.pair.current = RoleExpression
		return
	}
	p.pair.left = p.role
	p.pair.current = RoleUnknown
	if s.opts.SQLRelations {
		s.relations.begin(p, t)
	}
}

func (p *sqlParser) closeComparison(s *SyntaxState) bool {
	if p.pair.left == RoleUnknown || p.pair.current != p.role || p.expect {
		return false
	}
	v := &s.out.SQL.Pairs
	left, right := p.pair.left, p.role
	switch {
	case left == RoleIdentifier && right == RoleIdentifier:
		v.ColumnPairs++
	case left == RoleIdentifier && right == RoleLiteral || right == RoleIdentifier && left == RoleLiteral:
		v.ColumnValues++
	case left == RoleIdentifier && right == RoleParameter || right == RoleIdentifier && left == RoleParameter:
		v.ColumnParameters++
	case left == RoleIdentifier && right == RoleCall || right == RoleIdentifier && left == RoleCall:
		v.ColumnCalls++
	case left == RoleCall && right == RoleLiteral || right == RoleCall && left == RoleLiteral:
		v.CallValues++
	case left == RoleLiteral && right == RoleLiteral:
		v.LiteralPairs++
	default:
		return false
	}
	if p.predicateScope() {
		v.Scoped++
	}
	if p.pair.linked {
		v.Linked++
	}
	if s.opts.SQLRelations {
		s.relations.complete(p)
	}
	return true
}

// CASE arms and projection aliases delimit operands within a longer
// lexical term. Never splice either side onto its neighbouring arm.
func (p *sqlParser) comparisonBoundary(s *SyntaxState) {
	p.closeComparison(s)
	p.resetComparison(s)
}

func (p *sqlParser) resetComparison(s *SyntaxState) {
	if s.opts.SQLRelations {
		s.relations.frames[p.depth].prefixNot = false
	}
	p.pair = sqlComparisonFrame{inherited: p.pair.inherited}
}
