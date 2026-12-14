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

// Only a complete atom can occupy a side of a direct comparison.
// RoleExpression persists through later atoms until a term boundary.
func (f *sqlComparisonFrame) operand(role SyntaxRole, member bool) {
	if f.current != RoleUnknown && !(member && f.current == RoleIdentifier) {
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

func (p *sqlParser) startComparison(t syntaxToken) {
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
}

func (p *sqlParser) closeComparison(v *SQLComparisonFlow) bool {
	if p.pair.left == RoleUnknown || p.pair.current != p.role || p.expect {
		return false
	}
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
	return true
}

// CASE arms and projection aliases delimit operands within a longer
// lexical term. Never splice either side onto its neighbouring arm.
func (p *sqlParser) comparisonBoundary(v *SQLComparisonFlow) {
	p.closeComparison(v)
	p.pair = sqlComparisonFrame{inherited: p.pair.inherited}
}
