package ragel

import "strings"

// These states only refine an already recognized statement or CAST.
// Type names remain identifiers in an ordinary value expression.
const (
	sqlDDL byte = sqlWith + iota + 1
	sqlTable
	sqlView
	sqlInsert
	sqlUpdate
	sqlDelete
	sqlType
	sqlConstraint
	sqlDefinitionWord
	sqlCheck
)

func sqlStatement(kind byte, t syntaxToken) byte {
	if kind != sqlMutation {
		return kind
	}
	switch {
	case t.word("create"), t.word("alter"), t.word("drop"), t.word("truncate"):
		return sqlDDL
	case t.word("insert"):
		return sqlInsert
	case t.word("update"):
		return sqlUpdate
	case t.word("delete"):
		return sqlDelete
	}
	return kind
}

var sqlDefinitions = func() map[uint64]byte {
	m := make(map[uint64]byte)
	for k, s := range map[byte]string{
		sqlType:       "int integer smallint bigint tinyint bit varchar nvarchar char character text string binary varbinary decimal numeric float real double boolean bool date datetime time timestamp interval json jsonb uuid bytea serial",
		sqlConstraint: "key unique references",
		// CHECK contains an expression. Key and reference lists contain
		// declarations and keep the stricter operand boundary.
		sqlCheck:          "check",
		sqlDefinitionWord: "constraint primary foreign default generated collate cascade restrict column add rename to using after before",
	} {
		for _, word := range strings.Fields(s) {
			m[wordKey(word)] = k
		}
	}
	return m
}()

func (p *sqlParser) definition(s *SyntaxState, t syntaxToken, word uint64) bool {
	var class byte
	switch {
	case p.casting && p.alias:
		if sqlDefinitions[word] != sqlType {
			return false
		}
		s.out.SQL.Casts++
		p.alias = false
		p.accept(t.from)
		class = sqlType
	case p.statement == sqlDDL && p.clause == sqlMutation:
		switch {
		case t.word("table"):
			p.statement = sqlTable
		case t.word("view"):
			p.statement = sqlView
		case t.word("temporary"), t.word("temp"), t.word("unique"), t.word("or"), t.word("replace"):
		default:
			return false
		}
	case (p.statement == sqlTable || p.statement == sqlView) && p.clause == sqlMutation && !p.hasOperand:
		if !t.word("if") && !t.word("not") && !t.word("exists") {
			return false
		}
	case p.kind == RoleDeclaration || (p.statement == sqlTable && p.clause == sqlMutation):
		class = sqlDefinitions[word]
		if class == 0 || class == sqlType && !p.hasTerm {
			return false
		}
	default:
		return false
	}
	s.out.SQL.Keywords++
	p.lex(s, RoleKeyword, t.from, t.to)
	p.callClass = class
	return true
}

func (p *sqlParser) definitionList() bool {
	return p.callClass == sqlType || p.callClass == sqlConstraint ||
		p.role == RoleIdentifier && (p.statement == sqlTable && p.clause == sqlMutation ||
			p.target() || p.statement == sqlWith && p.clause == 0)
}

func (p *sqlParser) target() bool {
	return p.statement == sqlInsert && p.clause == sqlSource && p.previous == sqlMutation
}
