package ragel

// SQLValueFlow counts local value relationships, not resolved database
// objects. A column is a direct identifier argument (possibly qualified).
// Constants, nested calls, arithmetic and aliases cannot supply that
// argument. These are structural observations, never a safety verdict.
type SQLValueFlow struct {
	// ColumnArguments counts direct column arguments. ColumnCalls
	// counts their enclosing calls once, even with several columns.
	ColumnArguments, ColumnCalls uint16
	// ProjectedCalls counts whole call terms in a SELECT list, including
	// aliased terms. Computations counts the subset with a direct column.
	ProjectedCalls, Computations uint16
	// SourcedComputations links each computation to an immediately
	// following FROM with a named first relation at the same depth.
	SourcedComputations uint16
}

type sqlFlowFrame struct {
	pending, columns         uint16
	root                     byte
	named, nonValue, wrapped bool
}

const (
	sqlProjectedCall byte = iota + 1
	sqlComputedCall
)

// A variable, operator or modifier can wrap the current term without
// changing its final lexical role. The outer expression is then neither
// a direct column argument nor a whole-call projection.
func (f *sqlFlowFrame) wrap() {
	f.root = 0
	f.wrapped = true
}

// Complete an invocation after popping its argument scope. A nested
// invocation is not a direct column of its parent.
func (p *sqlParser) projectCall(v *SQLValueFlow, start uint32, columns uint16) {
	if columns != 0 {
		v.ColumnArguments += columns
		v.ColumnCalls++
	}
	if p.clause == sqlSelect && p.termAt == start && !p.flow.wrapped {
		p.flow.root = sqlProjectedCall
		if columns != 0 {
			p.flow.root = sqlComputedCall
		}
	}
}

// A following operator revokes the root. Do not link computations to a
// source until closing the next clause in this frame.
func (p *sqlParser) projectTerm(v *SQLValueFlow) {
	if p.flow.root != 0 {
		v.ProjectedCalls++
		if p.flow.root == sqlComputedCall {
			v.Computations++
			p.flow.pending++
		}
	}
}
