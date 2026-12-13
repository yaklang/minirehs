package ragel

// SQLBindings preserves selected relations which keyword counts lose.
// A relation is a syntax observation, never permission to issue a query.
// No literal, column name or schema name is copied into the result.
type SQLBindings struct {
	Sources, Targets, Mutations, Sets, Subqueries                      uint16
	Variables, SystemVariables, LiteralComparisons                     uint16
	NestedCalls, ContextCalls, ConversionCalls, SliceCalls, DelayCalls uint16
	// ContextSlices counts a completed slice containing a context
	// reference. ConvertedSlices counts a completed outer conversion
	// around that relation. Sibling expressions cannot contribute.
	ContextSlices, ConvertedSlices uint16
	// Comparison operands are scoped to the current term. A projection
	// or transformation in another argument does not contribute.
	ComparedSubqueries, ComparedMeasures, ComparedSlices uint16
	// A completed conversion wrapping a slice must itself be part
	// of the comparison. Two independent calls do not suffice.
	ComparedConversions uint16
	// These are qualified identifiers in a FROM or JOIN relation.
	QualifiedSources uint16
}

const (
	sqlContextFn byte = iota + 1
	sqlConversionFn
	sqlSliceFn
	sqlDelayFn
	sqlMeasureFn
)

const (
	sqlContextRef byte = 1 << iota
	sqlContextSlice
	sqlSubqueryOperand
	sqlMeasureOperand
	sqlSliceOperand
	sqlConvertedOperand
	sqlTermFacts = sqlSubqueryOperand | sqlMeasureOperand | sqlSliceOperand | sqlConvertedOperand
)

func (p *sqlParser) compareOperands(v *SQLBindings) {
	if p.facts&sqlSubqueryOperand != 0 {
		v.ComparedSubqueries++
	}
	if p.facts&sqlMeasureOperand != 0 {
		v.ComparedMeasures++
	}
	if p.facts&sqlSliceOperand != 0 {
		v.ComparedSlices++
	}
	if p.facts&sqlConvertedOperand != 0 {
		v.ComparedConversions++
	}
}

// Capture the result before closing the inner term. The result of a
// function belongs to its parent, never to its own final argument.
func (p *sqlParser) resultFacts() byte {
	facts := p.facts
	if p.statement == sqlSelect && p.clause != 0 && p.hasOperand && !p.expect {
		return facts&^sqlTermFacts | sqlSubqueryOperand
	}
	if p.compared {
		facts &^= sqlTermFacts
	}
	if p.kind == RoleCall && p.hasOperand {
		switch p.function {
		case sqlMeasureFn:
			facts |= sqlMeasureOperand
		case sqlSliceFn:
			facts |= sqlSliceOperand
		case sqlConversionFn:
			if facts&sqlSliceOperand != 0 {
				facts |= sqlConvertedOperand
			}
		}
	}
	return facts
}

var sqlRoles = map[uint64]byte{
	wordKey("version"): sqlContextFn, wordKey("database"): sqlContextFn,
	wordKey("schema"): sqlContextFn, wordKey("user"): sqlContextFn,
	wordKey("ascii"): sqlConversionFn, wordKey("ord"): sqlConversionFn,
	wordKey("unicode"): sqlConversionFn, wordKey("hex"): sqlConversionFn,
	wordKey("cast"): sqlConversionFn, wordKey("convert"): sqlConversionFn,
	wordKey("left"): sqlSliceFn, wordKey("right"): sqlSliceFn,
	wordKey("mid"): sqlSliceFn, wordKey("substr"): sqlSliceFn, wordKey("substring"): sqlSliceFn,
	wordKey("sleep"): sqlDelayFn, wordKey("benchmark"): sqlDelayFn,
	wordKey("length"): sqlMeasureFn, wordKey("charlength"): sqlMeasureFn,
	wordKey("len"): sqlMeasureFn, wordKey("datalength"): sqlMeasureFn,
}

// closeCall consumes only the subtree of this frame. Propagate the
// resulting facts to its parent after pop, never into a sibling on push.
func (p *sqlParser) closeCall(v *SQLBindings) {
	if p.nested {
		v.NestedCalls++
	}
	switch p.function {
	case sqlContextFn:
		if !p.hasOperand {
			v.ContextCalls++
			p.facts |= sqlContextRef
		}
	case sqlConversionFn:
		v.ConversionCalls++
		if p.facts&sqlContextSlice != 0 {
			v.ConvertedSlices++
		}
	case sqlSliceFn:
		v.SliceCalls++
		if p.facts&sqlContextRef != 0 {
			v.ContextSlices++
			p.facts |= sqlContextSlice
		}
	case sqlDelayFn:
		v.DelayCalls++
	}
}

// Count a variable only at its contiguous name. Quoted and commented
// tokens have already been consumed by the parent parser.
func (p *sqlParser) variable(v *SQLBindings, t syntaxToken) {
	if t.from != p.sigEnd {
		p.sigil = 0
	}
	if t.key == '@' {
		if p.sigil < 3 {
			p.sigil++
		}
		p.sigEnd = t.to
		return
	}
	if t.name() {
		switch p.sigil {
		case 1:
			v.Variables++
		case 2:
			v.SystemVariables++
			p.facts |= sqlContextRef
		}
	}
	p.sigil = 0
}
