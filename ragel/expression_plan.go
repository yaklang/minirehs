package ragel

import "fmt"

// Operation gives a reduction its meaning. Spellings and precedence
// belong to the declaring schema. AssignOrEqual distinguishes an
// assignable head from a numeric predicate.
type Operation uint8

const (
	Positive Operation = iota + 1
	Negative
	Times
	Divide
	Remainder
	Add
	Subtract
	Less
	LessEqual
	Greater
	GreaterEqual
	Equal
	NotEqual
	AssignOrEqual
	Member
)

type Operator struct {
	Text             string
	Operation        Operation
	Precedence       uint8
	RightAssociative bool
}

// ExpressionSpec declares bounded precedence reduction. Prefix operators
// are right associative. Numeric operators never approximate large values.
type ExpressionSpec struct {
	Prefix, Infix     []Operator
	Group, Exponent   string
	Decimal, Argument byte
	HexPrefix         string
	Gaps              GapFlags
	MaxDepth          int
	// OverflowOnly omits constant arithmetic and expression event/count
	// summaries while preserving exact depth/stack overflow status.
	OverflowOnly bool
	// CallGapMax bounds identifier-to-open-group gaps for argument commas
	// when OverflowOnly runs without declared Islands.
	CallGapMax int
}

type GapFlags uint8

const (
	GapSpace GapFlags = 1 << iota
	GapLine
	GapControl
	GapComment
	GapEncoded
	GapAdjacent
)

type opDefinition struct {
	code  Operation
	power uint8
	right bool
}
type opChoices struct{ before, after opDefinition }
type opEntry struct {
	opChoices
	tail *[256]opChoices
}
type expressionPlan struct {
	ops                   [256]opEntry
	numeric               [256]uint8
	open, close, argument byte
	gaps                  GapFlags
	limit                 int
	overflowOnly          bool
	callGapMax            int
}

const (
	numDigit uint8 = 1 << iota
	numExponent
	numPoint
	numHex
)

const expressionSlots = 16

func compileExpression(spec *ExpressionSpec, limits GrammarLimits) (*expressionPlan, error) {
	if spec == nil {
		return nil, nil
	}
	p := &expressionPlan{limit: spec.MaxDepth, gaps: spec.Gaps, argument: spec.Argument, overflowOnly: spec.OverflowOnly, callGapMax: spec.CallGapMax}
	if p.limit == 0 {
		p.limit = expressionSlots
	}
	if p.limit < 1 || p.limit > expressionSlots || len(spec.Group) != 2 || spec.Group[0] == spec.Group[1] || len(spec.Infix) == 0 {
		return nil, fmt.Errorf("ragel: invalid expression declaration")
	}
	p.limit = min(p.limit, limits.Depth)
	p.open, p.close = spec.Group[0], spec.Group[1]
	for b := byte('0'); b <= '9'; b++ {
		p.numeric[b] = numDigit
	}
	for k, group := range []string{spec.Exponent, spec.HexPrefix} {
		for i := range len(group) {
			b := group[i]
			if p.numeric[b] != 0 || !isAlphaASCII(b) {
				return nil, fmt.Errorf("ragel: ambiguous number symbol")
			}
			p.numeric[b] = [2]uint8{numExponent, numHex}[k]
		}
	}
	if spec.Decimal != 0 {
		if grammarIdent(spec.Decimal) {
			return nil, fmt.Errorf("ragel: invalid decimal point")
		}
		p.numeric[spec.Decimal] = numPoint
	}
	for j, ops := range [][]Operator{spec.Prefix, spec.Infix} {
		for _, o := range ops {
			if len(o.Text) < 1 || len(o.Text) > 2 || o.Precedence == 0 || o.Operation == 0 || o.Operation > Member || (j == 0) != (o.Operation == Positive || o.Operation == Negative) {
				return nil, fmt.Errorf("ragel: invalid operator %q", o.Text)
			}
			for i := range len(o.Text) {
				c := o.Text[i]
				if grammarIdent(c) || gapBit(c) != 0 || c == p.open || c == p.close || c == p.argument {
					return nil, fmt.Errorf("ragel: ambiguous operator %q", o.Text)
				}
			}
			entry := &p.ops[o.Text[0]]
			choice := &entry.opChoices
			if len(o.Text) == 2 {
				if entry.tail == nil {
					entry.tail = new([256]opChoices)
				}
				choice = &entry.tail[o.Text[1]]
			}
			target := &choice.after
			if j == 0 {
				target = &choice.before
			}
			if target.code != 0 {
				return nil, fmt.Errorf("ragel: duplicate operator %q", o.Text)
			}
			*target = opDefinition{o.Operation, o.Precedence, j == 0 || o.RightAssociative}
		}
	}
	return p, nil
}

// Constant uses an exact, reduced fraction. Denominator zero means unknown.
// Overflow and division by zero cannot establish equality.
type Constant struct{ Numerator, Denominator int64 }

func (n Constant) Known() bool { return n.Denominator > 0 }

const exprMax = int64(^uint64(0) >> 1)

func gcdExpr(a, b int64) int64 {
	if a < 0 {
		a = -a
	}
	if b < 0 {
		b = -b
	}
	for b != 0 {
		a, b = b, a%b
	}
	return a
}
func fraction(a, b int64) Constant {
	if b == 0 {
		return Constant{}
	}
	if b < 0 {
		a, b = -a, -b
	}
	d := gcdExpr(a, b)
	return Constant{a / d, b / d}
}
func exprMagnitude(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
func mulExpr(x, y int64) (int64, bool) {
	if x != 0 && exprMagnitude(y) > exprMax/exprMagnitude(x) {
		return 0, false
	}
	return x * y, true
}
func evalExpr(op Operation, a, b Constant) Constant {
	if !b.Known() {
		return Constant{}
	}
	if op == Negative {
		return Constant{-b.Numerator, b.Denominator}
	}
	if op == Positive {
		return b
	}
	if !a.Known() {
		return Constant{}
	}
	x, y := a.Numerator, b.Numerator
	u, v := a.Denominator, b.Denominator
	switch op {
	case Times, Divide:
		if op == Divide {
			if y == 0 {
				return Constant{}
			}
			y, v = v, y
		}
		l, r := gcdExpr(x, v), gcdExpr(y, u)
		n, ok := mulExpr(x/l, y/r)
		if !ok {
			return Constant{}
		}
		d, ok := mulExpr(u/r, v/l)
		if !ok {
			return Constant{}
		}
		return fraction(n, d)
	case Remainder:
		if u != 1 || v != 1 || y == 0 {
			return Constant{}
		}
		return Constant{x % y, 1}
	case Equal, NotEqual:
		return booleanExpr((a == b) == (op == Equal))
	}
	g := gcdExpr(u, v)
	a1, ok := mulExpr(x, v/g)
	if !ok {
		return Constant{}
	}
	b1, ok := mulExpr(y, u/g)
	if !ok {
		return Constant{}
	}
	switch op {
	case Less:
		return booleanExpr(a1 < b1)
	case Greater:
		return booleanExpr(a1 > b1)
	case LessEqual:
		return booleanExpr(a1 <= b1)
	case GreaterEqual:
		return booleanExpr(a1 >= b1)
	case Subtract:
		b1 = -b1
	case Add:
	default:
		return Constant{}
	}
	if b1 > 0 && a1 > exprMax-b1 || b1 < 0 && a1 < -exprMax-b1 {
		return Constant{}
	}
	d, ok := mulExpr(u/g, v)
	if !ok {
		return Constant{}
	}
	return fraction(a1+b1, d)
}
func booleanExpr(b bool) Constant {
	if b {
		return Constant{1, 1}
	}
	return Constant{0, 1}
}
