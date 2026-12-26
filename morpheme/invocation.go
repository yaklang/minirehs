package morpheme

// A compact expression tree over the existing terms. It retains
// qualified names and the owners of arguments and fields. It has no
// notion of a particular API or of the purpose of a call.
type Invocation struct {
	terms     FieldLayout
	nodes     [MaxGrammarIslands]exprNode
	n, cursor int
}

type exprKind uint8

const (
	exprName exprKind = iota + 1
	exprLiteral
	exprCall
	exprRecord
	exprLambda
)

type exprNode struct {
	kind                                exprKind
	first, last, key, head, next, count uint8
}

// Expression borrows its invocation. A missing child is the zero value.
// Preorder indexes and subtree ends allow skipping a complete argument
// without traversing its contents.
type Expression struct {
	tree  *Invocation
	index int
}

func (t *Invocation) Root() Expression {
	if t == nil || t.n == 0 {
		return Expression{}
	}
	return Expression{t, 0}
}
func (x Expression) node() exprNode {
	if x.tree == nil {
		return exprNode{}
	}
	return x.tree.nodes[x.index]
}
func (x Expression) Count() int     { return int(x.node().count) }
func (x Expression) IsRecord() bool { return x.node().kind == exprRecord }
func (x Expression) IsLambda() bool { return x.node().kind == exprLambda }
func (x Expression) Child(i int) Expression {
	if uint(i) >= uint(x.Count()) {
		return Expression{}
	}
	j := x.index + 1
	for ; i > 0; i-- {
		j = int(x.tree.nodes[j].next)
	}
	return Expression{x.tree, j}
}
func (x Expression) Span() (uint32, uint32, ViewKind) {
	n := x.node()
	if n.kind == 0 {
		return 0, 0, ViewRaw
	}
	a := x.tree.terms.atoms
	return a[n.first].RawStart, a[n.last].RawEnd, a[n.last].View
}

// Calls matches the complete callee, including its receiver and any
// intermediate qualifiers. A lone method suffix is never sufficient.
func (x Expression) Calls(parts ...string) bool {
	n := x.node()
	if n.kind != exprCall || len(parts) == 0 || len(parts) != int(n.head-n.first)/2+1 {
		return false
	}
	for j, p := range parts {
		if !x.tree.terms.Is(int(n.first)+2*j, p) {
			return false
		}
	}
	return true
}

func (x Expression) FieldIs(s string) bool {
	n := x.node()
	return n.kind != 0 && n.key > 0 && x.tree.terms.Is(int(n.key), s)
}

func (x Expression) NamedLiteral() bool {
	n := x.node()
	if n.kind != exprLiteral {
		return false
	}
	r := x.tree.terms
	a := r.atoms[n.first]
	return a.ViewEnd > a.ViewStart+2 && uint32(r.view.mark[a.ViewEnd-1]) <= a.ViewStart+1
}
func (x Expression) LiteralIs(s string) bool {
	n := x.node()
	if n.kind != exprLiteral {
		return false
	}
	r := x.tree.terms
	a := r.atoms[n.first]
	return a.ViewEnd >= a.ViewStart+2 && string(r.view.text[a.ViewStart+1:a.ViewEnd-1]) == s
}

// CompoundLiteral requires visible material on both sides of an
// interior space or tab. A quoted label or trailing space is insufficient.
func (x Expression) CompoundLiteral() bool {
	n := x.node()
	if n.kind != exprLiteral {
		return false
	}
	r := x.tree.terms
	a := r.atoms[n.first]
	gap := r.view.blank[a.ViewEnd-1]
	return uint32(gap) > a.ViewStart+1 && uint32(r.view.ink[gap-1]) > a.ViewStart+1 &&
		r.view.ink[a.ViewEnd-1] > gap && r.view.line[a.ViewEnd-1] == r.view.line[a.ViewStart]
}

// ForwardsParameter recognizes use of the exact formal name as an
// immediate argument in the body call. Free variables, member accesses
// and uses in nested scopes cannot satisfy the identity check.
func (x Expression) ForwardsParameter(i int) bool {
	if !x.IsLambda() {
		return false
	}
	y := x.Child(0)
	if y.node().kind != exprCall {
		return false
	}
	z := y.Child(i).node()
	if z.kind != exprName || z.first != z.last {
		return false
	}
	r := x.tree.terms
	f := r.atoms[x.node().head]
	name := string(r.view.text[f.ViewStart:f.ViewEnd])
	return !r.Is(int(y.node().first), name) && r.Is(int(z.first), name)
}

// CompleteInvocation accepts one expression, optionally terminated by
// a semicolon. Terms outside this small grammar invalidate the result.
func (r FieldLayout) CompleteInvocation() Invocation {
	t := Invocation{terms: r}
	if !t.expr(0) || t.nodes[0].kind != exprCall {
		return Invocation{}
	}
	if r.Is(t.cursor, ";") {
		t.cursor++
	}
	if t.cursor != r.Len() {
		return Invocation{}
	}
	return t
}

func (t *Invocation) expr(depth int) bool {
	if depth >= MaxExprStackDepth || t.n >= len(t.nodes) || t.cursor >= t.terms.Len() {
		return false
	}
	r, i := t.terms, t.cursor
	n := &t.nodes[t.n]
	t.n++
	n.first, n.head = uint8(i), uint8(i)
	switch {
	case r.Is(i, "{"):
		n.kind = exprRecord
		t.cursor++
		if !t.list(n, depth, "}") {
			return false
		}
	case r.atoms[i].Kind == AtomStringLiteralCandidate && r.atoms[i].Roles&(RoleQuoteSingle|RoleQuoteDouble) != 0:
		n.kind = exprLiteral
		t.cursor++
	case r.Word(i) && r.Is(i+1, "=>") || r.Is(i, "(") && r.Word(i+1) && r.Is(i+2, ")") && r.Is(i+3, "=>"):
		n.kind = exprLambda
		if r.Is(i, "(") {
			n.head++
			t.cursor += 4
		} else {
			t.cursor += 2
		}
		if r.NewLine(t.cursor-1) || !t.expr(depth+1) {
			return false
		}
		n.count = 1
	case r.Word(i):
		n.kind = exprName
		t.cursor++
		for r.Is(t.cursor, ".") && r.Word(t.cursor+1) {
			t.cursor += 2
		}
		if r.Is(t.cursor, "(") {
			n.kind = exprCall
			n.head = uint8(t.cursor - 1)
			t.cursor++
			if !t.list(n, depth, ")") {
				return false
			}
		}
	default:
		return false
	}
	n.next, n.last = uint8(t.n), uint8(t.cursor-1)
	return true
}

func (t *Invocation) list(parent *exprNode, depth int, close string) bool {
	r := t.terms
	for !r.Is(t.cursor, close) {
		if parent.count != 0 {
			if !r.Is(t.cursor, ",") {
				return false
			}
			t.cursor++
		}
		child := t.n
		key := 0
		if parent.kind == exprRecord {
			if !r.Word(t.cursor) || !r.Is(t.cursor+1, ":") {
				return false
			}
			key = t.cursor
			t.cursor += 2
		}
		if !t.expr(depth + 1) {
			return false
		}
		t.nodes[child].key = uint8(key)
		parent.count++
	}
	t.cursor++
	return true
}
