package ragel

import "math/bits"

// indexes are the starts (plus one) of the most recent complete match.
// A rolling window never feeds a byte to a matcher a second time.
type variantOrigins struct {
	emitted   uint32
	first     int
	start     [32]int
	history   [128]int
	shortened int
}

func (v *variantOrigins) record(a *acDFA, state, n, origin int, compressed bool) {
	if v.first < 0 {
		v.first = n
	}
	if compressed {
		v.shortened = origin + 1
	}
	v.history[n&127] = origin + 1
	if w := a.variants[state]; w != nil {
		for m := w.mask; m != 0; m &= m - 1 {
			i := bits.TrailingZeros32(m)
			pos := n + 1 - int(w.length[i])
			if pos >= v.first {
				v.start[i] = v.history[pos&127]
				v.emitted |= 1 << i
			}
		}
	}
}
func (v *variantOrigins) after(start int, m uint32) VariantHits {
	m &= v.emitted
	for x := m; x != 0; x &= x - 1 {
		i := bits.TrailingZeros32(x)
		if v.start[i] <= start {
			m &^= 1 << i
		}
	}
	return variantBits(m)
}

func (v *variantOrigins) reset() { v.emitted = 0; v.first = -1; v.shortened = 0 }

type variantViews struct{ raw, decoded variantStream }
type variantStream struct {
	formOnly, literalOnly bool
	list                  *KVListReader
	width                 int
	continuation          *percentFollowers
	p                     *VariantSpec
	a                     *acDFA
	base                  variantSpelling
	plain, unescaped      variantMatch
	escape                referenceUnit
	skip, escaped         bool
	elided, shorter       int
	alt                   radixPair
	lead                  bool
	prefix                int
	head                  uint32
	origin                variantOrigins
	tree                  [2][4]variantNode
	alias                 [4]bool
	linked, sealed        bool
}
type variantNode struct {
	owner            *variantStream
	depth            int
	literal, enabled bool
	at               int
	text             variantSpelling
	cursor           percentTail
	origins          variantOrigins
}

func (c *variantStream) start(p *VariantPlan, a *acDFA, linked bool, role FieldRole, width int) {
	c.width = width
	c.list = nil
	c.formOnly = p.spec.FormOnly&(1<<role) != 0
	c.literalOnly = p.spec.LiteralOnly&(1<<role) != 0
	c.p = &p.spec
	c.a = a
	c.base.reset()
	c.skip, c.escaped, c.lead, c.sealed = false, false, false, false
	c.prefix, c.elided, c.shorter = 0, 0, 0
	c.linked = linked
	c.alias = [4]bool{}
	c.head = 0
	for lane := range c.tree {
		for i := range c.tree[lane] {
			c.tree[lane][i].enabled = false
		}
	}
	c.origin.reset()
}
func (c *variantStream) open(lane, depth int, parent *variantSpelling) *variantNode {
	v := &c.tree[lane][depth]
	v.owner = c
	v.depth = depth
	v.literal = lane == 1
	v.enabled = true
	v.text.fork(parent)
	v.at = parent.n
	v.cursor = percentTail{termPoint: termPoint{ac: parent.main.state}, active: true, tap: v}
	if r := c.list; r != nil && lane == 0 && depth < 3 {
		if depth == 0 {
			r.shared = [3]bool{true, true, true}
		}
		if !c.linked || depth >= 2 {
			v.cursor.list, v.cursor.level = r, uint8(depth)
		}
	}
	if depth == 0 {
		v.origins.reset()
		if c.mayTail() {
			v.origins = c.origin
		}
	}
	return v
}

// Split only on a literal plus, not on the same octet produced by an
// escape. Any unfinished deeper units belong to the shared prefix.
func (v *variantNode) split() {
	c := v.owner
	for i := v.depth; i < 4; i++ {
		from, to := &c.tree[0][i], &c.tree[1][i]
		if !from.enabled || to.enabled || c.alias[i] {
			break
		}
		c.open(1, i, &from.text)
		to.at = from.at
		if i == 0 && c.mayTail() {
			to.origins = from.origins
		}
		if i != v.depth {
			to.cursor = from.cursor
			// The physical first and second layers borrow the existing
			// decoder. Preserve an unfinished unit across an earlier split.
			if i == 1 && c.linked {
				z := c.continuation
				if z.alternate.active {
					to.cursor = z.second
				} else {
					to.cursor = z.strict
				}
			}
			to.cursor.tap = to
			to.cursor.list = nil
			to.cursor.ac = from.text.main.state
		}
	}
}

// enter is called before any child transition. Term and positional
// consumers receive exactly one event from the owning decoder.
func (v *variantNode) enter(b byte, plus bool, width int) {
	c := v.owner
	if plus && !c.formOnly && !v.literal && !c.tree[1][v.depth].enabled && !c.alias[v.depth] {
		if v.at == v.text.n {
			// The literal branch is still identical to its parent. It
			// can inherit the parent again at a subsequent escape. No
			// literal '+' can shorten the spelling or open a descendant.
			c.alias[v.depth] = true
		} else {
			v.split()
			other := &c.tree[1][v.depth]
			other.cursor.push(c.a, c.p.Literal, termPoint{}, '+', nil)
		}
		if c.literalOnly && c.list == nil {
			for lane := v.depth; lane < 4; lane++ {
				c.tree[0][lane].enabled = false
			}
			return
		}
	}
	if v.depth < 3 && c.base.n < c.p.Tail && c.width <= c.p.Tail && (b == '%' || b == '+' && !v.literal || c.tree[0][v.depth+1].enabled || c.tree[1][v.depth+1].enabled) {
		c.offer(v.depth+1, v.literal, &v.text, b)
	}
	if width == 3 && v.depth == 0 {
		v.origins.shortened = v.at + 1
	}
}
func (v *variantNode) leave(state int, b byte, width int) {
	c := v.owner
	if v.depth == 0 && c.mayTail() {
		v.origins.record(c.a, state, v.text.n, v.at, width == 3)
	}
	if c.width <= c.p.Tail && v.text.n < c.p.Tail {
		v.text.before(c.p, c.a, b)
	} else {
		v.text.n++
	}
	v.text.main.join(c.a, state)
	v.at += width
}
func (c *variantStream) offer(depth int, literal bool, parent *variantSpelling, b byte) {
	l := &c.tree[1][depth]
	if literal || (l.enabled || c.alias[depth]) && (depth == 0 || !c.tree[1][depth-1].enabled && !c.alias[depth-1]) {
		if !l.enabled && b == '%' {
			c.open(1, depth, parent)
		}
		if l.enabled {
			l.cursor.push(c.a, c.p.Literal, termPoint{}, b, nil)
		}
		if literal || c.literalOnly && c.list == nil {
			return
		}
	}
	v := &c.tree[0][depth]
	if !v.enabled {
		if c.literalOnly && c.list == nil && b == '+' {
			c.alias[depth] = true
			return
		}
		if b != '%' && b != '+' {
			return
		}
		c.open(0, depth, parent)
	}
	if c.linked && depth < 2 {
		return
	}
	v.cursor.push(c.a, c.p.Form, termPoint{}, b, nil)
}

func (c *variantStream) mayTail() bool {
	return c.prefix >= c.p.MinPrefix || c.base.n >= c.p.Limit-c.p.Window-128
}
func (c *variantStream) before(b byte) {
	p := c.p
	i := c.base.n
	if i == c.prefix && p.Ident[b>>6]&(1<<(b&63)) != 0 {
		c.prefix++
	}
	if c.width <= p.Tail && i < p.Tail {
		if !c.skip && b == 0 {
			c.skip = true
			c.plain = c.base.main
		}
		if c.skip {
			if b == 0 {
				c.elided++
			} else {
				c.plain.step(c.a, b)
			}
		}
		if !c.escaped && b == '\\' {
			c.escaped = true
			c.unescaped = c.base.main
			c.escape = referenceUnit{}
		}
		if c.escaped {
			c.rewrite(b)
			if c.shorter == 0 && c.escape.used == 0 {
				c.escaped = false
			}
		}
		if i == 0 && b == p.OptionalLead {
			c.lead = true
			c.alt = radixPair{}
		} else if c.lead && i < p.Radix {
			c.alt.emit(p, c.a, b)
		}
	}
	// The first layer is also the suffix recognizer, including in the
	// middle of an over-limit spelling. No window is opened at EOF.
	if c.tree[0][0].enabled || c.tree[1][0].enabled || b == '%' || b == '+' {
		c.offer(0, false, &c.base, b)
	}
}
func (c *variantStream) after(b byte, state int) {
	n := c.base.n
	if c.mayTail() {
		c.origin.record(c.a, state, n, n, false)
	}
	if c.width <= c.p.Tail && n < c.p.Tail {
		c.base.before(c.p, c.a, b)
	} else {
		c.base.n++
	}
	c.base.main.join(c.a, state)
	if n+1 == c.p.Window {
		c.head = c.base.main.found
	}
}
func (c *variantStream) finish() {
	if c.sealed {
		return
	}
	for i := 0; i < 4; i++ {
		for side := 0; side < 2; side++ {
			v := &c.tree[side][i]
			if !v.enabled {
				continue
			}
			if side == 1 {
				v.cursor.pending(c.a, c.p.Literal, nil)
			} else if !c.linked || i >= 2 {
				v.cursor.pending(c.a, c.p.Form, nil)
			}
			v.text.finish(c.p, c.a)
		}
	}
	c.base.finish(c.p, c.a)
	if c.escaped && c.escape.used != 0 {
		c.flushEscape()
	}
	c.sealed = true
}

func (c *variantStream) node(i int, form bool) *variantNode {
	if !form && (c.tree[1][i].enabled || c.alias[i]) {
		return &c.tree[1][i]
	}
	return &c.tree[0][i]
}
func (c *variantStream) result(p *VariantSpec, form bool) VariantFacts {
	n := c.base.n
	w := VariantFacts{Bytes: n}
	child := c.node(0, form)
	if n > p.Limit {
		lo := n - p.Window
		w.Direct = c.origin.after(lo, c.base.main.found)
		w.Direct.Base |= uint16(c.head)
		w.Direct.Extra = 0
		if child.enabled && child.origins.shortened > lo {
			w.Padded, w.Shortened = true, true
			w.TailDecoded = child.origins.after(lo, child.text.main.found)
		}
		return w
	}
	w.Direct = variantBits(c.base.main.found)
	if n >= p.MinWidth && c.prefix >= p.MinPrefix && n-c.prefix >= 3 && n-c.prefix <= p.Tail {
		w.Padded = true
		w.Tail = c.origin.after(c.prefix, c.base.main.found)
		if child.enabled && child.origins.shortened > c.prefix {
			w.Shortened = true
			w.TailDecoded = child.origins.after(c.prefix, child.text.main.found)
		}
	}
	if n > p.Tail {
		return w
	}
	if c.skip && n-c.elided >= 4 {
		w.Elided = variantBits(c.plain.found)
	}
	if c.escaped && c.shorter > 0 {
		w.Unescaped = variantBits(c.unescaped.found)
	}
	w.Folded = c.base.folded(p)
	w.Transfer = c.base.radix.result(p, n)
	if c.lead && n > 8 && n <= p.Radix && !c.base.radix.quoted {
		c.alt.commit(p, &w.WithoutLead)
	} else {
		w.WithoutLead = w.Transfer
	}
	for i := 0; i < 4; i++ {
		current := c.node(i, form)
		if !current.enabled || current.text.n >= n {
			break
		}
		w.Layers[i] = current.text.layer(p)
		n = current.text.n
	}
	return w
}
