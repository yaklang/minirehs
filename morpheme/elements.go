package morpheme

import "math/bits"

// Element describes one name in a closed, element-only tree. Parent is
// an ordinal in preorder or -1 at the root. Attributes refer to their
// original key, assignment and quoted value terms in the same layout.
type Element struct {
	Parent              int
	RawStart, RawEnd    uint32
	first, attrs, count int
	// A qualified attribute occupies five terms instead of three.
	// MaxRetainedAtoms permits at most 42 attributes.
	qualified uint64
}

func (e Element) Attributes() int { return e.count }
func (e Element) Attribute(i int) (key, value int) {
	if uint(i) >= uint(e.Attributes()) {
		return -1, -1
	}
	key = e.attrs + 3*i + 2*bits.OnesCount64(e.qualified&((1<<i)-1))
	return key, key + 2 + 2*int((e.qualified>>i)&1)
}

// Elements is a bounded preorder view. Mixed content, declarations in
// the tree, incomplete nesting and further roots are unsupported.
type Elements struct {
	nodes [MaxGrammarIslands]Element
	n     int
	r     FieldLayout
}

func (e *Elements) Nodes() []Element { return e.nodes[:e.n:e.n] }
func (e *Elements) Is(i int, name string) bool {
	if uint(i) >= uint(e.n) {
		return false
	}
	t := &e.nodes[i]
	return string(e.r.view.text[e.r.atoms[t.first].ViewStart:e.r.atoms[t.attrs-1].ViewEnd]) == name
}

// ElementTree accepts a complete suffix after a caller-verified preamble.
// Element names may contain one contiguous qualification. All open/close
// comparisons use the original case, never hash or symbol-slot equality.
func (r FieldLayout) ElementTree(start int) Elements {
	return r.elementTree(start, false)
}

// QualifiedTree admits colon-qualified element and attribute names.
// It checks lexical ownership only. Consumers must verify any binding.
func (r FieldLayout) QualifiedTree(start int) Elements {
	return r.elementTree(start, true)
}

// Name returns the term indices of the prefix (-1 for an unqualified
// name) and the local part. A dot-qualified name has no local part here.
func (e *Elements) Name(i int) (prefix, local int) {
	if uint(i) >= uint(e.n) {
		return -1, -1
	}
	t := &e.nodes[i]
	if t.attrs == t.first+1 {
		return -1, t.first
	}
	if e.r.Is(t.first+1, ":") {
		return t.first, t.first + 2
	}
	return -1, -1
}

// SameWord compares two owned name terms byte for byte.
func (r FieldLayout) SameWord(i, j int) bool {
	if !r.Word(i) || !r.Word(j) {
		return false
	}
	t := &r.atoms[j]
	return r.Is(i, string(r.view.text[t.ViewStart:t.ViewEnd]))
}

// QuotedToken borrows the interior of a nonempty quoted atom with no
// spaces. The returned bytes are read-only and expire on Reset.
func (r FieldLayout) QuotedToken(i int) []byte {
	if uint(i) >= uint(len(r.atoms)) {
		return nil
	}
	a := &r.atoms[i]
	if a.Kind != AtomStringLiteralCandidate || a.Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 ||
		a.ViewEnd-a.ViewStart <= 2 || uint32(r.view.blank[a.ViewEnd]) > a.ViewStart {
		return nil
	}
	return r.view.text[a.ViewStart+1 : a.ViewEnd-1 : a.ViewEnd-1]
}

func (r FieldLayout) elementTree(start int, qualified bool) Elements {
	if uint(start) >= uint(r.Len()) {
		return Elements{}
	}
	var e Elements
	e.r = r
	parent, depth := -1, 0
	for i := start; i < r.Len(); {
		opener := i
		closing := r.Is(i, "</")
		if !closing && !r.Is(i, "<") || !r.Joined(i+1) || !r.Word(i+1) {
			return Elements{}
		}
		i += 2
		if (r.Is(i, ".") || qualified && r.Is(i, ":")) && r.Joined(i) && r.Joined(i+1) && r.Word(i+1) {
			i += 2
		}
		if closing {
			if parent < 0 || !r.Is(i, ">") {
				return Elements{}
			}
			t := &e.nodes[parent]
			if !e.Is(parent, string(r.view.text[r.atoms[opener+1].ViewStart:r.atoms[i-1].ViewEnd])) {
				return Elements{}
			}
			t.RawEnd = r.atoms[i].RawEnd
			parent = t.Parent
			depth--
			i++
			continue
		}
		if e.n == len(e.nodes) || parent < 0 && e.n != 0 || depth >= MaxExprStackDepth {
			return Elements{}
		}
		j := e.n
		t := &e.nodes[j]
		t.first, t.attrs, t.RawStart, t.Parent = opener+1, i, r.atoms[opener].RawStart, parent
		for r.Word(i) {
			if r.Joined(i) {
				return Elements{}
			}
			if qualified && r.Is(i+1, ":") && r.Joined(i+1) && r.Joined(i+2) && r.Word(i+2) {
				t.qualified |= 1 << t.count
				i += 2
			}
			if !r.Is(i+1, "=") || i+2 >= r.Len() {
				return Elements{}
			}
			v := &r.atoms[i+2]
			if v.Kind != AtomStringLiteralCandidate || v.Roles&(RoleQuoteSingle|RoleQuoteDouble) == 0 {
				return Elements{}
			}
			t.count++
			i += 3
		}
		switch {
		case r.Is(i, "/>"):
			t.RawEnd = r.atoms[i].RawEnd
		case r.Is(i, ">"):
			parent = j
			depth++
		default:
			return Elements{}
		}
		e.n++
		i++
	}
	if parent != -1 {
		return Elements{}
	}
	return e
}
