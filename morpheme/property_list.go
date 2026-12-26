package morpheme

// PropertyList is a complete list of writes to qualified names. The
// receiver is shared by the writes only up to their common prefix.
// All names and scalar separators belong to one declared field.
type PropertyList struct {
	layout    FieldLayout
	n, shared int
	formatted bool
}

// Common reports the number of initial components identical on all paths.
func (p PropertyList) Common() int { return p.shared }

// StartsWith compares exact receiver components, excluding the leaf.
func (p PropertyList) StartsWith(path ...string) bool {
	if len(path) == 0 || len(path) > p.shared {
		return false
	}
	for i, s := range path {
		if !p.layout.Is(2*i, s) {
			return false
		}
	}
	return true
}

// IsFormatted identifies a braced scalar placeholder. Its marker has
// no meaning as a transport escape.
func (p PropertyList) IsFormatted() bool { return p.formatted }

func (p PropertyList) Span() (uint32, uint32, ViewKind) {
	return p.layout.TermSpan(0, p.layout.Len())
}

// A property value is a compact name, a path of simple names or a
// placeholder with an optional single word suffix. No inner decoding.
func (r FieldLayout) propertyValue(i int) (int, bool) {
	if r.Is(i, "%") && r.Is(i+1, "{") && r.Word(i+2) && r.Is(i+3, "}") {
		i += 4
		if r.Word(i) {
			i++
		}
		return i, true
	}
	if r.Is(i, ".") || r.Is(i, "/") {
		i++
	}
	if !r.Word(i) && !r.PositiveInteger(i) {
		return -1, false
	}
	i++
	for r.Is(i, "/") || r.Is(i, ".") {
		if !r.Word(i+1) && !r.PositiveInteger(i+1) {
			return -1, false
		}
		i += 2
	}
	return i, false
}

// CompletePropertyList consumes retained terms only. At least two
// distinct properties and a common receiver are required. Duplicates
// alone, empty keys, unrelated peers and partial projections fail.
func (r FieldLayout) CompletePropertyList() PropertyList {
	var no PropertyList
	if !r.Tight() {
		return no
	}
	for j := 1; j < r.Len(); j++ {
		if !r.Joined(j) {
			return no
		}
	}
	p := PropertyList{layout: r}
	first := 0
	distinct := false
	for i := 0; i < r.Len(); {
		start := i
		if !r.Word(i) {
			return no
		}
		i++
		for r.Is(i, ".") {
			if !r.Word(i + 1) {
				return no
			}
			i += 2
		}
		n := (i - start + 1) / 2
		if n < 2 || n > MaxExprStackDepth || !r.Is(i, "=") {
			return no
		}
		if start == 0 {
			first = n
			p.shared = first - 1
		} else {
			common := 0
			for common < min(first, n) {
				j := 2 * common
				a, b := r.atoms[j], r.atoms[start+j]
				if string(r.view.text[a.ViewStart:a.ViewEnd]) != string(r.view.text[b.ViewStart:b.ViewEnd]) {
					break
				}
				common++
			}
			distinct = distinct || n != first || common != n
			p.shared = min(p.shared, common, n-1)
			if p.shared == 0 {
				return no
			}
		}
		value, format := r.propertyValue(i + 1)
		if value < 0 {
			return no
		}
		p.formatted = p.formatted || format
		p.n++
		if value == r.Len() {
			break
		}
		if value+1 >= r.Len() || !r.Is(value, "&") && !r.Is(value, ";") {
			return no
		}
		i = value + 1
	}
	if !distinct || p.n < 2 {
		return no
	}
	return p
}
