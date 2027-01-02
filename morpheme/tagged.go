package morpheme

// TaggedCallable binds a namespaced type annotation to a whole function
// literal. The head of the declaration must repeat the type name. Names
// and their interpretation belong to the caller.
type TaggedCallable struct {
	RawStart, RawEnd        uint32
	View                    ViewKind
	MemberCall, MemberWrite bool
	terms                   FieldLayout
	tag                     int
}

func (d TaggedCallable) TypeIs(namespace, name string) bool {
	return d.terms.Is(d.tag+2, namespace) && d.terms.Is(d.tag+4, name)
}

// A scalar may be one literal or several atoms across the quote lookahead
// horizon. Use the layout's existing terminal and whitespace links for
// both. A step consumes an entire word, a punctuation mark or a gap.
type layoutCursor struct {
	r          *fieldLayout
	start, end int
}

func (c *layoutCursor) pop() (lo, hi int, op byte) {
	hi = int(c.r.ink[c.end])
	if hi <= c.start {
		return c.start, c.start, 0
	}
	lo = int(c.r.mark[hi])
	if lo == hi {
		lo--
		op = c.r.text[lo]
	}
	lo = max(lo, c.start)
	c.end = lo
	return
}

// CompleteTaggedCallable admits a single value or a path of mapping keys
// ending in that value. A quoted scalar must close with the same quote.
// A block scalar must start on its own indented line.
func (w *Workspace) CompleteTaggedCallable() (TaggedCallable, bool) {
	no := TaggedCallable{}
	r := w.checkedLayout(true)
	indent := func(i int) int {
		p := r.atoms[i].ViewStart
		return int(p) - int(r.view.line[p])
	}
	i := 0
	for r.Word(i) && r.Is(i+1, ":") && r.Joined(i+1) {
		if r.Joined(i+2) || i > 0 && (!r.NewLine(i) || indent(i) <= indent(i-2)) {
			return no, false
		}
		i += 2
	}
	if i > 0 && r.NewLine(i) && indent(i) <= indent(i-2) || !r.Is(i, "!") || !r.Is(i+1, "!") || !r.Word(i+2) || !r.Is(i+3, "/") || !r.Word(i+4) ||
		!r.Joined(i+1) || !r.Joined(i+2) || !r.Joined(i+3) || !r.Joined(i+4) ||
		i+5 >= r.Len() || r.Joined(i+5) || r.NewLine(i+5) {
		return no, false
	}
	begin, end := i+5, r.Len()-1
	v := r.view
	lo, hi := int(r.atoms[begin].ViewStart), int(r.atoms[end].ViewEnd)
	var quote byte
	switch v.text[lo] {
	case '"', '\'':
		quote = v.text[lo]
		if hi-lo < 3 || v.text[hi-1] != quote || v.line[hi] != v.line[lo] {
			return no, false
		}
		lo++
		hi--
	case '>', '|':
		if begin == end || !r.NewLine(begin+1) || !(r.Is(begin, ">") || r.Is(begin, "|")) {
			return no, false
		}
		lo = int(r.atoms[begin+1].ViewStart)
		if lo <= int(v.line[lo]) || i > 0 && indent(begin+1) <= indent(i-2) || v.line[hi] != v.line[lo] {
			return no, false
		}
	default:
		return no, false
	}
	d := TaggedCallable{terms: r, tag: i}
	d.RawStart, d.RawEnd, d.View = r.TermSpan(i, r.Len())
	body := layoutCursor{v, lo, hi}
	_, _, close := body.pop()
	if close != '}' {
		return no, false
	}
	var stack [MaxExprStackDepth]byte
	stack[0] = '{'
	depth := 1
	// The layout excludes control characters, leaving two slots for
	// the name and number classes in this local terminal window.
	const name, number byte = 1, 2
	var literal, prev, after, rhs byte
	var call, write bool
	for depth > 0 {
		a, b, op := body.pop()
		if a == b || op == '\\' || op == '\x60' || quote != 0 && op == quote {
			return no, false
		}
		if literal != 0 {
			if op == literal {
				literal = 0
			}
			continue
		}
		// A member access needs an immediate receiver and an identifier.
		// Keep the whole operator so comparison cannot stand in for a write.
		word := op == 0 && (isASCIIAlpha(rune(v.text[a])) || v.text[a] == '_')
		if prev == '.' && (word || op == ')' || op == ']') {
			d.MemberCall = d.MemberCall || call
			d.MemberWrite = d.MemberWrite || write
		}
		if op == 0 {
			if word {
				op = name
			} else {
				op = number
			}
		}
		switch op {
		case '"', '\'':
			literal = op
		case ')', ']', '}':
			if depth == len(stack) {
				return no, false
			}
			switch op {
			case ')':
				stack[depth] = '('
			case ']':
				stack[depth] = '['
			case '}':
				stack[depth] = '{'
			}
			depth++
		case '(', '[', '{':
			depth--
			if stack[depth] != op {
				return no, false
			}
		case '.':
			call = prev == name && after == '('
			write = prev == name && after == '=' && (rhs == name || rhs == number || rhs == '"' || rhs == '\'')
		case '/', '#':
			return no, false
		}
		rhs, after, prev = after, prev, op
	}
	if !d.MemberCall && !d.MemberWrite {
		return no, false
	}
	if _, _, op := body.pop(); op != ')' {
		return no, false
	}
	// Only simple named parameters are accepted, with no defaults.
	for first := true; ; first = false {
		a, b, op := body.pop()
		if first && op == '(' {
			break
		}
		if a == b || op != 0 || !isASCIIAlpha(rune(v.text[a])) && v.text[a] != '_' {
			return no, false
		}
		_, _, op = body.pop()
		if op == '(' {
			break
		}
		if op != ',' {
			return no, false
		}
	}
	a, b, op := body.pop()
	t := r.atoms[i+4]
	if op != 0 || b == a || int(v.ink[a]) > lo || string(v.text[a:b]) != string(v.text[t.ViewStart:t.ViewEnd]) {
		return no, false
	}
	return d, true
}
