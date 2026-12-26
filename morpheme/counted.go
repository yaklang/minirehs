package morpheme

// CountedValue is a tagged, length-prefixed scalar or a counted map.
// Text is non-nil only for a scalar. A map can have an optional type
// name before the pair count. Strings borrow the current workspace.
type CountedValue struct {
	TypeName, Text *SymbolicString
	Tag            byte
}

// CountedPair binds a scalar key to its immediate value. Owner is the
// raw offset of the containing map, even when an outer field was decoded.
type CountedPair struct {
	Key, Value CountedValue
	Owner      uint32
}

// CountedRecord retains pairs in declaration order. A scalar and an
// empty map each consume at least six atoms.
type CountedRecord struct {
	Root  CountedValue
	items [MaxRetainedAtoms / 12]CountedPair
	n     int
}

func (c *CountedRecord) Pairs() []CountedPair { return c.items[:c.n:c.n] }

type countedReader struct {
	w     *Workspace
	atoms []Atom
	words []SymbolicString
	i, j  int
}

// CompleteCountedRecord verifies the whole retained field, including
// every length, child count, delimiter and key identity. The grammar
// assigns no meaning to tag letters or to the names of fields.
func (w *Workspace) CompleteCountedRecord() (CountedRecord, bool) {
	a, g, s, ok := w.structuralField()
	if !ok || len(a) < 18 || len(s) < 2 || a[1].Kind != AtomColon || a[len(a)-1].Roles&RoleBraceClose == 0 {
		return CountedRecord{}, false
	}
	const invalid = AtomFlagUnclosedQuote | AtomFlagEmbeddedControl | AtomFlagContainsEscape | AtomFlagNonASCII
	const gap = BoundHTTPField | BoundDocRegion | BoundControlChar | BoundUnparseable | BoundTruncation | BoundCommentCandidate | BoundUnicodeSeparator
	const transport = TransformURLPercent | TransformFormPlus | TransformJSONEscape
	for i := range a {
		t := &a[i]
		if t.FieldID != 0 || t.Flags&(AtomFlagComplete|invalid) != AtomFlagComplete || t.Transform & ^transport != 0 ||
			g[i].BlocksReduction() || g[i].KindMask&gap != 0 ||
			i > 0 && (a[i-1].RawEnd != t.RawStart || a[i-1].ViewEnd != t.ViewStart) {
			return CountedRecord{}, false
		}
	}
	var c CountedRecord
	p := countedReader{w: w, atoms: a, words: s}
	if !p.value(&c, &c.Root, 0) || c.n == 0 || p.i != len(a) || p.j != len(s) {
		return CountedRecord{}, false
	}
	return c, true
}

// The largest admissible size is the inline symbol capacity. The
// width check excludes other integer spellings with the same value.
func (p *countedReader) size() (uint32, bool) {
	if p.i+2 >= len(p.atoms) || p.atoms[p.i+1].Kind != AtomColon {
		return 0, false
	}
	t := &p.atoms[p.i]
	if !indexInteger(*t) || t.IntVal > MaxVerifySpanBytes {
		return 0, false
	}
	width := uint32(1)
	if t.IntVal >= 10 {
		width++
	}
	p.i += 2
	return uint32(t.IntVal), t.ViewEnd-t.ViewStart == width
}

func (p *countedReader) value(c *CountedRecord, out *CountedValue, depth int) bool {
	if p.i+5 >= len(p.atoms) || p.atoms[p.i+1].Kind != AtomColon {
		return false
	}
	t := &p.atoms[p.i]
	if !t.IsIdentifierLike() {
		return false
	}
	id, n := p.w.IdentifierSpelling(*t)
	if n != 1 {
		return false
	}
	out.Tag = id[0]
	p.i += 2
	size, ok := p.size()
	if !ok {
		return false
	}
	if q := &p.atoms[p.i]; q.Kind == AtomStringLiteralCandidate {
		if q.Roles&RoleQuoteDouble == 0 || q.ViewEnd-q.ViewStart != size+2 || p.j >= len(p.words) || p.i+1 >= len(p.atoms) {
			return false
		}
		word := &p.words[p.j]
		if word.RawStart != q.RawStart || word.RawEnd != q.RawEnd || word.OpaqueEscape || word.mixed || uint32(word.scalar) != size || size == 0 {
			return false
		}
		p.i++
		p.j++
		if p.atoms[p.i].Op == OpSemi {
			out.Text = word
			p.i++
			return true
		}
		if c == nil || !word.IsName() || p.atoms[p.i].Kind != AtomColon {
			return false
		}
		out.TypeName = word
		p.i++
		size, ok = p.size()
		if !ok {
			return false
		}
	}
	if c == nil || depth >= MaxExprStackDepth || p.atoms[p.i].Roles&RoleBraceOpen == 0 || int(size) > len(c.items)-c.n {
		return false
	}
	p.i++
	first := c.n
	for ; size != 0; size-- {
		if c.n == len(c.items) {
			return false
		}
		item := &c.items[c.n]
		item.Owner = t.RawStart
		if !p.value(nil, &item.Key, depth) || !item.Key.Text.IsName() {
			return false
		}
		for i := first; i < c.n; i++ {
			other := &c.items[i]
			if other.Owner == item.Owner && item.Key.Text.SameName(other.Key.Text) {
				return false
			}
		}
		c.n++
		if !p.value(c, &item.Value, depth+1) {
			return false
		}
	}
	if p.i >= len(p.atoms) || p.atoms[p.i].Roles&RoleBraceClose == 0 {
		return false
	}
	p.i++
	return true
}
