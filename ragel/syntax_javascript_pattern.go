package ragel

// scriptPattern tracks delimiters only. It never compiles or evaluates
// a regular expression. A slash inside a character class cannot end it.
type scriptPattern struct {
	start, end            uint32
	active, class, escape bool
}

func (p *scriptParser) patternStart(t syntaxToken) (uint32, bool) {
	x := p.op
	if !p.active {
		x = p.wait
		if x.from != 0 {
			return 0, false
		}
	}
	if x.key != '/' || p.quote != 0 || p.comment != 0 || p.member || p.hasExpr && !p.expect ||
		t.from == x.to && (t.key == '/' || t.key == '*') || t.key == '\r' || t.key == '\n' {
		return 0, false
	}
	return x.from, true
}

func scriptFlags(t syntaxToken) bool {
	if !t.name() || t.to-t.from > 8 || t.key&lexNumber != 0 {
		return false
	}
	var used uint32
	for key := t.key &^ lexWord; key > 1; key >>= 6 {
		c := byte(key & 63)
		switch c {
		case 'd' & 31, 'g' & 31, 'i' & 31, 'm' & 31, 's' & 31, 'u' & 31, 'v' & 31, 'y' & 31:
		default:
			return false
		}
		if used&(1<<c) != 0 {
			return false
		}
		used |= 1 << c
	}
	return used != 0 && (used&(1<<('u'&31)) == 0 || used&(1<<('v'&31)) == 0)
}

func (b *scriptBranch) literal(c *scriptContext) {
	a, z := b.pattern.start, b.pattern.end
	b.pattern = scriptPattern{}
	b.summary.Literals++
	b.relations.out.Patterns++
	b.parser.receive(c, RoleLiteral, a, z)
	f := &b.relations.frames[b.parser.depth]
	f.kind, f.callee = ScriptRegExp, ScriptRegExp
}

func (b *scriptBranch) step(c *scriptContext, t syntaxToken) {
	p, v := &b.parser, &b.pattern
	if c.out.Status&SyntaxDepthLimit != 0 {
		return
	}
	if v.end != 0 {
		if t.from == v.end && scriptFlags(t) {
			v.end = t.to
			b.literal(c)
			return
		}
		b.literal(c)
	}
	if !v.active {
		if b.relations.separator(p, t) {
			b.relations.frames[p.depth].iteration = false
			p.op = t
			p.opEnd(c)
			return
		}
		at, ok := p.patternStart(t)
		if !ok {
			p.candidate(nil, c, t)
			return
		}
		p.active, p.op, p.wait = true, syntaxToken{}, syntaxToken{}
		v.start, v.active = at, true
	}
	if t.key == '\r' || t.key == '\n' {
		p.recover(c, v.start, t.from)
		*v = scriptPattern{}
		return
	}
	if v.escape {
		v.escape = false
		if t.from == p.escapeAt+1 {
			return
		}
	}
	switch t.key {
	case '\\':
		v.escape, p.escapeAt = true, t.from
	case '[':
		v.class = true
	case ']':
		v.class = false
	case '/':
		if !v.class {
			v.end = t.to
		}
	}
}

func (b *scriptBranch) finish(depth int, end uint32, complete bool) {
	c := b.context(depth)
	if b.pattern.end != 0 && complete {
		b.literal(&c)
	} else if b.pattern.active {
		b.parser.partial = true
		b.summary.Status |= SyntaxPartial
	}
	b.parser.finish(&c, end, complete)
}
