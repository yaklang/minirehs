package ragel

// ListComponents describes the programs before and after assignment.
// A bare component is a key. A missing value has no role.
type ListComponents struct {
	Key, Value FieldProgram
	// TrimTail excludes unquoted right padding from projected symbols.
	// Otherwise a subscriber observes the entire lexical spelling.
	TrimTail bool
}

// ListProjection owns the child cursor, not a view into the list. Lexical
// spans exclude the delimiters. With TrimTail, interior padding is
// delivered only when a following byte proves it belongs to this item.
type ListProjection struct {
	column     *ListColumn
	terminal   *TerminalActions
	padding    pendingPadding
	stream     GrammarStream
	parts      ListComponents
	origin     int
	key, value FieldFacts
}

func (p *ListProjection) Stats() GrammarStats              { return p.stream.Stats() }
func (p *ListProjection) Fields() (key, value *FieldFacts) { return &p.key, &p.value }

func (r *ListReader) Project(x ListComponents, origin int, dst *ListProjection, observer func(GrammarEvent)) error {
	if r == nil || r.grammar == nil || r.started || r.pos != 0 || r.done || dst == nil ||
		x.Key.Plan == nil || x.Key.Role == 0 || x.Value.Plan == nil || x.Value.Role == 0 ||
		x.Key.Plan.exports != 0 || x.Value.Plan.exports != 0 {
		return errGrammarLifecycle
	}
	if origin < 0 {
		return errGrammarOffset
	}
	dst.stream.Reset(x.Key.Plan, observer)
	dst.parts = x
	dst.terminal = nil
	dst.column = nil
	dst.origin = origin
	dst.key, dst.value = FieldFacts{}, FieldFacts{}
	r.projection = dst
	return nil
}

func (c *ListCursor) Project(x ListComponents, origin int, dst *ListProjection, observer func(GrammarEvent)) error {
	if origin < 0 || len(c.data) > int(^uint(0)>>1)-origin {
		return errGrammarOffset
	}
	return c.r.Project(x, origin, dst, observer)
}

func (p *ListProjection) start(pos int) {
	p.key, p.value = FieldFacts{}, FieldFacts{}
	if q := p.column; q != nil {
		q.start(p.origin + pos)
	}
	p.padding.n = 0
	if t := p.terminal; t != nil {
		t.begin(false, 0)
	}
	p.stream.plan = p.parts.Key.Plan
	_ = p.stream.Begin(p.parts.Key.Role, p.origin+pos)
}

func (p *ListProjection) push(b byte, pos int, assign, trim, matched bool) {
	if trim {
		p.padding.pushTo(b, &p.stream, nil, false, p.terminal, p.column)
		return
	}
	if p.padding.n != 0 {
		p.padding.drainTo(&p.stream, nil, false, p.terminal, p.column)
	}
	if assign {
		p.key, _ = p.stream.End()
		p.stream.plan = p.parts.Value.Plan
		_ = p.stream.Begin(p.parts.Value.Role, p.origin+pos+1)
		if q := p.column; q != nil {
			q.assign(&p.stream, b, matched)
		}
		if t := p.terminal; t != nil {
			t.begin(true, p.origin+pos+1)
		}
	} else {
		if q := p.column; q != nil {
			q.advance(&p.stream, b)
		}
		p.stream.acceptByte(b)
		if t := p.terminal; t != nil {
			t.step(b, p.stream.terminalActive)
		}
		p.stream.stats.RawBytes++
	}
}

func (p *ListProjection) commit(hasValue bool) {
	if !p.parts.TrimTail && p.padding.n > 0 {
		p.padding.drainTo(&p.stream, nil, false, p.terminal, p.column)
	}
	p.padding.n = 0
	if hasValue {
		p.value, _ = p.stream.End()
		if q := p.column; q != nil {
			q.finish(&p.value)
		}
		if t := p.terminal; t != nil {
			t.close(&p.value)
		}
	} else {
		p.key, _ = p.stream.End()
	}
}
