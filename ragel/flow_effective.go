package ragel

import "sort"

// actionOrigin records a non-unit transport edge. All unit runs between
// edges use a constant offset. Multiple UTF-8 octets may own the same
// original escape. The number of entries cannot exceed DerivedBytes.
type actionOrigin struct{ index, start, end int }

// An effective column owns one continuous subscriber across transport
// boundaries. Only compiled routes with an action subscriber bind it.
// The lexer never borrows a listener for standalone syntax or strings.
type effectiveColumn struct {
	locator      *resolvedReference
	owner        *flowField
	source       sourceCandidate
	mapping      []actionOrigin
	nextPhysical int
}

func (c *effectiveColumn) open(f *flowField, start int) {
	c.owner = f
	c.source.reset()
	c.locator = nil
	c.mapping = c.mapping[:0]
	c.nextPhysical = start
}
func (f *flowField) actionSource() *ViewFacts {
	if f.effective != nil && !f.effective.source.selected && f.alias == RawView && f.stream.field.Derived.View != RawView {
		return &f.stream.field.Derived
	}
	return &f.stream.field.Raw
}

// ActionView identifies the spelling consumed by the action subscribers.
// Joined views use the raw occurrence. Facts retains both protocol tracks.
func (o FlowOutput) ActionView() GrammarView {
	if o.field == nil || o.field.actions.plan == nil {
		return RawView
	}
	return o.field.actionSource().View
}

// submit is called before the corresponding lexical transition.
// A joined prefix enters exactly once, before a decoder can fork. No
// projection retains a reference to a source slice or a decoder.
func (c *effectiveColumn) submit(b byte, start, end int) {
	f := c.owner
	if end-start != 1 || start != c.nextPhysical {
		if len(c.mapping) >= f.stream.plan.limits.DerivedBytes {
			// A finite mapping budget is part of the detailed contract.
			// Keep grammar recovery alive, but never return a guessed origin.
			f.actions.status |= Overflow
			f.grams.status |= Overflow
			f.grams.indexStatus |= Overflow
			return
		}
		c.mapping = append(c.mapping, actionOrigin{f.actionSource().Bytes, start, end})
	}
	c.nextPhysical = end
	if f.symbols != nil || f.language != nil {
		unit := UnitLiteral
		if end-start != 1 {
			unit = UnitMapped
		}
		if f.symbols != nil {
			f.symbols.put(b, unit)
		}
		if f.language != nil {
			f.language.put(b, unit)
		}
	}
	if t := c.locator; t != nil {
		t.reader.advance(b)
		t.width++
	}
	f.putActionByte(b)
	if g := &f.grams; g.plan != nil {
		g.push(b)
		// The sampled spelling itself may contain another percent escape.
		// This is a distinct transform from the transport producing this byte.
		if g.plan.percent && g.indexStatus == 0 {
			if g.escape != 0 {
				if h := unhexByte(b); h >= 0 {
					if g.escape == 1 {
						g.high = byte(h) << 4
						g.escape = 2
						return
					}
					g.encoded(g.high | byte(h))
				}
				g.escape = 0
			}
			if b == '%' {
				g.escape = 1
			}
		}
	}
}

func (f *flowField) sourceByte(i int) (int, int) {
	var edges []actionOrigin
	if f.effective != nil {
		edges = f.effective.mapping
	}
	at := sort.Search(len(edges), func(k int) bool { return edges[k].index > i })
	x := f.stream.field.RawStart + i
	if at > 0 {
		edge := edges[at-1]
		if edge.index == i {
			return edge.start, edge.end
		}
		x = edge.end + (i - edge.index - 1)
	}
	return x, x + 1
}

// ActionRawSpan returns an absolute half-open envelope for a nonempty
// action range. ActionSourceOffset first undoes document reductions in
// the selected spelling. Across fragments the envelope includes framing
// bytes between the first and last symbol. Identity.Discontinuous remains
// set so callers can distinguish this case from a contiguous source.
func (o FlowOutput) ActionRawSpan(from, to int) (start, end int, ok bool) {
	f := o.field
	if f == nil || f.id.Discontinuous && f.effective == nil || from < 0 || to <= from {
		return
	}
	lo, a := o.ActionSourceOffset(from)
	hi, b := o.ActionSourceOffset(to)
	if !a || !b || hi <= lo || hi > f.actionSource().Bytes {
		return
	}
	start, _ = f.sourceByte(lo)
	_, end = f.sourceByte(hi - 1)
	if start < f.stream.field.RawStart || end > f.stream.field.RawEnd || end <= start {
		return 0, 0, false
	}
	return start, end, true
}
