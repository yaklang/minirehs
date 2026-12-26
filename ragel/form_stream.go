package ragel

// FormComponents specifies the optional name/value program. Prior facts
// exported by the key may activate projections of its own value. Exports
// never cross a pair boundary. Budgets are shared across the collection.
type FormComponents struct {
	Plan       *GrammarPlan
	Key, Value Role
}

// FormEvent commits one raw pair. Key is also populated for a bare field.
// A missing value is distinct from an explicitly empty one. If no component
// plan was requested, Key and Value are zero and Projected is false.
type FormEvent struct {
	FormPair
	FormDetails
	Key, Value FieldFacts
	Status     GrammarStatus
	Projected  bool
}

// FormReader does not retain input. One reader belongs to one collection.
// Its state and scratch space have fixed size, independent of field length.
type FormReader struct {
	p *FormPlan
	formScan
	index        FormIndex
	components   formComponents
	pending      FormPair
	active, done bool
	status       GrammarStatus
}

type formComponents struct {
	stream             GrammarStream
	keyRole, valueRole Role
	key, value         FieldFacts
}

// Reset starts at the supplied absolute wire offset. Passing a nil plan
// is invalid. A zero FormComponents selects framing only.
func (r *FormReader) Reset(p *FormPlan, start int, x FormComponents, observer func(GrammarEvent)) error {
	if p == nil {
		return errGrammarLifecycle
	}
	if start < 0 {
		return errGrammarOffset
	}
	r.p = p
	r.pos = start
	r.active, r.done, r.status = false, false, 0
	r.components.stream.Reset(x.Plan, observer)
	r.components.keyRole, r.components.valueRole = x.Key, x.Value
	r.index.reset(true)
	return nil
}

// Index describes the last committed pair until Next is called again.
func (r *FormReader) Index() *FormIndex   { return &r.index }
func (r *FormReader) Stats() GrammarStats { return r.components.stream.Stats() }
func (r *FormReader) Status() GrammarStatus {
	if !r.active {
		return r.status
	}
	status := Partial
	if s := &r.components.stream; s.plan != nil {
		status |= s.Status() | r.components.key.Status
	}
	if r.index.open && !r.index.closed || r.index.afterJoin {
		status |= Pending
	}
	return status
}

// Next consumes through at most one raw '&'. Re-submit the unconsumed
// suffix with the same final flag. A final empty chunk commits an open
// pair. Offsets never wrap. On offset overflow no input is consumed.
func (r *FormReader) Next(chunk []byte, final bool, out *FormEvent) (used int, ok bool, err error) {
	if r.p == nil || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if r.done {
		if len(chunk) > 0 {
			return 0, false, errGrammarLifecycle
		}
		return 0, false, nil
	}
	base := r.pos
	if len(chunk) > int(^uint(0)>>1)-base {
		return 0, false, errGrammarOffset
	}
	if !r.active && len(chunk) == 0 {
		r.done = final
		return 0, false, nil
	}

	var lex *formComponents
	if r.components.stream.plan != nil {
		lex = &r.components
	}
	if !r.active {
		r.begin(r.p, &r.pending, &r.index)
		if lex != nil {
			lex.key, lex.value = FieldFacts{}, FieldFacts{}
			lex.stream.prior, lex.stream.uncertain = 0, 0
			// The reader owns this stream and has checked the offset.
			if err = lex.stream.Begin(lex.keyRole, base); err != nil {
				return 0, false, err
			}
		}
		r.active = true
	}
	ok = r.read(r.p, chunk, final, &r.pending, &r.index, lex)
	used = r.pos - base
	if lex != nil {
		n := used
		if ok && r.pos > r.end {
			n--
		} // delimiter
		if r.pending.Equal >= base {
			n--
		} // first raw '=' in this chunk
		lex.stream.stats.RawBytes += n
	}
	if !ok {
		return used, false, nil
	}
	r.active = false
	r.done = final && used == len(chunk)
	*out = FormEvent{FormPair: r.pending, FormDetails: r.details}
	if lex != nil {
		out.Key, out.Value, out.Projected = lex.key, lex.value, true
		out.Status = lex.key.Status | lex.value.Status
	}
	r.status = out.Status
	return used, true, nil
}

type formScan struct {
	start, end, pos int
	plus            [8]int
	count, extraAt  int
	details         FormDetails
	state, starts   uint64
	classes, last   byte
	object          objectStream
}

func (c *formScan) begin(p *FormPlan, out *FormPair, index *FormIndex) {
	c.count, c.extraAt = 0, 0
	c.details = FormDetails{}
	c.start = c.pos
	*out = FormPair{Start: c.pos, Equal: -1}
	if index != nil {
		index.reset(p.maxDepth == 0)
	}
	c.state, c.starts = 0, p.names.starts|p.names.anchored
	c.classes, c.last = 0, 0
	c.object = objectStream{}
}

func (c *formScan) notePlus(i int) {
	if c.count < len(c.plus) {
		c.plus[c.count] = i
		c.count++
	} else if c.extraAt == 0 {
		c.extraAt = i
	}
}

// read is the shared transition engine for contiguous and fragmented input.
// Byte positions in c are absolute. Only the input slice is chunk-local.
func (c *formScan) read(p *FormPlan, raw []byte, final bool, out *FormPair, index *FormIndex, lex *formComponents) bool {
	base, i := c.pos, 0
	if out.Equal < 0 {
		names := p.names
		starts, state, classes := c.starts, c.state, c.classes
		track := index != nil && p.maxDepth != 0
		for i < len(raw) {
			ch := raw[i]
			if ch == '&' || ch == '=' {
				break
			}
			if lex != nil {
				lex.stream.acceptByte(ch)
			}
			if ch == '?' && base+i == c.start {
				c.details.Introduced = true
			}
			classes |= names.key[ch].alphabet
			if ch == '+' {
				c.details.KeyPlus = true
				c.notePlus(base + i)
				if !p.literalPlus {
					ch = ' '
				}
			}
			sym := &names.key[ch]
			if track && (ch == '[' || ch == '-' || index.open || index.afterJoin) {
				index.observe(ch, p, out.Name.Shape)
			}
			out.Name.Shape += sym.shape
			state = (state<<1&^names.anchored | starts) & sym.positions
			starts = names.starts
			if bits := state & names.hit; bits != 0 && out.Name.first == 0 {
				out.Name.first = bits
				out.Name.FirstShape = out.Name.Shape
			}
			i++
		}
		if i == len(raw) && !final {
			c.starts, c.state, c.classes = starts, state, classes
			c.pos = base + i
			return false
		}
		out.RawBase64Alphabet = classes == 7
		out.Name.Exact = state&names.exact != 0
		out.Name.Contains = out.Name.first != 0
		if !out.Name.Contains {
			out.Name.FirstShape = out.Name.Shape
		}
		if track && (index.open && !index.closed || index.afterJoin || base+i-out.Start > 255) {
			index.Invalid = true
		}
		if lex != nil {
			lex.key, _ = lex.stream.End()
		}
		if i < len(raw) && raw[i] == '=' {
			out.Equal = base + i
			out.Observed = true
			i++
			if lex != nil {
				_ = lex.stream.Begin(lex.valueRole, base+i)
			}
		}
	}

	if out.Equal >= 0 {
		first := out.Equal + 1
		flags, last := out.ValueFlags, c.last
		for i < len(raw) {
			ch := raw[i]
			if ch == '&' {
				break
			}
			if lex != nil {
				lex.stream.acceptByte(ch)
			}
			at := base + i
			if ch == '+' {
				c.details.ValuePlus = true
				c.notePlus(at)
			}
			if p.objects != nil && (c.object.candidate != 0 || at == first && ch == '%') {
				c.object.step(p.objects, ch, at-first)
			}
			if at == first && ch == p.root && p.root != 0 {
				out.Rooted = true
			} else {
				flags |= p.value[ch]
			}
			last = ch
			i++
		}
		out.ValueFlags = flags
		if i == len(raw) && !final {
			c.last = last
			c.pos = base + i
			return false
		}
		n := base + i - first
		c.details.PaddingOnly = n == 0 || n == 1 && last == '='
		if c.object.depth != 0 {
			// An encoded object prefix owns the hint even if a later byte
			// invalidates it. A partial prefix remains an ordinary value.
			out.Rooted, out.Observed, out.ValueFlags = false, false, 0
			out.AssignmentDepth = c.object.finish(p.objects, n)
		}
		if lex != nil {
			lex.value, _ = lex.stream.End()
		}
	}
	out.Plus = c.count != 0
	out.End, c.end = base+i, base+i
	if i < len(raw) {
		i++
	}
	c.pos = base + i
	return true
}
