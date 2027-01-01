package ragel

import "slices"

// Reusable zero-allocation evaluators for compiled generic structural plans
// (`DeclarationPlan`, `ElementPlan`, `BinaryLayout`, `WireFormatPlan`).
// Each reader binds to an immutable compiled plan, builds its standalone AC
// automaton once per plan, and drives the exact same finite-state reducer used
// by `stream_scopes.go` / `envelope_stream.go` with no domain policy.

func (p *DeclarationPlan) ensureSolo() {
	p.soloOnce.Do(func() {
		d := &p.soloProg
		d.plans[0] = p
		d.size = 1
		d.lines = 1
		if p.spec.Block.SplitSemicolon {
			d.semis = 1
		}
		if p.probe {
			d.probe = 1
		}
		d.limit = p.spec.Block.MaxBytes
		for j, m := range p.spec.Block.ValMasks {
			if m == nil {
				continue
			}
			slot := slices.Index(d.outputs[:], m)
			if slot < 0 {
				slot = slices.Index(d.outputs[:], nil)
			}
			if slot >= 0 {
				d.outputs[slot] = m
				d.refs[0][j] = uint8(declSymbolStart + slot)
			}
		}
		for j, state := range p.spec.Block.KeyClassifier.next[1] {
			if state != 0 {
				d.schedule[j] |= 1
			}
		}
		var items []acItem
		items = d.augment(items)
		p.soloAC = buildACDFA(items, false)
	})
}

// DeclarationReader evaluates any compiled DeclarationPlan over a byte slice
// while reusing internal reducer buffers across calls.
type DeclarationReader struct {
	stream    declarationStream
	conflicts declarationEvidence
	store     []byte
}

// Eval runs p over data and reports whether p completed within its byte limit.
func (r *DeclarationReader) Eval(p *DeclarationPlan, data []byte) (DeclarationFacts, bool) {
	if p == nil || len(data) < 3 || len(data) > p.spec.Block.MaxBytes {
		return DeclarationFacts{}, false
	}
	p.ensureSolo()
	d := &p.soloProg
	if p.spec.ConflictKeys != 0 {
		if cap(r.store) < p.spec.Block.MaxBytes {
			r.store = make([]byte, p.spec.Block.MaxBytes)
		}
		r.conflicts.store = r.store[:p.spec.Block.MaxBytes]
		r.stream.rows[0].conflicts = &r.conflicts
	} else {
		r.stream.rows[0].conflicts = nil
	}
	r.stream.start(d)
	ac := &p.soloAC
	scopes := ac.scopes
	state := 0
	for i, b := range data {
		var m *scopeSymbols
		if scopes != nil {
			state = stepEnvelope(ac, state, b)
			m = scopes[state]
		}
		r.stream.accept(d, b, m, i)
	}
	r.stream.finish(d, len(data))
	if r.stream.rows[0].partial {
		return DeclarationFacts{}, false
	}
	return r.stream.rows[0].out, true
}

func (p *ElementPlan) ensureSolo() {
	p.soloOnce.Do(func() {
		var items []acItem
		items = p.augment(items)
		p.soloAC = buildACDFA(items, false)
	})
}

// ElementReader evaluates a compiled ElementPlan over a byte slice while
// reusing the element name stack across calls.
type ElementReader struct {
	stream elementStream
	limit  int
}

// Eval runs p over data and returns detached ElementFacts.
func (r *ElementReader) Eval(p *ElementPlan, data []byte) (ElementFacts, bool) {
	if p == nil || len(data) < 3 {
		return ElementFacts{}, false
	}
	if len(data) > p.spec.Limit {
		return ElementFacts{Overflow: true, From: -1, To: -1}, false
	}
	p.ensureSolo()
	if r.stream.data == nil || r.limit < p.spec.Limit {
		r.stream.init(p)
		r.limit = p.spec.Limit
	}
	r.stream.reset()
	ac := &p.soloAC
	scopes := ac.scopes
	state := 0
	for i, b := range data {
		var m *scopeSymbols
		if scopes != nil {
			state = stepEnvelope(ac, state, b)
			m = scopes[state]
		}
		if !r.stream.nonblank || r.stream.seen || b == '<' || (m != nil && m.width[elementInDocument] != 0) {
			r.stream.accept(p, b, i, m)
		}
	}
	r.stream.finish(p)
	if !r.stream.seen {
		return ElementFacts{}, false
	}
	return r.stream.data.out, true
}

func (p *BinaryLayout) ensureSolo() {
	p.soloOnce.Do(func() {
		var items []acItem
		items = p.augment(items)
		p.soloAC = buildACDFA(items, false)
	})
}

// BinaryLayoutReader evaluates a compiled BinaryLayout over a byte slice with
// zero per-call heap allocations.
type BinaryLayoutReader struct {
	stream binaryStream
}

// Eval runs p over data and returns detached BinaryLayoutFacts.
func (r *BinaryLayoutReader) Eval(p *BinaryLayout, data []byte) (BinaryLayoutFacts, bool) {
	if p == nil || len(data) < p.spec.Minimum || len(data) > p.spec.Limit {
		return BinaryLayoutFacts{}, false
	}
	p.ensureSolo()
	r.stream.reset(p.spec.Samples[0].At)
	due := p.spec.Samples[0].At
	ac := &p.soloAC
	scopes := ac.scopes
	state := 0
	for i, b := range data {
		var m *scopeSymbols
		if scopes != nil {
			state = stepEnvelope(ac, state, b)
			m = scopes[state]
		}
		if i == due || b == p.prefix {
			due = r.stream.advance(p, b, i)
		}
		if m != nil {
			r.stream.match(m, i+1)
		}
	}
	out := r.stream.out
	out.Width = len(data)
	out.Exact = len(data) >= p.spec.At+len(p.spec.Exact) && !r.stream.different
	out.InRange = r.stream.witness != 0 && r.stream.witness <= len(data)
	return out, true
}

func (p *WireFormatPlan) ensureSolo() {
	p.soloOnce.Do(func() {
		env, err := compileEnvelope(p, false)
		if err != nil {
			return
		}
		var items []acItem
		items = env.augment(items)
		p.soloEnv = env
		p.soloAC = buildACDFA(items, false)
	})
}

// WireFormatReader evaluates a compiled WireFormatPlan over a byte slice while
// reusing its container/decompression scratch across calls.
type WireFormatReader struct {
	plan  *WireFormatPlan
	views *envelopeViews
}

// Eval runs p over data and returns committed WireFormatFacts.
func (r *WireFormatReader) Eval(p *WireFormatPlan, data []byte) (WireFormatFacts, bool) {
	if p == nil || len(data) < 4 || len(data) > p.spec.MaxBytes {
		return WireFormatFacts{}, false
	}
	p.ensureSolo()
	if p.soloEnv == nil {
		return WireFormatFacts{}, false
	}
	if r.plan != p || r.views == nil {
		r.views = newEnvelopeViews(p.soloEnv, &p.soloAC)
		r.plan = p
	}
	col := &r.views.raw
	col.start()
	ac := &p.soloAC
	state := 0
	for _, b := range data {
		state = stepEnvelope(ac, state, b)
		col.push(b, state)
	}
	col.finish()
	if !col.sealed || col.values.Bytes != len(data) {
		return WireFormatFacts{}, false
	}
	return col.values.Facts, true
}

func (p *VariantPlan) ensureSolo() {
	p.soloOnce.Do(func() {
		var items []acItem
		for lane, dict := range [2]*LiteralMask{p.spec.Base, p.spec.Extra} {
			for _, t := range dict.terms {
				items = append(items, acItem{
					keyBytes: []byte(t.Text),
					entry:    acOutEntry{viewOnly: true, targetIdx: uint16(64 + lane*16 + t.Bit)},
				})
			}
		}
		p.soloAC = buildACDFA(items, false)
		if len(p.soloAC.viewBits) < p.soloAC.numStates {
			p.soloAC.viewBits = make([]uint64, p.soloAC.numStates)
		}
	})
}

// VariantReader evaluates a compiled VariantPlan over a byte slice while
// reusing its internal peeling/radix/fold state across calls with zero heap allocations.
type VariantReader struct {
	stream variantStream
}

// Eval runs p over data and returns detached VariantFacts for the requested
// form/literal transport spelling.
func (r *VariantReader) Eval(p *VariantPlan, data []byte, form bool) (VariantFacts, bool) {
	if p == nil || len(data) == 0 {
		return VariantFacts{}, false
	}
	p.ensureSolo()
	ac := &p.soloAC
	c := &r.stream
	c.start(p, ac, false, 0, len(data))
	c.formOnly = form
	c.literalOnly = !form
	state := 0
	for _, b := range data {
		c.before(b)
		state = stepEnvelope(ac, state, b)
		c.after(b, state)
	}
	c.finish()
	return c.result(&p.spec, form), true
}

// EvalBoth runs p over data in a single pass and returns detached VariantFacts
// for both literal (form=false) and form (form=true) transport spellings.
func (r *VariantReader) EvalBoth(p *VariantPlan, data []byte) (literal, form VariantFacts, ok bool) {
	if p == nil || len(data) == 0 {
		return VariantFacts{}, VariantFacts{}, false
	}
	p.ensureSolo()
	ac := &p.soloAC
	c := &r.stream
	c.start(p, ac, false, 0, len(data))
	c.formOnly = false
	c.literalOnly = false
	state := 0
	for _, b := range data {
		c.before(b)
		state = stepEnvelope(ac, state, b)
		c.after(b, state)
	}
	c.finish()
	return c.result(&p.spec, false), c.result(&p.spec, true), true
}
