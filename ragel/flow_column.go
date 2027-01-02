package ragel

// ColumnFacts has the same spelling semantics as TerminalFacts. Its
// wider counters are detached from both input and reader lifetime.
type ColumnFacts struct {
	// Exact is the optional dictionary ID of the complete source spelling.
	Exact        uint16
	Forms        uint64
	Word         FlowWord
	Distribution Distribution
}

// Terminal narrows only representable statistics. A rejected or too-wide
// spelling cannot pass a short terminal on the strength of its prefix.
func (f *ColumnFacts) Terminal() TerminalFacts {
	d := &f.Distribution
	v := TerminalFacts{Forms: f.Forms, Word: f.Word, Rollup: Rollup{Width: d.Width}}
	if !d.Complete || d.Width > 64 {
		return v
	}
	t := &v.Rollup
	t.Entropy, t.Spread, t.Sketch = d.Entropy, d.Spread, d.Sketch
	t.Adjacent, t.Lag3, t.Tags = uint8(d.Adjacent), uint8(d.Lag3), uint8(d.Tags)
	t.Lag2Only = uint8(d.Periodic - d.Lag3)
	for i, c := range d.Counts {
		t.Counts |= uint64(c) << (8 * i)
		t.Channels |= uint64(d.Channels[i]) << (8 * i)
	}
	for i, c := range d.Split {
		t.Split[i] = RollupSplit{uint8(c.Head), uint8(c.Total)}
	}
	t.Complete = true
	return v
}

func (o FlowOutput) Distribution(view GrammarView) (Distribution, bool) {
	t := o.track(view)
	if t == nil || t.dist == nil {
		return Distribution{}, false
	}
	return t.dist.Finish(), true
}

func (f *flowFold) column() (ColumnFacts, bool) {
	if f == nil || f.dist == nil || f.forms == nil || f.word == nil {
		return ColumnFacts{}, false
	}
	v := ColumnFacts{Forms: f.forms.outOff(f.state), Distribution: f.dist.Finish()}
	if f.exact != nil && v.Distribution.Complete {
		v.Exact = f.exact.out[f.node]
	}
	if f.whole && v.Distribution.Width != 0 {
		v.Word = FlowWord{Tags: f.run.span.Tags, Hits: f.run.span.Hits, Whole: true}
	}
	return v, true
}

// Column returns the folded, morphological and distribution results for
// a committed transport view. Aliases reference the same physical state.
func (o FlowOutput) Column(view GrammarView) (ColumnFacts, bool) {
	return o.track(view).column()
}

func (p *FlowPlan) columnRoute(part FlowPart) *flowRoute {
	if p == nil || part >= flowParts {
		return nil
	}
	route := &p.fields[part]
	if route.distribution == nil || route.forms == nil || route.word == nil {
		return nil
	}
	return route
}

// ProjectColumn compiles no work at runtime. Framed callers should use
// FlowOutput.Column or subscribe to the existing TextReader instead.
func (p *FlowPlan) ProjectColumn(part FlowPart, src []byte) (ColumnFacts, bool) {
	q := p.columnRoute(part)
	if q == nil {
		return ColumnFacts{}, false
	}
	var r DistributionReader
	r.ResetSized(q.distribution, len(src))
	var f flowFold
	f.resetProjection(q)
	f.dist = &r
	for _, c := range src {
		f.put(c)
	}
	return f.column()
}

// ColumnReader is borrowed for the life of one TextReader. It contains
// source projections and an optional transformed sketch. No text bytes
// are exposed through the committed output.
type ColumnReader struct {
	subscriber       RegionReducer
	offset, expected int
	retired          bool
	raw              flowFold
	dist             DistributionReader
	gram             uint32
	view             [12]int16
	forked, sketch   bool
}

// ObserveColumn attaches the source column and a view sketch to the same
// physical iteration as text recognition. Supply zero for an unknown
// source width. A nonzero width is verified on commit.
func (s *TextReader) ObserveColumn(plan *FlowPlan, part FlowPart, dst *ColumnReader, width int) error {
	route := plan.columnRoute(part)
	if route == nil || s.plan == nil || s.column != nil || s.RawBytes != 0 || s.status != 0 || s.done || dst == nil || width < 0 {
		return errGrammarLifecycle
	}
	dst.subscriber, dst.offset, dst.expected, dst.retired = nil, 0, width, false
	dst.raw = flowFold{dist: &dst.dist}
	dst.raw.resetProjection(route)
	if width > 0 {
		dst.dist.ResetSized(route.distribution, width)
	} else {
		dst.dist.Reset(route.distribution)
	}
	dst.forked, dst.sketch = false, route.distribution.sketch
	dst.view = [12]int16{}
	dst.gram = 0
	s.column = dst
	return nil
}

// ObserveColumnReduction declares a subscriber on the physical
// spelling, before any escape projection. A partial feed never seals the
// reduction. A width mismatch or failed reader cannot deliver a result.
func (s *TextReader) ObserveColumnReduction(sink RegionReducer, variant uint64) error {
	x := s.column
	if x == nil || x.subscriber != nil || x.expected <= 0 || sink == nil || s.done || s.status != 0 || s.RawBytes != 0 {
		return errGrammarLifecycle
	}
	x.subscriber = sink
	sink.BeginRegion(x.expected, variant)
	return nil
}

func (x *ColumnReader) nextSource(c byte) {
	if !x.retired && x.offset < x.expected {
		x.retired = !x.subscriber.ConsumeSymbol(RegionSymbol{Byte: c, Offset: x.offset})
	}
	x.offset++
}

func (x *ColumnReader) pushSource(c byte) {
	if x.subscriber != nil {
		x.nextSource(c)
	}
	if x.sketch && !x.forked && (c == '%' || c == '+') {
		x.forked = true
		x.gram = x.dist.gram
		x.view = x.dist.out.Sketch
	}
	x.raw.put(c)
}

func (x *ColumnReader) pushView(c byte, i int) {
	if x.dist.plan == nil {
		return
	}
	if 'A' <= c && c <= 'Z' {
		c += 'a' - 'A'
	}
	pushFoldedGram(&x.view, &x.gram, i, c)
}

// Column returns a complete source projection. A short decoder output,
// malformed input or an incorrect width never commits a prefix.
func (s *TextReader) Column() (ColumnFacts, bool) {
	if s.column == nil || !s.done || s.status != 0 {
		return ColumnFacts{}, false
	}
	return s.column.raw.column()
}

// ViewSketch selects the emitted spelling. Without a transform, it
// returns the original numeric sketch. The shared prefix is never replayed.
func (s *TextReader) ViewSketch() ([12]int16, bool) {
	x := s.column
	if x == nil || !s.done || s.status != 0 || !x.sketch || s.Bytes == 0 || x.dist.plan == nil ||
		x.dist.expected != 0 && s.RawBytes != x.dist.expected {
		return [12]int16{}, false
	}
	g, a := x.dist.gram, x.dist.out.Sketch
	if x.forked {
		g, a = x.gram, x.view
	}
	if s.Bytes < 3 {
		endShortGram(&a, s.Bytes, g)
	}
	return a, true
}
