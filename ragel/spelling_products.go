package ragel

import (
	"sort"
	"unicode/utf8"
)

// SpellingTape is a sparse map for scalar-to-byte substitutions. A unit
// describes only a changed symbol. Unchanged symbols come directly from
// the primary cursor. There is no method for reading the original text.
type SpellingTape struct {
	width int
	edits []sourceEdit
}
type sourceEdit struct {
	at, removed int
	scalar      rune
}

func (t *SpellingTape) record(pos int, r rune) {
	n := utf8.RuneLen(r) - 1
	if j := len(t.edits); j > 0 {
		n += t.edits[j-1].removed
	}
	t.edits = append(t.edits, sourceEdit{pos, n, r})
}
func (t *SpellingTape) Width() int {
	if t == nil {
		return 0
	}
	return t.width
}

// SourceClassifier is an optional bounded transform over the same events
// as the original grammar. Only its closed classification is delivered.
type SourceClassifier interface {
	BeginSource(width int)
	ConsumeSource(byte)
	EndSource() uint64
}

// SourcePlan is immutable after construction. Each scanner owns the
// reducers for its active lanes, including optional logical activation.
type SourcePlan struct {
	words         *ActivationPlan
	symbols       *SymbolPlan
	newClassifier func() SourceClassifier
}

func CompileSourcePlan(p *ActivationPlan, symbols *SymbolPlan, factory func() SourceClassifier) (*SourcePlan, error) {
	if p == nil || p.source == nil || symbols == nil {
		return nil, errRegionConfig
	}
	return &SourcePlan{p, symbols, factory}, nil
}

// SpellingPatch contains one-to-one substitutions committed by a
// downstream transport. A literal separator and a translated separator
// can share a byte value but have different source identities.
type SpellingPatch struct {
	width int
	edits []sourceEdit
}

func (p *SpellingPatch) reset(n int) { p.width = n; p.edits = p.edits[:0] }
func (p *SpellingPatch) record(at int, c byte) {
	p.edits = append(p.edits, sourceEdit{at: at, scalar: rune(c)})
}

type sourceBinding struct {
	patch                []sourceEdit
	plan                 *SourcePlan
	start, width, output int
	edits                []sourceEdit
}

// SubscribeNext also routes the declared reduction through the original
// spelling of [start,end). The bounds must name complete units. Matching
// normalized bytes alone cannot prove equality of two source spellings.
func (t *SpellingTape) SubscribeNext(s *RegionScanner, start, end int, p *SourcePlan) error {
	return t.SubscribePatched(s, start, end, p, nil)
}

// SubscribePatched selects a source window before a second, width-preserving
// transformation. Edits from both sources are merged on the live cursor.
func (t *SpellingTape) SubscribePatched(s *RegionScanner, start, end int, p *SourcePlan, patch *SpellingPatch) error {
	if s == nil || !s.outputs.listening() || s.nextReduction.plan == nil || s.nextReduction.source != nil {
		return errRegionState
	}
	if t == nil || start < 0 || end <= start || end > t.width {
		return errRegionConfig
	}
	edits := t.edits
	find := func(n int) int { return sort.Search(len(edits), func(i int) bool { return edits[i].at >= n }) }
	first, last := find(start), find(end)
	if first == last || first > 0 && edits[first-1].at+utf8.RuneLen(edits[first-1].scalar) > start || edits[last-1].at+utf8.RuneLen(edits[last-1].scalar) > end {
		return errRegionConfig
	}
	// Each edit stores its cumulative displacement. Selecting a field
	// never walks all of its substitutions ahead of the primary cursor.
	delta := edits[last-1].removed
	if first > 0 {
		delta -= edits[first-1].removed
	}
	if patch != nil && patch.width != end-start-delta {
		return errRegionConfig
	}
	s.nextReduction.source = &sourceBinding{plan: p, start: start, width: end - start, output: end - start - delta, edits: edits[first:last:last]}
	if patch != nil {
		s.nextReduction.source.patch = patch.edits
	}
	return nil
}

type sourceLane struct {
	product           regionReduction
	binding           *sourceBinding
	plan              *SourcePlan
	classifier        SourceClassifier
	physical, logical activationLexer
	trace             activationTrace
	symbols           symbolStream
	pos, next         int
	classification    uint64
	main              bool
}

func (v *sourceLane) start(key reductionKey) {
	b := key.source
	key.source = nil
	v.binding, v.pos, v.next, v.main = b, 0, 0, true
	v.product.begin(key, b.width)
	v.classification = 0
	if v.plan != b.plan {
		v.plan, v.classifier = b.plan, nil
		if v.plan != nil && v.plan.newClassifier != nil {
			v.classifier = v.plan.newClassifier()
		}
	}
	if v.plan == nil {
		return
	}
	v.physical.reset(v.plan.words, false, nil, nil)
	v.physical.prefixOnly = true
	v.logical.reset(v.plan.words, true, &v.trace, nil)
	v.symbols.begin(v.plan.symbols)
	if v.classifier != nil {
		v.classifier.BeginSource(b.width)
	}
}
func (v *sourceLane) step(b byte, i int) {
	m := v.binding
	if len(m.patch) != 0 && m.patch[0].at == i {
		b = byte(m.patch[0].scalar)
		m.patch = m.patch[1:]
	}
	if v.next < len(m.edits) {
		e := m.edits[v.next]
		if e.at-m.start == v.pos {
			var tmp [utf8.UTFMax]byte
			n := utf8.EncodeRune(tmp[:], e.scalar)
			for _, c := range tmp[:n] {
				v.emit(c)
			}
			v.next++
			return
		}
	}
	v.emit(b)
}
func (v *sourceLane) emit(c byte) {
	i := v.pos
	v.pos++
	if v.plan != nil {
		v.physical.push(Symbol{Start: i, End: i + 1, SymbolValue: SymbolValue{Byte: c}})
		v.symbols.step(c, i, nil, v.logical.push)
		if v.classifier != nil {
			v.classifier.ConsumeSource(c)
		}
	}
	if v.product.active {
		evt := RegionSymbol{Byte: c, Offset: i}
		if v.plan != nil {
			evt.token = &v.physical
		}
		v.product.seen++
		v.product.accept(evt)
	}
}
func (v *sourceLane) finish() {
	b := v.binding
	v.binding = nil
	if v.pos != b.width || v.next != len(b.edits) || len(b.patch) != 0 {
		return
	}
	if v.plan != nil {
		v.physical.seal(v.pos)
		v.symbols.finish(v.pos, v.logical.push)
		v.logical.seal(v.pos)
		if v.classifier != nil {
			v.classification = v.classifier.EndSource()
		}
	}
	v.product.end()
}

// Source narrows the current lease to the original-spelling products.
// Missing, expired and recursively selected sources are always empty.
func (o RegionProducts) Source() RegionProducts {
	if o.source || !o.valid() {
		return RegionProducts{}
	}
	r := &o.lane.reduction
	if !r.sealed || !r.emitsSource || r.source == nil || !r.source.product.sealed {
		return RegionProducts{}
	}
	o.source = true
	o.width = r.source.product.width
	return o
}
func (p *SourcePlan) result(o RegionProducts) *sourceLane {
	if p == nil || !o.source || !o.valid() {
		return nil
	}
	r := &o.lane.reduction
	if !r.sealed || !r.emitsSource || r.source == nil || r.source.plan != p || !r.source.product.sealed {
		return nil
	}
	return r.source
}
func (p *SourcePlan) Activation(o RegionProducts, logical bool, hits *[]ActivationHit) (uint32, bool) {
	v := p.result(o)
	if v == nil {
		return 0, false
	}
	if !logical {
		return v.physical.lit, true
	}
	v.trace.appendTo(hits)
	return v.logical.lit, true
}
func (p *SourcePlan) Classification(o RegionProducts) (uint64, bool) {
	v := p.result(o)
	if v == nil || v.classifier == nil {
		return 0, false
	}
	return v.classification, true
}
