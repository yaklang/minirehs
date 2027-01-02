package ragel

// scopeSymbols attaches length-sensitive events to the existing field AC.
// The shortest match of each kind at a given position is sufficient for
// containment in an open interval. Longer outputs still reach their other
// subscribers. These events never dispatch a machine action.
const scopeTermSlots = recordSuffix + 1

type scopeSymbols struct {
	width [scopeTermSlots]uint8
	terms []uint16
	lines []uint16
}

func (s *scopeSymbols) add(k int, n uint8) {
	if k >= scopeTermSlots {
		s.terms = append(s.terms, uint16(k-scopeTermSlots))
		return
	}
	if s.width[k] == 0 || n < s.width[k] {
		s.width[k] = n
	}
}
func (s *scopeSymbols) inherit(src *scopeSymbols) {
	s.terms = append(s.terms, src.terms...)
	s.lines = append(s.lines, src.lines...)
	for k, n := range src.width {
		if n != 0 {
			s.add(k, n)
		}
	}
}
func scopeTerm(a []acItem, k int, text string) []acItem {
	return append(a, acItem{keyBytes: []byte(text), entry: acOutEntry{scopedOnly: true, targetIdx: uint16(k)}})
}

// A fork inherits only bounded reducer state and already committed
// symbols. No prefix of the source or derived spelling is fed twice.
type scopeProgram struct {
	activation           *ActivationPlan
	activationRoles      uint64
	gates                [MaxFieldRoles]*activationGate
	transports           *activationTransports
	keys                 *JSONKeyPlan
	keyRoles             uint64
	fold                 *SymbolFold
	text                 scopedTextPlan
	declarations         declarationProgram
	wake                 [256]bool
	elements             *ElementPlan
	binary               *BinaryLayout
	record               *RecordSubscription
	lines                *LineShapePlan
	lineRows, lineGroups uint64
	pairs                *PairShapePlan
	pairRoles            uint64
	list                 *KVListPlan
	listRoles            uint64
}
type scopeViews struct {
	labels                      *[2]activationColumn
	pairs                       *[2]pairColumn
	raw, norm, escaped, percent scopeLane
}
type scopeLane struct {
	activation *activationColumn
	keys       *keyProjection
	fold       symbolLane
	text       *scopedTextStream
	decls      *declarationStream
	plan       *scopeProgram
	scopes     []*scopeSymbols
	idle       bool
	width      int
	done       bool
	elements   elementStream
	binary     *binaryStream
	record     *recordColumn
	lines      *lineShapeStream
	pair       *pairColumn
	list       *KVListReader
	due        int
}

func (p *scopeProgram) augment(a []acItem) []acItem {
	if p.binary != nil {
		a = p.binary.augment(a)
	}
	if p.record != nil {
		a = p.record.augment(a)
	}
	if p.lines != nil {
		a = p.lines.augment(a)
	}
	a = p.text.augment(a)
	a = p.declarations.augment(a)
	if p.elements != nil {
		a = p.elements.augment(a)
	}
	return a
}
func newScopeViews(p *scopeProgram, ac *acDFA) *scopeViews {
	set := new(scopeViews)
	if p.pairs != nil {
		set.pairs = new([2]pairColumn)
	}
	if p.activation != nil {
		set.labels = new([2]activationColumn)
		if t := p.transports; t != nil {
			set.labels[0].branches = &activationBranches{views: make([]activationBranch, t.width)}
		}
	}
	for _, x := range []*scopeLane{&set.raw, &set.norm, &set.escaped, &set.percent} {
		x.scopes = ac.scopes
		if p.list != nil && x != &set.percent {
			x.list = new(KVListReader)
		}
		if p.record != nil && (x == &set.raw || x == &set.norm) {
			x.record = &recordColumn{bank: make([]byte, 64*p.record.plan.keyLimit)}
		}
		if p.binary != nil {
			x.binary = new(binaryStream)
		}
		if p.keys != nil && (x == &set.raw || x == &set.norm) {
			x.keys = new(keyProjection)
		}
		if f := p.fold; f != nil && (x == &set.raw || x == &set.escaped && f.spec.EscapedRoles != 0 || x == &set.percent && f.spec.PercentRoles != 0) {
			x.fold.reducer = f.spec.New()
		}
		if p.lines != nil {
			x.lines = new(lineShapeStream)
		}
		if p.text.count != 0 {
			x.text = new(scopedTextStream)
		}
		x.plan = p
		if p.declarations.size != 0 {
			x.decls = new(declarationStream)
			x.decls.init(&p.declarations)
		}
		if p.elements != nil {
			x.elements.init(p.elements)
		}
	}
	return set
}
func (v *scopeViews) reset(role FieldRole, n int) {
	if v.raw.list != nil {
		p := v.raw.plan.list
		if v.raw.plan.listRoles&(uint64(1)<<role) == 0 {
			p = nil
		}
		v.raw.list.Reset(p)
		v.norm.list.Reset(p)
	}
	if v.pairs != nil {
		if v.raw.plan.pairRoles&(uint64(1)<<role) != 0 {
			v.raw.pair, v.norm.pair = &v.pairs[0], &v.pairs[1]
			v.raw.pair.reset(v.raw.plan.pairs)
			v.norm.pair.reset(v.raw.plan.pairs)
		} else {
			v.raw.pair, v.norm.pair = nil, nil
		}
	}

	if v.labels != nil {
		if v.raw.plan.activationRoles&(uint64(1)<<role) != 0 {
			v.raw.activation, v.norm.activation = &v.labels[0], &v.labels[1]
			v.raw.activation.start(v.raw.plan.activation)
			if g := v.raw.activation.branches; g != nil {
				g.start(&v.raw.activation.scan, v.raw.plan.transports.roles[role])
			}
			v.raw.activation.marks = v.raw.activation.marks[:0]
			g := v.raw.plan.gates[role]
			v.raw.activation.gate = g
			if g != nil && g.noNorm {
				v.norm.activation = nil
			} else {
				v.norm.activation.start(v.raw.plan.activation)
			}
		} else {
			v.raw.activation, v.norm.activation = nil, nil
		}
	}
	v.raw.fold.start(v.raw.plan.fold, role, n)
	if v.raw.keys != nil {
		on := v.raw.plan.keyRoles&(uint64(1)<<role) != 0
		v.raw.keys.reset(on)
		v.norm.keys.reset(on)
	}
	if v.raw.lines != nil {
		v.raw.lines.reset(v.raw.plan, role, n)
		v.norm.lines.reset(v.raw.plan, role, n)
	}
	v.raw.start()
	v.norm.start()
}
func (x *scopeLane) start() {
	x.width, x.done, x.idle = 0, false, false
	x.elements.reset()
	if c := x.record; c != nil {
		c.active, c.checked = false, false
	}
	if x.binary != nil {
		x.due = x.plan.binary.spec.Samples[0].At
		x.binary.reset(x.due)
	}
	if x.text != nil {
		x.text.begin(&x.plan.text)
	}
	if x.decls != nil {
		x.decls.start(&x.plan.declarations)
	}
}
func (x *scopeLane) fork(prev *scopeLane, v ViewKind) {
	x.fold.fork(&prev.fold, v)
	if x.list != nil {
		x.list.fork(prev.list)
	}
	x.width, x.done, x.idle = 0, false, prev.idle
	x.elements.fork(&prev.elements)
	if x.lines != nil {
		*x.lines = *prev.lines
	}
	if x.binary != nil {
		x.due = prev.due
		*x.binary = *prev.binary
	}
	if x.text != nil {
		*x.text = *prev.text
	}
	if x.decls != nil {
		x.decls.fork(&x.plan.declarations, prev.decls)
	}
}

// The existing cursor already owns the position. Do not maintain an
// independent per-byte counter for dormant grammars. Before an opening
// event, only the first non-blank byte and passive automaton outputs
// matter. A completed cursor supplies the width even with no such output.
func (x *scopeLane) needs(b byte, state, i int) bool {
	return !x.idle || x.list != nil && x.list.plan != nil && !x.list.cur.blocked && i < x.list.plan.limit || x.due == i || x.plan.wake[b] || x.scopes != nil && x.scopes[state] != nil
}

// Continuous subscriptions and punctuation-triggered ones have independent
// clocks. A live fold must not wake unrelated structural machines per byte.
func (x *scopeLane) step(b byte, src UnitSource) { x.fold.live = x.fold.reducer.Step(b, src) }
func (x *scopeLane) push(b byte, state, i int) {
	var m *scopeSymbols
	if x.scopes != nil {
		m = x.scopes[state]
	}
	x.idle = true
	if k := x.list; k != nil && k.plan != nil && i < k.plan.limit {
		k.push(b)
	}
	if p := x.plan.binary; p != nil && i < p.spec.Limit {
		if i == x.due || b == p.prefix {
			x.due = x.binary.advance(p, b, i)
		}
		if m != nil {
			x.binary.match(m, i+1)
		}
	}
	if p := x.plan.elements; p != nil && i < p.spec.Limit {
		z := &x.elements
		if !z.nonblank || z.seen || b == '<' || m != nil && m.width[elementInDocument] != 0 {
			z.accept(p, b, i, m)
			x.idle = z.nonblank && !z.seen
		}
	}
	if s := x.decls; s != nil && i < x.plan.declarations.limit {
		s.accept(&x.plan.declarations, b, m, i)
		x.idle = x.idle && s.active == 0 && s.pending == 0
	}
	if k := x.keys; k != nil && !k.done {
		k.accept(x.plan.keys, b, i)
		x.idle = x.idle && k.done
	}
	if c := x.record; c != nil {
		if i == 0 {
			c.begin(x.plan.record.plan, b)
		} else if c.active {
			c.step(x.plan.record, b, i, m)
		}
		x.idle = x.idle && !c.active
	}
	if c := x.pair; c != nil {
		if c.push(x.plan.pairs, b, i) {
			x.idle = false
		}
	}
	if c := x.lines; c != nil && c.active && i < x.plan.lines.limit {
		c.push(x.plan.lines, b, i, m)
		x.idle = x.idle && !c.active
	}
	if x.text != nil {
		x.text.accept(&x.plan.text, b, i+1, m)
		x.idle = false
	}
}
func (x *scopeLane) finish(n int) {
	x.width = n
	if k := x.list; k != nil && k.plan != nil {
		k.cur.width = n
		k.Finish()
	}
	if x.lines != nil {
		x.lines.finish(n)
	}
	if x.activation != nil {
		if c := x.activation; !c.closed || c.branches != nil && c.branches.attached != 0 {
			c.scan.seal(n)
		}
		if g := x.activation.branches; g != nil {
			g.finish(n)
		}
	}
	if x.keys != nil {
		x.keys.finish(x.plan.keys, n)
	}
	if x.fold.views != 0 {
		x.fold.value = x.fold.reducer.Seal()
		x.fold.live = false
	}
	if x.pair != nil {
		x.pair.finish(x.plan.pairs, n)
	}
	x.done = true
	if x.decls != nil && n <= x.plan.declarations.limit {
		x.decls.finish(&x.plan.declarations, n)
	}
	if p := x.plan.elements; p != nil && x.width <= p.spec.Limit {
		x.elements.finish(p)
	}
}
func (f RegionFacts) scope(v ViewSpec) *scopeLane {
	sc := f.lane
	if sc == nil || sc.scopes == nil || f.delivery == nil || f.delivery.activeLane != sc ||
		sc.rawTrack.prog == nil || f.width != sc.Stats.BytesTotal || f.length(TrackRaw) == 0 {
		return nil
	}
	p := &sc.rawTrack.prog.viewTerms
	x := &sc.scopes.raw
	n := f.width
	if v.Kind == ViewDecoded {
		if !sc.Stats.HasDecoded || sc.Stats.NormLen == 0 {
			return nil
		}
		x, n = &sc.scopes.norm, sc.Stats.NormLen
	}
	if v.MaxBytes > 0 && n > v.MaxBytes {
		return nil
	}
	switch v.Kind {
	case ViewRaw, ViewDecoded:
	case ViewJSON, ViewPercent:
		if v.Kind == ViewJSON {
			if p.jsonLimit < n {
				return nil
			}
		} else if p.pctLimit < n || !p.samePercent(v.Percent, sc) {
			return nil
		}
		lane, _, ok := p.materialized(sc, v, n)
		if lane != nil {
			if !ok || lane.scope == nil {
				return nil
			}
			x, n = lane.scope, lane.prefix+lane.emitted
		} else if v.Kind == ViewJSON {
			if sc.Stats.Backslashes != 0 || v.JSONStrict && !sc.Stats.ValidUTF8 {
				return nil
			}
		} else if sc.Stats.RawByteMask[0]&(1<<'%') != 0 ||
			v.Percent.options.PlusAsSpace && sc.Stats.RawByteMask[0]&(1<<'+') != 0 ||
			v.Percent.options.RequireUTF8 && !sc.Stats.ValidUTF8 {
			return nil
		}
	default:
		return nil
	}
	if !x.done || x.width != n {
		return nil
	}
	return x
}
