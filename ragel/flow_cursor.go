package ragel

import "math/bits"

// FlowCursor is the product of one compiled machine and a set of field
// projections. It has no independent framing loop or second lexical cursor.
type FlowCursor struct {
	machine         MachineCursor
	projection      flowRuntime
	kernelWorker    *pkWorkerNative
	awaitingFinal   bool
	kernelFastClean bool
	projDirty       bool
}

const maxFlowNames = 4096

type flowRuntime struct {
	column                  effectiveColumn
	linkedTail              *ListProgram
	expectedWidth, keyWidth int
	source                  *flowSource
	plan                    *FlowPlan
	kind                    FlowKind
	sink                    FlowSink
	stats                   FlowStats
	field                   flowField
	group                   FlowPort
	port                    FlowPort
	parent                  int
	property                PropertyLine
	owner                   Role
	outer                   PropertyIdentity
	key                     propertyKeyState
	pair                    ListReader
	names                   ListNameStore
	storage                 [maxFlowNames]byte
	item                    ListEvent
	start, high             int
	expect                  Role
	separated               bool
	ledgerOverflow          bool
	// A compiled source can verify a duplicate in place, even if no room
	// remains to store a second copy. These are live candidates, not hashes.
	candidates uint64
	maxName    int
}

func (r *FlowCursor) Reset(p *FlowPlan, kind FlowKind, base int, sink FlowSink) error {
	if p == nil || int(kind) >= len(p.sources) || p.sources[kind] == nil {
		return errGrammarLifecycle
	}
	source := p.sources[kind]
	r.awaitingFinal = false
	r.kernelWorker.clearLastSrc()
	f := &r.projection
	if r.kernelFastClean && base == 0 && r.machine.plan == source.plan && !r.machine.running &&
		r.machine.stream.observe == nil && r.machine.envelope.sink == nil {
		r.machine.base, r.machine.pos = 0, 0
		r.machine.done = false
		r.machine.flags = 0
		r.machine.status = 0
		r.machine.ledgerOverflow = false
		r.machine.dropped = 0
		r.machine.stream.stats = GrammarStats{}
		if r.projDirty {
			f.release()
			r.projDirty = false
		}
		f.plan, f.source, f.kind, f.sink = p, source, kind, sink
		f.stats = FlowStats{}
		f.expectedWidth, f.keyWidth = 0, 0
		f.owner, f.outer = 0, PropertyIdentity{}
		f.expect, f.separated, f.ledgerOverflow = 0, false, false
		r.machine.flow = f
		r.machine.stream.listeners = &f.field
		return nil
	}
	r.kernelFastClean = false
	if err := r.machine.Reset(source.plan, base, nil); err != nil {
		return err
	}
	f.release()
	r.projDirty = false
	f.plan, f.source, f.kind, f.sink = p, source, kind, sink
	f.stats = FlowStats{}
	f.expectedWidth, f.keyWidth = 0, 0
	f.owner, f.outer = 0, PropertyIdentity{}
	f.expect, f.separated, f.ledgerOverflow = 0, false, false
	f.names.Reset(f.storage[:source.maxNames])
	r.machine.flow = f
	r.machine.stream.listeners = &f.field
	return nil
}

func (r *FlowCursor) ensureMachineReset() {
	if !r.kernelFastClean {
		return
	}
	r.kernelFastClean = false
	f := &r.projection
	_ = r.machine.Reset(f.source.plan, r.machine.base, nil)
	f.names.Reset(f.storage[:f.source.maxNames])
	r.machine.flow = f
	r.machine.stream.listeners = &f.field
}

// ExpectSingleField gives the compiler's window consumers a final source
// extent before the first input byte. The hint is valid only on a one-field
// source. It does not increase the full-view observation budget. Bad extents
// invalidate the submission and never publish a falsely complete window.
func (r *FlowCursor) ExpectSingleField(width int) error {
	f := &r.projection
	if width <= 0 || f.plan == nil || f.plan.maxFields != 1 || f.expectedWidth != 0 || r.Done() || r.Work().Consumed != 0 || f.stats.Fields != 0 {
		return errGrammarLifecycle
	}
	f.expectedWidth, f.keyWidth = width, width
	return nil
}

// ExpectOrderedPrefix is the single-field extent contract with a
// narrower raw spelling for the ordered keys only. The scanner continues
// to the full field boundary for actions, expressions and other products.
// A whole-field length mismatch invalidates both extents.
func (r *FlowCursor) ExpectOrderedPrefix(width, prefix int) error {
	if prefix <= 0 || prefix > width || r.projection.plan == nil {
		return errGrammarLifecycle
	}
	enabled := false
	for i := range r.projection.plan.fields {
		if r.projection.plan.fields[i].stride != nil {
			enabled = true
			break
		}
	}
	if !enabled {
		return errGrammarLifecycle
	}
	if err := r.ExpectSingleField(width); err != nil {
		return err
	}
	r.projection.keyWidth = prefix
	return nil
}

func (r *FlowCursor) ObserveGrammar(fn func(GrammarEvent)) error {
	r.ensureMachineReset()
	return r.machine.Observe(fn)
}

// Work returns transport and lexical counters without a cursor handle.
func (r *FlowCursor) Work() MachineStats { return r.machine.Stats() }
func (r *FlowCursor) Stats() FlowStats {
	a := r.projection.stats
	s := r.machine.Stats()
	a.WireBytes, a.Events, a.Recoveries = s.Consumed, s.Events, s.Recoveries
	return a
}
func (r *FlowCursor) Status() GrammarStatus     { return r.machine.Status() }
func (r *FlowCursor) CoreStatus() GrammarStatus { return r.machine.CoreStatus() }
func (r *FlowCursor) Flags() uint64             { return r.machine.Flags() }
func (r *FlowCursor) Done() bool                { return r.machine.Done() }
func (r *FlowCursor) Feed(src []byte, final bool) (int, error) {
	// A self-delimiting record may have ended at the previous chunk.
	if r.awaitingFinal && final && len(src) == 0 {
		r.awaitingFinal = false
		return 0, nil
	}
	if final && len(src) > 0 && r.machine.base == 0 && r.machine.pos == 0 &&
		!r.machine.stream.active && !r.machine.done && !r.machine.running &&
		r.machine.stream.observe == nil && r.machine.envelope.sink == nil &&
		r.projection.expectedWidth == 0 &&
		r.projection.plan != nil && r.projection.plan.maxFields > 1 && r.projection.source != nil {
		if k := r.projection.source.getKernel(r.projection.plan, r.projection.kind); k != nil && k.HasNative() {
			if n, ok := r.feedPacketKernel(k, src); ok {
				return n, nil
			}
		}
	}
	r.ensureMachineReset()
	n, err := r.machine.Feed(src, final)
	if err == nil && r.machine.Done() {
		r.awaitingFinal = !final && n == len(src)
		r.projection.release()
		r.projDirty = false
	}
	return n, err
}

func (f *flowRuntime) release() {
	f.field.actions.skipSubs = 0
	f.field.actions.reset(nil)
	if f.field.selection != nil {
		f.field.selection.reset(nil)
	}
	f.field.grams.reset(nil)
	f.field.stride = GramStrideReader{keys: f.field.stride.keys[:0]}
	f.field.raw = flowFold{node: 1}
	f.field.rawDirty = false
	f.field.subDirty = false
	clear(f.storage[:f.high])
	f.high, f.maxName, f.candidates = 0, 0, 0
	f.names.Reset(nil)
	f.pair.names = nil
}

func (f *flowRuntime) open(s *GrammarStream, role Role, pos int) {
	f.port = f.source.ports[role]
	linked := f.expect == role
	if !linked {
		f.parent, f.group, f.start = f.stats.Fields, f.port, pos
		if f.group.List != nil {
			f.pair.resetFlowPair(f.group.List, &f.names, f.separated)
			f.candidates = 0
			if f.maxName > len(f.names.space)-f.names.used {
				f.candidates = f.names.names.used
			}
		}
		f.separated = false
		f.property = PropertyLine{Delimiter: -1}
		f.key.reset()
	}
	f.linkedTail = nil
	if linked && f.group.List != nil && f.source.linkedTail == f.group.List && f.pair.pair.ledger == nil && f.pair.pair.event.Equal >= 0 && pos-f.start == f.pair.pair.event.Equal+1 {
		f.linkedTail = f.group.List
	}
	f.expect = 0
	id := FlowIdentity{Input: f.kind, Part: f.port.Part, Ordinal: f.stats.Fields, Parent: f.parent, Property: f.property.PropertyIdentity}
	if f.owner != 0 && f.port.Inherit == f.owner {
		id.Property = f.outer
	}
	x := &f.field
	route := &f.plan.fields[f.port.Part]
	x.open(s, route, id)
	if !route.plain {
		if route.effective {
			f.column.open(x, s.field.RawStart)
			x.effective = &f.column
		}
		if stride := route.stride; stride != nil {
			n := stride.Capacity()
			keys := x.stride.keys
			if cap(keys) < n {
				keys = make([]uint16, n)
			}
			x.stride = stride.Start(f.keyWidth, keys[:n])
			if f.expectedWidth == 0 {
				x.stride.status = Invalid
			}
		}
		if f.expectedWidth > 0 && (x.effective == nil || s.field.Derived.View == RawView) {
			x.grams.expect(f.expectedWidth)
			if x.actions.plan != nil && x.actions.plan.selection != nil {
				x.activateSelection()
				x.selection.expect(f.expectedWidth)
			}
		}
	}
	if linked && f.group.Properties != nil && f.property.Valid {
		if ex := f.group.Properties.actions[f.property.ID].exact; ex != nil {
			x.raw.exact, x.raw.node = ex, 1
			x.rawDirty = true
		}
	}
}

func (f *flowRuntime) abortField() {
	x := &f.field
	x.actions.plan = nil
	x.actions.deferred = false
	x.effective = nil
	x.selActive = false
	x.stream = nil
	f.expect = 0
}

func (f *flowRuntime) put(b byte, pos int, gap bool) {
	if f.group.List != nil {
		if !gap {
			if g := f.linkedTail; g != nil {
				f.pair.pair.linkedValue(g, b, pos-f.start)
				return
			}
			f.accept(b, pos)
		}
	} else if p := f.port.Properties; p != nil {
		f.key.step(p.plan, &f.property, b, pos-f.start, p.plan.trim[b])
	}
}

func (f *flowRuntime) accept(b byte, pos int) {
	r := &f.pair
	i := pos - f.start
	code := r.grammar.fields.table[b]
	assignment := r.pair.event.Equal < 0 && code&listAssign != 0
	if r.pair.event.Equal < 0 {
		// Non-delimiters with a live name store are committed by the key
		// reducer itself. No value/member machine is subscribed here.
		if !assignment && i < len(f.names.space)-f.names.used {
			used := f.names.used + i
			f.high = max(f.high, used+1)
			if f.candidates == 0 && r.grammar.members == nil && r.names == &f.names && r.pair.event.Start == 0 {
				f.names.space[used] = b
				space := code&listTrim != 0
				if !space {
					r.pair.event.End = i + 1
				}
				r.pair.name(r.grammar, b, i, space, &r.proof)
				return
			}
		}
		for m := f.candidates; m != 0; m &= m - 1 {
			k := f.names.names.keys[bits.TrailingZeros64(m)]
			if (assignment && i != len(k)) || (!assignment && (i >= len(k) || k[i] != b)) {
				f.candidates &^= m & -m
			}
		}
	}
	r.acceptPairByte(b, i, code&listTrim != 0, nil, nil)
	if assignment {
		e := &r.pair.event
		if e.DuplicateUnknown && f.candidates != 0 {
			e.Duplicate, e.DuplicateUnknown = true, false
		}
		if !e.DuplicateUnknown {
			f.maxName = max(f.maxName, i)
		}
		f.candidates = 0
	}
}

// acceptPlainPropKeySlice batches a plain identifier slice for a Properties key role.
func (f *flowRuntime) acceptPlainPropKeySlice(chunk []byte, pos int) {
	p := f.port.Properties.plan
	relBase := pos - f.start
	if len(p.keyFlat) == 0 {
		for i, b := range chunk {
			f.key.step(p, &f.property, b, relBase+i, p.trim[b])
		}
		return
	}
	kNode := f.key.node
	kOff := uint16(int(kNode) * p.keys.width)
	var lastStopNode uint16
	hasStopUpdate := false
	nameEnd := f.property.NameEnd
	for i, b := range chunk {
		ks := p.keySym[b]
		if ks < 256 {
			if kOff != 0 {
				u := p.keyFlat[int(kOff)+int(ks)]
				kOff = uint16(u)
				kNode = uint16(u >> 16)
			}
			lastStopNode = kNode
			hasStopUpdate = true
			nameEnd = relBase + i + 1
		} else {
			f.key.node = kNode
			if hasStopUpdate {
				f.key.stop = p.keys.out[lastStopNode]
				hasStopUpdate = false
			}
			f.property.NameEnd = nameEnd
			f.key.step(p, &f.property, b, relBase+i, ks&propKeyTrim != 0)
			kNode = f.key.node
			kOff = uint16(int(kNode) * p.keys.width)
			nameEnd = f.property.NameEnd
		}
	}
	f.key.node = kNode
	if hasStopUpdate {
		f.key.stop = p.keys.out[lastStopNode]
	}
	f.property.NameEnd = nameEnd
}

// acceptPlainKeySlice batches a non-trimmed, non-assignment ASCII identifier
// key prefix starting at byte 0 of a List field. When knownAssign is true,
// the key is immediately followed by an assignment delimiter ('='), so all
// fragment-only state (phrase checkpoint, tail/span, orphan, fragment words)
// that equal() discards is pruned at compile/entry time.
func (f *flowRuntime) acceptPlainKeySlice(chunk []byte, pos int) {
	f.acceptPlainKeySliceAssign(chunk, pos, false)
}

// A closed list key consumes the same symbols as the grammar. The
// delimiter has already established its extent and name storage capacity.
// Generic streaming name handling retains ownership on overflow.
type probeKey struct {
	program                        *ListProgram
	store                          []byte
	sketch                         uint64
	hash, shape                    uint32
	auxiliary, head, actions, side uint16
	pending                        Class
	invalid                        uint8
}

func (f *flowRuntime) startProbeKey(g *ListProgram, n int, separated bool) probeKey {
	r := &f.pair
	r.proof.release()
	r.started, r.memberReady, r.done = true, false, false
	r.grammar, r.names, r.projection = g, &f.names, nil
	r.pos, r.last, r.afterSeparator = 0, 0, separated
	r.headStart = 0
	z := probeKey{program: g, store: f.names.space[f.names.used : f.names.used+n], hash: 2166136261, side: 1}
	if g.sketch != nil {
		z.sketch = *g.sketch
	}
	if g.nameAux != nil {
		z.auxiliary = g.nameAux.initOff()
	}
	return z
}

func (z *probeKey) step(i int, b byte) {
	g := z.program
	z.store[i] = b
	sym := &g.fields.names.key[b]
	z.shape += sym.shape
	z.hash = (z.hash ^ uint32(b)) * 16777619
	if g.sketch != nil {
		z.sketch = spellingNext(z.sketch, b)
	}
	if z.auxiliary != 0 {
		z.auxiliary = g.nameAux.stepOff(z.auxiliary, b)
	}
	d := g.compact
	if d == nil {
		z.invalid |= sym.invalid
		return
	}
	h := d.step(z.head, d.symbol[b])
	z.head = h
	if d.nameSide != nil && z.side != 0 {
		z.side = d.nameSideNext[int(z.side)<<d.nameSideShift|int(d.nameSideClass[b])]
	}
	z.actions |= h
	z.pending |= d.out[h&listHeadRow].nameHit
}
func (f *flowRuntime) finishProbeKey(z *probeKey) {
	k, g, r := len(z.store), z.program, &f.pair
	separated := r.afterSeparator
	var nameKnown, nameMatch, badName bool
	var nameClasses Class
	var nameForms uint64
	if d := g.compact; d != nil {
		last := &d.out[z.head&listHeadRow]
		nameKnown = d.names
		nameClasses = z.pending | last.nameEnd
		nameForms = last.forms
		if d.nameSide != nil {
			nameForms = d.nameSideOut[z.side]
		}
		nameMatch = z.actions&listHeadContains != 0 || last.exact
		badName = z.actions&listHeadInvalid != 0
	} else {
		badName = z.invalid != 0
	}
	if z.auxiliary != 0 {
		nameForms |= g.nameAux.outOff(z.auxiliary)
	}
	f.high = max(f.high, f.names.used+k)
	dup, dupUnk := f.names.names.observe(z.store, z.hash)
	if !dup && !dupUnk {
		f.names.used += k
	}
	if !dupUnk {
		f.maxName = max(f.maxName, k)
	}
	f.candidates = 0
	s := &r.pair
	s.ledger, s.slot, s.mismatch, s.literal = nil, 0, false, 0
	initForm := uint16(1)
	if g.fields.forms != nil {
		initForm = g.fields.forms.initOff()
	}
	s.listSpelling = listSpelling{formState: initForm, marks: g.fields.windows.start()}
	s.memberStart = 0
	s.left, s.right, s.extra = false, false, false
	if s.object {
		s.obj = objectStream{}
		s.object = false
	}
	forms := g.fields.forms != nil && !nameMatch
	s.forms = forms
	valIdx := false
	if g.values != nil && !nameMatch {
		s.literal = 1
		valIdx = true
	}
	s.extraState, s.extraEnd = 1, 1
	var finalSketch uint64
	if g.sketch != nil {
		finalSketch = z.sketch
	}
	s.event = ListEvent{
		NameSketch:   finalSketch,
		SketchKnown:  g.sketch != nil,
		ValueIndexed: valIdx,
		NameKnown:    nameKnown,
		NameClasses:  nameClasses,
		NameForms:    nameForms,
		ListPair: ListPair{
			Start:            0,
			Equal:            k,
			End:              k + 1,
			NameShape:        z.shape,
			First:            !separated,
			NameMatch:        nameMatch,
			BadName:          badName,
			Duplicate:        dup,
			DuplicateUnknown: dupUnk,
		},
	}
}

func (f *flowRuntime) acceptPlainKeySliceAssign(chunk []byte, pos int, knownAssign bool) {
	r := &f.pair
	scan := &r.pair
	if pos != f.start || scan.event.Equal >= 0 || scan.event.Start != 0 || r.names != &f.names {
		for i, b := range chunk {
			f.accept(b, pos+i)
		}
		return
	}
	k := len(chunk)
	avail := len(f.names.space) - f.names.used
	if avail > 0 {
		nCopy := k
		if nCopy > avail {
			nCopy = avail
		}
		copy(f.names.space[f.names.used:f.names.used+nCopy], chunk[:nCopy])
		f.high = max(f.high, f.names.used+nCopy)
	}
	if f.candidates != 0 {
		for m := f.candidates; m != 0; m &= m - 1 {
			key := f.names.names.keys[bits.TrailingZeros64(m)]
			if len(key) < k || string(key[:k]) != string(chunk) {
				f.candidates &^= m & -m
			}
		}
	}
	scan.event.End = k
	g := r.grammar
	hasSketch := g.sketch != nil
	sketch := scan.sketch
	aux := scan.auxiliary
	var auxFlat []uint16
	var auxAlpha *[256]byte
	if aux != 0 && g.nameAux != nil && g.nameAux.flat != nil {
		auxFlat = g.nameAux.flat
		auxAlpha = &g.nameAux.alpha
	}

	if knownAssign && g.members == nil {
		keys := &g.fields.names.key
		shape, hash := scan.shape, scan.hash
		if d := g.compact; d != nil {
			head, actions, pending := scan.head, scan.actions, scan.pendingClasses
			nsState := scan.nameSideState
			hasNS := d.nameSide != nil
			for _, b := range chunk {
				shape += keys[b].shape
				hash = (hash ^ uint32(b)) * 16777619
				if hasSketch {
					sketch = spellingNext(sketch, b)
				}
				if aux != 0 {
					if auxFlat != nil {
						aux = auxFlat[int(aux)+int(auxAlpha[b])]
					} else {
						aux = g.nameAux.stepOff(aux, b)
					}
				}
				head = d.step(head, d.symbol[b])
				if hasNS && nsState != 0 {
					nsState = d.nameSideNext[int(nsState)<<d.nameSideShift|int(d.nameSideClass[b])]
				}
				actions |= head
				pending |= d.out[head&listHeadRow].nameHit
			}
			scan.head, scan.actions, scan.pendingClasses, scan.nameSideState = head, actions, pending, nsState
		} else {
			m := g.fields.names
			invalid, nameState, seen, starts := scan.invalid, scan.nameState, scan.seen, scan.starts
			anchored := m.anchored
			baseStarts := m.starts
			for _, b := range chunk {
				sym := &keys[b]
				shape += sym.shape
				hash = (hash ^ uint32(b)) * 16777619
				if hasSketch {
					sketch = spellingNext(sketch, b)
				}
				if aux != 0 {
					if auxFlat != nil {
						aux = auxFlat[int(aux)+int(auxAlpha[b])]
					} else {
						aux = g.nameAux.stepOff(aux, b)
					}
				}
				invalid |= sym.invalid
				nameState = (nameState<<1&^anchored | starts) & sym.positions
				seen |= nameState
				starts = baseStarts
			}
			scan.invalid, scan.nameState, scan.seen, scan.starts = invalid, nameState, seen, starts
		}
		scan.shape, scan.hash, scan.sketch, scan.auxiliary = shape, hash, sketch, aux
		return
	}

	if d := g.compact; d != nil {
		keys := &g.fields.names.key
		shape, hash, head, actions := scan.shape, scan.hash, scan.head, scan.actions
		nsState := scan.nameSideState
		hasNS := d.nameSide != nil
		doPhrase := d.phrase != nil && !scan.event.First
		for idx, b := range chunk {
			shape += keys[b].shape
			hash = (hash ^ uint32(b)) * 16777619
			if hasSketch {
				sketch = spellingNext(sketch, b)
			}
			if aux != 0 {
				if auxFlat != nil {
					aux = auxFlat[int(aux)+int(auxAlpha[b])]
				} else {
					aux = g.nameAux.stepOff(aux, b)
				}
			}
			head = d.step(head, d.symbol[b])
			if doPhrase {
				r.proof.phrases.outer(d.phrase, b, false)
			}
			if hasNS && nsState != 0 {
				nsState = d.nameSideNext[int(nsState)<<d.nameSideShift|int(d.nameSideClass[b])]
			}
			actions |= head
			out := &d.out[head&listHeadRow]
			if scan.tail != 0 {
				scan.tail = d.advanceTail(&scan.event, &scan.seen, scan.tail, b, false, hash, idx, &r.proof)
			} else if out.resume != 0 {
				scan.tail, scan.seen = out.resume, out.fragmentFacts&d.prefixFacts
				d.observePrefix(&scan.event, hash, scan.seen)
				if scan.tail>>listSpanShift != 0 {
					scan.tail = d.span.start(&scan.event, scan.tail, idx, b)
				}
			}
			scan.pendingClasses |= out.nameHit
			scan.fragWords |= out.fragment & d.sticky
			if head&listHeadPrefix != 0 && d.out[scan.lastHead&listHeadRow].orphan {
				scan.prefixAt = idx
			}
			scan.lastHead = head
			scan.event.FragmentWords = scan.fragWords | out.fragment
		}
		scan.shape, scan.hash, scan.head, scan.actions, scan.nameSideState = shape, hash, head, actions, nsState
		scan.sketch, scan.auxiliary = sketch, aux
	} else {
		for idx, b := range chunk {
			scan.name(g, b, idx, false, &r.proof)
		}
	}
}

func (f *flowRuntime) commit(link bool, b byte, pos int, gap bool) GrammarStatus {
	x := &f.field
	x.id.Discontinuous = gap
	x.id.Bare = f.port.Next != 0 && !link
	if link {
		f.expect = f.port.Next
		if p := f.port.Properties; p != nil {
			f.key.step(p.plan, &f.property, b, pos-f.start, false)
			x.id.Property = f.property.PropertyIdentity
			f.owner, f.outer = f.port.Role, x.id.Property
		}
	}
	if f.group.List != nil && !gap {
		if link {
			f.accept(b, pos)
		} else {
			f.endItem(pos)
		}
	}
	dst := f.sink
	var status GrammarStatus
	if f.expectedWidth != 0 && (x.stream.field.Raw.Bytes != f.expectedWidth || gap || link) {
		status |= Invalid
		f.stats.Dropped++
		f.stats.UnboundBytes += x.stream.field.Raw.Bytes
		dst = nil
		x.actions.status |= Invalid
		x.grams.indexStatus |= Invalid
		x.grams.status |= Invalid
	}
	if x.item != nil {
		if x.item.DuplicateUnknown {
			f.ledgerOverflow = true
		}
		status |= x.item.coreStatus()
	}
	if f.stats.Fields >= min(f.plan.maxFields, f.source.plan.limit) {
		f.stats.Dropped++
		f.stats.UnboundBytes += x.stream.field.Raw.Bytes
		if link {
			f.stats.UnboundBytes++
		}
		dst = nil
		status |= Overflow
	}
	if v := &x.stride; v.p != nil {
		if x.id.Discontinuous || v.consumed != v.size || v.consumed != f.keyWidth || x.stream.field.Raw.Bytes != f.expectedWidth || gap || link {
			v.status |= Invalid
		}
		v.done = true
		status |= v.status
	}
	// A zero-width production is a committed empty field. It needs
	// neither an action interval nor a sample.
	if x.effective != nil && x.stream.field.Raw.Bytes == 0 && !gap && x.actions.status == 0 {
		x.actions.skipSubs = 0
		x.actions.reset(nil)
		x.grams.reset(nil)
	}
	if x.effective != nil {
		if failure := x.actionSource().Transform; failure != 0 {
			x.actions.status |= failure
			x.grams.indexStatus |= failure
			x.grams.status |= failure
		}
	}
	if x.grams.plan != nil {
		if (x.id.Discontinuous && x.effective == nil) || x.grams.n != x.actionSource().Bytes {
			x.grams.status |= Invalid
			x.grams.indexStatus = Invalid
		}
		if x.stream.field.Derived.Transform&(Overflow|Truncated) != 0 {
			x.grams.status |= Overflow
		}
		status |= x.grams.status
	}
	x.close(dst, &f.stats)
	status |= x.actions.status
	if !link && f.group.Next != 0 {
		x.stream.prior, x.stream.uncertain = 0, 0
	}
	return status
}

func (f *flowRuntime) endItem(pos int) {
	r := &f.pair
	n := pos - f.start
	var raw []byte
	if r.pair.event.Equal < 0 && n <= len(f.names.space)-f.names.used {
		raw = f.names.space[f.names.used : f.names.used+n]
	}
	e := &f.item
	if f.linkedTail != nil && r.pair.forms {
		mask := &f.field.stream.field.Raw.Mask
		r.pair.event.Value.Mask = [2]uint64{mask[0], mask[1]}
	}
	r.complete(n, e, raw)
	e.Start += f.start
	e.End += f.start
	if e.Equal >= 0 {
		e.Equal += f.start
	}
	f.field.item = e
	if r.grammar.values != nil && e.Equal > e.Start {
		f.field.raw.committed, f.field.raw.hasCommitted = e.ValueID, true
		f.field.rawDirty = true
	}
	f.separated = true
}

// A value-only continuation is reachable only after a committed
// assignment. Preserve leading object handling and exact dictionary
// transitions. Once the spelling is ruled out, only range-local facts
// and the final quote position remain. The mask is inherited at commit.
func (s *listScan) linkedValue(g *ListProgram, b byte, at int) {
	p := g.fields
	code := p.table[b]
	space := code&listTrim != 0
	i := at - s.event.Equal - 1
	if !space {
		s.event.End = at + 1
	}
	if i == 0 || s.object || s.literal != 0 || s.event.ValueID != 0 {
		s.value(g, b, i, space)
		// An absent candidate before the prefix completes is permanent.
		if s.object && s.obj.candidate == 0 {
			s.object = false
		}
		return
	}
	if !space {
		s.right = code&listQuote != 0
	}
	if !s.forms {
		return
	}
	if b >= 128 || p.limit != 0 && i >= p.limit {
		s.forms = false
		s.event.Value = ListValue{}
		return
	}
	if s.formState != 0 {
		s.formState = p.forms.stepOff(s.formState, b)
	}
	if i == s.marks.next {
		s.marks.consume(p.windows, b)
	}
	if p.contains != nil {
		s.words.step(p.contains, b)
	}
}
