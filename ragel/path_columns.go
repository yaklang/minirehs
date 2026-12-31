package ragel

// PathColumns binds the path production to another role in the same
// grammar. Join extends the first matching component through the final
// delimiter. A separator never belongs to two component columns.
type PathColumns struct {
	Part    FlowPart
	Role    Role
	Grammar *GrammarPlan
	Join    bool
	Tail    FactID
}

// ObservePathColumns subscribes to a compiled subproduction. Its
// coordinates are physical like its parent. Its ordinal counts only
// components on this port, not independently delivered top-level fields.
// The sink and action results have the same lifetime as CommitField.
func (c *FlowCursor) ObservePathColumns(sink FlowSink) error {
	if c == nil || sink == nil || c.Done() || c.projection.source == nil || !c.projection.source.hasSegments ||
		c.Work().Consumed != 0 || c.projection.stats.Fields != 0 {
		return errGrammarLifecycle
	}
	a := c.projection.pieces
	if a == nil {
		a = &pathColumnsRuntime{}
		c.projection.pieces = a
	}
	if a.sink != nil {
		return errGrammarLifecycle
	}
	a.sink = sink
	return nil
}

// PathOperand returns the first segment of this physical column, with
// path-relative offsets. A joined column owns all bytes to end of path;
// its actual envelope is in the accompanying FieldFacts.
func (o FlowOutput) PathOperand() (PathSegment, bool) {
	if o.field == nil || o.field.piece == nil {
		return PathSegment{}, false
	}
	return *o.field.piece, true
}

type pathColumnsRuntime struct {
	sub                           GrammarStream
	field                         flowField
	keys                          GramSequence
	parent                        FlowIdentity
	sink                          FlowSink
	config                        PathColumns
	route                         *flowRoute
	stats                         *FlowStats
	work                          FlowStats
	first                         PathSegment
	base, limit                   int
	grouped, collecting, omitting bool
}

func (a *pathColumnsRuntime) release() {
	a.sink = nil
	a.field.actions.reset(nil)
	if a.field.selection != nil {
		a.field.selection.reset(nil)
	}
	a.field.piece = nil
	a.stats, a.route = nil, nil
	a.collecting, a.grouped, a.omitting = false, false, false
}
func (a *pathColumnsRuntime) open(f *flowRuntime, src *GrammarStream, id FlowIdentity) {
	a.config = *f.port.Segments
	a.parent, a.stats, a.base = id, &f.stats, src.field.RawStart
	a.route = &f.plan.fields[a.config.Part]
	a.grouped, a.collecting, a.omitting = false, false, false
	a.limit = min(f.plan.maxFields, maxSeriesParts)
	a.sub.Reset(a.config.Grammar, nil)
	a.sub.listeners = &a.field
	if g := src.sequence; g != nil && g.all {
		// The ordered parent is still live. Keep only the current child's
		// bounded key sequence, never the parent's byte span.
		a.keys = GramSequence{p: g.p, role: a.config.Role, limit: g.limit, keys: a.keys.keys[:0]}
		a.sub.sequence = &a.keys
	}
}
func (a *pathColumnsRuntime) start(at int) {
	id := FlowIdentity{Input: a.parent.Input, Part: a.config.Part, Origin: a.parent.Origin, Parent: a.parent.Ordinal, Ordinal: a.stats.PathFields}
	g := &a.sub
	g.prior, g.uncertain = 0, 0
	if a.stats.PathFields >= a.limit || g.Begin(a.config.Role, a.base+at) != nil {
		a.stats.PathDropped++
		a.omitting = true
		return
	}
	a.field.open(g, a.route, id)
	a.collecting = true
}
func (a *pathColumnsRuntime) step(r *PathReader, b byte, at int, previous PathSegment, ready bool) {
	if !a.grouped {
		if ready {
			a.close(previous)
			a.omitting = false
		}
		if b == '/' {
			if !a.collecting || !a.config.Join || r.gap != 1 {
				return
			}
			// The first separator fixes every semantic property except More.
			// Seal once; the ordinary PathReader later fills only that bit.
			r.commit(&a.first, false)
			if !a.first.Has(a.config.Tail) {
				return
			}
			a.grouped = true
		}
		if !a.collecting && !a.omitting {
			a.start(at)
		}
	} else if ready && previous.Index == a.first.Index {
		a.first = previous
	}
	if a.collecting {
		a.sub.acceptByte(b)
		a.sub.stats.RawBytes++
		a.stats.PathBytes++
	}
}
func (a *pathColumnsRuntime) close(e PathSegment) {
	if !a.collecting {
		return
	}
	if a.grouped {
		e = a.first
	}
	a.first = e
	a.field.piece = &a.first
	a.sub.commitView()
	a.stats.PathFields++
	a.work = FlowStats{}
	a.field.close(a.sink, &a.work)
	a.stats.PathActions += a.work.ActionStarts
	a.stats.PathActionBytes += a.work.ActionBytes
	a.collecting = false
}
