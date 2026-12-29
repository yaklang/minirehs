package ragel

import "errors"

// PartitionLayout builds a boundary-only entry point for callers that do
// not subscribe to action columns. Short fields use a marker vocabulary
// and the same surface as a field plan, without starting local grammars.
type PartitionLayout struct {
	cuts    *PartitionPlan
	surface *GrammarPlan
	anchors *partitionActionsPlan
}

// Layout binds an immutable marker declaration to the compiled cut table.
// The table already has a validated surface. Only marker IDs are supplied.
func (p *PartitionPlan) Layout(words []Word, markers, interior uint64, anchors PartitionActionsSpec) (*PartitionLayout, error) {
	if p == nil || p.table == nil {
		return nil, errors.New("ragel: missing partition plan")
	}
	surface := p.Surface
	surface.Markers, surface.Interior = markers, interior
	m, err := CompileSchema(Schema{Words: words, Surface: &surface})
	if err != nil {
		return nil, err
	}
	index, err := compileIntervalIndex(&anchors)
	if err != nil {
		return nil, err
	}
	return &PartitionLayout{cuts: p, surface: m, anchors: index}, nil
}

// LayoutFacts owns only offsets and aggregates. Parts borrows the caller's
// destination and grows it on demand. No input pointer is retained.
type LayoutFacts struct {
	Parts            PartitionFacts
	Envelope         PartitionEnvelope
	Mask             [4]uint64
	Flags            uint16
	Complete, Marked bool
	compact          bool
}

// Intervals returns the caller-owned output of Append. Its elements
// contain offsets only. Reusing the destination invalidates the slice.
// No other cursor or compiled plan keeps a reference to these intervals.
func (f LayoutFacts) Intervals() []Partition { return f.Parts.parts }

// CompactFlags is the early whole-surface proof. A marker invalidates
// that proof even if partitioning later produces a single interval.
// Complete separately reports coverage of the final layout.
func (f LayoutFacts) CompactFlags() (uint16, bool) {
	if !f.compact {
		return 0, false
	}
	return f.Flags, true
}

// Append returns the entire output of the explicit partition API. Output
// is bounded by len(src), with constant auxiliary state independent of the
// number of cuts. The embedded streaming API keeps its fixed MaxParts budget.
// A positive target selects the primary policy with that spacing. The scan
// never switches to a wider policy or restarts after finding a late marker.
func (p *PartitionLayout) Append(src []byte, target int, dst []Partition) (out LayoutFacts) {
	if p == nil {
		out.Parts.Status = Invalid
		return
	}
	n := len(src)
	if n == 0 {
		out.Parts.parts = dst[:0]
		return
	}
	if target <= 0 {
		target = p.cuts.Target
	}
	target = min(target, max(n+1, 2*p.cuts.ParagraphMin))
	short := n <= min(target, p.cuts.Short)
	var markers GrammarStream
	if short {
		markers.Reset(p.surface, nil)
		if err := markers.Begin(1, 0); err != nil {
			out.Parts.Status = Invalid
			return
		}
	}
	var envelope intervalReader
	envelope.limits = p.anchors
	r := partitionCursor{plan: p.cuts, at: n}
	c := &r.primary
	c.plan, c.lineStart = p.cuts, true
	c.cuts = partitionCuts{parts: dst[:0], target: target, explicit: true}
	for i, b := range src {
		envelope.put(b, i+1)
		if short {
			markers.acceptByte(b)
		} else {
			out.Flags |= p.cuts.table.Flags[b]
			out.Mask[b>>6] |= uint64(1) << (b & 63)
		}
		if p.cuts.flags[b]&partProtected == 0 {
			c.safe = i + 1
		}
		if i >= c.skip {
			c.step(i, src)
		}
	}
	var surface SurfaceFacts
	if short {
		f, err := markers.End()
		if err != nil {
			out.Parts.Status = Invalid
			return
		}
		surface = f.Raw.Surface
		out.Marked = surface.Marked
		out.compact = surface.Committed && !surface.Marked
		out.Flags, out.Mask = surface.Flags, f.Raw.Mask
	}
	r.finish(src, surface)
	out.Envelope = envelope.envelope
	out.Parts = r.facts
	out.Complete = r.facts.Count() == 1 && (!c.skipped || out.compact)
	return
}
