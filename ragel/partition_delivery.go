package ragel

import "errors"

// PartitionDeliveryPlan subscribes a bounded action lane to *every*
// committed physical interval. A column's optional sample and run-reduced
// spelling do not select or discard intervals. The marker and anchor
// directory are produced by the same cursor that commits boundaries.
type PartitionDeliveryPlan struct {
	forms   *ColumnForms
	layout  *PartitionLayout
	action  *FlowActionPlan
	anchors *partitionActionsPlan
	keys    *GramStridePlan
	limit   int
}

// CompilePartitionDelivery requires a shared boundary declaration. Ordered
// keys are emitted by the interval lane, before any optional local view.
func CompilePartitionDelivery(layout *PartitionLayout, full *FlowActionPlan, keys *GramStridePlan, maxSource int) (*PartitionDeliveryPlan, error) {
	if layout == nil || layout.cuts == nil || full == nil || full.parts != layout.cuts || full.intervals == nil ||
		full.intervals.segment == nil || keys == nil || keys.Capacity() < 1 || maxSource < 1 {
		return nil, errors.New("ragel: invalid partition delivery")
	}
	seg := full.intervals.segment
	if full.options.ContentMinBytes != 0 {
		var err error
		seg, err = seg.WithContent()
		if err != nil {
			return nil, err
		}
	}
	return &PartitionDeliveryPlan{layout: layout, action: seg, anchors: full.intervals, keys: keys, limit: maxSource}, nil
}

// IntervalDelivery borrows an interval until CommitInterval returns.
// Spans are relative to the message. Actions use interval-local positions.
type IntervalDelivery struct {
	Index  int
	Span   Partition
	Parent FlowActions
	keys   []uint16
}

// CopyKeys copies a complete sequence. A short buffer never yields a prefix.
func (d IntervalDelivery) CopyKeys(dst []uint16) (int, bool) {
	if d.Parent.Status() != 0 || len(dst) < len(d.keys) {
		return 0, false
	}
	return copy(dst, d.keys), true
}

// PartitionReceiver consumes facts, never input. Only the declared local
// window can be activated. The sink cannot choose or replay an interval.
type PartitionReceiver interface {
	OpenPartitions(PartitionOverview)
	BeginInterval(index int, span Partition) ContextFlag
	ObservePartition(IntervalDelivery) WindowRequest
	CommitPartition(IntervalDelivery, LocalWindow)
}

// PartitionOverview owns its values. No slice of pending intervals is
// visible through this API, so a callback cannot rewrite a future cut.
type PartitionOverview struct {
	Forms     ColumnFormsResult
	HasForms  bool
	Count     int
	Unclosed  bool
	Imbalance int
	Envelope  PartitionEnvelope
	Mask      [4]uint64
}

type DeliveryStatus struct {
	Boundaries, Intervals, Bytes, Windows int
	Status                                GrammarStatus
}

// PartitionDelivery is a single-owner workspace. The zero value is ready
// for reuse. No caller storage remains borrowed on return, including error.
type PartitionDelivery struct {
	forms        *ColumnFormReader
	busy         bool
	parts        []Partition
	parent, lane flowActionReader
	directory    rangeDirectory
	samples      []uint16
	stride       GramStrideReader
}

func (r *PartitionDelivery) Deliver(p *PartitionDeliveryPlan, src []byte, options SyntaxOptions, dst PartitionReceiver) (DeliveryStatus, error) {
	return r.DeliverWithSubscriber(p, src, options, dst, nil)
}

// DeliverWithSubscriber lets an external input subscriber acquire one validated
// interval before the fact receiver runs. The input is read-only, has no spare
// capacity, and is borrowed for this call only. No subscriber is retained.
// A nil subscriber is equivalent to Deliver.
func (r *PartitionDelivery) DeliverWithSubscriber(p *PartitionDeliveryPlan, src []byte, options SyntaxOptions, dst PartitionReceiver, acquire func([]byte)) (work DeliveryStatus, err error) {
	if r == nil || p == nil || dst == nil || r.busy {
		return DeliveryStatus{Status: Invalid}, errGrammarLifecycle
	}
	if len(src) > p.limit {
		return DeliveryStatus{Status: Overflow}, nil
	}
	opts, err := options.limits()
	if err != nil {
		return DeliveryStatus{Status: Invalid}, err
	}
	a := &r.lane
	if a.owner != p.action.prog || a.lane == nil {
		sc, err := p.action.prog.newScratch(false)
		if err != nil {
			return DeliveryStatus{Status: Invalid}, err
		}
		a.owner, a.lane = p.action.prog, sc
	}
	a.lane.configureSyntax(opts, nil)
	r.busy = true
	defer r.release()
	r.directory.reset()
	var observer RegionReducer
	if p.forms != nil {
		if r.forms == nil || r.forms.p != p.forms {
			r.forms = p.forms.Reader()
		}
		observer = r.forms
	}
	facts := p.layout.collect(src, 0, r.parts, observer, 0, &r.directory, p.anchors)
	r.parts = facts.Intervals()
	work.Status = facts.Parts.Status
	if work.Status != 0 {
		return work, nil
	}
	work.Boundaries = len(src)
	r.parent.raw, r.parent.directory = src, &r.directory
	if n := p.keys.Capacity(); cap(r.samples) < n {
		r.samples = make([]uint16, n)
	} else {
		r.samples = r.samples[:n]
	}
	intro := PartitionOverview{Count: facts.Parts.Count(), Unclosed: facts.Parts.Unclosed, Imbalance: facts.Parts.Imbalance, Envelope: facts.Envelope, Mask: facts.Mask}
	if p.forms != nil {
		intro.Forms = r.forms.Result()
		intro.HasForms = true
	}
	dst.OpenPartitions(intro)
	for i, part := range r.parts {
		n := part.End - part.Start
		if part.Start != work.Bytes || n <= 0 || part.End > len(src) {
			work.Status = Invalid
			return work, nil
		}
		if n > p.action.max {
			work.Status = Overflow
			return work, nil
		}
		if acquire != nil {
			acquire(src[part.Start:part.End:part.End])
		}
		ctx := dst.BeginInterval(i, part)
		r.stride = p.keys.Start(n, r.samples)
		a.stride = &r.stride
		a.commitRange(&r.parent, p.action, nil, ctx, part.Start, part.End, false)
		if work.Status = a.status | r.stride.status; work.Status != 0 {
			return work, nil
		}
		if a.cursor != n || r.stride.consumed != n {
			work.Status = Invalid
			return work, nil
		}
		event := IntervalDelivery{Index: i, Span: part, Parent: FlowActions{a}, keys: r.samples[:r.stride.written]}
		work.Intervals++
		work.Bytes += n
		q := dst.ObservePartition(event)
		var view LocalWindow
		if q.Prefix || q.Anchor {
			var ok bool
			view, ok = event.Parent.resolveWindow(q)
			if !ok {
				work.Status = Invalid
				return work, nil
			}
			if view.Status != 0 {
				work.Status = view.Status
				return work, nil
			}
			work.Windows++
		}
		dst.CommitPartition(event, view)
	}
	if work.Bytes != len(src) {
		work.Status = Invalid
	}
	return work, nil
}
func (r *PartitionDelivery) release() {
	r.parent.raw = nil
	a := &r.lane
	a.stride = nil
	if a.index != nil && a.index.child != nil {
		a.index.child.reset(nil)
	}
	a.reset(nil)
	r.stride = GramStrideReader{}
	r.busy = false
}
