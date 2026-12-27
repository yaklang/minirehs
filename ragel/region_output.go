package ragel

// RegionIdentity is supplied by the framer, independently of physical
// lane sharing. RawStart is the message offset of byte zero of this
// field. Use -1 for a field with no contiguous wire representation.
type RegionIdentity struct {
	RawStart int
	Role     Role
}

// RegionOutput borrows a committed lane until the receiver returns.
// It has no input, callback, scanner or mutable-state accessor. Copy
// individual decisions and spans when retaining results past this point.
// A zero output or a missing track never establishes absence.
type RegionOutput struct {
	edges  *edgeDelivery
	short  *shortDelivery
	source RegionSource
	origin FieldOrigin
	index  int
	field  RegionIdentity
	width  int
	lane   *Scratch
}

// Origin binds the exact submitted interval. Shared scan results do not
// merge distinct submitted intervals, even when all bytes are equal.
func (o RegionOutput) Origin() FieldOrigin { return o.origin }

func (o RegionOutput) Index() int { return o.index }
func (o RegionOutput) Role() Role { return o.field.Role }
func (o RegionOutput) Width() int { return o.width }

// Range returns a half-open interval in the submitted message. Values
// from a virtual field, an unavailable view or outside committed coverage
// have no wire interval.
func (o RegionOutput) Range(track TrackKind, start, end int) (GrammarSpan, bool) {
	if o.lane == nil || o.field.RawStart < 0 || end > o.Length(track) || start < 0 || start >= end {
		return GrammarSpan{}, false
	}
	from, to, ok := o.lane.TrackRawRange(track, start, end)
	if !ok || from < 0 || to > o.width || from >= to || o.field.RawStart > int(^uint(0)>>1)-to {
		return GrammarSpan{}, false
	}
	return GrammarSpan{RawStart: o.field.RawStart + from, RawEnd: o.field.RawStart + to, Start: start, End: end}, true
}

// Length returns the committed width. Zero means no observable bytes.
// A certified lane has pending tracks until its statistics are published.
func (o RegionOutput) Length(t TrackKind) int {
	if o.lane == nil || o.width == 0 || o.lane.Stats.ZeroSignalCertified {
		return 0
	}
	switch t {
	case TrackRaw:
		return o.width
	case TrackDecoded:
		return o.lane.Stats.NormLen
	case TrackBase64:
		return o.lane.Stats.B64Len
	}
	return 0
}

func (o RegionOutput) Literals(t TrackKind) LiteralProjection {
	return o.lane.ProjectLiterals(t, o.Length(t))
}

// Envelope uses the trim state accumulated by the scan. An unavailable
// trim summary does not imply that the input consisted of whitespace.
func (o RegionOutput) Envelope(t TrackKind) (TrackTrimStats, bool) {
	n := o.Length(t)
	if n == 0 {
		return TrackTrimStats{}, false
	}
	var r TrackTrimStats
	switch t {
	case TrackRaw:
		r = o.lane.Stats.RawTrim
	case TrackDecoded:
		r = o.lane.Stats.NormTrim
	default:
		return r, false
	}
	return r, r.LeadWS+r.TrimLen+r.TrailWS == n
}

type RegionReceiver func(RegionOutput)

type outputBinding struct {
	field                         RegionIdentity
	active, exclusive, commitOnly bool
}

type regionDelivery struct {
	edges     edgeDelivery
	committed [8]edgeMemo
	short     shortDelivery
	all       bool
	commit    RegionCommit
	owned     *octetDelivery
	receiver  RegionReceiver
	resolve   RegionResolver
	next      outputBinding
	slots     [maxArenaRegions]outputBinding
}

func (s *RegionScanner) active() bool {
	return s.visit != nil || s.outputs.listening()
}

// BeginOutputs starts a read-only sequence. Every field is delivered
// exactly once to receiver. There is no RegionVisitor in this mode.
func (s *RegionScanner) BeginOutputs(ctx ContextFlag, plan *RegionPlan, limits RegionLimits, receiver RegionReceiver) error {
	if s.program == nil || s.active() {
		return errRegionState
	}
	if plan == nil || plan.program != s.program || limits.MaxRegions < 0 || limits.MaxBytes < 0 || receiver == nil {
		return errRegionConfig
	}
	s.startMessage(ctx, plan.opts, limits, nil, plan)
	s.enableReceiver(receiver)
	return nil
}

func (s *RegionScanner) enableReceiver(receiver RegionReceiver) {
	if s.outputs == nil {
		s.outputs = new(regionDelivery)
	}
	s.outputs.receiver = receiver
}

// SelectOutputs enables per-field routing on a sequence started with
// Begin or BeginPlan. Unselected fields keep the original visitor. Set
// exclusive in OutputNext to disconnect that visitor for a selected
// field. During an incremental migration, independent consumers of the
// same lane can subscribe before the original visitor runs.
func (s *RegionScanner) SelectOutputs(receiver RegionReceiver) error {
	if s.visit == nil || s.stats.Seen != 0 || s.outputs.listening() {
		return errRegionState
	}
	if receiver == nil {
		return errRegionConfig
	}
	s.enableReceiver(receiver)
	return nil
}

// OutputNext applies to exactly one Push*, including a budget skip.
// A pure output sequence is always exclusive. Unbound fields in such
// sequences use field-local offsets and the zero role.
func (s *RegionScanner) OutputNext(field RegionIdentity, exclusive bool) error {
	if !s.outputs.listening() || s.outputs.next.active {
		return errRegionState
	}
	if field.RawStart < -1 {
		return errRegionConfig
	}
	s.outputs.next = outputBinding{field: field, active: true, exclusive: exclusive}
	return nil
}

func (s *RegionScanner) deliver(slot, index int, data []byte, sc *Scratch) {
	if d := s.outputs; d != nil && (d.listening() || d.commit != nil) {
		b := d.slots[slot]
		if b.commitOnly {
			d.commit(index)
			return
		}
		if b.active || d.all || s.visit == nil {
			if a := s.program.octets; a != nil && (b.active || s.visit == nil) {
				a.prepare(d, sc, data)
			}
			out := RegionOutput{index: index, field: b.field, width: len(data), lane: sc, origin: IdentifyField(data)}
			if s.shared.dirty {
				k := sc.regionLaneIndex
				out.source = RegionSource{slot: k + 1, serial: s.shared.epochs[k]}
			}
			if d.edges.plan != nil {
				out.edges = d.edgeFacts(out.source, data, sc)
			}
			if d.short.plan != nil {
				out.short = d.short.bind(data, sc)
			}
			resolved := false
			if d.resolve != nil {
				resolved = d.resolve(out) == RegionResolved
			} else {
				d.receiver(out)
			}
			if resolved || b.exclusive || s.visit == nil {
				return
			}
		}
	}
	s.visit(index, data, sc)
}
