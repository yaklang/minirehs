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
	lease     uint64
	delivery  *regionDelivery
	source    RegionSource
	origin    FieldOrigin
	index     int
	field     RegionIdentity
	width     int
	fieldRole FieldRole
	lane      *Scratch
	fastWin   SyntaxWindow
	fastClass ScalarClass
}

// RegionMeta captures the O(1) read-only identity, dimensions, track lengths,
// fast-path classification, health snapshot, and decision-effect metadata of a
// delivered region in a single zero-allocation value copy (no raw slices,
// *Scratch, or rescans).
type RegionMeta struct {
	Origin              FieldOrigin
	Source              RegionSource
	Index               int
	Width               int
	RawStart            int
	Role                Role
	FieldRole           FieldRole
	RawLen              int
	DecodedLen          int
	Base64Len           int
	FastClass           ScalarClass
	HasFastScalar       bool
	SyntaxWindow        SyntaxWindow
	HasWindow           bool
	ZeroDecisionEffects bool
	RawChainFree        bool
	DecodedChainFree    bool
	Base64ChainFree     bool
	Health              RegionHealth
	HasHealth           bool
}

// FastScalar reports the certified ScalarClass when resolved by the single-pass
// fast-scalar classifier without full automaton execution.
func (m RegionMeta) FastScalar() (ScalarClass, bool) {
	return m.FastClass, m.HasFastScalar
}

// Window returns the syntax window committed for the original region.
func (m RegionMeta) Window() (SyntaxWindow, bool) {
	return m.SyntaxWindow, m.HasWindow
}

// Length returns the committed track length captured in m.
func (m RegionMeta) Length(t TrackKind) int {
	switch t {
	case TrackRaw:
		return m.RawLen
	case TrackDecoded:
		return m.DecodedLen
	case TrackBase64:
		return m.Base64Len
	}
	return 0
}

// ChainFree reports whether track t had zero chain hits in m.
func (m RegionMeta) ChainFree(t TrackKind) bool {
	switch t {
	case TrackRaw:
		return m.RawChainFree
	case TrackDecoded:
		return m.DecodedChainFree
	case TrackBase64:
		return m.Base64ChainFree
	}
	return false
}

// Meta snapshots O(1) read-only identity, dimensions, track lengths, fast-path
// classification, health, and decision-effect metadata in a single
// zero-allocation copy.
func (o RegionOutput) Meta() RegionMeta {
	return ReadRegionMeta(o)
}

// ReadRegionMeta snapshots O(1) metadata from o into a RegionMeta value copy.
func ReadRegionMeta(o RegionOutput) RegionMeta {
	m := RegionMeta{
		Origin:    o.origin,
		Source:    o.source,
		Index:     o.index,
		Width:     o.width,
		RawStart:  o.field.RawStart,
		Role:      o.field.Role,
		FieldRole: o.fieldRole,
	}
	if o.fastClass != ScalarNone {
		m.FastClass = o.fastClass
		m.HasFastScalar = true
		m.SyntaxWindow = o.fastWin
		m.HasWindow = true
	}
	sc := o.lane
	if sc == nil {
		return m
	}
	st := &sc.Stats
	if !m.HasFastScalar && st.FastScalarCertified {
		m.FastClass = st.ScalarClass
		m.HasFastScalar = true
	}
	if !m.HasWindow && st.BytesTotal == o.width {
		m.SyntaxWindow = st.SyntaxWindow
		m.HasWindow = true
	}
	if !st.ZeroSignalCertified {
		m.HasHealth = true
		m.Health = RegionHealth{
			NormValid:  st.NormValidUTF8,
			Width:      st.BytesTotal,
			URLBytes:   st.URLEncBytes,
			Percent:    st.Freq['%'] != 0,
			Decoded:    st.HasDecoded,
			InvalidRaw: !st.ValidUTF8,
			Control:    st.NullBytes != 0 || st.Ctrls != 0,
		}
		if v := sc.envelopes; v != nil {
			if v.raw.sealed {
				m.Health.ContainerStatus |= v.raw.values.Status
			}
			if v.decoded.sealed {
				m.Health.ContainerStatus |= v.decoded.values.Status
			}
			if v.escaped.sealed {
				m.Health.ContainerStatus |= v.escaped.values.Status
			}
		}
		if st.HasDecoded {
			m.Health.InvalidDecoded = !st.NormValidUTF8
			m.Health.DecodedControl = st.NormByteMask[0]&0xffffffff | st.NormByteMask[1]&(1<<63)
		}
		if o.width > 0 {
			m.RawLen = o.width
			m.DecodedLen = st.NormLen
			m.Base64Len = st.B64Len
			if o.width == st.BytesTotal {
				m.ZeroDecisionEffects = sc.ZeroDecisionEffects()
			}
			m.RawChainFree = sc.TrackActiveChainWords(TrackRaw) == [DirtyChainWords]uint64{}
			if st.NormLen > 0 {
				m.DecodedChainFree = sc.TrackActiveChainWords(TrackDecoded) == [DirtyChainWords]uint64{}
			}
			if st.B64Len > 0 {
				m.Base64ChainFree = sc.TrackActiveChainWords(TrackBase64) == [DirtyChainWords]uint64{}
			}
		}
	}
	return m
}

// RegionFacts borrows read-only committed statistics, projections, coordinate
// maps, and syntax views from a delivered RegionOutput without exposing raw
// bytes, *Scratch, *RegionScanner, or performing byte rescans.
type RegionFacts struct {
	lease    uint64
	delivery *regionDelivery
	lane     *Scratch
	width    int
	rawStart int
}

// Facts returns a zero-allocation read-only handle over committed per-region
// derived statistics, coordinate maps, sketches, and syntax views (no rescans).
func (o RegionOutput) Facts() RegionFacts {
	return RegionFacts{
		lease:    o.lease,
		delivery: o.delivery,
		lane:     o.lane,
		width:    o.width,
		rawStart: o.field.RawStart,
	}
}

// RegionRescanViews explicitly groups the remaining HOT [RESCAN_BYTES] view
// and plan evaluators on a delivered RegionOutput. Every exported method on
// this handle inspects committed track bytes on demand and is strictly tracked
// by the surface and rescan-bytes architecture gates.
// It borrows the active delivery only until the receiver returns and never
// exposes raw []byte, *Scratch, or *RegionScanner.
type RegionRescanViews struct {
	delivery *regionDelivery
	lane     *Scratch
	width    int
}

// RescanViews returns the explicit zero-allocation handle for HOT on-demand
// byte-rescan evaluators on this delivered region.
func (o RegionOutput) RescanViews() RegionRescanViews {
	if WorkEnabled && o.delivery != nil {
		o.delivery.record(WorkRescan, ViewSpec{}, o.width)
	}
	return RegionRescanViews{
		delivery: o.delivery,
		lane:     o.lane,
		width:    o.width,
	}
}

// current prevents an expired fact handle from observing a different field
// when a later callback reuses the same storage and input width.
func (f RegionFacts) current() *Scratch {
	d := f.delivery
	// Standalone in-package reductions can own a lane directly. Every
	// borrowed output has a delivery and must match its current generation.
	if d != nil && (f.lease != d.lease || d.activeLane != f.lane) {
		return nil
	}
	return f.lane
}
func (f RegionFacts) length(t TrackKind) int {
	if f.current() == nil || f.width == 0 || f.lane.Stats.ZeroSignalCertified {
		return 0
	}
	switch t {
	case TrackRaw:
		return f.width
	case TrackDecoded:
		return f.lane.Stats.NormLen
	case TrackBase64:
		return f.lane.Stats.B64Len
	}
	return 0
}

func (f RegionFacts) activeRaw() []byte {
	d := f.delivery
	if d == nil || f.current() == nil || d.activeData == nil || f.width != len(d.activeData) {
		return nil
	}
	return d.activeData
}

func (f RegionFacts) activeNorm() []byte {
	if f.activeRaw() == nil {
		return nil
	}
	if f.lane.Stats.HasDecoded && f.lane.Stats.NormLen > 0 && f.lane.Stats.NormLen <= len(f.lane.normBuf) {
		return f.lane.normBuf[:f.lane.Stats.NormLen]
	}
	return nil
}

// EnsureRequest selects one or more deferred finalizers to materialize on
// demand via RegionOutput.Ensure.
type EnsureRequest struct {
	Spectrum  bool
	Morpheme  bool
	HasSubEOF bool
	Track     TrackKind
	SubEOF    SubMachineID
}

// EnsureSpectrumReq requests deferred spectrum finalization (window entropy,
// role transitions, token switches) with zero allocations.
func EnsureSpectrumReq() EnsureRequest { return EnsureRequest{Spectrum: true} }

// EnsureMorphemeReq requests deferred morpheme summary materialization when
// StreamOptions.LazyMorpheme deferred it during scanning.
func EnsureMorphemeReq() EnsureRequest { return EnsureRequest{Morpheme: true} }

// EnsureSubEOFReq requests deferred EOF finalization for a single TrackState
// sub-machine on track t.
func EnsureSubEOFReq(t TrackKind, id SubMachineID) EnsureRequest {
	return EnsureRequest{HasSubEOF: true, Track: t, SubEOF: id}
}

// Index returns the caller-supplied field index for this delivered region.
func (o RegionOutput) Index() int { return o.index }

// Width returns the committed raw byte width of this delivered region.
func (o RegionOutput) Width() int { return o.width }

func (o RegionOutput) activeRaw() []byte {
	d := o.delivery
	if d == nil || o.lane == nil || d.activeLane != o.lane || d.activeData == nil || o.width != len(d.activeData) {
		return nil
	}
	return d.activeData
}

func (o RegionOutput) activeNorm() []byte {
	if o.activeRaw() == nil {
		return nil
	}
	if o.lane.Stats.HasDecoded && o.lane.Stats.NormLen > 0 && o.lane.Stats.NormLen <= len(o.lane.normBuf) {
		return o.lane.normBuf[:o.lane.Stats.NormLen]
	}
	return nil
}

func (o RegionOutput) length(t TrackKind) int {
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

// Range returns a half-open interval in the submitted message. Values
// from a virtual field, an unavailable view or outside committed coverage
// have no wire interval.
func (f RegionFacts) Range(track TrackKind, start, end int) (GrammarSpan, bool) {
	if f.lane == nil || f.rawStart < 0 || end > f.length(track) || start < 0 || start >= end {
		return GrammarSpan{}, false
	}
	from, to, ok := f.lane.TrackRawRange(track, start, end)
	if !ok || from < 0 || to > f.width || from >= to || f.rawStart > int(^uint(0)>>1)-to {
		return GrammarSpan{}, false
	}
	return GrammarSpan{RawStart: f.rawStart + from, RawEnd: f.rawStart + to, Start: start, End: end}, true
}

// NormRawRange maps a half-open decoded track interval [from, to) back
// to original raw byte offsets without exposing either slice.
func (f RegionFacts) NormRawRange(from, to int) (int, int, bool) {
	if f.current() == nil || !f.lane.Stats.HasDecoded || f.width != f.lane.Stats.BytesTotal || from < 0 || to < from || to > f.lane.Stats.NormLen {
		return 0, 0, false
	}
	if from == to {
		a, _ := f.lane.NormRawRange(from, from)
		return a, a, a >= 0 && a <= f.width
	}
	a, z, ok := f.lane.TrackRawRange(TrackDecoded, from, to)
	return a, z, ok && a >= 0 && z >= a && z <= f.width
}

func (o RegionOutput) Literals(t TrackKind) LiteralProjection {
	return o.lane.ProjectLiterals(t, o.length(t))
}

// Envelope uses the trim state accumulated by the scan. An unavailable
// trim summary does not imply that the input consisted of whitespace.
func (f RegionFacts) Envelope(t TrackKind) (TrackTrimStats, bool) {
	n := f.length(t)
	if n == 0 {
		return TrackTrimStats{}, false
	}
	var r TrackTrimStats
	switch t {
	case TrackRaw:
		r = f.lane.Stats.RawTrim
	case TrackDecoded:
		r = f.lane.Stats.NormTrim
	default:
		return r, false
	}
	return r, r.LeadWS+r.TrimLen+r.TrailWS == n
}

// Narrowing returns single-pass UTF-16->8-bit narrowing facts for this region.
func (f RegionFacts) Narrowing() NarrowingFacts {
	if f.current() == nil || f.width == 0 || f.lane.Stats.ZeroSignalCertified {
		return NarrowingFacts{}
	}
	return f.lane.Stats.Narrowing
}

// MorphemeIfReady returns the morpheme summary only if it was already
// computed during scanning, without triggering lazy EnsureMorpheme.
func (f RegionFacts) MorphemeIfReady() (MorphemeSummary, bool) {
	if f.current() == nil || f.width == 0 || f.lane.Stats.ZeroSignalCertified || !f.lane.morphemeDirty {
		return MorphemeSummary{}, false
	}
	return f.lane.Morpheme, true
}

// Ensure materializes deferred single-pass finalizers requested by req
// (StreamOptions.LazySpectrum, StreamOptions.LazyMorpheme, and/or
// StreamOptions.LazyEOFSubMachines). Each requested component is an O(1)
// no-op if already ready or not deferred.
func (o RegionOutput) Ensure(req EnsureRequest) {
	if o.lane == nil || o.lane.Stats.ZeroSignalCertified {
		return
	}
	d := o.delivery
	if d == nil || d.lease != o.lease || d.activeLane != o.lane || d.program == nil {
		return
	}
	if req.Spectrum {
		if mask := o.lane.spectrumPending &^ specWantSketch; mask != 0 {
			o.lane.publishSpectrum(mask)
			if WorkEnabled && mask&specWantWin != 0 {
				d.record(WorkWindowPublished, ViewSpec{Kind: ViewRaw}, o.width)
			}
		}
	}
	if d.activeData == nil {
		return
	}
	if req.Morpheme && o.width > 0 && !o.lane.morphemeDirty {
		d.program.EnsureMorpheme(o.lane, d.activeData)
	}
	if req.HasSubEOF && req.SubEOF < MaxSubMachines {
		var tr *trackRuntime
		switch req.Track {
		case TrackRaw:
			tr = &o.lane.rawTrack
		case TrackDecoded:
			if o.lane.Stats.HasDecoded {
				tr = o.lane.decTrack.trackRuntime
			}
		case TrackBase64:
			if o.lane.Stats.B64Len > 0 {
				tr = o.lane.b64Track.trackRuntime
			}
		}
		bit := uint64(1) << req.SubEOF
		if tr != nil && tr.lazyEOFPending&bit != 0 {
			tr.lazyEOFPending &^= bit
			d.program.ensureSubEOF(o.lane, tr, req.Track, req.SubEOF, d.activeData)
		}
	}
}

type RegionReceiver func(RegionOutput)

// RegionWindowRefocus selects an optional narrower raw sub-window inside
// RegionScanner before delivery when explicitly configured for focused scans.
type RegionWindowRefocus func(out RegionOutput) (relFrom, relTo, minWidth int, tighten bool, opts StreamOptions, ok bool)

type outputBinding struct {
	reduction                     reductionKey
	field                         RegionIdentity
	fieldRole                     FieldRole
	active, exclusive, commitOnly bool
}

type regionDelivery struct {
	lease      uint64 // Invalidates borrows even when the same storage is delivered again.
	work       *regionWork
	program    *Program
	positions  positionSpec
	all        bool
	commit     RegionCommit
	owned      *octetDelivery
	receiver   RegionReceiver
	resolve    RegionResolver
	refocus    RegionWindowRefocus
	window     WindowGate
	next       outputBinding
	slots      [maxArenaRegions]outputBinding
	activeData []byte
	activeLane *Scratch

	focusLane   *Scratch
	focus       *regionDelivery
	views       *regionViewCache
	activeFocus RegionOutput
	hasFocus    bool
}

func (d *regionDelivery) releaseOwned() {
	for p := d.owned; p != nil; {
		next := p.next
		p.release()
		p.next = nil
		p.retained = false
		p = next
	}
	d.owned = nil
}

func (d *regionDelivery) clearActive() {
	d.lease++
	d.activeData = nil
	d.activeLane = nil

	d.activeFocus = RegionOutput{}
	d.hasFocus = false

	if d.views != nil {
		d.views.reset()
	}
}

// RefocusedOutput borrows the optional tighter focused window produced during
// delivery when the caller configured RegionScanner.SetWindowRefocus.
func (o RegionOutput) RefocusedOutput() (RegionOutput, bool) {
	d := o.delivery
	if d == nil || o.lane == nil || d.activeLane != o.lane || !d.hasFocus {
		return RegionOutput{}, false
	}
	return d.activeFocus, true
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

// BeginOptionsOutputs starts a read-only sequence using explicit StreamOptions
// with no RegionVisitor callback.
func (s *RegionScanner) BeginOptionsOutputs(ctx ContextFlag, opts StreamOptions, limits RegionLimits, receiver RegionReceiver) error {
	if s.program == nil || s.active() {
		return errRegionState
	}
	if limits.MaxRegions < 0 || limits.MaxBytes < 0 || receiver == nil {
		return errRegionConfig
	}
	if opts.EnableZeroSignalFast {
		opts.ZeroSignalRejectFlags = s.program.mergeReject(opts.ZeroSignalRejectFlags, &s.rejectFlags)
	}
	s.startMessage(ctx, opts, limits, nil, nil)
	s.enableReceiver(receiver)
	return nil
}

func (s *RegionScanner) enableReceiver(receiver RegionReceiver) {
	if s.outputs == nil {
		s.outputs = new(regionDelivery)
	}
	s.outputs.program = s.program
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
	s.deliverWithSource(slot, index, data, sc, RegionSource{})
}

func (s *RegionScanner) deliverWithSource(slot, index int, data []byte, sc *Scratch, arenaSrc RegionSource) {
	if d := s.outputs; d != nil && (d.listening() || d.commit != nil) {
		b := d.slots[slot]
		if WorkEnabled && d.work != nil {
			d.work.index = index
		}
		if b.commitOnly {
			d.commit(index)
			return
		}
		if b.active || d.all || s.visit == nil {
			if !sc.Stats.FastScalarCertified {
				if a := s.program.octets; a != nil && (b.active || s.visit == nil) {
					a.prepare(d, sc, data)
				}
			}
			if WorkEnabled && d.work != nil && sc.reduction.key.plan != nil {
				kind := WorkRegionSymbols
				if sc.reduction.sealed {
					kind = WorkRegionReuse
				}
				d.record(kind, ViewSpec{}, sc.reduction.seen)
			}
			sc.reduction.end()
			out := RegionOutput{delivery: d, lease: d.lease, index: index, field: b.field, width: len(data), fieldRole: b.fieldRole, lane: sc, origin: IdentifyField(data)}
			if arenaSrc.slot != 0 {
				out.source = arenaSrc
			} else if s.shared.dirty && sc.regionLaneIndex < 8 && s.shared.epochs[sc.regionLaneIndex] > 0 {
				k := sc.regionLaneIndex
				out.source = RegionSource{slot: k + 1, serial: s.shared.epochs[k]}
			}
			d.activeData = data
			if WorkEnabled {
				d.record(WorkCommitted, ViewSpec{}, len(data))
			}
			d.activeLane = sc

			d.activeFocus = RegionOutput{}
			d.hasFocus = false

			if !sc.Stats.FastScalarCertified && d.refocus != nil && len(data) > 0 && len(data) == sc.Stats.BytesTotal {
				s.prepareRefocus(d, index, b.field, data, sc, out)
			}
			resolved := false
			if d.resolve != nil {
				resolved = d.resolve(out) == RegionResolved
			} else {
				d.receiver(out)
			}
			d.clearActive()
			if d.focus != nil {
				d.focus.releaseOwned()
				d.focus.clearActive()
				if d.focusLane != nil {
					d.focusLane.actx.raw, d.focusLane.actx.trackBuf = nil, nil
				}
			}
			if resolved || b.exclusive || s.visit == nil {
				return
			}
		}
	}
	if WorkEnabled && s.outputs != nil {
		s.outputs.record(WorkLegacyCallback, ViewSpec{}, len(data))
	}
	s.visit(index, data, sc)
}

// Preserve the original generic entry point's tightening bounds for
// external users. New consumers should supply their own WindowGate.
var standardWindowGate = func() WindowGate {
	runs, err := CompileRuns(RunSpec{Trigger: 48, Exclude: "\r\n"})
	if err != nil {
		panic(err)
	}
	return WindowGate{MinWidth: 97, FullWidth: 361, Runs: runs}
}()

func (s *RegionScanner) SetWindowRefocus(fn RegionWindowRefocus) {
	s.SetWindowPlan(fn, standardWindowGate)
}

// WindowGate limits tightened subviews. At or above FullWidth any span
// qualifies. Shorter spans also need the declared run and minimum width.
type WindowGate struct {
	MinWidth, FullWidth int
	Runs                *RunPlan
}

func (s *RegionScanner) SetWindowPlan(fn RegionWindowRefocus, gate WindowGate) {
	if s == nil {
		return
	}
	if s.outputs == nil {
		s.outputs = new(regionDelivery)
	}
	s.outputs.program = s.program
	s.outputs.refocus = fn
	s.outputs.window = gate
}

func (s *RegionScanner) prepareRefocus(d *regionDelivery, index int, field RegionIdentity, data []byte, sc *Scratch, out RegionOutput) {
	relFrom, relTo, minWidth, tighten, opts, ok := d.refocus(out)
	if !ok {
		return
	}
	fLo, fHi := relFrom, relTo
	if tighten {
		if g := d.window; len(data) < g.FullWidth && (len(data) < g.MinWidth || !g.Runs.Contains(data)) {
			return
		}
		fLo, fHi = tightenWindowBoundsBytes(data, relFrom, relTo)
	}
	if minWidth < 0 || fLo < 0 || fHi < fLo || fHi > len(data) || fHi-fLo < minWidth || fHi-fLo >= len(data) {
		return
	}
	if WorkEnabled {
		d.record(WorkFocus, ViewSpec{}, fHi-fLo)
	}
	if d.focusLane == nil {
		lane, err := d.program.newScratch(true)
		if err != nil {
			return
		}
		d.focusLane = lane
	}
	if d.focus == nil {
		d.focus = &regionDelivery{program: d.program}
	}
	d.focus.releaseOwned()
	d.focus.program = d.program
	if opts.RoleLUT == nil {
		opts.RoleLUT = s.opts.RoleLUT
	}
	if opts.NarrowingText == nil {
		opts.NarrowingText = s.opts.NarrowingText
	}
	if opts.NarrowingMask == nil {
		opts.NarrowingMask = s.opts.NarrowingMask
	}
	sub := data[fLo:fHi]
	d.focusLane.fieldRole = sc.fieldRole
	d.focusLane.roleSkipSubs = sc.roleSkipSubs
	if _, err := d.program.scanStream(sub, 0, opts, d.focusLane, regionAuto); err != nil {
		return
	}
	if a := d.program.octets; a != nil {
		a.prepare(d.focus, d.focusLane, sub)
	}
	d.focus.activeData = sub
	d.focus.activeLane = d.focusLane
	d.activeFocus = RegionOutput{
		lease:     d.focus.lease,
		delivery:  d.focus,
		index:     index,
		field:     field,
		width:     len(sub),
		fieldRole: out.fieldRole,
		lane:      d.focusLane,
		origin:    IdentifyField(sub),
	}
	d.hasFocus = true
}

func tightenWindowBoundsBytes(raw []byte, relFrom, relTo int) (int, int) {
	n := len(raw)
	if relFrom < 0 {
		relFrom = 0
	}
	if relTo > n {
		relTo = n
	}
	if relFrom >= relTo {
		return 0, n
	}
	anchor := func(pos int) bool {
		switch raw[pos] {
		case '\n', '\r', '<', ';', '$', '(', ')', '{', '}', '\'', '"':
			return true
		}
		return false
	}
	padTrimmed := false
	lo := relFrom
	for steps := 0; steps < 96 && lo > 0; steps++ {
		if anchor(lo-1) && lo-relFrom > 24 {
			break
		}
		b := raw[lo-1]
		if steps >= 12 && b != ' ' && b != '\t' && lo >= 8 &&
			raw[lo-2] == b && raw[lo-3] == b && raw[lo-4] == b &&
			raw[lo-5] == b && raw[lo-6] == b && raw[lo-7] == b && raw[lo-8] == b {
			padTrimmed = true
			break
		}
		lo--
	}
	hi := relTo
	for steps := 0; steps < 96 && hi < n; steps++ {
		if anchor(hi) && hi-relTo > 24 {
			break
		}
		b := raw[hi]
		if steps >= 12 && b != ' ' && b != '\t' && hi+8 <= n &&
			raw[hi+1] == b && raw[hi+2] == b && raw[hi+3] == b &&
			raw[hi+4] == b && raw[hi+5] == b && raw[hi+6] == b && raw[hi+7] == b {
			padTrimmed = true
			break
		}
		hi++
	}
	if !padTrimmed {
		if n-hi <= 64 {
			hi = n
		}
		if lo <= 64 {
			lo = 0
		}
	}
	return lo, hi
}
