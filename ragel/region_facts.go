package ragel

// RegionDemand controls the remaining subscribers for an individual
// lane. A consumer must explicitly discharge every pending requirement.
// Unknown or unrecognized results leave the next subscription active.
type RegionDemand uint8

const (
	RegionPending RegionDemand = iota
	RegionResolved
)

type RegionResolver func(RegionOutput) RegionDemand

// ResolveOutputs binds a fact consumer on selected nonexclusive fields.
// A resolved field has exactly one executor. Pending fields continue in
// the same lane, without resetting the cursor or replaying the input.
// Explicitly exclusive outputs still have no subsequent subscriber.
func (s *RegionScanner) ResolveOutputs(fn RegionResolver) error {
	if s.visit == nil || s.stats.Seen != 0 || s.outputs.listening() {
		return errRegionState
	}
	if fn == nil {
		return errRegionConfig
	}
	if s.outputs == nil {
		s.outputs = new(regionDelivery)
	}
	s.outputs.resolve = fn
	return nil
}

func (d *regionDelivery) listening() bool {
	return d != nil && (d.receiver != nil || d.resolve != nil)
}

// ViewProfile is a small value projection, not a copy of the histogram
// or the sketch. Its mask and layout counters describe the same track.
type ViewProfile struct {
	Mask                                             [4]uint64
	Width, Digits, Letters, Spaces, Slashes, Symbols int
	High                                             int
	UTF8                                             bool
}

// Profile returns facts only for a committed and available statistics
// track. Raw and decoded spellings must be requested independently.
func (o RegionOutput) Profile(t TrackKind) (ViewProfile, bool) {
	if o.Length(t) == 0 {
		return ViewProfile{}, false
	}
	s := &o.lane.Stats
	switch t {
	case TrackRaw:
		if s.BytesTotal != o.width {
			return ViewProfile{}, false
		}
		return ViewProfile{s.RawByteMask, s.BytesTotal, s.Digits, s.Alphas, s.Spaces, s.Slashes, s.Symbols, s.HighBytes, s.ValidUTF8}, true
	case TrackDecoded:
		if !s.HasDecoded {
			return ViewProfile{}, false
		}
		return ViewProfile{s.NormByteMask, s.NormLen, s.NormDigits, s.NormAlphas, s.NormSpaces, s.NormSlashes, s.NormSymbols, s.NormHighBytes, s.NormValidUTF8}, true
	}
	return ViewProfile{}, false
}

// TransformProfile describes the interpretation of a submitted region.
// An activated transform and a non-empty transformed track are distinct.
type TransformProfile struct {
	PercentSigns, URLBytes, Depth                                                        int
	Backslashes, Control, Null, Comments, UnicodeEscapes, Entities, UnicodeEvents, Folds int
	RawDecodeFlags, NormDecodeFlags                                                      DecodeFlags
	Decoded, Plus, SingleURL, Fences                                                     bool
}

func (o RegionOutput) Transforms() (TransformProfile, bool) {
	if o.Length(TrackRaw) == 0 || o.lane.Stats.BytesTotal != o.width {
		return TransformProfile{}, false
	}
	s := &o.lane.Stats
	return TransformProfile{int(s.Freq['%']), s.URLEncBytes, s.NestedLayers, s.Backslashes, s.Ctrls, s.NullBytes, s.CommentHits,
		s.HexUniEsc, s.HTMLEntCount, s.EvasionUnicodeHits, s.LatinFoldHits, s.RawDecodeFlags, s.NormDecodeFlags,
		s.HasDecoded, s.QueryPlusDecoded, s.SingleLayerURL, s.HasFences}, true
}

// CategoryOverlap counts distinct categories rather than events. Both
// tracks have to be present. No borrowed category array escapes.
func (o RegionOutput) CategoryOverlap(a, b TrackKind) (both, either int, ok bool) {
	if o.Length(a) == 0 || o.Length(b) == 0 {
		return
	}
	return o.lane.categoryOverlap(a, b)
}

func (sc *Scratch) categoryOverlap(a, b TrackKind) (both, either int, ok bool) {
	both, lost, gained, ok := compareCategories(sc.TrackCatHits(a), sc.TrackCatHits(b))
	return both, both + lost + gained, ok
}

// RegionSource describes the identity of an immutable projection in the
// current message. It is not an input handle. A slot can be overwritten
// by a future batch. Compare the entire value to establish identity.
// Never carry an identity through Finish, abort or a new sequence.
type RegionSource struct {
	serial int
	slot   uint8
}

// Slot returns a one-based projection slot (1..8), or zero when sharing
// is unavailable. The field identity, range and role remain independent.
func (s RegionSource) Slot() int { return int(s.slot) }

func (o RegionOutput) Source() RegionSource { return o.source }

// ResolveFields registers a single result stage on all real fields.
// Individual OutputNext bindings may additionally select role-specific
// octet projections. Cached tickets have no lexical stage at all.
func (s *RegionScanner) ResolveFields(fn RegionResolver) error {
	if err := s.ResolveOutputs(fn); err != nil {
		return err
	}
	s.outputs.all = true
	return nil
}

// Window is the syntax window committed for the original region. A
// caller needing only a rank statistic never borrows a live scan lane.
func (o RegionOutput) Window() (SyntaxWindow, bool) {
	if o.fastClass != ScalarNone {
		return o.fastWin, true
	}
	if o.lane == nil || o.lane.Stats.BytesTotal != o.width {
		return SyntaxWindow{}, false
	}
	return o.lane.Stats.SyntaxWindow, true
}

// Statistics borrows the complete field's numeric counters. Reading
// into caller storage never grants access to bytes or to live state.
func (o RegionOutput) Statistics() Observation[StreamStats] {
	if o.lane == nil || o.lane.Stats.ZeroSignalCertified || o.lane.Stats.BytesTotal != o.width {
		return Observation[StreamStats]{}
	}
	return Observation[StreamStats]{&o.lane.Stats}
}

// BorrowStats borrows the active region's read-only StreamStats pointer
// strictly for the duration of the synchronous delivery or refocus callback.
func (o RegionOutput) BorrowStats() *StreamStats {
	if o.delivery == nil || o.lane == nil || o.delivery.activeLane != o.lane ||
		o.lane.Stats.ZeroSignalCertified || o.lane.Stats.BytesTotal != o.width {
		return nil
	}
	return &o.lane.Stats
}

// Entropy exposes the bit-per-octet reduction of this exact raw region.
// A certified-only lane or a histogram outside the compiled budget has
// no reduction. A valid all-equal field can legitimately return zero.
func (o RegionOutput) Entropy() (float64, bool) {
	if o.Length(TrackRaw) == 0 || o.width != o.lane.Stats.BytesTotal {
		return 0, false
	}
	return o.lane.CachedRawEntropy()
}
