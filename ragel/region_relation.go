package ragel

// LayoutCounts is a value snapshot of character classes. The bytes of
// the track and its mutable category bank never leave the scanner.
type LayoutCounts struct {
	Width, Digits, Letters, Slashes, Spaces int
}

// ViewRelation compares tracks from one scan. It can be retained beyond
// the current notification. PercentSigns counts raw markers, URLBytes only
// includes committed escapes. A partial view is not a complete spelling.
type ViewRelation struct {
	Raw, Decoded                  LayoutCounts
	Shared, Union                 int
	PercentSigns, URLBytes, Depth int
	Active, Residual              bool
}

func (f RegionFacts) Relation() (ViewRelation, bool) {
	if f.length(TrackRaw) == 0 || f.width != f.lane.Stats.BytesTotal {
		return ViewRelation{}, false
	}
	return f.lane.ViewRelation(), true
}

// ViewRelation serves non-batched users at the same completed track cut.
// No category work is performed unless decoding actually forked.
func (sc *Scratch) ViewRelation() (v ViewRelation) {
	s := &sc.Stats
	v.PercentSigns = int(s.Freq['%'])
	v.URLBytes = s.URLEncBytes
	if !s.HasDecoded {
		return
	}
	v.Active = true
	v.Depth = s.NestedLayers
	v.Residual = s.NormByteMask[0]&(1<<'%') != 0
	v.Raw = LayoutCounts{s.BytesTotal, s.Digits, s.Alphas, s.Slashes, s.Spaces}
	v.Decoded = LayoutCounts{s.NormLen, s.NormDigits, s.NormAlphas, s.NormSlashes, s.NormSpaces}
	v.Shared, v.Union, _ = sc.categoryOverlap(TrackRaw, TrackDecoded)
	return
}

// Relation copies an already completed pair of category ledgers. A
// partitioned input has no single ledger covering the submitted spelling.
func (a FlowActions) Relation() (ViewRelation, bool) {
	if a.Status() != 0 || a.state.partitioned || a.state.lane == nil {
		return ViewRelation{}, false
	}
	return a.state.lane.ViewRelation(), true
}
