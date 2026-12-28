package ragel

// Generic inline delimiter and enclosure bits recorded per chain ID
// across the first and last unfenced completions without exposing input bytes.
const (
	EnclEntitySemi    uint16 = 1 << 0
	EnclPipeRow       uint16 = 1 << 1
	EnclOpenBacktick  uint16 = 1 << 2
	EnclCloseBacktick uint16 = 1 << 3
	EnclOpenBracket   uint16 = 1 << 4
	EnclCloseLink     uint16 = 1 << 5
	EnclCellUnder6    uint16 = 1 << 6
	EnclCellOver32    uint16 = 1 << 7
	EnclCellQuote     uint16 = 1 << 8
	EnclCellSubshell  uint16 = 1 << 9
	EnclCellProse     uint16 = 1 << 10
	EnclCellBacktick  uint16 = 1 << 11
	EnclCellPipe      uint16 = 1 << 12
	EnclLinkUnsafe    uint16 = 1 << 13
	EnclCellSpanMask  uint16 = EnclCellBacktick | EnclCellPipe
)

// ChainProgress distinguishes a completed match from partial progress.
// The unfenced channel is computed by the same ordered automaton.
type ChainProgress struct {
	Hits, Unfenced, Fenced uint16
	Depth, UnfencedDepth   float32
}

func (a *ActionFacts) Chain(t TrackKind, c ChainID) ChainProgress {
	r := a.track(t)
	if r == nil || int(c) >= len(r.chainHits) {
		return ChainProgress{}
	}
	return ChainProgress{r.chainHits[c], r.unfencedHits[c], r.fencedHits[c], r.chainDepth[c], r.unfencedDepth[c]}
}

// ChainEnclosure reports bounded delimiter/enclosure bits around the first and
// last unfenced completion of chain c on track t without exposing input slices.
func (a *ActionFacts) ChainEnclosure(t TrackKind, c ChainID) (first, last uint16) {
	r := a.track(t)
	if r == nil || int(c) >= len(r.lastEncl) {
		return 0, 0
	}
	return r.firstEncl[c], r.lastEncl[c]
}

// ChainRawEnclosure reports the enclosure context in original raw coordinates
// for the last unfenced completion of chain c on track t.
func (a *ActionFacts) ChainRawEnclosure(t TrackKind, c ChainID) uint16 {
	r := a.track(t)
	if r == nil || int(c) >= len(r.lastEncl) {
		return 0
	}
	if t == TrackRaw {
		return r.lastEncl[c]
	}
	return r.rawEncl[c]
}

// ChainCellClasses reports caller-configured TextPlan class bits matched over the
// bounded inline delimiter cell enclosing the last unfenced completion of chain c.
func (a *ActionFacts) ChainCellClasses(t TrackKind, c ChainID) uint64 {
	r := a.track(t)
	if r == nil || int(c) >= len(r.cellClasses) {
		return 0
	}
	return r.cellClasses[c]
}

// ChainRawCellClasses reports caller-configured TextPlan class bits over the
// enclosing inline delimiter cell mapped into original raw coordinates.
func (a *ActionFacts) ChainRawCellClasses(t TrackKind, c ChainID) uint64 {
	r := a.track(t)
	if r == nil || int(c) >= len(r.cellClasses) {
		return 0
	}
	if t == TrackRaw {
		return r.cellClasses[c]
	}
	return r.rawCellClasses[c]
}

// UnfencedSpan is half-open in the specified view, not in raw coordinates.
func (a *ActionFacts) UnfencedSpan(t TrackKind, c ChainID) (int32, int32) {
	r := a.track(t)
	if r == nil || int(c) >= len(r.unfencedSpanFrom) {
		return -1, -1
	}
	return r.unfencedSpanFrom[c], r.unfencedSpanTo[c]
}

func (a *ActionFacts) Unfenced(t TrackKind, f FlagID) bool {
	r := a.track(t)
	return r != nil && f>>6 < FlagWords && r.unfFlags[f>>6]&(uint64(1)<<(f&63)) != 0
}

func (a *ActionFacts) VisibleUnfenced(decoded bool, f FlagID) bool {
	return a.Unfenced(TrackRaw, f) || decoded && a.Unfenced(TrackDecoded, f)
}

// ActiveChains conservatively selects all entries for a wide program.
func (a *ActionFacts) ActiveChains(t TrackKind) uint64 {
	r := a.track(t)
	if r == nil {
		return 0
	}
	if len(r.chainHits) > 64 {
		return ^uint64(0)
	}
	return r.dirtyChainMask[0]
}

func (a *ActionFacts) ChainWords(t TrackKind) [DirtyChainWords]uint64 {
	r := a.track(t)
	if r == nil {
		return [DirtyChainWords]uint64{}
	}
	if len(r.chainHits) > 64*DirtyChainWords {
		return [DirtyChainWords]uint64{^uint64(0), ^uint64(0), ^uint64(0), ^uint64(0)}
	}
	return r.dirtyChainMask
}

func (a *ActionFacts) CategoryTotal(t TrackKind, n int) (sum int) {
	if r := a.track(t); r != nil {
		for i := 0; i < min(n, MaxCategories); i++ {
			sum += int(r.catHits[i])
		}
	}
	return
}

// CategoryDelta reports occupied category counts, not occurrence totals.
// A missing view is different from a committed view with no categories.
func (a *ActionFacts) CategoryDelta(from, to TrackKind) (common, lost, gained int, ok bool) {
	x, y := a.track(from), a.track(to)
	if x == nil || y == nil {
		return
	}
	return compareCategories(&x.catHits, &y.catHits)
}

func compareCategories(x, y *[MaxCategories]uint16) (common, lost, gained int, ok bool) {
	if x == nil || y == nil {
		return
	}
	for i, n := range x {
		switch {
		case n != 0 && y[i] != 0:
			common++
		case n != 0:
			lost++
		case y[i] != 0:
			gained++
		}
	}
	return common, lost, gained, true
}

// CategoryPairs writes a caller-owned matrix. Only dirty rows can
// contribute to the optional element-wise maximum of the two views.
func (a *ActionFacts) CategoryPairs(dst *[MaxCategories][MaxCategories]uint16, decoded bool) {
	raw := a.track(TrackRaw)
	if raw == nil {
		*dst = [MaxCategories][MaxCategories]uint16{}
	} else {
		*dst = raw.bigram
	}
	if !decoded {
		return
	}
	if r := a.track(TrackDecoded); r != nil {
		for i, row := range &r.bigram {
			if r.dirtyBigramRow&(1<<i) == 0 {
				continue
			}
			for j, n := range row {
				dst[i][j] = max(dst[i][j], n)
			}
		}
	}
}

// DecodedCoordinates can translate a committed witness without exposing
// its spelling. It borrows only endpoint tables from the active delivery.
type DecodedCoordinates struct{ m normalizationMap }

func (sc *Scratch) Coordinates() DecodedCoordinates {
	if sc == nil || !sc.Stats.HasDecoded || sc.Stats.ZeroSignalCertified {
		return DecodedCoordinates{}
	}
	return DecodedCoordinates{sc.normMap()}
}
func (o RegionOutput) Coordinates() DecodedCoordinates {
	if o.Length(TrackDecoded) == 0 || o.width != o.lane.Stats.BytesTotal {
		return DecodedCoordinates{}
	}
	return o.lane.Coordinates()
}
func (p *DecodedCoordinates) Original(from, to int) (int, int) {
	return p.m.project(from, to)
}
