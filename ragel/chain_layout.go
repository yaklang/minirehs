package ragel

import "math/bits"

// ChainLayoutPlan maps the first committed match's endpoints and immediate
// neighbors to caller-defined classes. Zero denotes an absent neighbor
// or an unclassified byte. Plans are immutable and can be shared.
type ChainLayoutPlan struct {
	classes [256]uint8
}

func CompileChainLayout(classes [256]uint8) *ChainLayoutPlan {
	return &ChainLayoutPlan{classes: classes}
}

// ChainLayout is detached from the input. Positions and Width use the
// selected track. [RawStart, RawEnd) is local to the original field and is
// valid only when Mapped is true. SameEnds compares the endpoint bytes,
// even when the two endpoint classes coincide.
type ChainLayout struct {
	Positions                  ChainPositions
	Width, Active              int
	RawStart, RawEnd           int
	Before, First, Last, After uint8
	Mapped, SameEnds           bool
}

// FromRegion projects an active delivery. No input or state escapes the
// current callback. A disabled collector differs from a zero-match track.
func (p *ChainLayoutPlan) FromRegion(f RegionFacts, tr TrackKind) (ChainLayout, bool) {
	return p.FromScratch(f.current(), f.activeRaw(), tr)
}

// FromScratch projects a completed standalone scan with the same input
// slice used by ScanStream. A length check cannot verify input identity.
// It uses the existing chain summary and accesses at most four byte
// positions on the requested raw or decoded track.
func (p *ChainLayoutPlan) FromScratch(sc *Scratch, raw []byte, tr TrackKind) (ChainLayout, bool) {
	if p == nil || sc == nil || len(raw) == 0 || len(raw) != sc.Stats.BytesTotal || sc.Stats.ZeroSignalCertified {
		return ChainLayout{}, false
	}
	b := raw
	switch tr {
	case TrackRaw:
	case TrackDecoded:
		if !sc.Stats.HasDecoded || sc.Stats.NormLen <= 0 || sc.Stats.NormLen > len(sc.normBuf) {
			return ChainLayout{}, false
		}
		b = sc.normBuf[:sc.Stats.NormLen]
	default:
		return ChainLayout{}, false
	}
	pos, ok := sc.TrackChainPositions(tr)
	if !ok {
		return ChainLayout{}, false
	}
	x := ChainLayout{Positions: pos, Width: len(b)}
	for _, m := range sc.TrackActiveChainWords(tr) {
		x.Active += bits.OnesCount64(m)
	}
	if pos.Count == 0 {
		return x, true
	}
	i, j := int(pos.FirstFrom), int(pos.FirstTo)
	if i < 0 || j <= i || j > len(b) || pos.LastTo < pos.FirstTo || int(pos.LastTo) > len(b) {
		return ChainLayout{}, false
	}
	x.First, x.Last = p.classes[b[i]], p.classes[b[j-1]]
	x.SameEnds = b[i] == b[j-1]
	if i > 0 {
		x.Before = p.classes[b[i-1]]
	}
	if j < len(b) {
		x.After = p.classes[b[j]]
	}
	if tr == TrackRaw {
		x.RawStart, x.RawEnd, x.Mapped = i, j, true
	} else if a, z, ok := sc.TrackRawRange(tr, i, j); ok && a >= 0 && z > a && z <= len(raw) {
		x.RawStart, x.RawEnd, x.Mapped = a, z, true
	}
	return x, true
}
