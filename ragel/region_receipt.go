package ragel

import "math/bits"

// FieldOrigin identifies one nonempty interval of immutable input, not its
// contents. It grants no read capability. Drop it before reusing the input.
type FieldOrigin struct {
	first *byte
	width int
}

// IdentifyField binds identity without reading or hashing the spelling.
// Equal contents at another address and proper subspans are independent.
func IdentifyField(b []byte) FieldOrigin {
	if len(b) == 0 {
		return FieldOrigin{}
	}
	return FieldOrigin{&b[0], len(b)}
}

func (f FieldOrigin) Owns(b []byte) bool {
	return len(b) != 0 && len(b) == f.width && &b[0] == f.first
}

// RegionHealth is a compact status snapshot on the committed tracks.
// DecodedControl is the union of C0 and DEL bits. A track can be active
// even when it produced no output. Width is the committed raw extent.
type RegionHealth struct {
	NormValid                                             bool
	Width, URLBytes                                       int
	DecodedControl                                        uint64
	Percent, Decoded, InvalidRaw, InvalidDecoded, Control bool
}

// Health has no effect on lazy recognition, category or word plans.
func (o RegionOutput) Health() (h RegionHealth, ok bool) {
	if o.lane == nil || o.lane.Stats.ZeroSignalCertified {
		return
	}
	s := &o.lane.Stats
	h.NormValid = s.NormValidUTF8
	h.Width, h.URLBytes = s.BytesTotal, s.URLEncBytes
	h.Percent, h.Decoded = s.Freq['%'] != 0, s.HasDecoded
	h.InvalidRaw, h.Control = !s.ValidUTF8, s.NullBytes != 0 || s.Ctrls != 0
	if s.HasDecoded {
		h.InvalidDecoded = !s.NormValidUTF8
		h.DecodedControl = s.NormByteMask[0]&0xffffffff | s.NormByteMask[1]&(1<<63)
	}
	return h, true
}

// RegionActivity describes the recognizers that have already run. It may
// be queried again after a deferred projection without forcing activation.
type RegionActivity struct {
	Decoded, Morpheme            bool
	Layers, RawHits, DecodedHits int
	Status                       uint16
}

func (o RegionOutput) Activity() RegionActivity {
	return o.lane.RegionActivity()
}

func (s *Scratch) RegionActivity() (a RegionActivity) {
	if s == nil {
		return
	}
	a.Decoded, a.Layers = s.Stats.HasDecoded, s.Stats.NestedLayers
	if s.MorphemeReady() {
		a.Morpheme = true
		a.Status = uint16(s.Morpheme.Status)
		for k, h := range s.Morpheme.RawHits {
			a.RawHits += bits.OnesCount64(h)
			a.DecodedHits += bits.OnesCount64(s.Morpheme.NormHits[k])
		}
	}
	return
}
