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
	// ContainerStatus reports exhausted active envelope budgets independently of positive evidence.
	ContainerStatus                                       GrammarStatus
	NormValid                                             bool
	Width, URLBytes                                       int
	DecodedControl                                        uint64
	Percent, Decoded, InvalidRaw, InvalidDecoded, Control bool
}

// RegionActivity describes the recognizers that have already run. It may
// be queried again after a deferred projection without forcing activation.
type RegionActivity struct {
	Decoded, Morpheme            bool
	Layers, RawHits, DecodedHits int
	Status                       uint16
}

func (f RegionFacts) Activity() RegionActivity {
	return f.current().RegionActivity()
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

// Activity returns counters for an already committed column. It never
// initializes a morpheme subscriber on demand.
func (a FlowActions) Activity() RegionActivity {
	if a.Status() != 0 || a.state.partitioned || a.state.lane == nil {
		return RegionActivity{}
	}
	return a.state.lane.RegionActivity()
}
