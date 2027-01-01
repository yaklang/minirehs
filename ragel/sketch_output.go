package ragel

// SketchBuffer12 accepts the selected folded gram stream from a region
// scanner. The plan owns the storage bound. All deliveries for a lane
// reuse the same storage. A normalized stream replaces raw only after EOF.
// A consumer receives a reduction handle, never the folded source keys.
type SketchBuffer12 struct {
	maxRaw int
	view   DeferredSketch12
}

// NewSketchBuffer12 bounds rolling keys by maxRaw-2 words. Compact keys
// can cover four positions per word. Unsupported widths keep eager scores.
func NewSketchBuffer12(maxRaw int) *SketchBuffer12 {
	if maxRaw < 5 || maxRaw > 2+65535/4 {
		panic("ragel: invalid sketch capacity")
	}
	return &SketchBuffer12{maxRaw: maxRaw}
}

func (s *SketchBuffer12) Reset() {
	s.view = DeferredSketch12{keys: s.view.keys[:0]}
}

func (*SketchBuffer12) Step(*ActionCtx, byte) bool                  { return false }
func (*SketchBuffer12) OnEOF(*ActionCtx)                            {}
func (*SketchBuffer12) EOFOnly() bool                               { return true }
func (s *SketchBuffer12) RegionRawSketchLimit() int                 { return s.maxRaw }
func (s *SketchBuffer12) PreferRegionNormalizedSketch12(n int) bool { return n > 4*(s.maxRaw-2) }
func (s *SketchBuffer12) allocate(size int) []uint32 {
	if s.view.keys == nil {
		s.view.keys = make([]uint32, s.maxRaw-2)
	}
	s.view.keys = s.view.keys[:size]
	return s.view.keys
}

func (s *SketchBuffer12) DeferRegionRawSketch12(n int) []uint32 {
	if n < 5 || n > s.maxRaw {
		return nil
	}
	s.view.packed, s.view.decoded = 0, false
	return s.allocate(n - 2)
}
func (s *SketchBuffer12) DeferRegionNormSketch12(n int) []uint32 {
	if n < 3 || s.view.decoded || n > min(s.view.Width(), cap(s.view.keys)+2) {
		return nil
	}
	s.view.packed, s.view.decoded = 0, true
	return s.allocate(n - 2)
}
func (s *SketchBuffer12) DeferRegionPackedSketch12(n int) []uint32 {
	if n <= 256 {
		return nil
	}
	return s.DeferRegionCompactSketch12(TrackRaw, n)
}
func (s *SketchBuffer12) DeferRegionCompactSketch12(t TrackKind, n int) []uint32 {
	if n < 5 || n > 4*(s.maxRaw-2) {
		return nil
	}
	switch t {
	case TrackRaw:
	case TrackDecoded:
		if s.view.decoded || n > s.view.Width() {
			return nil
		}
	default:
		return nil
	}
	s.view.packed, s.view.decoded = uint16(n), t == TrackDecoded
	return s.allocate((n + 3) / 4)
}

// DeferredSketch12 borrows a single committed view up to the end of
// delivery. Use KeepView to detach a ranking candidate before lane reuse.
type DeferredSketch12 struct {
	keys                  []uint32
	rawCounts, normCounts *sketchAccum
	generation            *uint64
	lease                 uint64
	keyOff                uint32
	packed                uint16
	decoded               bool
	arenaBacked           bool
}

// KeyRef returns the opaque arena word offset, word length, and packed width
// for a kernel-backed deferred sketch (nwords == 0 if not arena-backed).
func (d DeferredSketch12) KeyRef() (off uint32, nwords uint16, packed uint16) {
	if !d.arenaBacked || d.packed == 0 || len(d.keys) == 0 || d.rawCounts != nil || d.decoded {
		return 0, 0, 0
	}
	return d.keyOff, uint16(len(d.keys)), d.packed
}

func (s *SketchBuffer12) View() DeferredSketch12 { return s.view }
func (d DeferredSketch12) valid() bool {
	return d.generation == nil || *d.generation == d.lease
}
func (d DeferredSketch12) Width() int {
	if !d.valid() {
		return 0
	}
	if d.rawCounts != nil {
		return d.rawCounts.cnt
	}
	if d.packed != 0 {
		return int(d.packed)
	}
	if len(d.keys) == 0 {
		return 0
	}
	return len(d.keys) + 2
}
func (d DeferredSketch12) Packed() bool  { return d.packed != 0 }
func (d DeferredSketch12) Decoded() bool { return d.decoded }
func (d DeferredSketch12) Matches(decoded bool) bool {
	if !d.valid() {
		return false
	}
	if d.rawCounts != nil {
		return d.accumulator(decoded) != nil
	}
	return d.decoded == decoded && len(d.keys) != 0
}

// DeferredSketch returns an empty handle when this delivery uses eager
// statistics, a different receiver or an incomplete field.
func (f RegionFacts) DeferredSketch() DeferredSketch12 {
	if f.lane == nil || f.length(TrackRaw) == 0 {
		return DeferredSketch12{}
	}
	if f.lane.spectrumPending&specWantSketch != 0 {
		if f.lane.rawSketch.cnt != f.width {
			return DeferredSketch12{}
		}
		d := DeferredSketch12{rawCounts: &f.lane.rawSketch, lease: f.lease}
		if f.delivery != nil {
			d.generation = &f.delivery.lease
		}
		if st := &f.lane.Stats; st.HasDecoded && st.NormLen > 0 && st.NormLen == f.lane.decSketch.cnt {
			d.normCounts = &f.lane.decSketch
		}
		if WorkEnabled {
			f.delivery.record(WorkSketchAvailable, ViewSpec{Kind: ViewRaw}, f.width)
			if d.normCounts != nil {
				f.delivery.record(WorkSketchAvailable, ViewSpec{Kind: ViewDecoded}, d.normCounts.cnt)
			}
		}
		return d
	}
	d := f.lane.DeferredSketch()
	if len(d.keys) > 0 && f.delivery != nil {
		d.lease, d.generation = f.lease, &f.delivery.lease
	}
	return d
}

// DeferredSketch is the corresponding standalone observer adapter.
func (sc *Scratch) DeferredSketch() DeferredSketch12 {
	if sc != nil && sc.rawSketchKeys != nil {
		if s, ok := sc.sketchOwner.(*SketchBuffer12); ok {
			return s.view
		}
	}
	return DeferredSketch12{}
}

// KeptSketch12 is a self-contained reduction. Neither source bytes nor
// intermediate gram keys survive delivery. Write is constant time and can
// be repeated after the original scanner has been reset or closed.
type KeptSketch12 struct {
	bins  [12]float32
	ready bool
}

// Preserve the existing eligibility boundary for ranking candidates.
// A caller can always reduce a wider field in the current delivery.
const maxKeptSketchKeys = 126

func (d DeferredSketch12) Keep(dst *KeptSketch12) bool {
	if dst == nil || d.rawCounts != nil || len(d.keys) == 0 || len(d.keys) > maxKeptSketchKeys || !d.valid() {
		return false
	}
	sketchKeyBinsInto(d.keys, d.packed, &dst.bins)
	dst.ready = true
	return true
}

func (d DeferredSketch12) accumulator(decoded bool) *sketchAccum {
	if decoded {
		return d.normCounts
	}
	return d.rawCounts
}

// KeepView retains the signed bucket totals before normalization.
func (d DeferredSketch12) KeepView(dst *KeptSketch12, decoded bool) bool {
	if dst == nil {
		return false
	}
	if d.rawCounts == nil {
		return d.decoded == decoded && d.Keep(dst)
	}
	if !d.valid() {
		return false
	}
	acc := d.accumulator(decoded)
	if acc == nil || acc.cnt < 1 || acc.cnt > maxKeptSketchKeys*4 {
		return false
	}
	dst.bins = acc.bins()
	dst.ready = true
	return true
}

func (s *KeptSketch12) Write(dst *[12]float32) bool {
	if s == nil || !s.ready || dst == nil {
		return false
	}
	normalizeSketch(dst, s.bins)
	return true
}

func (d DeferredSketch12) Write(dst *[12]float32, decoded bool) bool {
	if dst == nil || !d.Matches(decoded) {
		return false
	}
	if a := d.accumulator(decoded); a != nil {
		a.finish(dst)
		return true
	}
	sketchKeyBinsInto(d.keys, d.packed, dst)
	normalizeSketch(dst, *dst)
	return true
}

// The native window commits folded trigrams and four-grams. Derive
// intermediate gram IDs by joining adjacent packed keys. No input is
// needed, even when a decoded key stream replaced the raw one.
func sketchKeyBinsInto(keys []uint32, packed uint16, dst *[12]float32) {
	if packed >= 32 {
		if sketchPackedBinsNative(keys, packed, dst) {
			return
		}
	}
	var a sketchAccum
	a.cnt = 3
	prev := keys[0]
	if packed == 0 {
		a.g3 = uint64(prev)
		for _, k := range keys[1:] {
			a.reduceGram(k)
		}
	} else {
		a.g3 = uint64(prev >> 8)
		a.reduceGram(prev)
		left := int(packed) - 4
		for _, k := range keys[1:] {
			cnt := min(left, 4)
			word := uint64(prev)<<32 | uint64(k<<uint((4-cnt)*8))
			for j := 1; j <= cnt; j++ {
				a.reduceGram(uint32(word >> uint((4-j)*8)))
			}
			prev = k
			left -= cnt
		}
	}
	*dst = a.bins()
}
func (a *sketchAccum) reduceGram(next uint32) {
	h, h4 := sketchHash3(a.g3), sketchHash4(uint64(next))
	a.acc[h%12] += signedGram(1, h>>5)
	a.acc[h4%12] += signedGram(.75, h4>>6)
	a.g3 = uint64(next & 0xffffff)
}
