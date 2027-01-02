package ragel

import "unsafe"

// SketchBuffer12 accepts the selected folded gram stream from a region
// scanner. The plan owns the storage bound. All deliveries for a lane
// reuse the same storage. A normalized stream replaces raw only after EOF.
// A consumer receives a reduction handle, never the folded source keys.
type SketchBuffer12 struct {
	maxRaw int
	buf    []uint32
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
	s.buf = s.buf[:0]
	s.view = DeferredSketch12{}
}

func (*SketchBuffer12) Step(*ActionCtx, byte) bool                  { return false }
func (*SketchBuffer12) OnEOF(*ActionCtx)                            {}
func (*SketchBuffer12) EOFOnly() bool                               { return true }
func (s *SketchBuffer12) RegionRawSketchLimit() int                 { return s.maxRaw }
func (s *SketchBuffer12) PreferRegionNormalizedSketch12(n int) bool { return n > 4*(s.maxRaw-2) }
func (s *SketchBuffer12) allocate(size int) []uint32 {
	if s.buf == nil {
		s.buf = make([]uint32, s.maxRaw-2)
	}
	s.buf = s.buf[:size]
	if size > 0 {
		s.view.dataPtr = unsafe.Pointer(&s.buf[0])
		s.view.keyLen = uint16(size)
	} else {
		s.view.dataPtr = nil
		s.view.keyLen = 0
	}
	return s.buf
}

func (s *SketchBuffer12) DeferRegionRawSketch12(n int) []uint32 {
	if n < 5 || n > s.maxRaw {
		return nil
	}
	s.view.packed, s.view.decoded, s.view.arenaKind = 0, false, skKindKeys
	return s.allocate(n - 2)
}
func (s *SketchBuffer12) DeferRegionNormSketch12(n int) []uint32 {
	if n < 3 || s.view.decoded || n > min(s.view.Width(), cap(s.buf)+2) {
		return nil
	}
	s.view.packed, s.view.decoded, s.view.arenaKind = 0, true, skKindKeys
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
	s.view.packed, s.view.decoded, s.view.arenaKind = uint16(n), t == TrackDecoded, skKindKeys
	return s.allocate((n + 3) / 4)
}

const (
	skRefSrcBytes uint16 = 0x8001
	skRefDecArena uint16 = 0x8002

	skKindKeys      uint8 = 0
	skKindKeysArena uint8 = 1
	skKindSrcBytes  uint8 = 2
	skKindDecArena  uint8 = 3
	skKindRawBytes  uint8 = 4
)

// DeferredSketch12 borrows a single committed view up to the end of
// delivery. Use KeepView to detach a ranking candidate before lane reuse.
type DeferredSketch12 struct {
	dataPtr               unsafe.Pointer
	rawCounts, normCounts *sketchAccum
	generation            *uint64
	lease                 uint64
	keyOff                uint32
	keyLen                uint16
	packed                uint16
	decoded               bool
	arenaKind             uint8
}

func makeKeyDeferredSketch(keys []uint32, keyOff uint32, packed uint16, arenaBacked bool) DeferredSketch12 {
	if len(keys) == 0 {
		return DeferredSketch12{}
	}
	ak := skKindKeys
	if arenaBacked {
		ak = skKindKeysArena
	}
	return DeferredSketch12{
		dataPtr:   unsafe.Pointer(&keys[0]),
		keyOff:    keyOff,
		keyLen:    uint16(len(keys)),
		packed:    packed,
		arenaKind: ak,
	}
}

func makeByteDeferredSketch(src []byte, keyOff uint32, arenaKind uint8) DeferredSketch12 {
	if len(src) < 3 {
		return DeferredSketch12{}
	}
	return DeferredSketch12{
		dataPtr:   unsafe.Pointer(&src[0]),
		keyOff:    keyOff,
		keyLen:    uint16(len(src)),
		packed:    uint16(len(src)),
		arenaKind: arenaKind,
	}
}

func (d DeferredSketch12) isByteBacked() bool {
	return d.arenaKind >= skKindSrcBytes
}

func (d DeferredSketch12) keySlice() []uint32 {
	if d.dataPtr == nil || d.keyLen == 0 || d.isByteBacked() {
		return nil
	}
	return unsafe.Slice((*uint32)(d.dataPtr), int(d.keyLen))
}

func (d DeferredSketch12) byteSlice() []byte {
	if d.dataPtr == nil || d.keyLen == 0 || !d.isByteBacked() {
		return nil
	}
	return unsafe.Slice((*byte)(d.dataPtr), int(d.keyLen))
}

// KeyRef returns the opaque arena reference, word/kind tag, and packed width
// for a kernel-backed deferred sketch (nwords == 0 if not arena-backed).
func (d DeferredSketch12) KeyRef() (off uint32, nwords uint16, packed uint16) {
	if d.arenaKind == skKindKeys || d.arenaKind == skKindRawBytes || d.packed == 0 || d.rawCounts != nil || d.decoded || d.dataPtr == nil {
		return 0, 0, 0
	}
	if d.arenaKind == skKindSrcBytes {
		if d.keyLen < 3 {
			return 0, 0, 0
		}
		return d.keyOff, skRefSrcBytes, d.packed
	}
	if d.arenaKind == skKindDecArena {
		if d.keyLen < 3 {
			return 0, 0, 0
		}
		return d.keyOff, skRefDecArena, d.packed
	}
	if d.keyLen == 0 {
		return 0, 0, 0
	}
	return d.keyOff, d.keyLen, d.packed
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
	if d.isByteBacked() {
		return int(d.keyLen)
	}
	if d.packed != 0 {
		return int(d.packed)
	}
	if d.keyLen == 0 {
		return 0
	}
	return int(d.keyLen) + 2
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
	if d.dataPtr == nil {
		return false
	}
	if d.isByteBacked() {
		return d.decoded == decoded && d.keyLen >= 3
	}
	return d.decoded == decoded && d.keyLen != 0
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
	if d.keyLen > 0 && f.delivery != nil {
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
	if dst == nil || d.rawCounts != nil || !d.valid() || d.dataPtr == nil {
		return false
	}
	if d.isByteBacked() {
		if d.keyLen < 3 || (int(d.keyLen)+3)/4 > maxKeptSketchKeys {
			return false
		}
		sketchBytesBinsInto(d.byteSlice(), &dst.bins)
		dst.ready = true
		return true
	}
	if d.keyLen == 0 || int(d.keyLen) > maxKeptSketchKeys {
		return false
	}
	sketchKeyBinsInto(d.keySlice(), d.packed, &dst.bins)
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
	if d.isByteBacked() {
		sketchBytesBinsInto(d.byteSlice(), dst)
		normalizeSketch(dst, *dst)
		return true
	}
	sketchKeyBinsInto(d.keySlice(), d.packed, dst)
	normalizeSketch(dst, *dst)
	return true
}

func sketchBytesBinsInto(src []byte, dst *[12]float32) {
	if len(src) >= 32 {
		if sketchBytesBinsNative(src, dst) {
			return
		}
	}
	var a sketchAccum
	a.pushSlice(src)
	*dst = a.bins()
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
