package ragel

import "unsafe"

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
// delivery. Use Keep to detach a ranking candidate before lane reuse.
type DeferredSketch12 struct {
	keys    []uint32
	raw     []byte
	norm    []byte
	packed  uint16
	decoded bool
	lazy    bool
}

func (s *SketchBuffer12) View() DeferredSketch12 { return s.view }
func (d DeferredSketch12) Width() int {
	if d.lazy {
		return len(d.raw)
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
	if d.lazy {
		if decoded {
			return len(d.norm) > 0
		}
		return len(d.raw) > 0
	}
	return d.decoded == decoded && len(d.keys) != 0
}

// DeferredSketch returns an empty handle when this delivery uses eager
// statistics, a different receiver or an incomplete field.
func (o RegionOutput) DeferredSketch() DeferredSketch12 {
	if o.lane == nil || o.Length(TrackRaw) == 0 {
		return DeferredSketch12{}
	}
	if o.lane.spectrumPending&specWantSketch != 0 {
		raw := o.activeRaw()
		if len(raw) == 0 {
			return DeferredSketch12{}
		}
		return DeferredSketch12{
			raw:  raw,
			norm: o.activeNorm(),
			lazy: true,
		}
	}
	return o.lane.DeferredSketch()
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

// KeptSketch12 owns at most 126 rolling words or 504 compact positions.
// Larger fields must be reduced during delivery. Empty means no work.
type KeptSketch12 struct {
	keys   [126]uint32
	count  uint8
	packed uint16
}

func (d DeferredSketch12) Keep(dst *KeptSketch12) bool {
	if d.lazy || len(d.keys) == 0 || dst == nil || len(d.keys) > len(dst.keys) {
		return false
	}
	dst.packed = d.packed
	dst.count = uint8(copy(dst.keys[:], d.keys))
	return true
}

// KeepView detaches the selected view (raw or decoded) into dst. For lazy
// sketches up to 504 bytes, it copies raw bytes without hashing so evicted
// ranking candidates pay zero sketch reduction cost.
func (d DeferredSketch12) KeepView(dst *KeptSketch12, decoded bool) bool {
	if dst == nil {
		return false
	}
	if !d.lazy {
		return d.decoded == decoded && d.Keep(dst)
	}
	src := d.raw
	if decoded {
		src = d.norm
	}
	if len(src) == 0 || len(src) > len(dst.keys)*4 {
		return false
	}
	dst.packed = 0x8000 | uint16(len(src))
	dst.count = 1
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&dst.keys[0])), len(dst.keys)*4), src)
	return true
}

// Write leaves dst unchanged if there are no retained keys.
func (s *KeptSketch12) Write(dst *[12]float32) bool {
	if s == nil || s.count == 0 || dst == nil {
		return false
	}
	if s.packed&0x8000 != 0 {
		n := int(s.packed & 0x7fff)
		src := unsafe.Slice((*byte)(unsafe.Pointer(&s.keys[0])), n)
		var a sketchAccum
		a.pushSlice(src)
		a.finish(dst)
		return true
	}
	reduceSketch12(dst, s.keys[:s.count], s.packed)
	return true
}

func (d DeferredSketch12) Write(dst *[12]float32, decoded bool) bool {
	if dst == nil || !d.Matches(decoded) {
		return false
	}
	if d.lazy {
		src := d.raw
		if decoded {
			src = d.norm
		}
		var a sketchAccum
		a.pushSlice(src)
		a.finish(dst)
		return true
	}
	reduceSketch12(dst, d.keys, d.packed)
	return true
}

// The native window commits folded trigrams and four-grams. Derive
// intermediate gram IDs by joining adjacent packed keys. No input is
// needed, even when a decoded key stream replaced the raw one.
func reduceSketch12(dst *[12]float32, keys []uint32, packed uint16) {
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
	a.finish(dst)
}
func (a *sketchAccum) reduceGram(next uint32) {
	h, h4 := sketchHash3(a.g3), sketchHash4(uint64(next))
	a.acc[h%12] += signedGram(1, h>>5)
	a.acc[h4%12] += signedGram(.75, h4>>6)
	a.g3 = uint64(next & 0xffffff)
}
