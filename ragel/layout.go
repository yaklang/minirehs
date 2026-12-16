package ragel

// MaxLayoutBytes bounds both track offsets and cumulative digit counts.
const MaxLayoutBytes = 255

// MaxRunSeparators bounds the extended index independently on each track.
const MaxRunSeparators = 64

// RawLayout describes the runs between non-alphanumeric bytes, without
// retaining the input. Offsets[:Count] are strictly increasing zero-based
// positions in one byte stream. Every byte outside ASCII [A-Za-z0-9] is a separator,
// including '_' and each byte of a multibyte character. DigitsBefore[i]
// counts ASCII digits strictly before Offsets[i]. Digits includes the tail.
type RawLayout struct {
	Offsets, DigitsBefore [16]uint8
	Digits, Count         uint8
}

// layoutAccum is shared with ragel_c_layout across native callback pauses.
// Each track owns its offsets, digit counters and overflow state.
type layoutAccum struct {
	RawLayout
	limit                     uint8 // zero for disabled, absent or overflowed tracks
	extraOffsets, extraDigits [MaxRunSeparators - len(RawLayout{}.Offsets)]uint8
	_                         [5]byte
}

func (a *layoutAccum) begin(extended bool) {
	// The public short view is a value including unused entries. The
	// extra slots are private and are written before they become visible.
	a.RawLayout = RawLayout{}
	a.limit = uint8(len(a.Offsets))
	if extended {
		a.limit = MaxRunSeparators
	}
}

func (a *layoutAccum) push(i int, b byte) {
	switch {
	case i >= MaxLayoutBytes:
		a.limit = 0
	case b >= '0' && b <= '9':
		a.Digits++
	case b|32 >= 'a' && b|32 <= 'z':
	case a.Count == a.limit:
		a.limit = 0
	case int(a.Count) >= len(a.Offsets):
		k := int(a.Count) - len(a.Offsets)
		a.extraOffsets[k] = uint8(i)
		a.extraDigits[k] = a.Digits
		a.Count++
	default:
		a.Offsets[a.Count] = uint8(i)
		a.DigitsBefore[a.Count] = a.Digits
		a.Count++
	}
}

func (sc *Scratch) clearLayouts() {
	sc.rawTrack.layout.limit = 0
	if sc.decTrack.trackRuntime != nil {
		sc.decTrack.layout.limit = 0
	}
	if sc.b64Track.trackRuntime != nil {
		sc.b64Track.layout.limit = 0
	}
}

// RawLayout borrows a read-only view after ScanStream or ScanStreamBatch
// until the scratch is reused. It returns nil for disabled or unsupported
// scans, lengths outside 1..MaxLayoutBytes, or more than 16 separators.
// Never infer the absence of a delimiter from a nil result.
func (sc *Scratch) RawLayout() *RawLayout {
	if sc == nil || sc.rawTrack.layout.limit == 0 || int(sc.rawTrack.layout.Count) > len(sc.rawTrack.layout.Offsets) {
		return nil
	}
	return &sc.rawTrack.layout.RawLayout
}

// TrackLayout borrows a separator index under the same bounds and lifetime
// as RawLayout. Decoded offsets refer to NormBytes or B64Bytes, never to
// the original input. Returns nil for absent tracks and when MaxDecodeBytes
// excludes any input. A base64 peek can contain several extracted spans.
// An index alone does not establish validity or full coverage of a transform.
func (sc *Scratch) TrackLayout(track TrackKind) *RawLayout {
	if sc == nil || track > TrackBase64 {
		return nil
	}
	t := sc.trackPtr(track)
	if t == nil || t.layout.limit == 0 || int(t.layout.Count) > len(t.layout.Offsets) || (track == TrackDecoded && sc.Stats.NormLen == 0) {
		return nil
	}
	return &t.layout.RawLayout
}

// RunIndex borrows a track's ASCII alphanumeric runs until Scratch is
// reused. Empty runs at the edges and between adjacent separators count.
// The zero value is unavailable. The index does not retain input bytes.
type RunIndex struct {
	a *layoutAccum
	n int
}

// TrackRuns exposes the selected track's complete index, or the zero value
// if collection was disabled, the track was empty or a limit was exceeded.
// The normal separator limit is 16. ExtendedLayout raises it without
// changing the 255-byte limit. As with TrackLayout, the coordinates are
// local to the track and a base64 track can include several spans.
func (sc *Scratch) TrackRuns(track TrackKind) RunIndex {
	if sc == nil || track > TrackBase64 {
		return RunIndex{}
	}
	t := sc.trackPtr(track)
	if t == nil || t.layout.limit == 0 {
		return RunIndex{}
	}
	n := sc.Stats.BytesTotal
	switch track {
	case TrackDecoded:
		n = sc.Stats.NormLen
	case TrackBase64:
		n = sc.Stats.B64Len
	}
	if n <= 0 || n > MaxLayoutBytes {
		return RunIndex{}
	}
	return RunIndex{&t.layout, n}
}

// Len returns zero for an unavailable observation.
func (r RunIndex) Len() int {
	if r.a == nil || r.a.limit == 0 {
		return 0
	}
	return int(r.a.Count) + 1
}

func (a *layoutAccum) separator(i int) (int, int) {
	if i < len(a.Offsets) {
		return int(a.Offsets[i]), int(a.DigitsBefore[i])
	}
	i -= len(a.Offsets)
	return int(a.extraOffsets[i]), int(a.extraDigits[i])
}

// Run returns a half-open byte range and its digit count. Except for the
// final run, the separator is the byte at end. Invalid indices return !ok.
func (r RunIndex) Run(i int) (start, end, digits int, ok bool) {
	if uint(i) >= uint(r.Len()) {
		return
	}
	before := 0
	if i > 0 {
		start, before = r.a.separator(i - 1)
		start++
	}
	end, digits = r.n, int(r.a.Digits)
	if i < int(r.a.Count) {
		end, digits = r.a.separator(i)
	}
	return start, end, digits - before, true
}
