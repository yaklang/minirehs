package ragel

// MaxLayoutBytes bounds both track offsets and cumulative digit counts.
const MaxLayoutBytes = 255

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
	enabled uint8
	_       [5]byte
}

func (a *layoutAccum) push(i int, b byte) {
	switch {
	case i >= MaxLayoutBytes:
		a.enabled = 0
	case b >= '0' && b <= '9':
		a.Digits++
	case b|32 >= 'a' && b|32 <= 'z':
	case int(a.Count) == len(a.Offsets):
		a.enabled = 0
	default:
		a.Offsets[a.Count] = uint8(i)
		a.DigitsBefore[a.Count] = a.Digits
		a.Count++
	}
}

func (sc *Scratch) clearLayouts() {
	sc.rawTrack.layout.enabled = 0
	sc.decTrack.layout.enabled = 0
	sc.b64Track.layout.enabled = 0
}

// RawLayout borrows a read-only view after ScanStream or ScanStreamBatch
// until the scratch is reused. It returns nil for disabled or unsupported
// scans, lengths outside 1..MaxLayoutBytes, or more than 16 separators.
// Never infer the absence of a delimiter from a nil result.
func (sc *Scratch) RawLayout() *RawLayout {
	if sc == nil || sc.rawTrack.layout.enabled == 0 {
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
	if t == nil || t.layout.enabled == 0 || (track == TrackDecoded && sc.Stats.NormLen == 0) {
		return nil
	}
	return &t.layout.RawLayout
}
