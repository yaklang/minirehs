package ragel

// MaxLayoutBytes bounds both raw offsets and cumulative digit counts.
const MaxLayoutBytes = 255

// RawLayout describes the runs between non-alphanumeric bytes, without
// retaining the input. Offsets[:Count] are strictly increasing zero-based
// raw byte positions. Every byte outside ASCII [A-Za-z0-9] is a separator,
// including '_' and each byte of a multibyte character. DigitsBefore[i]
// counts ASCII digits strictly before Offsets[i]. Digits includes the tail.
type RawLayout struct {
	Offsets, DigitsBefore [16]uint8
	Digits, Count         uint8
}

// layoutAccum is shared with ragel_c_layout across native callback pauses.
// There is one per scratch, independent of the number of decoding tracks.
type layoutAccum struct {
	RawLayout
	enabled uint8
	_       [5]byte
}

func (a *layoutAccum) push(i int, b byte) {
	switch {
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

// RawLayout borrows a read-only view after ScanStream or ScanStreamBatch
// until the scratch is reused. It returns nil for disabled or unsupported
// scans, lengths outside 1..MaxLayoutBytes, or more than 16 separators.
// Never infer the absence of a delimiter from a nil result.
func (sc *Scratch) RawLayout() *RawLayout {
	if sc == nil || sc.layout.enabled == 0 {
		return nil
	}
	return &sc.layout.RawLayout
}
