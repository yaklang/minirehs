package ragel

// LongestASCIIRun reports the longest contiguous interval of raw bytes
// below 0x80, including ASCII controls. This conservative upper bound on
// embedded text is available with morphology, even after a UTF-8 error.
// Read it after ScanStream or in the lane callback. Otherwise it is zero
// for streams scanned without morphology.
func (sc *Scratch) LongestASCIIRun() int { return sc.longestASCII }

// ContentStats is descriptive, independent of match evidence. Words are
// maximal ASCII letter runs. Length bins end at 1, 2, 3, 4, 6, 9, 15 and
// infinity. Unicode counts are scalar counts (only for valid UTF-8); the
// Han and extended Latin ranges are script hints, not language detection.
// Quoted counts interior bytes under a simple escaped quote convention.
// The other syntax pairs include occurrences in comments and literals.
type ContentStats struct {
	WordSquares, WindowSquares                    uint64
	WordLengths                                   [8]uint32
	Words, MaxWord                                uint32
	NonASCII, LatinExtended, Han, MaxHan          uint32
	SentenceMarks, WidePunctuation                uint32
	AlphaDigit, Camel, Underscore, CallStarts     uint32
	OperatorPairs, CommentPairs, Indented, Quoted uint32
	// Same samples as EnableWindowEntropy. Values are bits in Q12.
	Windows, WindowSum, FirstWindow, LastWindow uint32
}

// ContentStats borrows the most recent streaming lane until scratch reuse.
// ContentMinBytes must be positive and <= the raw size <= 2^31-1.
// Collecting content implies morphology. RoleLUT, EnableWindowEntropy and
// EnableInlineDecode remain independent. An ineligible lane returns nil.
func (sc *Scratch) ContentStats() *ContentStats {
	if sc.content.enabled == 0 {
		return nil
	}
	return &sc.content.ContentStats
}

// ContentStats copies completed content statistics from a delivered region.
func (o RegionOutput) ContentStats() (ContentStats, bool) {
	if o.lane == nil || o.Length(TrackRaw) == 0 || o.width != o.lane.Stats.BytesTotal || o.lane.content.enabled == 0 {
		return ContentStats{}, false
	}
	return o.lane.content.ContentStats, true
}

// ContentHistogram borrows full-width counts without the saturation of
// StreamStats.Freq. TrackRaw is available with CollectMorphology alone.
// TrackDecoded requires content collection and counts the decoder's actual
// output bytes (including folding and any decode limit). Missing tracks
// return nil. Read only after ScanStream or in the lane callback.
func (sc *Scratch) ContentHistogram(track TrackKind) *[256]uint32 {
	switch track {
	case TrackRaw:
		if sc.statsDirtyMorph && sc.Stats.BytesTotal > 0 && sc.Stats.BytesTotal <= 0x7fffffff {
			return &sc.rawFreq
		}
	case TrackDecoded:
		if sc.content.enabled != 0 && sc.Stats.HasDecoded && sc.Stats.NormLen > 0 {
			return sc.normHistogram()
		}
	}
	return nil
}

// ContentHistogram copies completed 256-bin byte frequencies for track into dst.
func (o RegionOutput) ContentHistogram(track TrackKind, dst *[256]uint32) bool {
	if dst == nil || o.lane == nil || o.Length(TrackRaw) == 0 || o.width != o.lane.Stats.BytesTotal {
		return false
	}
	h := o.lane.ContentHistogram(track)
	if h == nil {
		return false
	}
	*dst = *h
	return true
}

// Pointer-free. The native loop operates directly on this state and
// can return control to Go between any two bytes, even inside a rune.
type contentAccum struct {
	ContentStats
	word, han, scalar         uint32
	enabled                   uint32
	rem, prev, quote, escaped uint8
	_                         [4]byte
}

func (a *contentAccum) finishWord() {
	n := a.word
	if n == 0 {
		return
	}
	a.word = 0
	a.Words++
	a.WordSquares += uint64(n) * uint64(n)
	a.MaxWord = max(a.MaxWord, n)
	i := n - 1
	switch {
	case n > 15:
		i = 7
	case n > 9:
		i = 6
	case n > 6:
		i = 5
	case n > 4:
		i = 4
	}
	a.WordLengths[i]++
}

func (a *contentAccum) unicodeByte(b byte) {
	if b >= 0xc0 {
		switch {
		case b >= 0xf0:
			a.rem = 3
			a.scalar = uint32(b & 7)
		case b >= 0xe0:
			a.rem = 2
			a.scalar = uint32(b & 15)
		default:
			a.rem = 1
			a.scalar = uint32(b & 31)
		}
		return
	}
	if a.rem == 0 {
		return
	}
	a.scalar = a.scalar<<6 | uint32(b&63)
	a.rem--
	if a.rem != 0 {
		return
	}
	c := a.scalar
	a.NonASCII++
	if c >= 0x3400 && c <= 0x4dbf || c >= 0x4e00 && c <= 0x9fff || c >= 0x20000 && c <= 0x2ee5f || c >= 0x30000 && c <= 0x3347f {
		a.Han++
		a.han++
		a.MaxHan = max(a.MaxHan, a.han)
		return
	}
	a.han = 0
	if c >= 0xc0 && c <= 0x24f && c != 0xd7 && c != 0xf7 || c >= 0x1e00 && c <= 0x1eff {
		a.LatinExtended++
	}
	if c == 0x3002 || c == 0xff01 || c == 0xff1f || c == 0x61f {
		a.SentenceMarks++
	}
	if c >= 0x3001 && c <= 0x3003 || c >= 0x3008 && c <= 0x301f || c == 0xff0c || c == 0xff1a || c == 0xff1b || c == 0x60c {
		a.WidePunctuation++
	}
}

func (a *contentAccum) push(b byte) {
	p := a.prev
	a.prev = b
	if a.quote != 0 {
		if a.escaped != 0 {
			a.escaped = 0
			a.Quoted++
		} else if b == a.quote {
			a.quote = 0
		} else {
			if b == '\\' {
				a.escaped = 1
			}
			a.Quoted++
		}
	} else if b == '\'' || b == '"' || b == 96 {
		a.quote = b
	}
	if b >= 128 {
		a.finishWord()
		a.unicodeByte(b)
		return
	}
	a.han = 0
	if b|32 >= 'a' && b|32 <= 'z' {
		a.word++
		if p >= 'a' && p <= 'z' && b <= 'Z' {
			a.Camel++
		}
		if p >= '0' && p <= '9' {
			a.AlphaDigit++
		}
		if p == '_' {
			a.Underscore++
		}
		return
	}
	if a.word != 0 {
		if b >= '0' && b <= '9' {
			a.AlphaDigit++
		}
		if b == '(' {
			a.CallStarts++
		}
		a.finishWord()
	}
	if b == '.' || b == '?' || b == '!' {
		a.SentenceMarks++
	}
	if p == '\n' && (b == ' ' || b == '\t') {
		a.Indented++
	}
	if b == '=' && (p == '=' || p == '!' || p == '<' || p == '>' || p == ':') || b == '>' && (p == '=' || p == '-') || p == b && (b == '|' || b == '&') {
		a.OperatorPairs++
	}
	if p == '/' && (b == '/' || b == '*') || p == '*' && b == '/' || p == '-' && b == '-' {
		a.CommentPairs++
	}
}

func (a *contentAccum) window(h float64) {
	q := uint32(h*4096 + .5)
	if a.Windows == 0 {
		a.FirstWindow = q
	}
	a.Windows++
	a.LastWindow = q
	a.WindowSum += q
	a.WindowSquares += uint64(q) * uint64(q)
}
