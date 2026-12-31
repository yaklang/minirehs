package ragel

import (
	"unicode"
	"unicode/utf8"
)

// SeriesLabelPlan declares a prefixed sketch over the physical spelling.
// The prefix is literal. A lowercase view uses Unicode simple lowercase
// with one replacement rune per invalid byte, including a truncated tail.
type SeriesLabelPlan struct {
	seed           uint64
	lower, display bool
}

func CompileSeriesLabel(prefix string, lower, display bool) *SeriesLabelPlan {
	return &SeriesLabelPlan{seed: spellingSeed(prefix), lower: lower, display: display}
}

// SeriesLabel is detached. The sketch is a feature, not an identity
// proof. An overlong display is explicitly absent, never abbreviated.
type SeriesLabel struct {
	Hash           uint64
	Display        [64]byte
	Size           uint8
	Present, Shown bool
}
type labelState struct {
	value SeriesLabel
	buf   [utf8.UTFMax]byte
	n     uint8
}

func (u *labelState) open(p *SeriesLabelPlan) { u.value.Hash = p.seed; u.value.Shown = p.display }
func (u *labelState) put(b byte) {
	v := &u.value
	v.Hash = spellingNext(v.Hash, b)
	if v.Shown {
		if int(v.Size) == len(v.Display) {
			v.Size = 0
			v.Shown = false
			v.Display = [64]byte{}
			return
		}
		v.Display[v.Size] = b
		v.Size++
	}
}
func (u *labelState) advance(p *SeriesLabelPlan, b byte) {
	if !p.lower {
		u.put(b)
		return
	}
	if u.n == 0 && b < utf8.RuneSelf {
		u.put(asciiLowerLUT[b])
		return
	}
	u.buf[u.n] = b
	u.n++
	u.drain(false)
}
func (u *labelState) drain(eof bool) {
	for u.n > 0 && (eof || utf8.FullRune(u.buf[:u.n])) {
		r, width := utf8.DecodeRune(u.buf[:u.n])
		var out [utf8.UTFMax]byte
		n := utf8.EncodeRune(out[:], unicode.ToLower(r))
		for _, v := range out[:n] {
			u.put(v)
		}
		copy(u.buf[:], u.buf[width:u.n])
		u.n -= uint8(width)
	}
}

// Label is available only after the complete declared spelling commits.
func (o FlowOutput) Label() SeriesLabel {
	if o.field != nil && o.field.series != nil && !o.field.id.Discontinuous {
		return o.field.series.label.value
	}
	return SeriesLabel{}
}
