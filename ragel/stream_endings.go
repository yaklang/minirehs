package ragel

import (
	"errors"
	"slices"
)

// Endings declares exact EOF observations, independent of trim, held
// delimiters and transient matches. The main AC carries the suffix state.
// No reader reopens the spelling or injects a per-byte observer.
type Endings struct {
	tracks TrackMask
	lo, hi int
	terms  []Anchor
	width  uint8
}
type endingBinding struct {
	plan  *Endings
	shift uint8
}

// CompileEndings uses the main machine's folded alphabet. Case-sensitive
// spellings must not be silently collapsed onto this observation.
func CompileEndings(tracks TrackMask, lo, hi int, terms ...Anchor) (*Endings, error) {
	if lo < 1 || hi < lo || tracks == 0 || tracks&^TrackMaskAll != 0 || len(terms) == 0 || len(terms) > 1024 {
		return nil, errors.New("ragel: invalid terminal subscription")
	}
	e := &Endings{tracks: tracks, lo: lo, hi: hi, terms: slices.Clone(terms)}
	for _, x := range terms {
		if !x.FoldASCII || x.Mode != PrefixSOI || len(x.Text) == 0 || len(x.Text) > 256 || x.Bit >= 64 {
			return nil, errors.New("ragel: expected a folded terminal literal")
		}
		e.width = max(e.width, x.Bit+1)
	}
	return e, nil
}

// ObserveEndings commits only the failure-closed output of the final AC
// state. Intermediate occurrences generate no matches or control actions.
func (b *Builder) ObserveEndings(p *Endings) error {
	if p == nil || p.width == 0 {
		return errors.New("ragel: missing terminal plan")
	}
	shift := uint8(0)
	for _, r := range b.endings {
		if r.plan == p {
			return nil
		}
		if p.width == r.plan.width && slices.Equal(p.terms, r.plan.terms) {
			b.endings = append(b.endings, endingBinding{p, r.shift})
			return nil
		}
		shift = max(shift, r.shift+r.plan.width)
	}
	if int(shift)+int(p.width) > 64 {
		return errors.New("ragel: terminal output limit")
	}
	b.endings = append(b.endings, endingBinding{p, shift})
	return nil
}

func (b *Builder) addEndings(a []acItem) []acItem {
	var seen uint64
	for _, binding := range b.endings {
		if seen&(uint64(1)<<binding.shift) != 0 {
			continue
		}
		seen |= uint64(1) << binding.shift
		for _, t := range binding.plan.terms {
			a = append(a, acItem{keyBytes: []byte(t.Text), entry: acOutEntry{eofOnly: true, targetIdx: uint16(t.Bit + binding.shift)}})
		}
	}
	return a
}

func (t *trackRuntime) endings(p *Endings, n int) (uint64, bool) {
	if t == nil || p == nil || n < p.lo || n > p.hi || t.prog == nil || t.curMachine != MachineMain || p.tracks&(1<<t.trackKind) == 0 {
		return 0, false
	}
	a := &t.prog.machines[MachineMain].ac
	if uint(t.acState) >= uint(len(a.final)) {
		return 0, false
	}
	for _, r := range a.endings {
		if r.plan == p {
			return a.final[t.acState] >> r.shift & (uint64(1)<<p.width - 1), true
		}
	}
	return 0, false
}

// Endings distinguishes an inactive track from a submitted negative.
func (v LiteralProjection) Endings(p *Endings) (uint64, bool) {
	if v.foldedOnly {
		return 0, false
	}
	return v.track.endings(p, int(v.width))
}
