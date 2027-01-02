package ragel

import (
	"errors"
	"math/bits"
)

// TrackWindow selects disjoint fixed witnesses at the committed field
// boundary. The byte budget is the sum of the declared widths, not the
// distance to the last position. No prefix is traversed to find a window.
// MinBytes refers to the complete track before trimming.
type TrackWindow struct {
	Windows  *FieldWindows
	Tracks   TrackMask
	Origin   PrefixMode
	MinBytes int
}

type windowBinding struct {
	spec               TrackWindow
	base, shift, width uint8
}

// ObserveWindows registers an immutable copy of the declaration. Full
// grammar consumers use ObserveClassifier. These probes have a separate
// small budget for sparse positions and require no intermediate states.
func (b *Builder) ObserveWindows(spec TrackWindow) error {
	w := spec.Windows
	if w == nil || w.bits == 0 || spec.Tracks == 0 || spec.Tracks&^TrackMaskAll != 0 || spec.Origin > PrefixTrimSOI ||
		spec.Origin == PrefixTrimSOI && spec.Tracks&TrackMaskBase64 != 0 || spec.MinBytes < 0 {
		return errors.New("ragel: invalid track windows")
	}
	for _, v := range b.windows {
		if v.spec == spec {
			return nil
		}
	}
	sum := 0
	for _, j := range w.jobs {
		sum += j.Width
	}
	width := uint8(bits.Len64(w.bits))
	if sum > 32 || width == 64 {
		return errors.New("ragel: track window budget exceeded")
	}
	base, shift, ok := b.packFacts(width + 1)
	if !ok {
		return errors.New("ragel: track window output budget exceeded")
	}
	b.windows = append(b.windows, windowBinding{spec, base, shift, width})
	return nil
}

func (p *Program) bindWindows(entries []windowBinding) {
	for _, w := range entries {
		for i := range p.windows {
			if w.spec.Tracks&(1<<i) != 0 {
				p.windows[i] = append(p.windows[i], w)
			}
		}
	}
}

func commitTrackWindows(entries []windowBinding, tr *trackRuntime, st *StreamStats, kind TrackKind, view []byte) {
	for _, entry := range entries {
		if len(view) < entry.spec.MinBytes {
			continue
		}
		origin := 0
		if entry.spec.Origin == PrefixTrimSOI {
			env := &st.RawTrim
			if kind == TrackDecoded {
				env = &st.NormTrim
			}
			if env.LeadWS+env.TrimLen+env.TrailWS != len(view) || uint(env.FirstNonWS) >= uint(len(view)) {
				continue
			}
			origin = env.FirstNonWS
		}
		// The extra bit proves that this view and its origin were
		// available. An inactive or incomplete origin is not a miss.
		v := entry.spec.Windows.Classify(view[origin:]) | 1<<entry.width
		tr.flags[entry.base] |= v << entry.shift
		tr.dirtyFlagWords |= 1 << entry.base
	}
}

func (v LiteralProjection) Windows(spec TrackWindow) (uint64, bool) {
	t := v.track
	if t == nil || t.prog == nil || v.foldedOnly {
		return 0, false
	}
	for _, e := range t.prog.windows[t.trackKind] {
		if e.spec == spec && t.dirtyFlagWords&(1<<e.base) != 0 {
			word := t.flags[e.base] >> e.shift
			if word&(1<<e.width) != 0 {
				return word & ((1 << e.width) - 1), true
			}
		}
	}
	return 0, false
}
