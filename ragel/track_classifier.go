package ragel

import (
	"errors"
	"math/bits"
)

// TrackClassifier reuses a compiled classifier at a selected track origin.
// Prefix outputs accumulate on accepting transitions. All other live bits
// are emitted only at EOF. The alphabet and origin always refer to the
// exact submitted view, including leading whitespace.
type TrackClassifier struct {
	machine *ASCIIClassifier
	tracks  TrackMask
	width   uint8
	prefix  uint64
}

type trackBinding struct {
	plan        *TrackClassifier
	base, shift uint8
}

func CompileTrackClassifier(m *ASCIIClassifier, tracks TrackMask, prefix uint64) (*TrackClassifier, error) {
	if m == nil || len(m.next) < 2 || tracks == 0 || tracks&^TrackMaskAll != 0 {
		return nil, errors.New("ragel: invalid track classifier")
	}
	var live uint64
	for _, v := range m.output {
		live |= v
	}
	if live == 0 || prefix&^live != 0 || m.output[1]&prefix != 0 {
		return nil, errors.New("ragel: invalid or nullable prefix outputs")
	}
	return &TrackClassifier{m, tracks, uint8(bits.Len64(live)), prefix}, nil
}

// ObserveClassifier installs a single passive machine. The compiler
// selects the activation mask per track. An absent transform costs no
// automatic start and cannot establish absence in that view.
func (b *Builder) ObserveClassifier(p *TrackClassifier) error {
	if p == nil || p.machine == nil {
		return errors.New("ragel: missing track classifier")
	}
	for _, a := range b.classifiers {
		if a.plan == p {
			return nil
		}
		if *a.plan == *p {
			a.plan = p
			b.classifiers = append(b.classifiers, a)
			return nil
		}
	}
	if len(b.parallelDFAs) >= MaxParallelDFAs {
		return errors.New("ragel: track classifier DFA budget exceeded")
	}
	word, shift, ok := b.packFacts(p.width)
	if !ok {
		return errors.New("ragel: track classifier output budget exceeded")
	}
	id := b.passiveDFA("track classes", p.machine, int(word)*64+int(shift), p.prefix)
	for i := range b.trackStarts {
		if p.tracks&(1<<i) != 0 {
			b.trackStarts[i] |= 1 << id
		}
	}
	b.classifiers = append(b.classifiers, trackBinding{p, word, shift})
	return nil
}

// Classes observes a complete track. A different projection may require
// a distinct plan even when its bytes have the same length.
func (v LiteralProjection) Classes(p *TrackClassifier) (uint64, bool) {
	if v.foldedOnly {
		return 0, false
	}
	return trackClasses(v.track, p)
}

// Classes returns prefix and terminal outcomes on the specified
// complete track. A missing subscription or view is not a negative.
func (a *ActionFacts) Classes(k TrackKind, p *TrackClassifier) (uint64, bool) {
	return trackClasses(a.track(k), p)
}

func trackClasses(t *trackRuntime, p *TrackClassifier) (uint64, bool) {
	if p == nil || t == nil || t.prog == nil || p.tracks&(1<<t.trackKind) == 0 {
		return 0, false
	}
	for _, a := range t.prog.classifiers {
		if a.plan == p {
			if t.dirtyFlagWords&(1<<a.base) == 0 {
				return 0, true
			}
			return (t.flags[a.base] >> a.shift) & (uint64(1)<<p.width - 1), true
		}
	}
	return 0, false
}

// A terminal prefix can retire immediately. A terminal whole-track
// acceptance must keep its state until EOF or the next byte.
func (b *Builder) passiveDFA(name string, m *ASCIIClassifier, base int, prefix uint64) DFAID {
	return b.DefineParallelDFA(name, false, func(d *ParallelDFABuilder) {
		live := make([]bool, len(m.next))
		for i := 1; i < len(m.next); i++ {
			if i > 1 {
				d.NewState("")
			}
			for mask := m.output[i] &^ prefix; mask != 0; mask &= mask - 1 {
				d.EOFSetFlag(DFAState(i-1), FlagID(base+bits.TrailingZeros64(mask)))
				live[i] = true
			}
			for _, to := range m.next[i] {
				if to != 0 {
					live[i] = true
					break
				}
			}
		}
		for i := 1; i < len(m.next); i++ {
			for c, to := range m.next[i] {
				if to == 0 {
					continue
				}
				target := DeadDFAState
				if live[to] {
					target = DFAState(to - 1)
				}
				var effects []DFAEffect
				for mask := m.output[to] & prefix; mask != 0; mask &= mask - 1 {
					effects = append(effects, EffectSetFlag(FlagID(base+bits.TrailingZeros64(mask))))
				}
				d.OnByte(DFAState(i-1), byte(c), target, effects...)
			}
		}
	})
}

func (p *Program) fastStartMask(mask uint8) uint64 {
	switch TrackMask(mask) {
	case TrackMaskRaw:
		return p.standaloneAutoMask | p.trackStarts[TrackRaw]
	case TrackMaskDecoded:
		return p.standaloneAutoMask | p.trackStarts[TrackDecoded]
	case TrackMaskBase64:
		return p.standaloneAutoMask | p.trackStarts[TrackBase64]
	default:
		return p.standaloneAutoMask
	}
}
