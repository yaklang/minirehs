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
	machine         *ASCIIClassifier
	wordCont        [4]uint64
	tracks          TrackMask
	width           uint8
	prefix          uint64
	wordPrefix      uint64
	requireFollower uint64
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
	return &TrackClassifier{machine: m, tracks: tracks, width: uint8(bits.Len64(live)), prefix: prefix}, nil
}

// CompileWordPrefixClassifier compiles an anchored prefix classifier whose
// accepting states fire either at EOF or when the immediately following byte
// has no further DFA transition and is outside wordCont.
func CompileWordPrefixClassifier(m *ASCIIClassifier, tracks TrackMask, wordCont [4]uint64) (*TrackClassifier, error) {
	if m == nil || len(m.next) < 2 || tracks == 0 || tracks&^TrackMaskAll != 0 {
		return nil, errors.New("ragel: invalid track classifier")
	}
	var live uint64
	for _, v := range m.output {
		live |= v
	}
	if live == 0 || m.output[1] != 0 {
		return nil, errors.New("ragel: invalid or nullable word-prefix outputs")
	}
	return &TrackClassifier{
		machine:    m,
		wordCont:   wordCont,
		tracks:     tracks,
		width:      uint8(bits.Len64(live)),
		wordPrefix: live,
	}, nil
}

// CompileGuardedPrefixes accumulates accepted prefixes except that a bit
// in followed requires a real next byte outside excluded. EOF is not a byte.
// A longer overlapping match cannot undo an earlier accepted prefix.
func CompileGuardedPrefixes(m *ASCIIClassifier, tracks TrackMask, followed uint64, excluded [4]uint64) (*TrackClassifier, error) {
	if m == nil {
		return nil, errors.New("ragel: missing prefix classifier")
	}
	var live uint64
	for _, out := range m.output {
		live |= out
	}
	if followed == 0 || followed&^live != 0 || len(m.output) < 2 || m.output[1] != 0 {
		return nil, errors.New("ragel: invalid guarded prefix")
	}
	p, err := CompileTrackClassifier(m, tracks, live&^followed)
	if err != nil {
		return nil, err
	}
	p.requireFollower = followed
	p.wordPrefix = followed
	p.wordCont = excluded
	return p, nil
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
	id := b.passiveClassifierDFA("track classes", p, int(word)*64+int(shift))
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
	return b.passiveClassifierDFA(name, &TrackClassifier{machine: m, prefix: prefix}, base)
}

func (b *Builder) passiveClassifierDFA(name string, p *TrackClassifier, base int) DFAID {
	m := p.machine
	prefix := p.prefix
	wordPrefix := p.wordPrefix
	return b.DefineParallelDFA(name, false, func(d *ParallelDFABuilder) {
		live := make([]bool, len(m.next))
		for i := 1; i < len(m.next); i++ {
			if i > 1 {
				d.NewState("")
			}
			for mask := m.output[i] &^ (prefix | p.requireFollower); mask != 0; mask &= mask - 1 {
				d.EOFSetFlag(DFAState(i-1), FlagID(base+bits.TrailingZeros64(mask)))
				live[i] = true
			}
			if m.output[i]&wordPrefix != 0 {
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
			var wordEffects []DFAEffect
			for mask := m.output[i] & wordPrefix; mask != 0; mask &= mask - 1 {
				wordEffects = append(wordEffects, EffectSetFlag(FlagID(base+bits.TrailingZeros64(mask))))
			}
			for c, to := range m.next[i] {
				if to == 0 {
					if len(wordEffects) > 0 && (p.wordCont[uint(c)>>6]&(uint64(1)<<(uint(c)&63))) == 0 {
						d.OnByte(DFAState(i-1), byte(c), DeadDFAState, wordEffects...)
					}
					continue
				}
				target := DeadDFAState
				if live[to] {
					target = DFAState(to - 1)
				}
				var effects []DFAEffect
				if p.requireFollower != 0 && len(wordEffects) > 0 && p.wordCont[uint(c)>>6]&(uint64(1)<<(uint(c)&63)) == 0 {
					effects = append(effects, wordEffects...)
				}
				for mask := m.output[to] & prefix; mask != 0; mask &= mask - 1 {
					effects = append(effects, EffectSetFlag(FlagID(base+bits.TrailingZeros64(mask))))
				}
				d.OnByte(DFAState(i-1), byte(c), target, effects...)
			}
			if len(wordEffects) > 0 {
				if p.wordCont[2] == 0 && p.wordCont[3] == 0 {
					d.OnRange(DFAState(i-1), 0x80, 0xff, DeadDFAState, wordEffects...)
				} else {
					for c := 128; c < 256; c++ {
						if (p.wordCont[uint(c)>>6] & (uint64(1) << (uint(c) & 63))) == 0 {
							d.OnByte(DFAState(i-1), byte(c), DeadDFAState, wordEffects...)
						}
					}
				}
			}
		}
	})
}
