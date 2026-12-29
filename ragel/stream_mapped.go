package ragel

import "errors"

// MappedClassifier recognizes an anchored ASCII grammar after a declared
// one-code-point to one-symbol translation. Class zero contributes Byte.
// Every other class makes the spelling unavailable. ASCII is identity.
type MappedClassifier struct {
	machine *ASCIIClassifier
	symbols *SymbolMap
	limit   int
}

// CompileMappedClassifier limits each spelling in bytes, before translation.
func CompileMappedClassifier(machine *ASCIIClassifier, symbols *SymbolMap, limit int) (*MappedClassifier, error) {
	if machine == nil || len(machine.next) < 2 || symbols == nil || limit <= 0 || limit > viewScratchCap {
		return nil, errors.New("ragel: invalid mapped classifier")
	}
	return &MappedClassifier{machine, symbols, limit}, nil
}

// ObserveMappedClassifier subscribes to the raw and already declared
// percent streams. The normalized track is not a substitute for either.
// A transport unit is at most three source bytes.
func (b *Builder) ObserveMappedClassifier(m *MappedClassifier, pct *PercentPlan) error {
	if m == nil || m.machine == nil || pct == nil || b.viewTerms.percent == nil ||
		b.viewTerms.percent.options != pct.options || b.viewTerms.pctLimit < 3*m.limit {
		return errors.New("ragel: missing mapped spelling or insufficient decoder coverage")
	}
	if prev := b.viewTerms.mapped; prev != nil && prev != m {
		return errors.New("ragel: conflicting mapped classifier")
	}
	b.viewTerms.mapped = m
	return nil
}

type mappedPair struct {
	raw, percent mappedRun
}
type mappedRun struct {
	plan    *MappedClassifier
	code    rune
	symbols int
	state   uint16
}

// utf is the existing spelling validator's state AFTER this byte. A
// transport fork copies the DFA state and the unfinished code point,
// including a literal lead byte completed by escaped continuation bytes.
func (r *mappedRun) push(b byte, utf uint8) {
	if r.plan == nil {
		return
	}
	if utf == 12 {
		r.plan = nil
		return
	}
	if b >= 128 {
		switch {
		case b < 192:
			r.code = r.code<<6 | rune(b&63)
		case b < 224:
			r.code = rune(b & 31)
		case b < 240:
			r.code = rune(b & 15)
		default:
			r.code = rune(b & 7)
		}
		if utf != 0 {
			return
		}
		m := r.plan.symbols
		v := m.other
		if page := m.pages[r.code>>8]; page != nil {
			v = page[byte(r.code)]
		}
		if v.Class != 0 {
			r.plan = nil
			return
		}
		b = v.Byte
	}
	r.symbols++
	r.state = r.plan.machine.next[r.state][b]
}

// Read copies committed bits only. A nil transform requests the physical
// spelling. A non-nil transform must be the subscribed transport policy.
func (m *MappedClassifier) Read(f RegionFacts, pct *PercentPlan) (uint64, bool) {
	sc := f.lane
	if m == nil || sc == nil || f.delivery == nil || f.delivery.activeLane != sc || sc.mapped == nil || sc.rawTrack.prog == nil ||
		sc.Stats.FastScalarCertified || sc.Stats.ZeroSignalCertified || f.width != sc.Stats.BytesTotal || f.width <= 0 {
		return 0, false
	}
	p := &sc.rawTrack.prog.viewTerms
	if m != p.mapped {
		return 0, false
	}
	run := &sc.mapped.raw
	n, valid := f.width, sc.Stats.ValidUTF8
	if pct != nil {
		if p.percent == nil || p.percent.options != pct.options {
			return 0, false
		}
		if s := &sc.percentTerms; s.active {
			run = &sc.mapped.percent
			n, valid = s.prefix+s.emitted, s.sealed && !s.invalid && s.next == 0 && s.utf8 == 0
		}
	}
	if !valid || run.plan != m || n <= 0 || n > m.limit {
		return 0, false
	}
	if lim := m.machine.maxLenLimit; lim != 0 && run.symbols >= lim {
		return 0, true
	}
	return m.machine.output[run.state], true
}
