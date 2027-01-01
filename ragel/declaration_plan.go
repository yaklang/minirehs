package ragel

import (
	"errors"
	"math/bits"
	"slices"
	"sync"
)

// DeclarationSpec subscribes to only the outputs used by a consumer.
// The classifier bits assigned to StrongKeys are removed before the
// duplicate and pair reducers see a key. All dictionaries are immutable.
type DeclarationSpec struct {
	Block                    DeclBlockSpec
	FirstLine                bool
	StrongKeys, ConflictKeys uint64
}
type DeclarationPlan struct {
	spec            DeclarationSpec
	probe, anyValue bool
	soloOnce        sync.Once
	soloProg        declarationProgram
	soloAC          acDFA
}
type DeclarationFacts struct {
	FirstColon, FirstEqual, FirstDoubleDash   bool
	HasCRLF, HasUnicodeLineSep, StrongKey     bool
	FirstClass, ConflictBits, MatchedPairBits uint64
}

const maxDeclarationPlans = 4
const declSymbolStart = elementMarkers + 16
const maxDeclarationMasks = 4

// A declaration block is a set of known key/value products. Unreachable
// products become dormant until a separator starts another candidate.
func CompileDeclarations(s DeclarationSpec) (*DeclarationPlan, error) {
	d := &s.Block
	if d.MaxBytes == 0 {
		d.MaxBytes = 8192
	}
	if d.Delim == 0 {
		d.Delim = ':'
	}
	if d.MaxBytes < 3 || d.MaxBytes > 8192 || d.KeyClassifier == nil || len(d.KeyClassifier.next) < 2 ||
		d.AllowEqFallback && d.Delim != ' ' || d.Delim == ' ' && d.KeyClassifier.next[1]['='] != 0 {
		return nil, errors.New("ragel: invalid declaration keys")
	}
	if d.ValClassifier != nil && len(d.ValClassifier.next) < 2 || d.LinePrefixClass != nil && len(d.LinePrefixClass.next) < 2 {
		return nil, errors.New("ragel: invalid declaration classifier")
	}
	// An equals candidate can be discarded at the first interior space
	// only when no key containing '=' is accepted by this grammar.
	if d.AllowEqFallback {
		for j := 1; j < len(d.KeyClassifier.next); j++ {
			if d.KeyClassifier.next[j]['='] != 0 {
				return nil, errors.New("ragel: ambiguous fallback delimiter")
			}
		}
	}
	for _, r := range d.PairRules {
		if r.OutBit >= 64 || r.KeyBits == 0 || r.ValMaskIdx >= int8(len(d.ValMasks)) || r.ValMaskIdx >= 0 && d.ValMasks[r.ValMaskIdx] == nil {
			return nil, errors.New("ragel: invalid declaration rule")
		}
	}
	for _, m := range d.ValMasks {
		if m == nil {
			continue
		}
		for _, t := range m.terms {
			if len(t.Text) > 255 || t.Bit != 0 || scopeSpace(t.Text[0]) || scopeSpace(t.Text[len(t.Text)-1]) {
				return nil, errors.New("ragel: expected single-output non-padded declaration terms")
			}
		}
	}
	d.PairRules = slices.Clone(d.PairRules)
	g := &DeclarationPlan{spec: s, probe: s.FirstLine || d.LinePrefixClass != nil, anyValue: s.ConflictKeys != 0 || len(d.PairRules) != 0}
	return g, nil
}

type declarationProgram struct {
	plans                     [maxDeclarationPlans]*DeclarationPlan
	outputs                   [maxDeclarationMasks]*LiteralMask
	refs                      [maxDeclarationPlans][4]uint8
	size, lines, semis, probe uint8
	limit                     int
	schedule                  [256]uint8
}

func (b *Builder) ObserveDeclarations(p *DeclarationPlan) error {
	if p == nil {
		return errors.New("ragel: missing declaration plan")
	}
	cfg := new(scopeProgram)
	if old := b.viewTerms.scopes; old != nil {
		*cfg = *old
	}
	d := &cfg.declarations
	for _, r := range d.plans {
		if r == p {
			return nil
		}
	}
	if d.size >= maxDeclarationPlans {
		return errors.New("ragel: declaration subscription limit")
	}
	k := d.size
	for j, m := range p.spec.Block.ValMasks {
		if m == nil {
			continue
		}
		slot := slices.Index(d.outputs[:], m)
		if slot < 0 {
			slot = slices.Index(d.outputs[:], nil)
		}
		if slot < 0 {
			return errors.New("ragel: too many scoped declaration masks")
		}
		d.outputs[slot] = m
		d.refs[k][j] = uint8(declSymbolStart + slot)
	}
	d.plans[k] = p
	d.size++
	d.lines |= 1 << k
	if p.spec.Block.SplitSemicolon {
		d.semis |= 1 << k
	}
	if p.probe {
		d.probe |= 1 << k
	}
	d.limit = max(p.spec.Block.MaxBytes, d.limit)
	for j, state := range p.spec.Block.KeyClassifier.next[1] {
		if state != 0 {
			d.schedule[j] |= 1 << k
		}
	}
	for _, v := range []byte{'\n', '\r', 0xe2} {
		cfg.wake[v] = true
	}
	if d.probe != 0 {
		cfg.wake[':'], cfg.wake['='] = true, true
	}
	if d.semis != 0 {
		cfg.wake[';'] = true
	}
	b.viewTerms.scopes = cfg
	return nil
}
func (d *declarationProgram) augment(a []acItem) []acItem {
	for i, m := range d.outputs {
		if m != nil {
			for _, t := range m.terms {
				a = scopeTerm(a, declSymbolStart+i, t.Text)
			}
		}
	}
	return a
}
func (p *DeclarationPlan) Capture(f RegionFacts, v ViewSpec) (DeclarationFacts, bool) {
	x := f.scope(v)
	if p != nil && x != nil && x.width >= 3 && x.width <= p.spec.Block.MaxBytes && x.decls != nil {
		d := &x.plan.declarations
		for ix := uint8(0); ix < d.size; ix++ {
			if d.plans[ix] == p && !x.decls.rows[ix].partial {
				return x.decls.rows[ix].out, true
			}
		}
	}
	return DeclarationFacts{}, false
}

// Only subscribed, non-eliminated columns receive transitions.
func (d *declarationProgram) forMasks(s *declarationStream, m uint8, strong bool) {
	for m != 0 {
		k := bits.TrailingZeros8(m)
		r := &s.rows[k]
		r.end(d.plans[k])
		r.after, r.strong = true, strong
		r.key = trimmedClass{}
		r.phase = declKey
		m &= m - 1
	}
}
