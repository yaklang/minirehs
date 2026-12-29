package ragel

import (
	"errors"
	"math/bits"
)

// BinarySpec declares position classes and lexical events for arbitrary
// binary records. Each entry in Prefixes is a sequence of byte sets.
// An empty set at a position is a wildcard. The bit of a prefix commits
// only at its final position. High bytes use HighAs for Forms only.
type BinarySpec struct {
	Layout *BinaryFrame
	// Alternatives start at disjoint prefixes. Only one frame state
	// is ever active. Competing activations are rejected at compile time.
	Alternatives []BinaryFrame
	Prefixes     [][]string
	Terms        *LiteralMask
	Forms        *ASCIIClassifier
	HighAs       byte
	Operands     *OperandSpec
}

type BinaryLexicon struct {
	layouts     [64]*binaryFramePlan
	frameStarts uint64
	allow       [][256]uint64
	end         []uint64
	terms       *LiteralMask
	forms       *ASCIIClassifier
	highAs      byte
	operands    *operandPlan
}

func CompileBinaryLexicon(s BinarySpec) (*BinaryLexicon, error) {
	if len(s.Prefixes) > 64 || s.HighAs >= 128 || s.Forms != nil && len(s.Forms.next) < 2 {
		return nil, errors.New("ragel: invalid octet classifier")
	}

	ops, err := compileOperands(s.Operands, len(s.Prefixes))
	if err != nil {
		return nil, err
	}
	var n int
	for _, v := range s.Prefixes {
		if len(v) == 0 || len(v) > 32 {
			return nil, errors.New("ragel: invalid octet prefix")
		}
		n = max(n, len(v))
	}
	p := &BinaryLexicon{operands: ops, allow: make([][256]uint64, n), end: make([]uint64, n), terms: s.Terms, forms: s.Forms, highAs: s.HighAs}
	for i, v := range s.Prefixes {
		bit := uint64(1) << i
		p.end[len(v)-1] |= bit
		for j, set := range v {
			if len(set) == 0 {
				for b := range p.allow[j] {
					p.allow[j][b] |= bit
				}
				continue
			}
			for k := 0; k < len(set); k++ {
				p.allow[j][set[k]] |= bit
			}
		}
	}
	if s.Layout != nil {
		if err := p.addLayout(s.Layout, s.Prefixes); err != nil {
			return nil, err
		}
	}
	for i := range s.Alternatives {
		if err := p.addLayout(&s.Alternatives[i], s.Prefixes); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Compare character classes in the shared prefix. Different terminal
// offsets still conflict if the shorter activation can be a prefix
// of the longer one. The runtime never has to speculate or restart.
func (p *BinaryLexicon) possibleTogether(x, y int, prefixes [][]string) bool {
	both := uint64(1)<<x | uint64(1)<<y
	for i := 0; i < min(len(prefixes[x]), len(prefixes[y])); i++ {
		common := false
		for b := 0; b < 256; b++ {
			if p.allow[i][b]&both == both {
				common = true
				break
			}
		}
		if !common {
			return false
		}
	}
	return true
}
func (p *BinaryLexicon) addLayout(spec *BinaryFrame, prefixes [][]string) error {
	q, err := compileBinaryFrame(spec, len(prefixes))
	if err != nil {
		return err
	}
	for m := q.prefix; m != 0; m &= m - 1 {
		id := bits.TrailingZeros64(m)
		for v := p.frameStarts; v != 0; v &= v - 1 {
			if p.possibleTogether(id, bits.TrailingZeros64(v), prefixes) {
				return errors.New("ragel: overlapping frame activations")
			}
		}
		p.layouts[id] = q
	}
	p.frameStarts |= q.prefix
	return nil
}

// BinaryFacts is a detached summary, not access to record contents.
type BinaryFacts struct {
	Layout        FrameFacts
	Terms         [2]uint64
	Operands      OperandFacts
	Prefix, Forms uint64
	Bytes         int
}
type binaryObserver struct {
	frame       frameState
	layout      uint8
	facts       BinaryFacts
	ops         operandScan
	alive       uint64
	state, form uint16
}

func (r *binaryObserver) put(p *BinaryLexicon, b byte) {
	f := &r.facts
	i := f.Bytes
	if i == 0 {
		r.alive = ^uint64(0)
		r.form = 1
	}
	if q := p.operands; q != nil && f.Prefix&q.prefix != 0 {
		ended := f.Operands.End
		r.ops.put(q, &f.Operands, b, f.Terms)
		if !ended && f.Operands.End {
			f.Operands.BeforeEnd = f.Terms
		}
	}
	if i < len(p.allow) {
		r.alive &= p.allow[i][b]
		f.Prefix |= r.alive & p.end[i]
	}
	if f.Layout.Started {
		if r.frame.node != 0 {
			r.frame.put(p.layouts[r.layout], &f.Layout, i, b)
		}
	} else if start := f.Prefix & p.frameStarts; start != 0 {
		r.layout = uint8(bits.TrailingZeros64(start))
		f.Layout.Started = true
		f.Layout.Status = Partial
		r.frame.node = 1
	}
	if p.terms != nil {
		next, lo, hi := p.terms.Step(r.state, b)
		r.state = next
		f.Terms[0] |= lo
		f.Terms[1] |= hi
	}
	if p.forms != nil {
		if b >= 128 {
			b = p.highAs
		}
		r.form = p.forms.next[r.form][b]
		f.Forms |= p.forms.output[r.form]
	}
	f.Bytes++
}
