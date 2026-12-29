package ragel

import "errors"

// BinarySpec declares position classes and lexical events for arbitrary
// binary records. Each entry in Prefixes is a sequence of byte sets.
// An empty set at a position is a wildcard. The bit of a prefix commits
// only at its final position. High bytes use HighAs for Forms only.
type BinarySpec struct {
	Layout   *BinaryFrame
	Prefixes [][]string
	Terms    *LiteralMask
	Forms    *ASCIIClassifier
	HighAs   byte
	Operands *OperandSpec
}

type BinaryLexicon struct {
	layout   *binaryFramePlan
	allow    [][256]uint64
	end      []uint64
	terms    *LiteralMask
	forms    *ASCIIClassifier
	highAs   byte
	operands *operandPlan
}

func CompileBinaryLexicon(s BinarySpec) (*BinaryLexicon, error) {
	if len(s.Prefixes) > 64 || s.HighAs >= 128 || s.Forms != nil && len(s.Forms.next) < 2 {
		return nil, errors.New("ragel: invalid octet classifier")
	}
	layout, err := compileBinaryFrame(s.Layout, len(s.Prefixes))
	if err != nil {
		return nil, err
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
	p := &BinaryLexicon{layout: layout, operands: ops, allow: make([][256]uint64, n), end: make([]uint64, n), terms: s.Terms, forms: s.Forms, highAs: s.HighAs}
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
	return p, nil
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
		r.ops.put(q, &f.Operands, b)
		if !ended && f.Operands.End {
			f.Operands.BeforeEnd = f.Terms
		}
	}
	if i < len(p.allow) {
		r.alive &= p.allow[i][b]
		f.Prefix |= r.alive & p.end[i]
	}
	if q := p.layout; q != nil {
		if f.Layout.Started {
			r.frame.put(q, &f.Layout, i, b)
		} else if f.Prefix&q.prefix != 0 {
			f.Layout.Started = true
			f.Layout.Status = Partial
			r.frame.node = 1
		}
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
