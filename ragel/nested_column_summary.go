package ragel

import "errors"

// NestedColumnSpec is a bounded grammar of delimited lists. Accepted
// children become one private terminal in their parent's atom machine.
// No interior symbol is replayed to the parent. Root and child head
// outputs index Rules, one bit per rule, independently of cell types.
type NestedColumnSpec struct {
	Root, Child, Cell, Tail    *ASCIIClassifier
	Rules                      []NestedColumnRule
	Separator, Space, Terminal byte
	MaxDepth, MaxCount         int
}
type NestedColumnRule struct {
	Open, Close          byte
	Accept               uint64
	Single, Empty, Count bool
}
type NestedColumnPlan struct {
	spec        NestedColumnSpec
	open, close [256]bool
}

func CompileNestedColumn(s NestedColumnSpec) (*NestedColumnPlan, error) {
	if s.MaxDepth < 1 || s.MaxDepth > 16 || s.MaxCount < 0 || s.Root == nil || s.Child == nil || s.Cell == nil ||
		s.Tail == nil || len(s.Rules) == 0 || len(s.Rules) > 64 || s.Separator == s.Terminal {
		return nil, errors.New("ragel: invalid nested column")
	}
	p := &NestedColumnPlan{spec: s}
	p.spec.Rules = append([]NestedColumnRule(nil), s.Rules...)
	for _, r := range p.spec.Rules {
		if r.Open == s.Separator || r.Open == s.Terminal || r.Close == s.Separator || r.Close == s.Terminal || r.Accept == 0 {
			return nil, errors.New("ragel: invalid column delimiter")
		}
		p.open[r.Open], p.close[r.Close] = true, true
	}
	for i := range p.open {
		if p.open[i] && p.close[i] {
			return nil, errors.New("ragel: ambiguous column delimiter")
		}
	}
	return p, nil
}

type nestedColumnReader struct {
	plan             *NestedColumnPlan
	frames           [16]nestedColumnFrame
	depth, count     int
	atom, head, tail uint16
	length           int
	skip, invalid    bool
}
type nestedColumnFrame struct {
	rule  NestedColumnRule
	comma bool
}

func (r *nestedColumnReader) start(p *NestedColumnPlan) {
	*r = nestedColumnReader{plan: p, head: 1, atom: 1}
}
func (r *nestedColumnReader) put(b byte) {
	if r.invalid {
		return
	}
	p := r.plan
	s := &p.spec
	if b == s.Terminal {
		r.invalid = true
		return
	}
	if r.tail != 0 {
		r.tail = s.Tail.next[r.tail][b]
		r.invalid = r.tail == 0
		return
	}
	if r.skip {
		r.skip = false
		if b == s.Space {
			return
		}
	}
	heads := s.Child
	if r.depth == 0 {
		heads = s.Root
	}
	if p.open[b] {
		if r.depth == s.MaxDepth {
			r.invalid = true
			return
		}
		hits := heads.output[r.head]
		for i, z := range s.Rules {
			if hits&(uint64(1)<<i) == 0 || z.Open != b {
				continue
			}
			if z.Count {
				r.count++
				if r.count > s.MaxCount {
					r.invalid = true
					return
				}
			}
			r.frames[r.depth] = nestedColumnFrame{rule: z}
			r.depth++
			r.atom, r.head, r.length = 1, 1, 0
			return
		}
		r.invalid = true
		return
	}
	if b == s.Separator || p.close[b] {
		if r.depth == 0 {
			r.invalid = true
			return
		}
		f := &r.frames[r.depth-1]
		if r.length == 0 {
			if !f.rule.Empty || f.comma || b == s.Separator {
				r.invalid = true
				return
			}
		} else if s.Cell.output[r.atom]&f.rule.Accept == 0 {
			r.invalid = true
			return
		}
		if b == s.Separator {
			if f.rule.Single {
				r.invalid = true
				return
			}
			f.comma = true
			r.atom, r.head, r.length, r.skip = 1, 1, 0, true
			return
		}
		if b != f.rule.Close {
			r.invalid = true
			return
		}
		r.depth--
		if r.depth == 0 {
			r.tail = 1
		} else {
			r.atom, r.head, r.length = s.Cell.next[1][s.Terminal], 0, 1
		}
		return
	}
	r.length++
	r.head = heads.next[r.head][b]
	r.atom = s.Cell.next[r.atom][b]
	if r.head == 0 && (r.atom == 0 || r.depth == 0) {
		r.invalid = true
	}
}
func (r *nestedColumnReader) closed() bool {
	return !r.invalid && r.depth == 0 && r.tail != 0 && r.plan.spec.Tail.output[r.tail] != 0
}
