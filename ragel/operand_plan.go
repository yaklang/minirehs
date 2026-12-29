package ragel

import "errors"

// OperandSpec describes a bounded stream of byte codes. A value is either
// length delimited, an index, or an opaque operand. The parser never matches
// instructions inside values. String IDs are terminal states of a compiled
// trie. We retain at most two IDs on the stack, plus a fixed register file.
type OperandSpec struct {
	CaptureUnbound bool
	Prefix         uint64
	Alphabet       string
	Pairs          [][2]string
	Codes          []OperandCode
}

type OperandCode struct {
	Bytes string
	Kind  OperandKind
	// Width is a little-endian count or an opaque operand extent.
	Width uint8
}

type OperandKind uint8

const (
	OperandSkip OperandKind = iota + 1
	OperandClear
	OperandString
	OperandBlock
	OperandSave
	OperandLoad
	OperandNext
	OperandPair
	OperandInvoke
	OperandStop
)

type OperandFacts struct {
	// BeforeUnbound captures only terms preceding an instruction
	// whose two operands are absent. Later matches cannot qualify it.
	BeforeUnbound                [2]uint64
	Unbound                      bool
	BeforeEnd                    [2]uint64
	Matched, Other, Invoked, End bool
	Status                       GrammarStatus
}

type operandOp struct {
	kind  OperandKind
	width uint8
}
type operandNode struct {
	next          [128]uint16
	first, second uint64
}
type operandPlan struct {
	captureUnbound bool
	prefix         uint64
	codes          [256]operandOp
	allowed        [256]bool
	nodes          []operandNode
}

func compileOperands(s *OperandSpec, prefixes int) (*operandPlan, error) {
	if s == nil {
		return nil, nil
	}
	if s.Prefix == 0 || s.Prefix>>prefixes != 0 || len(s.Pairs) > 64 || s.Alphabet == "" {
		return nil, errors.New("ragel: invalid operand plan")
	}
	p := &operandPlan{captureUnbound: s.CaptureUnbound, prefix: s.Prefix, nodes: make([]operandNode, 2)}
	for j := 0; j < len(s.Alphabet); j++ {
		b := s.Alphabet[j]
		if b >= 128 {
			return nil, errors.New("ragel: non-ASCII identifier class")
		}
		p.allowed[b] = true
	}
	for i, pair := range s.Pairs {
		for side, name := range pair {
			if len(name) == 0 || len(name) > 64 {
				return nil, errors.New("ragel: invalid operand name")
			}
			n := uint16(1)
			for j := 0; j < len(name); j++ {
				b := name[j]
				if !p.allowed[b] {
					return nil, errors.New("ragel: operand name outside alphabet")
				}
				if p.nodes[n].next[b] == 0 {
					p.nodes[n].next[b] = uint16(len(p.nodes))
					p.nodes = append(p.nodes, operandNode{})
				}
				n = p.nodes[n].next[b]
			}
			if side == 0 {
				p.nodes[n].first |= 1 << i
			} else {
				p.nodes[n].second |= 1 << i
			}
		}
	}
	for _, c := range s.Codes {
		if c.Bytes == "" || c.Kind < OperandSkip || c.Kind > OperandStop || c.Width > 8 ||
			c.Kind >= OperandString && c.Kind <= OperandLoad && c.Width == 0 ||
			c.Kind >= OperandNext && c.Width != 0 {
			return nil, errors.New("ragel: invalid operand code")
		}
		for j := 0; j < len(c.Bytes); j++ {
			b := c.Bytes[j]
			if p.codes[b].kind != 0 {
				return nil, errors.New("ragel: conflicting operand code")
			}
			p.codes[b] = operandOp{c.Kind, c.Width}
		}
	}
	return p, nil
}

type operandScan struct {
	size, left        uint64
	op                operandOp
	step, reg         uint8
	node, first, last uint16
	saved             [64]uint16
}

// Index 0 means no value. Index 1 also represents identifiers not in
// the dictionary. Their spelling is never retained or reconstructed.
func (s *operandScan) push(v uint16) { s.first, s.last = s.last, v }
func (s *operandScan) put(p *operandPlan, f *OperandFacts, b byte, terms [2]uint64) {
	if f.End {
		return
	}
	if s.left != 0 {
		if s.node != 0 {
			if !p.allowed[b] {
				s.node = 0
			} else if s.node != ^uint16(0) {
				s.node = p.nodes[s.node].next[b]
				if s.node == 0 {
					s.node = ^uint16(0)
				}
			}
		}
		s.left--
		if s.left == 0 {
			if s.node == ^uint16(0) {
				s.node = 1
			}
			s.push(s.node)
			f.Status = 0
		}
		return
	}
	if s.step == 0 {
		s.op = p.codes[b]
		s.size = 0
		if s.op.width != 0 {
			s.step = 1
			f.Status = Partial
			return
		}
	} else {
		s.size |= uint64(b) << (8 * (s.step - 1))
		if s.step < s.op.width {
			s.step++
			return
		}
		f.Status = 0
		s.step = 0
	}
	switch s.op.kind {
	case OperandClear:
		s.push(0)
	case OperandBlock, OperandString:
		if s.size == 0 {
			s.push(0)
			return
		}
		s.left = s.size
		f.Status = Partial
		s.node = 0
		if s.op.kind == OperandString && s.size <= 64 {
			s.node = 1
		}
	case OperandSave:
		if s.size < uint64(len(s.saved)) && s.last != 0 {
			s.saved[s.size] = s.last
		}
	case OperandLoad:
		var x uint16
		if s.size < uint64(len(s.saved)) {
			x = s.saved[s.size]
		}
		s.push(x)
	case OperandNext:
		if int(s.reg) < len(s.saved) {
			s.saved[s.reg] = s.last
			s.reg++
		}
	case OperandPair:
		if s.first != 0 && s.last != 0 {
			if p.nodes[s.first].first&p.nodes[s.last].second != 0 {
				f.Matched = true
			} else {
				f.Other = true
			}
		} else if p.captureUnbound && !f.Matched && !f.Other {
			f.Unbound = true
			f.BeforeUnbound = terms
		}
		s.first, s.last = 0, 0
	case OperandInvoke:
		f.Invoked = f.Invoked || f.Matched || f.Other
		s.first, s.last = 0, 0
	case OperandStop:
		f.End = true
	}
}
