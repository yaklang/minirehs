package ragel

import "errors"

// BinaryFrame describes a length-delimited record after a committed
// prefix. Node numbers start at 1. A successful transition to 0 closes
// the record. Each transition consumes at least one symbol, so even
// cyclic layouts cannot perform unbounded epsilon work.
type BinaryFrame struct {
	Prefix uint64
	Nodes  []FrameNode
}

type FrameOp uint8

const (
	FrameSelect FrameOp = iota + 1
	FrameSkip
	FrameBlob
	FrameCount
)

// FrameSelect dispatches on a byte. FrameSkip consumes Width opaque
// bytes. FrameBlob and FrameCount read unsigned big-endian sizes of
// Width bytes. Count stores a bounded repeat count, or jumps to Empty
// when zero. A step with Advance consumes one count and selects Empty
// on the last item. One non-nested count is supported per frame.
type FrameNode struct {
	Op              FrameOp
	Next, Empty     uint8
	Width, Min, Max int
	// Bias is subtracted from a blob or count size before checking
	// its bounds. A size below the bias fails without wrapping.
	Bias    uint64
	Advance bool
	Choices []FrameChoice
	Whole   *ASCIIClassifier
}
type FrameChoice struct {
	Bytes string
	Next  uint8
	Emit  uint64
}
type compiledFrameNode struct {
	FrameNode
	index *[256]uint8
}
type binaryFramePlan struct {
	prefix uint64
	nodes  []compiledFrameNode
}

func compileBinaryFrame(s *BinaryFrame, prefixes int) (*binaryFramePlan, error) {
	if s == nil {
		return nil, nil
	}
	n := len(s.Nodes)
	if n == 0 || n > 255 || s.Prefix == 0 || s.Prefix>>prefixes != 0 {
		return nil, errors.New("ragel: invalid frame activation")
	}
	p := &binaryFramePlan{prefix: s.Prefix, nodes: make([]compiledFrameNode, n+1)}
	for k, x := range s.Nodes {
		if int(x.Next) > n || int(x.Empty) > n || x.Min < 0 || x.Max < 0 || x.Max != 0 && x.Max < x.Min ||
			x.Bias != 0 && x.Op != FrameBlob && x.Op != FrameCount ||
			x.Op < FrameSelect || x.Op > FrameCount || x.Whole != nil && (x.Op != FrameBlob || len(x.Whole.next) < 2) ||
			x.Op != FrameSelect && (x.Width <= 0 || x.Width > 65536 || x.Op != FrameSkip && x.Width > 8 || len(x.Choices) != 0) ||
			x.Op == FrameCount && (x.Advance || x.Max == 0) {
			return nil, errors.New("ragel: invalid frame node")
		}
		row := &p.nodes[k+1]
		row.FrameNode = x
		if x.Op != FrameSelect {
			continue
		}
		if len(x.Choices) == 0 || len(x.Choices) > 255 {
			return nil, errors.New("ragel: invalid frame selector")
		}
		row.Choices = append([]FrameChoice(nil), x.Choices...)
		row.index = new([256]uint8)
		for id, c := range row.Choices {
			if len(c.Bytes) == 0 || int(c.Next) > n {
				return nil, errors.New("ragel: invalid frame edge")
			}
			for j := 0; j < len(c.Bytes); j++ {
				b := c.Bytes[j]
				if row.index[b] != 0 {
					return nil, errors.New("ragel: overlapping frame edges")
				}
				row.index[b] = uint8(id + 1)
			}
		}
	}
	return p, nil
}

type FrameFacts struct {
	Status  GrammarStatus
	Started bool
	// Size is the last validated operand size, even if only part of
	// its body has arrived. End commits only after the complete frame.
	Size    uint64
	End     int
	Classes uint64
}
type frameState struct {
	size, left, remaining uint64
	read                  int
	form                  uint16
	node                  uint8
}

func (s *frameState) put(p *binaryFramePlan, f *FrameFacts, at int, b byte) {
	if s.node == 0 {
		return
	}
	x := &p.nodes[s.node]
	dest := x.Next
	switch x.Op {
	case FrameSelect:
		id := x.index[b]
		if id == 0 {
			f.Status = Invalid
			s.node = 0
			return
		}
		choice := x.Choices[id-1]
		f.Classes |= choice.Emit
		dest = choice.Next
	case FrameSkip:
		s.read++
		if s.read < x.Width {
			return
		}
	case FrameBlob, FrameCount:
		if s.read < x.Width {
			s.read++
			s.size = s.size<<8 | uint64(b)
			if s.read < x.Width {
				return
			}
			if s.size < x.Bias {
				f.Status = Invalid
				s.node = 0
				return
			}
			s.size -= x.Bias
			if s.size < uint64(x.Min) || x.Max != 0 && s.size > uint64(x.Max) {
				f.Status = Invalid
				s.node = 0
				return
			}
			f.Size = s.size
			if x.Op == FrameCount {
				if s.remaining != 0 {
					f.Status = Invalid
					s.node = 0
					return
				}
				s.remaining = s.size
				if s.remaining == 0 {
					dest = x.Empty
				}
			} else {
				s.form = 1
				s.left = s.size
				if s.left > 0 {
					return
				}
			}
		} else {
			if x.Whole != nil {
				if b >= 128 {
					s.form = 0
				} else {
					s.form = x.Whole.next[s.form][b]
				}
			}
			s.left--
			if s.left != 0 {
				return
			}
		}
		if x.Whole != nil {
			f.Classes |= x.Whole.output[s.form]
		}
	}
	if x.Advance {
		if s.remaining == 0 {
			s.node = 0
			f.Status = Invalid
			return
		}
		s.remaining--
		if s.remaining == 0 {
			dest = x.Empty
		}
	}
	s.size, s.read, s.node = 0, 0, dest
	if dest == 0 {
		if s.remaining != 0 {
			f.Status = Invalid
			return
		}
		f.End = at + 1
		f.Status = 0
	}
}
