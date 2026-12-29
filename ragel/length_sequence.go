package ragel

// LengthSequence consumes a decimal header, Begin, a sequence of
// (Item, decimal length, Open, opaque bytes, Close), then End. Only
// the shape of the header is relevant. It never controls a loop.
// SkipOther permits a different entry type to terminate the typed
// prefix and waits for End without interpreting that suffix.
type LengthSequence struct {
	// ShareOpaqueEnd permits a nested sequence to supply the pending
	// terminal of an opaque suffix. It does not repair a typed item.
	ShareOpaqueEnd           bool
	Begin, Item, Open, Close string
	Digits                   int
	End                      byte
	SkipOther                bool
}

func (s *LengthSequence) valid() bool {
	if s.Digits < 1 || s.Digits > 9 {
		return false
	}
	for _, text := range [...]string{s.Begin, s.Item, s.Open, s.Close} {
		if len(text) == 0 || len(text) > 64 {
			return false
		}
	}
	return (s.Begin[0] < '0' || s.Begin[0] > '9') && (s.Open[0] < '0' || s.Open[0] > '9') && s.Item[0] != s.End
}

const (
	sequenceHeader = iota + 1
	sequenceBegin
	sequenceItem
	sequenceLength
	sequenceOpen
	sequenceData
	sequenceClose
	sequenceOther
)

type lengthSequenceState struct {
	left                 uint32
	phase, index, digits uint8
}

func (s *lengthSequenceState) put(p *LengthSequence, b byte, status *GrammarStatus) {
	if s.step(p, b) {
		if s.phase == 0 {
			*status &^= Partial
		}
		return
	}
	*status = (*status &^ Partial) | Invalid
	s.phase = 0
}
func (s *lengthSequenceState) step(p *LengthSequence, b byte) bool {
	if s.phase == sequenceHeader || s.phase == sequenceLength {
		if b >= '0' && b <= '9' {
			if s.phase == sequenceLength {
				if s.digits >= uint8(p.Digits) {
					return false
				}
				s.left = s.left*10 + uint32(b-'0')
				s.digits++
			} else {
				s.digits = 1
			}
			return true
		}
		if s.digits == 0 {
			return false
		}
		s.digits = 0
		s.phase++
	}
	var literal string
	switch s.phase {
	case sequenceBegin:
		literal = p.Begin
	case sequenceItem:
		if s.index == 0 && b == p.End {
			s.phase = 0
			return true
		}
		if s.index == 0 && p.SkipOther && b != p.Item[0] {
			s.phase = sequenceOther
			return true
		}
		literal = p.Item
	case sequenceOpen:
		literal = p.Open
	case sequenceData:
		s.left--
		if s.left == 0 {
			s.phase = sequenceClose
		}
		return true
	case sequenceClose:
		literal = p.Close
	case sequenceOther:
		if b == p.End {
			s.phase = 0
		}
		return true
	default:
		return false
	}
	if b != literal[s.index] {
		return false
	}
	s.index++
	if int(s.index) == len(literal) {
		s.index = 0
		switch s.phase {
		case sequenceClose:
			s.phase = sequenceItem
		case sequenceOpen:
			if s.left == 0 {
				s.phase = sequenceClose
			} else {
				s.phase = sequenceData
			}
		default:
			s.phase++
		}
	}
	return true
}
