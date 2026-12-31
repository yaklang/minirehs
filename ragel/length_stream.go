package ragel

import "errors"

// LengthCode defines a record in a typed byte stream. Tags and integers
// use unsigned base-128 encoding. LengthBlocks carry an unsigned length.
type LengthCode uint8

const (
	MissingLengthCode LengthCode = iota
	UnsignedField
	Fixed32Field
	Fixed64Field
	LengthBlock
	OpenLengthScope
	CloseLengthScope
)

// LengthSpec declares either a fixed record lead (one flag and a BE32
// length) or a tag with a selector in its low KindBits. All limits apply to
// this logical stream, not to an individual chunk.
type LengthSpec struct {
	Flagged             bool
	KindBits            uint8
	Kinds               [16]LengthCode
	MaxTag              uint64
	MaxDepth, MaxFields int
}

type LengthPlan struct{ spec LengthSpec }

func CompileLengthPlan(s LengthSpec) (*LengthPlan, error) {
	if s.MaxFields < 1 || s.MaxDepth < 0 || s.MaxDepth > 32 || (!s.Flagged && (s.MaxTag == 0 || s.KindBits == 0 || s.KindBits > 4)) {
		return nil, errors.New("ragel: invalid length plan")
	}
	for _, k := range s.Kinds {
		if k > CloseLengthScope {
			return nil, errors.New("ragel: invalid length code")
		}
	}
	return &LengthPlan{s}, nil
}

// LengthField describes an exact half-open interval. Canonical refers to
// minimal integer encodings, independently of the record type.
type LengthField struct {
	Tag, Number              uint64
	Start, Value, End, Depth int
	Code                     LengthCode
	Canonical                bool
}
type LengthReader struct {
	plan                          *LengthPlan
	f                             LengthField
	stack                         [32]uint64
	value                         uint64
	depth, fields, pos, remaining int
	phase, shift                  uint8
	status                        GrammarStatus
	done                          bool
}

func (l *LengthReader) Reset(p *LengthPlan, start int) error {
	if p == nil || start < 0 {
		return errGrammarLifecycle
	}
	*l = LengthReader{plan: p, pos: start}
	return nil
}
func (l *LengthReader) Status() GrammarStatus {
	if l.status != 0 {
		return l.status
	}
	if !l.done {
		return Partial
	}
	return 0
}

const (
	lengthLead = iota
	lengthTag
	lengthInt
	lengthWidth
	lengthBig
	lengthData
)

// Next consumes through at most one committed field. The return count
// always denotes the prefix consumed, including on failure. After a
// malformed length the owner must supply the next trusted record boundary.
func (l *LengthReader) Next(src []byte, final bool, out *LengthField) (n int, emit bool, err error) {
	if l.plan == nil || l.done || out == nil {
		return 0, false, errGrammarLifecycle
	}
	if len(src) > int(^uint(0)>>1)-l.pos {
		return 0, false, errGrammarOffset
	}
	s := &l.plan.spec
	for len(src) > n {
		if l.phase == lengthLead {
			l.f = LengthField{Start: l.pos, Depth: l.depth, Canonical: true}
			l.phase = lengthTag
			if s.Flagged {
				l.f.Tag = uint64(src[n])
				n++
				l.pos++
				l.f.Code = LengthBlock
				l.phase = lengthBig
				continue
			}
		}
		if l.phase == lengthData {
			k := min(l.remaining, len(src)-n)
			n += k
			l.pos += k
			l.remaining -= k
			if l.remaining > 0 {
				continue
			}
		} else {
			v := src[n]
			n++
			l.pos++
			if l.phase == lengthBig {
				l.value = l.value<<8 | uint64(v)
				l.shift++
				if l.shift < 4 {
					continue
				}
			} else {
				if l.shift == 63 && v > 1 {
					l.status = Invalid
					break
				}
				l.value |= uint64(v&127) << l.shift
				if v >= 128 {
					l.shift += 7
					continue
				}
				if v == 0 && l.shift != 0 {
					l.f.Canonical = false
				}
			}
			u := l.value
			l.value = 0
			l.shift = 0
			switch l.phase {
			case lengthTag:
				l.f.Tag = u >> s.KindBits
				l.f.Code = s.Kinds[u&((1<<s.KindBits)-1)]
				l.f.Value = l.pos
				if l.f.Tag == 0 || l.f.Tag > s.MaxTag {
					l.status = Invalid
					break
				}
				switch l.f.Code {
				case UnsignedField:
					l.phase = lengthInt
					continue
				case Fixed32Field:
					l.remaining = 4
					l.phase = lengthData
					continue
				case Fixed64Field:
					l.remaining = 8
					l.phase = lengthData
					continue
				case LengthBlock:
					l.phase = lengthWidth
					continue
				case OpenLengthScope:
					if l.depth == s.MaxDepth {
						l.status = Overflow
						break
					}
					l.stack[l.depth] = l.f.Tag
					l.depth++
					l.phase = lengthLead
					continue
				case CloseLengthScope:
					if l.depth == 0 || l.stack[l.depth-1] != l.f.Tag {
						l.status = Invalid
						break
					}
					l.depth--
					l.phase = lengthLead
					continue
				default:
					l.status = Invalid
				}
			case lengthInt:
				l.f.Number = u
			case lengthWidth, lengthBig:
				if u > uint64(int(^uint(0)>>1)-l.pos) {
					l.status = Overflow
					break
				}
				l.f.Value = l.pos
				if u != 0 {
					l.remaining = int(u)
					l.phase = lengthData
					continue
				}
			}
		}
		if l.status != 0 {
			break
		}
		if l.fields == s.MaxFields {
			l.status = Overflow
			break
		}
		l.fields++
		l.f.End = l.pos
		*out = l.f
		l.phase = lengthLead
		emit = true
		break
	}
	if l.status != 0 {
		l.done = true
	}
	if final && len(src) == n {
		l.done = true
		if l.phase != lengthLead || l.depth != 0 {
			l.status |= Partial | Truncated
		}
	}
	return
}
