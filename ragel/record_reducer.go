package ragel

import "bytes"

// recordReducer is the only grammar cursor for RecordPlan. Standalone
// readers may request provisional string and text events. Region consumers
// subscribe to a smaller set of outputs on the existing byte and AC clock.
// A delimiter completing a number is consumed in the same transition.
const (
	recordOff uint8 = iota
	recordFirst
	recordMember
	recordName
	recordColon
	recordValue
	recordTail
	recordOpenObject
	recordOpenArray
	recordQuoted
	recordLiteral
	recordInteger
	recordFraction
)

type recordReducer struct {
	stack              [16]recordFrame
	keys               [64]uint64
	live               uint64
	level              int
	total, nkeys, mode uint8
	rootScalar         bool
	closed             int
	word               string
	digits             int
	zero               bool
	hash               uint32
	state              uint16
	prev               byte
	project            uint16
	infix              bool
	field              RecordString
}

func (r *recordReducer) begin(p *RecordPlan, b byte) bool {
	arr := b == '['
	if b != '{' && (!arr || !p.rootArray) {
		return false
	}
	r.level, r.mode, r.live, r.closed = 1, recordFirst, p.all, 0
	r.total, r.nkeys, r.rootScalar = 0, 0, false
	r.stack[0] = recordFrame{array: arr}
	if !arr {
		r.stack[0].depth = 1
	}
	return true
}

func (r *recordReducer) open(p *RecordPlan, array bool) bool {
	f := &r.stack[r.level-1]
	if r.level == len(r.stack) {
		return false
	}
	child := recordFrame{array: array, first: r.nkeys, depth: f.depth, saved: r.total}
	if array {
		if f.array || !p.nested {
			return false
		}
	} else {
		child.depth++
		if f.array {
			if r.level == 1 && int(f.used) > p.objectIndex || r.level > 1 && int(f.depth) > p.arrayDepth {
				return false
			}
			child.depth = 1
			r.total = 0
		}
		if int(child.depth) > p.depth {
			return false
		}
	}
	r.stack[r.level] = child
	r.level++
	r.mode = recordFirst
	return true
}

func (r *recordReducer) close(p *RecordPlan, f *recordFrame, i int) bool {
	if r.mode == recordMember && (!f.array || !p.trailing) {
		return false
	}
	if f.used == 0 {
		if r.level == 1 {
			if i != 1 || !p.emptyRoot {
				return false
			}
		} else if !f.array {
			return false
		}
	}
	r.level--
	if r.level == 0 {
		r.closed = i + 1
		r.mode = recordOff
		return true
	}
	r.nkeys = f.first
	if !f.array && r.stack[r.level-1].array {
		r.total = f.saved
	}
	r.mode = recordTail
	return true
}

// Persist only canonical symbols of live keys. The hash is a filter;
// equal fingerprints are checked exactly without revisiting input bytes.
func (r *recordReducer) name(p *RecordPlan, b byte, bank []byte) bool {
	slot := int(r.nkeys) * p.keyLimit
	n := r.digits
	if b == '"' {
		if n == 0 {
			return false
		}
		if p.keys != nil {
			_, bits, _ := p.keys.Step(r.state, 0)
			r.live &^= bits
			if r.live == 0 {
				return false
			}
		}
		id := uint64(r.hash) | uint64(n)<<32
		for j := r.stack[r.level-1].first; j < r.nkeys; j++ {
			if r.keys[j] == id {
				start := int(j) * p.keyLimit
				if bytes.Equal(bank[slot:slot+n], bank[start:start+n]) {
					return false
				}
			}
		}
		r.keys[r.nkeys] = id
		r.nkeys++
		r.total++
		r.mode = recordColon
		return true
	}
	flags := p.flags[b]
	if flags&recKey == 0 || n == p.keyLimit {
		return false
	}
	if n == 0 {
		if flags&recInitial == 0 {
			return false
		}
		if p.choices != nil {
			r.live &= p.choices.initial[b]
		}
	}
	if flags&recDistinct != 0 {
		r.live &= p.choices.key[b]
	}
	c := asciiLowerLUT[b]
	bank[slot+n] = c
	r.digits++
	r.hash = (r.hash ^ uint32(c)) * 16777619
	if p.keys != nil {
		var bits uint64
		r.state, bits, _ = p.keys.Step(r.state, c)
		r.live &^= bits
	}
	return r.live != 0
}

func (r *recordReducer) quoted(p *RecordPlan, b byte, i int, x *recordTextState) bool {
	f := &r.field
	flags := p.flags[b]
	if r.infix && flags&recAlnum == 0 {
		return false
	}
	r.infix = false
	pos := i - f.Start
	if b == '"' {
		f.End = i
		if x != nil && pos != 0 {
			x.finish(pos, byte(p.flags[r.prev]>>8))
		}
		r.mode = recordTail
		return true
	}
	allowed := recMember
	if f.Element {
		allowed = recElement
	}
	if flags&allowed == 0 {
		if !f.Element || r.level != 1 || flags&recInfix == 0 || p.flags[r.prev]&recAlnum == 0 {
			return false
		}
		if p.choices != nil {
			r.live &= p.choices.infix[b]
			if r.live == 0 {
				return false
			}
		}
		r.infix = true
	}
	f.Mask[b>>6] |= 1 << (b & 63)
	tag := byte(flags >> 8)
	f.Tags |= tag
	if b == r.prev {
		f.RepeatedAgain |= f.Repeated & tag
		f.Repeated |= tag
	}
	if pos < p.prefixLen {
		var bits uint64
		r.state, bits, _ = p.prefixes.Step(r.state, b)
		f.Prefixes |= bits
	}
	if x != nil && (flags|r.project)&recProject != 0 {
		r.project = x.step(b, tag, pos)
	}
	r.prev = b
	return true
}

func (r *recordReducer) value(p *RecordPlan, f *recordFrame, b byte, i, width int, x *recordTextState) bool {
	if f.array {
		if int(f.used) >= p.elements {
			return false
		}
		if r.level == 1 && b != '{' {
			if !p.rootScalars {
				return false
			}
			r.rootScalar = true
		}
	}
	f.used++
	switch b {
	case '"':
		r.field = RecordString{Start: i + 1, Element: f.array}
		r.mode, r.prev, r.project, r.infix = recordQuoted, 0, recProject, false
		if p.prefixes != nil {
			r.state, _, _ = p.prefixes.Step(0, 0)
		}
		if x != nil {
			x.begin(p.textPlan, f.array, width-i-2)
		}
	case '{', '[':
		if f.array {
			return b == '{' && r.open(p, false)
		}
		// Immediate empty children are legal even at the depth bound. Delay
		// allocating a frame until one more event proves there is content.
		r.mode = recordOpenObject
		if b == '[' {
			r.mode = recordOpenArray
		}
	case 'n', 't', 'f':
		r.mode = recordLiteral
		switch b {
		case 'n':
			r.word = "ull"
		case 't':
			r.word = "rue"
		case 'f':
			r.word = "alse"
		}
	default:
		r.mode = recordInteger
		r.digits = 0
		if b == '-' && p.signed {
			return true
		}
		if b < '0' || b > '9' {
			return false
		}
		r.digits, r.zero = 1, b == '0'
	}
	return true
}

func (r *recordReducer) step(p *RecordPlan, bank []byte, b byte, i, width int, x *recordTextState) bool {
	switch r.mode {
	case recordOff:
		return false
	case recordName:
		return r.name(p, b, bank)
	case recordQuoted:
		return r.quoted(p, b, i, x)
	case recordLiteral:
		if r.word[0] != b {
			return false
		}
		r.word = r.word[1:]
		if r.word == "" {
			r.mode = recordTail
		}
		return true
	case recordOpenObject, recordOpenArray:
		arr := r.mode == recordOpenArray
		if !arr && b == '}' || arr && b == ']' {
			r.mode = recordTail
			return true
		}
		if !r.open(p, arr) {
			return false
		}
	case recordInteger, recordFraction:
		if b >= '0' && b <= '9' {
			r.digits++
			if r.mode == recordInteger {
				if r.digits == 1 {
					r.zero = b == '0'
				}
				return r.digits <= p.integer && (r.digits == 1 || !r.zero || p.padded && r.level > 1 && r.stack[r.level-1].array)
			}
			if r.stack[r.level-1].array {
				return r.digits <= p.elementFraction
			}
			return r.digits <= p.fraction
		}
		if r.digits == 0 {
			return false
		}
		if b == '.' && r.mode == recordInteger {
			r.mode = recordFraction
			r.digits = 0
			return true
		}
		r.mode = recordTail
	}
	if b == ' ' && p.spaces {
		return true
	}
	f := &r.stack[r.level-1]
	switch r.mode {
	case recordColon:
		r.mode = recordValue
		return b == ':'
	case recordValue:
		return r.value(p, f, b, i, width, x)
	}
	if f.array && b == ']' || !f.array && b == '}' {
		return r.close(p, f, i)
	}
	if r.mode == recordTail {
		r.mode = recordMember
		return b == ','
	}
	if f.array {
		return r.value(p, f, b, i, width, x)
	}
	if b != '"' || int(r.total) >= p.keysLim || int(r.nkeys) >= len(r.keys) {
		return false
	}
	r.mode, r.hash, r.digits = recordName, 2166136261, 0
	if p.keys != nil {
		r.state, _, _ = p.keys.Step(0, 0)
	}
	return true
}
