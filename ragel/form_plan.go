package ragel

import (
	"bytes"
	"errors"
)

// FormSpec defines application/x-www-form-urlencoded projections. The
// caller supplies action bits for each byte after form '+' translation.
// Percent decoding is deliberately not part of field separation.
type FormSpec struct {
	Names                  *NamePlan
	Objects                *EncodedObjectPlan
	ValueFlags             [256]uint16
	Root                   byte
	MaxDepth, MaxPartBytes int
}

// FormPlan is immutable. Only the optional index projection needs state
// beyond a single pair. A nil FormIndex disables subscript projection.
type FormPlan struct {
	names             *NamePlan
	objects           *EncodedObjectPlan
	value             [256]uint16
	root              byte
	maxDepth, maxPart uint8
}

func CompileFormPlan(s FormSpec) (*FormPlan, error) {
	if s.MaxDepth < 0 || s.MaxDepth > len(FormIndex{}.Parts) || s.MaxPartBytes < 0 || s.MaxPartBytes > 255 ||
		(s.MaxDepth > 0) != (s.MaxPartBytes > 0) || s.Root == '&' || s.Root == '+' {
		return nil, errors.New("ragel: invalid form path bounds or root")
	}
	if s.Names == nil {
		s.Names, _ = CompileNamePlan(NameSpec{})
	}
	p := &FormPlan{names: s.Names, objects: s.Objects, value: s.ValueFlags, root: s.Root,
		maxDepth: uint8(s.MaxDepth), maxPart: uint8(s.MaxPartBytes)}
	p.value['+'] = p.value[' ']
	return p, nil
}

// FormPair holds offsets in the original input. End excludes '&'. Equal
// is -1 for a keyless fragment. A bare or empty fragment is observable.
// ValueFlags excludes a leading Root; it is valid only if Observed.
// Name uses form '+' semantics. RawBase64Alphabet describes only the
// alphabet (both letter cases and a digit must occur), not validity.
type FormPair struct {
	Start, Equal, End                         int
	Name                                      NameFacts
	ValueFlags                                uint16
	AssignmentDepth                           uint8
	Plus, Observed, Rooted, RawBase64Alphabet bool
}

// FormCursor borrows a single field collection. No reference outlives
// the cursor. It saves the first few '+' positions while finding spans.
type FormCursor struct {
	p          *FormPlan
	data       []byte
	pos        int
	plus       [8]int
	count      int
	start, end int
	overflow   bool
}

func (p *FormPlan) Read(raw []byte) FormCursor {
	return FormCursor{p: p, data: raw}
}

func (c *FormCursor) notePlus(i int) {
	if c.count < len(c.plus) {
		c.plus[c.count] = i
		c.count++
	} else {
		c.overflow = true
	}
}

// Copy copies [start,end) from the current pair, replacing only raw plus
// bytes with spaces. It supports subspans (such as a value without the key).
// dst must not overlap the input. No copy is performed on invalid bounds.
// A long list of pluses resumes substitution at the first unsaved run.
func (c *FormCursor) Copy(dst []byte, start, end int) (changed, ok bool) {
	if start < c.start || end < start || end > c.end || end-start > len(dst) {
		return false, false
	}
	copy(dst, c.data[start:end])
	for _, pos := range c.plus[:c.count] {
		if pos >= start && pos < end {
			dst[pos-start] = ' '
			changed = true
		}
	}
	if c.overflow {
		i := start
		if c.count > 0 && c.plus[c.count-1] >= start {
			i = c.plus[c.count-1] + 1
		}
		for i < end {
			off := bytes.IndexByte(dst[i-start:end-start], '+')
			if off < 0 {
				break
			}
			i += off
			dst[i-start] = ' '
			changed = true
			i++
		}
	}
	return changed, true
}

// Next emits empty interior fragments but no extra field after a trailing
// delimiter. A raw '=' or '&' cannot be introduced by decoding. Index
// overflow invalidates that projection without losing any raw fields.
func (c *FormCursor) Next(out *FormPair, index *FormIndex) bool {
	p, raw := c.p, c.data
	i := c.pos
	if i >= len(raw) {
		return false
	}
	c.count, c.overflow = 0, false
	c.start = i
	*out = FormPair{Start: i, Equal: -1}
	track := index != nil && p.maxDepth != 0
	if index != nil {
		index.reset(!track)
	}
	names := p.names
	starts, state := names.starts|names.anchored, uint64(0)
	var classes byte
	for i < len(raw) {
		ch := raw[i]
		if ch == '&' || ch == '=' {
			break
		}
		classes |= names.key[ch].alphabet
		if ch == '+' {
			c.notePlus(i)
			ch = ' '
		}
		sym := &names.key[ch]
		if track && (ch == '[' || ch == '-' || index.open || index.afterJoin) {
			index.observe(ch, p, out.Name.Shape)
		}
		out.Name.Shape += sym.shape
		state = (state<<1&^names.anchored | starts) & sym.positions
		starts = names.starts
		if bits := state & names.hit; bits != 0 && out.Name.first == 0 {
			out.Name.first = bits
			out.Name.FirstShape = out.Name.Shape
		}
		i++
	}
	out.RawBase64Alphabet = classes == 7
	out.Name.Exact = state&names.exact != 0
	out.Name.Contains = out.Name.first != 0
	if !out.Name.Contains {
		out.Name.FirstShape = out.Name.Shape
	}
	if track && (index.open && !index.closed || index.afterJoin || i-out.Start > 255) {
		index.Invalid = true
	}
	if i < len(raw) && raw[i] == '=' {
		out.Equal = i
		i++
		n := -1
		if p.objects != nil && i < len(raw) && raw[i] == '%' {
			var extra bool
			n, extra, out.AssignmentDepth = p.objects.fieldEnd(raw[i:], '&')
			c.overflow = c.overflow || extra
		}
		if n >= 0 {
			i += n
		} else {
			out.Observed = true
			if p.root != 0 && i < len(raw) && raw[i] == p.root {
				out.Rooted = true
				i++
			}
			var flags uint16
			for i < len(raw) {
				ch := raw[i]
				if ch == '&' {
					break
				}
				if ch == '+' {
					c.notePlus(i)
				}
				flags |= p.value[ch]
				i++
			}
			out.ValueFlags = flags
		}
	}
	out.Plus = c.count > 0 || c.overflow
	out.End, c.end = i, i
	if i < len(raw) {
		i++
	}
	c.pos = i
	return true
}

// FormIndex holds a bounded sequence of bracketed members, decimal
// indices or appends. Only Parts[:Depth] is valid after a successful
// projection. The structure borrows no input.
type FormIndex struct {
	Parts                   [16]FormPart
	Bytes                   uint16
	Depth, Joins            uint8
	Invalid                 bool
	open, closed, afterJoin bool
}

// FormPart is one subscript. A zero width denotes append. Member spans
// preserve the original octets and are never identified by hash alone.
type FormPart struct {
	Slot   uint32
	Width  uint8
	Member bool
}

func (s *FormIndex) reset(disabled bool) {
	s.Bytes, s.Depth, s.Joins = 0, 0, 0
	s.open, s.closed, s.afterJoin, s.Invalid = false, false, false, disabled
}

func (s *FormIndex) observe(c byte, plan *FormPlan, shape uint32) {
	if s.Invalid {
		return
	}
	if c == '-' {
		if shape == 0 || s.afterJoin || s.open || s.Joins == 255 {
			s.Invalid = true
			return
		}
		s.Joins++
		s.afterJoin = true
	} else if s.afterJoin {
		if !isAlphaASCII(c) && c != '_' {
			s.Invalid = true
			return
		}
		s.afterJoin = false
	}
	if !s.open && c != '[' {
		return
	}
	s.Bytes++
	if !s.open || s.closed {
		if c != '[' || s.Depth == plan.maxDepth {
			s.Invalid = true
			return
		}
		s.open, s.closed = true, false
		s.Parts[s.Depth] = FormPart{}
		s.Depth++
		return
	}
	part := &s.Parts[s.Depth-1]
	switch {
	case c == ']':
		s.closed = true
	case c == '[' || part.Width == plan.maxPart:
		s.Invalid = true
	case part.Member && !isAlphaASCII(c) && c != '_' && c-'0' > 9:
		s.Invalid = true
	case part.Member || part.Width == 0 && (isAlphaASCII(c) || c == '_'):
		part.Member = true
		part.Width++
	case c < '0' || c > '9' || part.Width != 0 && part.Slot == 0 || part.Slot > ((1<<31)-1-uint32(c-'0'))/10:
		s.Invalid = true
	default:
		part.Slot = part.Slot*10 + uint32(c-'0')
		part.Width++
	}
}
