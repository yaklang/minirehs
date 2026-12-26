package ragel

// DelimiterPlan folds byte tags and a count into the search for a field
// boundary. The immutable table is shared across independent input views.
type DelimiterPlan struct{ class [256]uint32 }

const (
	delimiterCount uint32 = 1 << 16
	delimiterStop  uint32 = 1 << 17
)

// CompileDelimiterPlan snapshots the alphabet. Stops and counted are sets
// of literal bytes, including NUL and high bytes. Both may be empty.
func CompileDelimiterPlan(stops, counted string, tags [256]uint16) *DelimiterPlan {
	p := new(DelimiterPlan)
	for i, tag := range tags {
		p.class[i] = uint32(tag)
	}
	for i := 0; i < len(counted); i++ {
		p.class[counted[i]] |= delimiterCount
	}
	for i := 0; i < len(stops); i++ {
		p.class[stops[i]] |= delimiterStop
	}
	return p
}

// Span excludes the first delimiter from both observations and returns its
// byte offset, or len(b) at end of input. The caller owns the delimiter.
func (p *DelimiterPlan) Span(b []byte) (end int, tags uint16, count int) {
	for i, c := range b {
		k := p.class[c]
		if k&delimiterStop != 0 {
			return i, tags, count
		}
		tags |= uint16(k)
		count += int(k >> 16)
	}
	return len(b), tags, count
}

// Facts projects a field whose endpoints are already known. Delimiters
// are ordinary bytes in this view.
func (p *DelimiterPlan) Facts(b []byte) (tags uint16, count int) {
	for _, c := range b {
		k := p.class[c]
		tags |= uint16(k)
		count += int(k&delimiterCount) >> 16
	}
	return
}

// HasPrefixedDelimiter stops at the first delimiter immediately preceded
// by prefix. The caller can exclude an incomplete suffix by slicing b.
// No state is shared with Span or a previous field.
func (p *DelimiterPlan) HasPrefixedDelimiter(b []byte, prefix byte) bool {
	for i := 1; i < len(b); i++ {
		if b[i-1] == prefix && p.class[b[i]]&delimiterStop != 0 {
			return true
		}
	}
	return false
}

// UnquotedEnd locates the first unquoted delimiter. Both quote bytes
// enclose literal text, with no escaping or nesting. An open quote at
// the end leaves closed false and cannot extend into the next field.
func (p *DelimiterPlan) UnquotedEnd(b []byte, single, double byte) (end int, closed bool) {
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c == single || c == double {
			i++
			for i < len(b) && b[i] != c {
				i++
			}
			if i == len(b) {
				return i, false
			}
		} else if p.class[c]&delimiterStop != 0 {
			return i, true
		}
	}
	return len(b), true
}
