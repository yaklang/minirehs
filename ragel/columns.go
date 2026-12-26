package ragel

import (
	"encoding/binary"
	"math/bits"
)

// ColumnPlan locates the first two separator runs under two grammars.
// One grammar accepts just the primary byte, the other also admits an
// alternate separator. Both use byte offsets into the same unmodified field.
type ColumnPlan struct {
	primary, alternate uint64
}

// CompileColumnPlan builds an immutable plan. Equal separators are allowed.
func CompileColumnPlan(primary, alternate byte) *ColumnPlan {
	const ones uint64 = 0x0101010101010101
	return &ColumnPlan{ones * uint64(primary), ones * uint64(alternate)}
}

// Columns partitions a field into [:HeadEnd], [Start:End] and [Tail:].
// Missing delimiters are represented by len(field). A leading separator
// therefore produces an empty head. The tail may include further separators.
type Columns struct {
	HeadEnd, Start, End, Tail int
}

func (c *Columns) separator(i, n int) {
	switch {
	case c.HeadEnd == n:
		c.HeadEnd, c.Start = i, i+1
	case c.Start == i:
		c.Start++
	case c.End == n:
		c.End, c.Tail = i, i+1
	case c.Tail == i:
		c.Tail++
	}
}

// Split consumes both sets of offsets in one forward pass. A separator
// in one grammar may be part of the middle column in the other.
func (p *ColumnPlan) Split(b []byte) (primary, either Columns) {
	n := len(b)
	primary = Columns{n, n, n, n}
	either = primary
	for i := 0; i < n; {
		if primary.End != n && either.End != n && i > primary.Tail && i > either.Tail {
			break
		}
		if n-i >= 8 {
			const low uint64 = 0x7f7f7f7f7f7f7f7f
			v := binary.LittleEndian.Uint64(b[i:])
			x, y := v^p.primary, v^p.alternate
			// Per-byte addition never carries to a neighbour. A high
			// bit survives the complement for each exact separator.
			mainHits := ^(((x & low) + low) | x | low)
			extraHits := ^(((y & low) + low) | y | low)
			for hits := mainHits | extraHits; hits != 0; hits &= hits - 1 {
				j := i + (bits.TrailingZeros64(hits) >> 3)
				if mainHits&(hits&-hits) != 0 {
					primary.separator(j, n)
				}
				either.separator(j, n)
			}
			i += 8
			continue
		}
		if b[i] != byte(p.primary) && b[i] != byte(p.alternate) {
			i++
			continue
		}
		if b[i] == byte(p.primary) {
			primary.separator(i, n)
		}
		either.separator(i, n)
		i++
	}
	return
}
