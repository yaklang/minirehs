package ragel

import (
	"bytes"
	"encoding/binary"
	"math/bits"
)

// ColumnLinePlan binds two separators to the line grammar. A delimiter run
// cannot continue past the first terminator, even inside a shared word.
type ColumnLinePlan struct {
	columns *ColumnPlan
	term    uint64
	trim    byte
	bound   uint64
}

// Lines compiles the terminator and trailing trim byte for this column
// grammar. A plan is immutable. All offsets refer to the returned line.
func (p *ColumnPlan) Lines(term, trim byte) *ColumnLinePlan {
	const ones = 0x0101010101010101
	plan := &ColumnLinePlan{columns: p, term: uint64(term) * ones, trim: trim}
	if limit := max(byte(p.primary), byte(p.alternate), term); limit < 128 {
		plan.bound = uint64(limit+1) * ones
	}
	return plan
}

func columnMasks(x uint64) uint64 {
	const low = 0x7f7f7f7f7f7f7f7f
	return ^(((x & low) + low) | x | low)
}

// A borrow can set later lanes. Only the first set bit is exact.
func firstColumnMask(v uint64) uint64 { return (v - 0x0101010101010101) &^ v & 0x8080808080808080 }

func capColumns(c Columns, n int) Columns {
	if c.Tail <= n {
		return c
	}
	return Columns{min(c.HeadEnd, n), min(c.Start, n), min(c.End, n), n}
}

// Split returns the current trimmed line, its suffix and both column views.
// A missing terminator yields a nil suffix.
func (p *ColumnLinePlan) Split(b []byte) (line, rest []byte, primary, either Columns) {
	n := len(b)
	primary = Columns{n, n, n, n}
	either = primary
	cols := p.columns
	i := 0
	end := n
	for i < n {
		if primary.End != n && either.End != n && i > primary.Tail && i > either.Tail {
			if off := bytes.IndexByte(b[i:], byte(p.term)); off >= 0 {
				end = i + off
			}
			break
		}
		if n-i >= 8 {
			v := binary.LittleEndian.Uint64(b[i:])
			// For a low-byte alphabet, the first lane below the bound
			// sets a high bit. A possible hit still takes exact masks.
			if p.bound != 0 && (v-p.bound)&^v&0x8080808080808080 == 0 {
				i += 8
				if i == 64 && len(b)-i >= 64 {
					i = p.skipPlain(b, i)
				}
				continue
			}
			main := columnMasks(v ^ cols.primary)
			hits := main | columnMasks(v^cols.alternate)
			stop := firstColumnMask(v ^ p.term)
			if stop != 0 {
				end = i + bits.TrailingZeros64(stop)/8
				hits &= (stop & -stop) - 1
			}
			for ; hits != 0; hits &= hits - 1 {
				j := i + bits.TrailingZeros64(hits)/8
				if main&(hits&-hits) != 0 {
					primary.separator(j, n)
				}
				either.separator(j, n)
			}
			i += 8
			if stop != 0 {
				break
			}
			continue
		}
		c := b[i]
		if c == byte(p.term) {
			end = i
			break
		}
		if c == byte(cols.primary) {
			primary.separator(i, n)
			either.separator(i, n)
		} else if c == byte(cols.alternate) {
			either.separator(i, n)
		}
		i++
	}
	if end < n {
		rest = b[end+1:]
	}
	for end > 0 && b[end-1] == p.trim {
		end--
	}
	return b[:end], rest, capColumns(primary, end), capColumns(either, end)
}

// AfterFirst returns the part of the line following the first run of
// primary separators. An alternate separator is ordinary data here.
// A missing separator yields a nil field. A missing terminator yields
// a nil suffix. Search for the line end resumes at the field boundary.
func (p *ColumnLinePlan) AfterFirst(b []byte) (field, rest []byte) {
	sep, term := byte(p.columns.primary), byte(p.term)
	i := 0
	for len(b)-i >= 8 {
		word := binary.LittleEndian.Uint64(b[i:])
		hits := firstColumnMask(word^p.columns.primary) | firstColumnMask(word^p.term)
		if hits != 0 {
			i += bits.TrailingZeros64(hits) >> 3
			break
		}
		i += 8
	}
	for i < len(b) && b[i] != sep && b[i] != term {
		i++
	}
	if i == len(b) {
		return nil, nil
	}
	if b[i] == term {
		return nil, b[i+1:]
	}
	for i < len(b) && b[i] == sep {
		i++
	}
	end := len(b)
	if pos := bytes.IndexByte(b[i:], term); pos >= 0 {
		end = i + pos
		rest = b[end+1:]
	}
	for end > i && b[end-1] == p.trim {
		end--
	}
	return b[i:end], rest
}

// Marked returns the trimmed line and reports a primary separator anywhere
// before the terminator, including in trailing padding. No later line can
// contribute a marker.
func (p *ColumnLinePlan) Marked(b []byte) (line, rest []byte, marked bool) {
	i := 0
	var seen uint64
	for len(b)-i >= 8 {
		v := binary.LittleEndian.Uint64(b[i:])
		if p.bound != 0 && (v-p.bound)&^v&0x8080808080808080 == 0 {
			i += 8
			if i == 64 && len(b)-i >= 64 {
				i = p.skipPlain(b, i)
			}
			continue
		}
		end, tag := firstColumnMask(v^p.term), firstColumnMask(v^p.columns.primary)
		if end != 0 {
			seen |= tag & ((end & -end) - 1)
			i += bits.TrailingZeros64(end) >> 3
			rest = b[i+1:]
			goto done
		}
		seen |= tag
		i += 8
	}
	for ; i < len(b); i++ {
		if b[i] == byte(p.term) {
			rest = b[i+1:]
			break
		}
		if b[i] == byte(p.columns.primary) {
			seen = 1
		}
	}
done:
	for i > 0 && b[i-1] == p.trim {
		i--
	}
	return b[:i], rest, seen != 0
}

func lowCandidates(b []byte, bound uint64) uint64 {
	word := binary.LittleEndian.Uint64(b)
	return (word - bound) &^ word
}

// Skip full words known not to contain any separator. Partial words and
// the first nonempty block are handled by the exact delimiter matcher.
func (p *ColumnLinePlan) skipPlain(b []byte, i int) int {
	const high = 0x8080808080808080
	bound := p.bound
	for len(b)-i >= 64 {
		group := b[i : i+64]
		m0 := lowCandidates(group[0:], bound)
		m1 := lowCandidates(group[8:], bound)
		m2 := lowCandidates(group[16:], bound)
		m3 := lowCandidates(group[24:], bound)
		m4 := lowCandidates(group[32:], bound)
		m5 := lowCandidates(group[40:], bound)
		m6 := lowCandidates(group[48:], bound)
		m7 := lowCandidates(group[56:], bound)
		if (m0|m1|m2|m3|m4|m5|m6|m7)&high != 0 {
			switch {
			case m0&high != 0:
				return i
			case m1&high != 0:
				return i + 8
			case m2&high != 0:
				return i + 16
			case m3&high != 0:
				return i + 24
			case m4&high != 0:
				return i + 32
			case m5&high != 0:
				return i + 40
			case m6&high != 0:
				return i + 48
			default:
				return i + 56
			}
		}
		i += 64
	}
	return i
}
