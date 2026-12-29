package ragel

// shortDecisions is an online reduction of the short escape predicates.
// Two non-overlapping marker counts saturate at their respective guards.
// Prefix and suffix state are private to a single field.
type shortDecisions struct {
	tail                                 uint64
	delimEnd, slashEnd                   int
	delims, doubled                      uint8
	container, brace, sep, guard, quotes bool
}

func (d *shortDecisions) push(b byte, n int) {
	if n >= 512 {
		return
	}
	if n == 1 {
		d.container = b == '{' || b == '['
	}
	d.tail = d.tail<<8 | uint64(b)
	pair := uint16(d.tail)
	switch pair {
	case 0x3a3a:
		d.sep = true
	case 0x2727, 0x2222:
		d.quotes = true
	case 0x5c5c:
		if n-d.slashEnd >= 2 && d.doubled < 4 {
			d.doubled++
			d.slashEnd = n
		}
	}
	switch b {
	case ';', '|', '&', '{':
		d.guard = true
	}
	if d.tail&0xffffff == 0x245c7b {
		d.brace = true
	}
	if d.tail&0xffffffffff == 0x5c222c5c22 && n-d.delimEnd >= 5 && d.delims < 2 {
		d.delims++
		d.delimEnd = n
	}
}
func (d *shortDecisions) flags(n int) (bool, bool, bool, bool) {
	if n < 10 || n >= 512 {
		return false, false, false, false
	}
	return !d.container && d.delims >= 2, d.guard && d.doubled >= 4, d.guard && d.quotes, d.sep && d.brace
}
