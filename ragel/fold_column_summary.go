package ragel

import "unicode/utf8"

// UTF8Leads is a necessary condition for a mapped non-ASCII symbol.
// Derive it from compiled nonempty pages, without executing the fold.
func (p *FoldPlan) UTF8Leads() (out uint64) {
	if p == nil || p.symbols == nil || p.symbols.m == nil {
		return
	}
	m := p.symbols.m
	var buf [utf8.UTFMax]byte
	for page, cells := range m.pages {
		if cells == nil {
			continue
		}
		for i, v := range cells {
			ch := rune(page<<8 | i)
			if ch < utf8.RuneSelf || v == m.other || !utf8.ValidRune(ch) {
				continue
			}
			utf8.EncodeRune(buf[:], ch)
			out |= 1 << (buf[0] - 192)
		}
	}
	return
}
