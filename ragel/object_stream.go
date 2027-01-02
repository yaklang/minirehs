package ragel

// objectStream implements the object scheduling hint for fragmented
// fields. No byte from a later field participates in a prefix or escape.
// A failed hint leaves normal framing and value projections active.
type objectStream struct {
	candidate uint8
	depth     uint8
	single    objectSingle
	repeated  objectRepeated
}

type objectSingle struct {
	escape        uint8
	word          uint8
	invalid, hint bool
}

type objectRepeated struct {
	escape, high  byte
	invalid, hint bool
}

func (a *objectStream) step(p *EncodedObjectPlan, b byte, i int) {
	const once = "%7b%22"
	const twice = "%257b%2522"
	if i == 0 {
		a.candidate = 3
	}
	if a.candidate == 0 {
		return
	}
	if a.depth == 0 {
		c := asciiLowerLUT[b]
		if a.candidate&1 != 0 && c != once[i] {
			a.candidate &^= 1
		}
		if a.candidate&2 != 0 && c != twice[i] {
			a.candidate &^= 2
		}
		if a.candidate == 1 && i+1 == len(once) {
			a.depth = 1
		}
		if a.candidate == 2 && i+1 == len(twice) {
			a.depth = 2
		}
	}
	if i >= p.limit {
		return
	}
	if a.candidate&1 != 0 {
		a.single.step(p, b)
	}
	if a.candidate&2 != 0 {
		a.repeated.step(p, b)
	}
}

func (a *objectStream) finish(p *EncodedObjectPlan, n int) uint8 {
	if n > p.limit {
		return 0
	}
	switch a.depth {
	case 1:
		a.single.flush(p)
		if n >= p.minSingle && !a.single.invalid && a.single.hint {
			return 1
		}
	case 2:
		if n >= p.minRepeated && !a.repeated.invalid && a.repeated.hint && a.repeated.escape == 0 {
			return 2
		}
	}
	return 0
}

func (a *objectRepeated) step(p *EncodedObjectPlan, b byte) {
	if a.invalid {
		return
	}
	switch a.escape {
	case 0:
		if b == '+' {
			a.invalid = true
		}
		if b == '%' {
			a.escape = 1
		}
	case 1, 2:
		expected := byte('2')
		if a.escape == 2 {
			expected = '5'
		}
		if b != expected {
			a.invalid = true
		}
		a.escape++
	case 3:
		x := unhexByte(b)
		if x < 0 {
			a.invalid = true
		}
		a.high = byte(x << 4)
		a.escape++
	case 4:
		lo := unhexByte(b)
		v := a.high | byte(lo)
		if lo < 0 || p.repeated[v] {
			a.invalid = true
		}
		a.hint = a.hint || v == '='
		a.escape = 0
	}
}

// The original single-layer hint only folds %20 through %29. Keep
// pending source bytes until the third byte disambiguates this subset.
func (a *objectSingle) step(p *EncodedObjectPlan, b byte) {
	if a.invalid {
		return
	}
	if a.escape == 1 && b == '2' {
		a.escape = 2
		return
	}
	if a.escape == 2 && b >= '0' && b <= '9' {
		a.escape = 0
		a.symbol(p, ' '+(b-'0'))
		return
	}
	a.flush(p)
	if b == '%' {
		a.escape = 1
		return
	}
	a.symbol(p, b)
}

func (a *objectSingle) flush(p *EncodedObjectPlan) {
	if a.escape == 0 {
		return
	}
	a.symbol(p, '%')
	if a.escape == 2 {
		a.symbol(p, '2')
	}
	a.escape = 0
}

// A quoted prefix, ASCII letters and '=' or the raw spelling %3d.
// The prefix is already folded and has a compile-time limit of 64.
func (a *objectSingle) symbol(p *EncodedObjectPlan, b byte) {
	if p.single[b] || b == '+' {
		a.invalid = true
		return
	}
	if a.hint {
		return
	}
	if b == '"' {
		a.word = 1
		return
	}
	n := uint8(len(p.prefix))
	switch {
	case a.word == 0:
		return
	case a.word <= n:
		if asciiLowerLUT[b] != p.prefix[a.word-1] {
			a.word = 0
			return
		}
		a.word++
	case a.word == n+1:
		switch {
		case isAlphaASCII(b):
			return
		case b == '=':
			a.hint = true
		case b == '%':
			a.word++
		default:
			a.word = 0
		}
	case a.word == n+2:
		if b == '3' {
			a.word++
			return
		}
		a.word = 0
	default:
		a.hint = asciiLowerLUT[b] == 'd'
		a.word = 0
	}
}
