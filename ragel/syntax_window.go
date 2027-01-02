package ragel

// SyntaxWindow reports the raw interval with the most ASCII punctuation.
// Compare 64-byte windows every 32 bytes, including a final partial window.
// Equal counts preserve the earliest interval. End is exclusive. A short
// input is one window. No bytes are retained or scanned again at EOF.
type SyntaxWindow struct {
	Start, End                                int
	Quotes, Brackets, Escapes, Operators      uint8
	Separators, Spaces, Controls, Punctuation uint8
}

// Pack eight counters into one word. Adjacent 32-byte blocks contribute
// at most 64 to each byte, so addition cannot carry into the next counter.
// The same table is copied once to the C99 scanner.
var syntaxWindowTable = func() (table [256]uint64) {
	for i := range table {
		b := byte(i)
		var x uint64
		switch b {
		case '\'', '"', 96:
			x = 1
		case '(', ')', '[', ']', '{', '}':
			x = 1 << 8
		case '%', '\\':
			x = 1 << 16
		case '<', '>', '|', '&', '$', ';', '=', '!', '+', '*', '^':
			x = 1 << 24
		case '/', ':', ',', '.', '?', '#':
			x = 1 << 32
		case ' ', '\t', '\r', '\n', '\v', '\f':
			x = 1 << 40
		default:
			if b < 32 || b == 127 {
				x = 1 << 48
			}
		}
		if b > 32 && b < 127 && !(b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z') {
			x |= 1 << 56
		}
		table[i] = x
	}
	return
}()

type syntaxWindowAccum struct {
	prev, cur, best uint64
	end             int
}

func (a *syntaxWindowAccum) push(i int, b byte) {
	a.cur += syntaxWindowTable[b]
	if i&31 == 31 {
		if i >= 63 {
			a.consider(i + 1)
		}
		a.prev, a.cur = a.cur, 0
	}
}

func (a *syntaxWindowAccum) consider(end int) {
	w := a.prev + a.cur
	if a.end == 0 || w>>56 > a.best>>56 {
		a.best, a.end = w, end
	}
}

func (a *syntaxWindowAccum) finish(n int) SyntaxWindow {
	if n < 64 || n&31 != 0 {
		a.consider(n)
	}
	x := a.best
	return SyntaxWindow{
		Start: max(0, ((a.end-1)/32-1)*32), End: a.end,
		Quotes: uint8(x), Brackets: uint8(x >> 8), Escapes: uint8(x >> 16), Operators: uint8(x >> 24),
		Separators: uint8(x >> 32), Spaces: uint8(x >> 40), Controls: uint8(x >> 48), Punctuation: uint8(x >> 56),
	}
}

// ObserveSyntax projects one complete field. A nil classifier requests no
// forms. If mask is non-nil it is overwritten with the exact byte alphabet.
// Rejection by the DFA never truncates the window or alphabet.
func ObserveSyntax(data []byte, forms *ASCIIClassifier, mask *[4]uint64) (SyntaxWindow, uint64) {
	var a syntaxWindowAccum
	if mask != nil {
		*mask = [4]uint64{}
	}
	if forms == nil || len(forms.next) < 2 {
		for i, b := range data {
			if mask != nil {
				mask[b>>6] |= uint64(1) << (b & 63)
			}
			a.push(i, b)
		}
		return a.finish(len(data)), 0
	}
	if forms.flat != nil {
		off := forms.startOff
		for i, b := range data {
			if off != 0 {
				off = forms.flat[int(off)+int(forms.alpha[b])]
			}
			if mask != nil {
				mask[b>>6] |= uint64(1) << (b & 63)
			}
			a.push(i, b)
		}
		return a.finish(len(data)), forms.outOff(off)
	}
	state := uint16(1)
	for i, b := range data {
		state = forms.next[state][b]
		if mask != nil {
			mask[b>>6] |= uint64(1) << (b & 63)
		}
		a.push(i, b)
	}
	return a.finish(len(data)), forms.output[state]
}
