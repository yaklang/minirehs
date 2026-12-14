package ragel

import "math/bits"

// Each coefficient increments a subset of eight counters. For example,
// 'a' adds one to lower, hex and vowel. Bytes >= 128 count as high bytes
// independently of the UTF-8 decoder.
var histClass [256]struct{ first, second uint64 }
var histSymbols [2]uint64

func init() {
	const digit, upper, lower, hex = 1, 1 << 16, 1 << 32, 1 << 48
	const vowel, weird, ctrl, high = 1, 1 << 16, 1 << 32, 1 << 48
	for b := range histClass {
		c := &histClass[b]
		switch {
		case b >= '0' && b <= '9':
			c.first = digit | hex
		case b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z':
			c.first = upper
			if b >= 'a' {
				c.first = lower
			}
			if b|32 <= 'f' {
				c.first |= hex
			}
			switch b | 32 {
			case 'a', 'e', 'i', 'o', 'u':
				c.second = vowel
			}
		case b == ' ':
		case b >= '\t' && b <= '\r':
			c.second = weird
		case b < 32 || b == 127:
			c.second = ctrl
		case b >= 128:
			c.second = high
		default:
			histSymbols[b>>6] |= 1 << (b & 63)
		}
	}
}

// finishHistogram reduces only occupied buckets on ordinary fields. No
// counter can exceed n, so the 16-bit sums cannot carry into
// adjacent lanes on short fields. Keep the public histogram saturated,
// but never use those clipped values in derived statistics.
func (sc *Scratch) finishHistogram(n int) {
	st, freq := &sc.Stats, &sc.rawFreq
	if n <= 0xffff {
		var a, b uint64
		for w, m := range st.RawByteMask {
			for ; m != 0; m &= m - 1 {
				c := uint8(w<<6 | bits.TrailingZeros64(m))
				cnt := uint64(freq[c])
				st.Freq[c] = uint16(cnt)
				a += histClass[c].first * cnt
				b += histClass[c].second * cnt
			}
		}
		st.Digits = int(uint16(a))
		st.Uppers = int(uint16(a >> 16))
		st.Lowers = int(uint16(a >> 32))
		st.HexChars = int(a >> 48)
		st.Vowels = int(uint16(b))
		st.WeirdSpaces = int(uint16(b >> 16))
		st.Ctrls = int(uint16(b >> 32))
		st.HighBytes = int(b >> 48)
	} else {
		for c, raw := range freq {
			cnt := int(raw)
			st.Freq[c] = uint16(min(raw, 0xffff))
			a, b := histClass[c].first, histClass[c].second
			st.Digits += int(a&1) * cnt
			st.Uppers += int(a>>16&1) * cnt
			st.Lowers += int(a>>32&1) * cnt
			st.HexChars += int(a>>48) * cnt
			st.Vowels += int(b&1) * cnt
			st.WeirdSpaces += int(b>>16&1) * cnt
			st.Ctrls += int(b>>32&1) * cnt
			st.HighBytes += int(b>>48) * cnt
		}
	}
	st.Alphas = st.Uppers + st.Lowers
	st.Spaces = st.WeirdSpaces + int(freq[' '])
	st.B64Chars = st.Alphas + st.Digits + int(freq['+']+freq['=']+freq['-']+freq['_']+freq['/'])
	st.Symbols = n - (st.Alphas + st.Digits + st.Spaces + st.Ctrls + st.HighBytes)
	st.DistinctSyms = bits.OnesCount64(st.RawByteMask[0]&histSymbols[0]) + bits.OnesCount64(st.RawByteMask[1]&histSymbols[1])
	st.Slashes = int(freq['/'])
	st.Backslashes = int(freq['\\'])
	st.QuotesSingle = int(freq['\''])
	st.QuotesDouble = int(freq['"'])
	st.QuotesTick = int(freq['`'])
}
