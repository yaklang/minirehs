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

// Count one mask word at a time. A constant base lets the hot ASCII
// words avoid a variable word index. A byte count cannot exceed the
// region length, and the caller guarantees that length < regionLogLimit.
func (sc *Scratch) foldRegionBins(base uint8, mask uint64, a, b uint64, sum float64) (uint64, uint64, float64) {
	for ; mask != 0; mask &= mask - 1 {
		c := base | uint8(bits.TrailingZeros64(mask))
		n := uint64(sc.rawFreq[c])
		sc.Stats.Freq[c] = uint16(n)
		sum += regionLogProducts[n&(regionLogLimit-1)]
		a += histClass[c].first * n
		b += histClass[c].second * n
	}
	return a, b, sum
}

func (sc *Scratch) foldRegionBinsNoEntropy(base uint8, mask uint64, a, b uint64) (uint64, uint64) {
	for ; mask != 0; mask &= mask - 1 {
		c := base | uint8(bits.TrailingZeros64(mask))
		n := uint64(sc.rawFreq[c])
		sc.Stats.Freq[c] = uint16(n)
		a += histClass[c].first * n
		b += histClass[c].second * n
	}
	return a, b
}

func (sc *Scratch) foldEntropyBins(base uint8, mask uint64, sum float64) float64 {
	for ; mask != 0; mask &= mask - 1 {
		c := base | uint8(bits.TrailingZeros64(mask))
		n := sc.rawFreq[c]
		sum += regionLogProducts[n&(regionLogLimit-1)]
	}
	return sum
}

// finishHistogram reduces only occupied buckets on ordinary fields. No
// counter can exceed n, so the 16-bit sums cannot carry into
// adjacent lanes on short fields. Keep the public histogram saturated,
// but never use those clipped values in derived statistics.
func (sc *Scratch) finishHistogram(n int) {
	st, freq := &sc.Stats, &sc.rawFreq
	if n <= 0xffff {
		var a, b uint64
		if (sc.regionLane || sc.actionEntropy) && n > 0 && n < regionLogLimit {
			if sc.lazyRawEntropy {
				a, b = sc.foldRegionBinsNoEntropy(0, st.RawByteMask[0], a, b)
				a, b = sc.foldRegionBinsNoEntropy(64, st.RawByteMask[1], a, b)
				if st.RawByteMask[2]|st.RawByteMask[3] != 0 {
					a, b = sc.foldRegionBinsNoEntropy(128, st.RawByteMask[2], a, b)
					a, b = sc.foldRegionBinsNoEntropy(192, st.RawByteMask[3], a, b)
				}
			} else {
				// Carry the floating-point sum through all occupied bytes in ascending order.
				var sum float64
				a, b, sum = sc.foldRegionBins(0, st.RawByteMask[0], a, b, sum)
				a, b, sum = sc.foldRegionBins(64, st.RawByteMask[1], a, b, sum)
				if st.RawByteMask[2]|st.RawByteMask[3] != 0 {
					a, b, sum = sc.foldRegionBins(128, st.RawByteMask[2], a, b, sum)
					a, b, sum = sc.foldRegionBins(192, st.RawByteMask[3], a, b, sum)
				}

				sc.cachedRawEntropy = max(0, fieldLog2[n]-sum/float64(n))
				sc.hasRawEntropy = true
			}
		} else {
			for w, m := range st.RawByteMask {
				for ; m != 0; m &= m - 1 {
					c := uint8(w<<6 | bits.TrailingZeros64(m))
					cnt := uint64(freq[c])
					st.Freq[c] = uint16(cnt)
					a += histClass[c].first * cnt
					b += histClass[c].second * cnt
				}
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

// Keep each term rounded before summation in byte order. In particular,
// a multiply-add here could change the last bit on FMA targets.
const regionLogLimit = 2048

var regionLogProducts = func() (t [regionLogLimit]float64) {
	for i := 1; i < len(t); i++ {
		t[i] = float64(i) * fieldLog2[i]
	}
	return t
}()

// CachedRawEntropy returns the raw Shannon entropy in bits per byte
// when it was reduced with the region histogram. A miss requires the
// caller to use its normal calculation. Read only in a region callback.
func (sc *Scratch) CachedRawEntropy() (float64, bool) {
	if sc.hasRawEntropy {
		return sc.cachedRawEntropy, true
	}
	if sc.lazyRawEntropy && !sc.Stats.ZeroSignalCertified {
		n := sc.Stats.BytesTotal
		if n > 0 && n < regionLogLimit {
			var sum float64
			sum = sc.foldEntropyBins(0, sc.Stats.RawByteMask[0], sum)
			sum = sc.foldEntropyBins(64, sc.Stats.RawByteMask[1], sum)
			if sc.Stats.RawByteMask[2]|sc.Stats.RawByteMask[3] != 0 {
				sum = sc.foldEntropyBins(128, sc.Stats.RawByteMask[2], sum)
				sum = sc.foldEntropyBins(192, sc.Stats.RawByteMask[3], sum)
			}
			sc.cachedRawEntropy = max(0, fieldLog2[n]-sum/float64(n))
			sc.hasRawEntropy = true
			return sc.cachedRawEntropy, true
		}
	}
	return 0, false
}
