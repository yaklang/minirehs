package ragel

import (
	"bytes"
	"unicode/utf8"
)

// FoldMathText projects mathematical Latin letters and digits only after
// a second qualifying symbol. A lone symbol borrows the original input
// without reserving space or manufacturing provenance. The first span
// stays pending, so activation never restarts the decoder. When enabled,
// offsets map every emitted byte and the final boundary into the input.
// Reserve must provide independent storage with at least n bytes of capacity.
func FoldMathText(src, dst []byte, offsets []int32, trace bool, reserve func(int) []byte) ([]byte, []int32, int) {
	b, off, n, _ := projectMathText(src, dst, offsets, trace, reserve, false)
	return b, off, n
}

// FoldMathSpelling also preserves the sparse substitutions needed by
// a subscriber on the original spelling. No input buffer is retained.
func FoldMathSpelling(src, dst []byte, offsets []int32, trace bool, reserve func(int) []byte) ([]byte, []int32, int, *SpellingTape) {
	return projectMathText(src, dst, offsets, trace, reserve, trace)
}

func projectMathText(src, dst []byte, offsets []int32, trace bool, reserve func(int) []byte, retain bool) ([]byte, []int32, int, *SpellingTape) {
	var edits *SpellingTape
	var firstRune rune
	first, base, count := 0, 0, 0
	var pending byte
	for i := 0; i+3 < len(src); {
		n := bytes.IndexByte(src[i:len(src)-3], 0xf0)
		if n < 0 {
			break
		}
		i += n
		if src[i+1] != 0x9d {
			i++
			continue
		}
		c, width := utf8.DecodeRune(src[i : i+4])
		if width != 4 || !(c >= 0x1d400 && c <= 0x1d6a3 || c >= 0x1d7ce && c <= 0x1d7ff) {
			i++
			continue
		}
		b, _, _ := morphFoldRune(uint32(c))
		count++
		if count == 1 {
			first, pending, firstRune = i, b, c
			i += 4
			continue
		}
		if count == 2 {
			if retain {
				edits = &SpellingTape{width: len(src)}
				edits.record(first, firstRune)
			}
			if reserve != nil {
				dst = reserve(len(src))
			}
			if cap(dst) < len(src) {
				dst = make([]byte, 0, len(src))
			} else {
				dst = dst[:0]
			}
			if trace {
				if cap(offsets) < len(src)+1 {
					offsets = make([]int32, 0, len(src)+1)
				} else {
					offsets = offsets[:0]
				}
				offsets = mathOrigins(offsets, 0, first+1)
			}
			dst = append(dst, src[:first]...)
			dst = append(dst, pending)
			base = first + 4
		}
		if edits != nil {
			edits.record(i, c)
		}
		dst = append(dst, src[base:i]...)
		dst = append(dst, b)
		if trace {
			offsets = mathOrigins(offsets, base, i+1)
		}
		i += 4
		base = i
	}
	if count < 2 {
		return src, nil, 0, nil
	}
	if trace {
		offsets = mathOrigins(offsets, base, len(src)+1)
	}
	return append(dst, src[base:]...), offsets, count, edits
}

func mathOrigins(dst []int32, from, to int) []int32 {
	for i := from; i < to; i++ {
		dst = append(dst, int32(i))
	}
	return dst
}
