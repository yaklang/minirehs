package ragel

import (
	"unicode"
	"unicode/utf8"
)

// jsonKeyProjection lives only for one token. It consumes the emitted
// spelling, so byte escapes and literal UTF-8 share the same fold.
type jsonKeyProjection struct {
	hash                               uint64
	pending                            [utf8.UTFMax]byte
	n                                  byte
	recover, changed, hashing, invalid bool
	otherEscape                        bool
}

func (k *jsonKeyProjection) fold(c byte) {
	if c < utf8.RuneSelf && k.n == 0 {
		k.hash = (k.hash ^ uint64(asciiLowerLUT[c])) * jsonFNVPrime
		return
	}
	k.pending[k.n] = c
	k.n++
	if !utf8.FullRune(k.pending[:k.n]) {
		return
	}
	v, n := utf8.DecodeRune(k.pending[:k.n])
	if n != int(k.n) || n == 1 {
		k.invalid, k.hashing = true, false
		return
	}
	n = utf8.EncodeRune(k.pending[:], unicode.ToLower(v))
	for _, b := range k.pending[:n] {
		k.hash = (k.hash ^ uint64(b)) * jsonFNVPrime
	}
	k.n = 0
}
