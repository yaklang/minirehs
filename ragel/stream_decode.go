package ragel

import (
	"bytes"
	"encoding/base64"
	"math"
	"unicode"
	"unicode/utf8"
)

const (
	decLookaheadLag   = 384
	decodeLookahead   = 1080
	decodeStageBufCap = 2048
)

// ==================== Incremental UTF-8 DFA (Bjoern Hoehrmann) ====================

// Maps byte -> character class; exact equivalence to utf8.Valid.
var utf8DFAClass = [256]uint8{
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
	7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
	8, 8, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
	10, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 3, 3, 11, 6, 6, 6, 5, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
}

var utf8DFATrans = [108]uint8{
	0, 12, 24, 36, 60, 96, 84, 12, 12, 12, 48, 72,
	12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
	12, 0, 12, 12, 12, 12, 12, 0, 12, 0, 12, 12,
	12, 24, 12, 12, 12, 12, 12, 24, 12, 24, 12, 12,
	12, 12, 12, 12, 12, 12, 12, 24, 12, 12, 12, 12,
	12, 24, 12, 12, 12, 12, 12, 12, 12, 24, 12, 12,
	12, 12, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
	12, 36, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
	12, 36, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
}

func stepUTF8State(state uint8, b byte) uint8 {
	if b < 0x80 && state == 0 {
		return 0
	}
	if state == 12 {
		return 12
	}
	cls := utf8DFAClass[b]
	return utf8DFATrans[state+cls]
}

// ==================== Online 12-d N-gram Sketch Accumulator ====================

type sketchAccum struct {
	cnt int
	b0  byte
	b1  byte
	g3  uint64
	acc [12]float32
}

func (sa *sketchAccum) reset() {
	sa.cnt = 0
	sa.b0 = 0
	sa.b1 = 0
	sa.g3 = 0
	sa.acc = [12]float32{}
}

func (sa *sketchAccum) pushWarmup(lb byte) {
	switch sa.cnt {
	case 0:
		sa.b0 = lb
		sa.cnt = 1
	case 1:
		sa.b1 = lb
		sa.cnt = 2
	default:
		sa.g3 = (uint64(sa.b0) << 16) | (uint64(sa.b1) << 8) | uint64(lb)
		sa.cnt = 3
	}
}

// The only factors are +1 and -1, so both gram weights remain exact.
// Keep the choice branchless. Reinterpreting float bits here forces
// per-gram heap escapes under Go 1.23 address instrumentation.
func signedGram(weight float32, bit uint64) float32 {
	return weight * float32(1-2*int32(bit&1))
}

func sketchHash3(g uint64) uint64 {
	h := (g ^ 0x517cc1b727220a95) * 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	return h ^ h>>31
}

func sketchHash4(g uint64) uint64 {
	h := (g ^ 0x9e3779b97f4a7c15) * 0x94d049bb133111eb
	return h ^ h>>29
}

func (sa *sketchAccum) push(rawByte byte) {
	lb := asciiLowerLUT[rawByte]
	if sa.cnt < 3 {
		sa.pushWarmup(lb)
		return
	}
	h := sketchHash3(sa.g3)
	sa.acc[h%12] += signedGram(1, h>>5)
	g4 := sa.g3<<8 | uint64(lb)
	h4 := sketchHash4(g4)
	sa.acc[h4%12] += signedGram(.75, h4>>6)
	sa.g3 = g4 & 0xffffff
	sa.cnt++
}

// At most seven quarters per byte. Beyond the exact float32 integer
// range even regrouping two contributions can affect the result.
const exactSketchBytes = (1 << 24) / 7

func (sa *sketchAccum) pushSlice(src []byte) {
	if len(src) >= 12 && sa.cnt <= exactSketchBytes-len(src) {
		for sa.cnt < 3 {
			sa.pushWarmup(asciiLowerLUT[src[0]])
			src = src[1:]
		}
		g := sa.g3
		n := len(src)
		sa.cnt += n &^ 3
		// Separate 3-gram and 4-gram unit accumulators avoid store-forwarding
		// stalls and replace per-gram weighted multiplies with +-1 deltas.
		var q3a, q4a, q3b, q4b [12]int32
		i := 0
		for ; i+8 <= n; i += 8 {
			b := src[i : i+8 : i+8]
			w := uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
				uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
			lo := w & 0x7f7f7f7f7f7f7f7f
			up := (^w & 0x8080808080808080) & (lo + 0x3f3f3f3f3f3f3f3f) &^ (lo + 0x2525252525252525)
			w |= up >> 2

			hi := g<<32 | (w >> 32)
			h0 := sketchHash3(hi >> 32 & 0xffffff)
			k0 := sketchHash4(hi >> 24 & 0xffffffff)
			q3a[h0%12] += 1 - int32((h0>>4)&2)
			q4a[k0%12] += 1 - int32((k0>>5)&2)

			h1 := sketchHash3(hi >> 24 & 0xffffff)
			k1 := sketchHash4(hi >> 16 & 0xffffffff)
			q3b[h1%12] += 1 - int32((h1>>4)&2)
			q4b[k1%12] += 1 - int32((k1>>5)&2)

			h2 := sketchHash3(hi >> 16 & 0xffffff)
			k2 := sketchHash4(hi >> 8 & 0xffffffff)
			q3a[h2%12] += 1 - int32((h2>>4)&2)
			q4a[k2%12] += 1 - int32((k2>>5)&2)

			h3 := sketchHash3(hi >> 8 & 0xffffff)
			k3 := sketchHash4(hi & 0xffffffff)
			q3b[h3%12] += 1 - int32((h3>>4)&2)
			q4b[k3%12] += 1 - int32((k3>>5)&2)

			lo64 := hi<<32 | (w & 0xffffffff)
			h4 := sketchHash3(lo64 >> 32 & 0xffffff)
			k4 := sketchHash4(lo64 >> 24 & 0xffffffff)
			q3a[h4%12] += 1 - int32((h4>>4)&2)
			q4a[k4%12] += 1 - int32((k4>>5)&2)

			h5 := sketchHash3(lo64 >> 24 & 0xffffff)
			k5 := sketchHash4(lo64 >> 16 & 0xffffffff)
			q3b[h5%12] += 1 - int32((h5>>4)&2)
			q4b[k5%12] += 1 - int32((k5>>5)&2)

			h6 := sketchHash3(lo64 >> 16 & 0xffffff)
			k6 := sketchHash4(lo64 >> 8 & 0xffffffff)
			q3a[h6%12] += 1 - int32((h6>>4)&2)
			q4a[k6%12] += 1 - int32((k6>>5)&2)

			h7 := sketchHash3(lo64 >> 8 & 0xffffff)
			k7 := sketchHash4(lo64 & 0xffffffff)
			q3b[h7%12] += 1 - int32((h7>>4)&2)
			q4b[k7%12] += 1 - int32((k7>>5)&2)

			g = lo64 & 0xffffff
		}
		if i+4 <= n {
			b := src[i : i+4 : i+4]
			w := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			lo := w & 0x7f7f7f7f
			up := (^w & 0x80808080) & (lo + 0x3f3f3f3f) &^ (lo + 0x25252525)
			w |= up >> 2

			hi := g<<32 | uint64(w)
			h0 := sketchHash3(hi >> 32 & 0xffffff)
			k0 := sketchHash4(hi >> 24 & 0xffffffff)
			q3a[h0%12] += 1 - int32((h0>>4)&2)
			q4a[k0%12] += 1 - int32((k0>>5)&2)

			h1 := sketchHash3(hi >> 24 & 0xffffff)
			k1 := sketchHash4(hi >> 16 & 0xffffffff)
			q3b[h1%12] += 1 - int32((h1>>4)&2)
			q4b[k1%12] += 1 - int32((k1>>5)&2)

			h2 := sketchHash3(hi >> 16 & 0xffffff)
			k2 := sketchHash4(hi >> 8 & 0xffffffff)
			q3a[h2%12] += 1 - int32((h2>>4)&2)
			q4a[k2%12] += 1 - int32((k2>>5)&2)

			h3 := sketchHash3(hi >> 8 & 0xffffff)
			k3 := sketchHash4(hi & 0xffffffff)
			q3b[h3%12] += 1 - int32((h3>>4)&2)
			q4b[k3%12] += 1 - int32((k3>>5)&2)

			g = hi & 0xffffff
			i += 4
		}
		sa.g3 = g & 0xffffff
		for j := range sa.acc {
			sa.acc[j] += float32((q3a[j]+q3b[j])*4+(q4a[j]+q4b[j])*3) * .25
		}
		src = src[i:]
	}
	for _, b := range src {
		sa.push(b)
	}
}

func (sa *sketchAccum) bins() (acc [12]float32) {
	if sa.cnt == 0 {

		return
	}
	if sa.cnt < 3 {

		h := uint64(0x9e3779b97f4a7c15)
		h = (h ^ uint64(sa.b0)) * 0xbf58476d1ce4e5b9
		if sa.cnt == 2 {
			h = (h ^ uint64(sa.b1)) * 0xbf58476d1ce4e5b9
		}
		b := int(h % 12)
		if (h>>4)&1 == 0 {
			acc[b] = 1.0
		} else {
			acc[b] = -1.0
		}
		return
	}
	acc = sa.acc
	h := sketchHash3(sa.g3)
	bucket := int(h % 12)
	acc[bucket] += signedGram(1.0, h>>5)
	return
}

func (sa *sketchAccum) finish(dst *[12]float32) {
	normalizeSketch(dst, sa.bins())
}

func normalizeSketch(dst *[12]float32, acc [12]float32) {
	var sq float64
	for i := 0; i < 12; i++ {
		x := acc[i]
		sq += float64(x * x)
	}
	if sq > 1e-12 {
		inv := float32(1.0 / math.Sqrt(sq))
		for i := 0; i < 12; i++ {
			acc[i] *= inv
		}
	}
	*dst = acc
}

// ==================== 24-Byte Window Entropy LUTs ====================

var (
	winEntropyLog2_24   = math.Log2(24.0)
	winEntropyCLog2CLUT [25]float64
)

func init() {
	for i := 2; i < len(winEntropyCLog2CLUT); i++ {
		winEntropyCLog2CLUT[i] = float64(i) * math.Log2(float64(i))
	}
}

func computeWin24Entropy(seg []byte) float64 {
	var f [256]uint8
	return computeWin24EntropyBuf(seg, &f)
}

func computeWin24EntropyBuf(seg []byte, f *[256]uint8) float64 {
	_ = seg[23]
	// Count both bytes before compacting first occurrences in input order.
	// Read f[y] after updating f[x] in case x == y. Previous counts are
	// 0..23, so only zero underflows. nt never exceeds 24, making the
	// 5-bit indices bounds-check free without changing their values.
	var touched [32]byte
	nt := 0
	for j := 0; j < 24; j += 2 {
		x, y := seg[j], seg[j+1]
		ax := f[x]
		f[x] = ax + 1
		ay := f[y]
		f[y] = ay + 1
		touched[nt&31] = x
		nt += int((ax - 1) >> 7)
		touched[nt&31] = y
		nt += int((ay - 1) >> 7)
	}
	var sum float64
	for k := 0; k < nt; k++ {
		b := touched[k&31]
		c := f[b]
		f[b] = 0
		sum += winEntropyCLog2CLUT[c] // 1 * log2(1) == 0
	}
	// Explicit float64() rounding barrier forbids FMA fusion (Go fuses x*y±z on arm64/ppc64/s390x),
	// keeping Pure-Go bit-exact with the C99 path compiled with -ffp-contract=off on every GOARCH.
	h := winEntropyLog2_24 - float64(sum*(1.0/24.0))
	if h < 0 {
		h = 0
	}
	return h
}

// ==================== Streaming Multi-Layer Transducer & Base64 Peek ====================

var (
	// Plan constructors may run in package variable initializers, before
	// any init functions. Their folded alphabets must already be valid.
	asciiLowerLUT = func() (table [256]byte) {
		for i := range table {
			b := byte(i)
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			table[i] = b
		}
		return
	}()
	escapeCandLUT [256]bool
	// In an active decoder, additional bytes can continue an escape
	// or depend on lookbehind. Matches ragel_sd_lead in the C kernel.
	decodeLead [256]uint8
)

func init() {
	for i := 0; i < 256; i++ {
		b := byte(i)
		switch b {
		case 0, '%', '\\', '&', '/', '$', '<',
			0xc0, 0xc1, 0xc4, 0xe0, 0xe2, 0xe5, 0xef, 0xf0,
			'0', '\'', '"':
			escapeCandLUT[i] = true
			decodeLead[i] = 1
		case '*', '\t', '\r', '\n', '+':
			decodeLead[i] = 1
		}
	}
}

func unhexByte(b byte) int {
	v := syntaxBytes[b].hex
	if v >= 16 {
		return -1
	}
	return int(v)
}

func isHexByte(b byte) bool { return syntaxBytes[b].hex < 16 }

func isWordByteASCII(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isAlphaASCII(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func hasPrefixFoldBytes(s []byte, p string) bool {
	if len(s) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if asciiLowerLUT[s[i]] != p[i] {
			return false
		}
	}
	return true
}

func hasUTF8NormAt(src []byte, i, n int) bool {
	b := src[i]
	switch b {
	case 0xc0, 0xc1:
		return i+1 < n && src[i+1] >= 0x80 && src[i+1] <= 0xbf
	case 0xc4:
		return i+1 < n && (src[i+1] == 0x8a || src[i+1] == 0x8d)
	case 0xe0:
		return i+2 < n && src[i+1] == 0x80 && src[i+2] >= 0x80 && src[i+2] <= 0xbf
	case 0xe2:
		if i+2 < n && src[i+1] == 0x80 {
			b3 := src[i+2]
			return (b3 >= 0x8b && b3 <= 0x8f) || (b3 >= 0xaa && b3 <= 0xae)
		}
	case 0xe5:
		return i+2 < n && src[i+1] == 0x98 && (src[i+2] == 0x8a || src[i+2] == 0x8d)
	case 0xef:
		return i+2 < n && ((src[i+1] == 0xbf && src[i+2] == 0xbd) || (src[i+1] == 0xbb && src[i+2] == 0xbf) ||
			(src[i+1] == 0xbc && (src[i+2] == 0x8e || src[i+2] == 0x8f || src[i+2] == 0x9c || src[i+2] == 0x9e)))
	case 0xf0:
		return i+3 < n && src[i+1] == 0x80 && src[i+2] == 0x80 && src[i+3] >= 0x80 && src[i+3] <= 0xbf
	}
	return false
}

// hasEscapeTriggerAt checks whether src[i:] starts a decodable escape or
// normalization sequence so ordinary text never prematurely arms multi-layer
// decoding.
func hasEscapeTriggerAt(tbl *splitPrefixTable, src []byte, i, n int) bool {
	switch src[i] {
	case 0:
		return true
	case 0xc0, 0xc1, 0xc4, 0xe0, 0xe2, 0xe5, 0xef, 0xf0:
		return hasUTF8NormAt(src, i, n)
	case '0':
		return i+7 < n && (src[i+1]|0x20) == 'x' && src[i+2] == '2' && (src[i+3]|0x20) == 'e' &&
			src[i+4] == '0' && (src[i+5]|0x20) == 'x' && src[i+6] == '2' && (src[i+7]|0x20) == 'e'
	case '\'', '"':
		return n < 512 && i > 0 && i+1 < n && src[i+1] == src[i] &&
			(isAlphaASCII(src[i-1]) || src[i-1] == '/' || src[i-1] == '*')
	case '<':
		return i > 0 && i+2 < n && isAlphaASCII(src[i-1]) && src[i+2] == '>' &&
			(src[i+1] == 'x' || src[i+1] == 'y' || src[i+1] == 'z' || src[i+1] == 'X')
	case '%':
		return i+2 < n && ((isHexByte(src[i+1]) && isHexByte(src[i+2])) ||
			src[i+1] == 'u' || src[i+1] == 'U' ||
			matchPercentAlias(tbl, src[i:n]) != nil)
	case '\\':
		if i+1 < n {
			nx := src[i+1]
			if nx == '"' {
				return (i > 0 && (src[i-1] == '=' || src[i-1] == '<' || src[i-1] == '(')) ||
					(i+2 < n && (src[i+2] == '<' || src[i+2] == '>' || src[i+2] == '=' || src[i+2] == ';' || src[i+2] == ',')) ||
					(i+5 < n && src[i+2] == ' ' && ((src[i+3]|0x20) == 'o' && (src[i+4]|0x20) == 'r' && src[i+5] == ' '))
			}
			if nx == '/' {
				return (i > 0 && src[i-1] == '<') ||
					(i >= 2 && src[i-1] == ':' && i+3 < n && src[i+2] == '\\' && src[i+3] == '/')
			}
			if nx == '0' && i > 0 && i+2 < n && isAlphaASCII(src[i-1]) && isAlphaASCII(src[i+2]) {
				return true
			}
			if nx == '\\' && i+2 < n && (isAlphaASCII(src[i+2]) || src[i+2] == '/') {
				return true
			}
			if i+5 < n && isHexByte(nx) && isHexByte(src[i+2]) && src[i+3] == '\\' && isHexByte(src[i+4]) && isHexByte(src[i+5]) {
				return true
			}
			if i+2 < n && (nx == 'x' || nx == 'X' || nx == 'u' || nx == 'U' || (nx >= '0' && nx <= '7')) {
				return true
			}
			if isAlphaASCII(nx) && n < 512 && i > 0 && (src[i-1] == '{' || src[i-1] == ',' || (i >= 2 && src[i-2] == '<')) {
				return true
			}
		}
	case '&':
		if i+3 < n {
			_, adv := decodeHTMLEntity(src[i:n])
			return adv > 0
		}
	case '/':
		if i+3 < n && src[i+1] == '*' {
			if src[i+2] == '!' {
				if src[i+3] == ' ' {
					return i+4 < n && src[i+4] >= '0' && src[i+4] <= '9'
				}
				return src[i+3] != '\n' && src[i+3] != '\r' && src[i+3] != '*'
			}
			return (src[i+2] == '*' && src[i+3] == '/') || (i > 0 && isWordByteASCII(src[i-1]))
		}
	case '$':
		if i+4 < n && src[i+1] == '{' {
			nx := src[i+2]
			return nx == '$' || nx == ':' || nx == 'l' || nx == 'L' || nx == 'u' || nx == 'U' || nx == 'e' || nx == 'E'
		}
	}
	return false
}

type decodeStageBuf struct {
	data    []byte
	rawFrom []int32
	rawTo   []int32
	head    int
	tail    int

	history [2 * decodeTrail]byte
	saved   uint8
}

func (sb *decodeStageBuf) reset() {
	sb.head, sb.tail, sb.saved = 0, 0, 0
}

// Reserve room for the four-byte emit path and the ten-byte history,
// including when reset constructs a decoder outside of Scratch.
func decodeStageCapacity(limit int) int {
	return min(limit, decodeStageBufCap-16) + 16
}

func (sb *decodeStageBuf) ensure(capBytes int) {
	if cap(sb.data) < capBytes {
		sb.data = make([]byte, capBytes)
		sb.rawFrom = make([]int32, capBytes)
		sb.rawTo = make([]int32, capBytes)
	}
}

func (sb *decodeStageBuf) push(b byte, rf, rt int32) {
	if sb.tail >= len(sb.data) {
		sb.compact()
		if sb.tail >= len(sb.data) {
			return
		}
	}
	sb.data[sb.tail] = b
	sb.rawFrom[sb.tail] = rf
	sb.rawTo[sb.tail] = rt
	sb.tail++
}

// The next decoder stage never mutates the producer's output. Borrow
// the last ten bytes directly until a compaction consumes part of them.
const decodeTrail = 10

func (sb *decodeStageBuf) trail() []byte {
	if sb.tail >= decodeTrail {
		return sb.data[sb.tail-decodeTrail : sb.tail]
	}
	if sb.saved == 0 {
		return sb.data[:sb.tail]
	}
	return sb.trailAfterDrain()
}

func (sb *decodeStageBuf) trailAfterDrain() []byte {
	n := int(sb.saved)
	copy(sb.history[n:], sb.data[:sb.tail])
	return sb.history[n+sb.tail-decodeTrail : n+sb.tail]
}

func (sb *decodeStageBuf) compact() {
	if sb.head == 0 {
		return
	}
	rem := sb.tail - sb.head
	// A single variable-length conversion may empty the queue. Save
	// only the consumed suffix needed for lookbehind. Keeping it live
	// in the queue would shift subsequent drain and strip decisions.
	// The full queue always has room for at least decodeTrail bytes.
	if rem < decodeTrail {
		sb.saved = uint8(copy(sb.history[:], sb.data[sb.tail-decodeTrail:sb.head]))
	}
	if rem > 0 {
		copy(sb.data[:rem], sb.data[sb.head:sb.tail])
		copy(sb.rawFrom[:rem], sb.rawFrom[sb.head:sb.tail])
		copy(sb.rawTo[:rem], sb.rawTo[sb.head:sb.tail])
	}
	sb.head = 0
	sb.tail = rem
}

type stage0State struct {
	inCSSHexRun       bool
	tagOpenAge        int
	lastOutByte       byte
	hasLastOut        bool
	seenSpace         bool
	queryPlusChecked  bool
	convertQueryPlus  bool
	shortFlagsChecked bool
	stripDelimSplit   bool
	stripDoubledBS    bool
	stripEmptyQuotes  bool
	stripEscBraces    bool
}

func (s *stage0State) reset() {
	*s = stage0State{tagOpenAge: -1}
}

func isSafeJSONUniCodepoint(cp uint16) bool {
	if cp < 0x80 {
		b := byte(cp)
		return b >= 0x20 && b < 0x7f && !isAlphaASCII(b) && !(b >= '0' && b <= '9') &&
			b != '_' && b != '"' && b != '\'' && b != '`' && b != '\\'
	}
	if cp < 0x00a0 || cp == 0x00ad || cp == 0x061c || cp == 0x180e ||
		(cp >= 0x2000 && cp <= 0x200f) || (cp >= 0x2028 && cp <= 0x206f) || cp >= 0xd800 {
		return false
	}
	return true
}

func observeEscapeFlagsAt(buf []byte, i int) DecodeFlags {
	n := len(buf)
	b := buf[i]
	var flags DecodeFlags
	if b == '%' {
		if i+2 < n {
			h1, h2 := unhexByte(buf[i+1]), unhexByte(buf[i+2])
			if h1 >= 0 && h2 >= 0 {
				flags |= DecodeFlagPercentHex
				isAngleTagIdent := ((i > 0 && buf[i-1] == '<') || (i >= 2 && buf[i-2] == '<' && buf[i-1] == '/')) &&
					i+3 < n && isAlphaASCII(buf[i+1]) && isAlphaASCII(buf[i+2]) && isAlphaASCII(buf[i+3])
				if !isAngleTagIdent && (buf[i+1] != '2' || buf[i+2] != '5') {
					flags |= DecodeFlagPercentNon25
				}
				dec := byte((h1 << 4) | h2)
				if isAlphaASCII(dec) || (dec >= '0' && dec <= '9') {
					flags |= DecodeFlagPercentAlnum
				}
				if buf[i+1] == '2' && buf[i+2] == '5' && i+4 < n {
					h3, h4 := unhexByte(buf[i+3]), unhexByte(buf[i+4])
					if h3 >= 0 && h4 >= 0 {
						d2 := byte((h3 << 4) | h4)
						if d2 != ' ' && d2 != '$' && d2 != '%' {
							flags |= DecodeFlagDoublePctDelim
						}
					}
				}
			} else if (buf[i+1] == 'u' || buf[i+1] == 'U') && i+5 < n {
				if isHexByte(buf[i+2]) && isHexByte(buf[i+3]) && isHexByte(buf[i+4]) && isHexByte(buf[i+5]) {
					flags |= DecodeFlagPercentU
				}
			}
		}
	} else if b == '\\' {
		if i+5 < n && (buf[i+1] == 'u' || buf[i+1] == 'U') {
			u0, u1, u2, u3 := unhexByte(buf[i+2]), unhexByte(buf[i+3]), unhexByte(buf[i+4]), unhexByte(buf[i+5])
			if u0 < 0 || u1 < 0 || u2 < 0 || u3 < 0 {
				flags |= DecodeFlagUnsafeUnicodeEsc
			} else {
				cp := uint16((u0 << 12) | (u1 << 8) | (u2 << 4) | u3)
				if !isSafeJSONUniCodepoint(cp) {
					flags |= DecodeFlagUnsafeUnicodeEsc
				}
			}
		}
	}
	return flags
}

func scanDecodeFlagsRange(buf []byte, start int) DecodeFlags {
	if start < 0 {
		start = 0
	}
	var flags DecodeFlags
	for i := start; i < len(buf); i++ {
		if buf[i] == '%' || buf[i] == '\\' {
			flags |= observeEscapeFlagsAt(buf, i)
		}
	}
	return flags
}

func computeShortStripFlags(src []byte) (delimSplit, dblBS, emptyQ, escBraces bool) {
	n := len(src)
	if n < 10 || n >= 512 {
		return false, false, false, false
	}
	if src[0] != '{' && src[0] != '[' && bytes.Count(src, []byte(`\",\"`)) >= 2 {
		delimSplit = true
	}
	if bytes.Contains(src, []byte(`$\{`)) && bytes.Contains(src, []byte(`::`)) {
		escBraces = true
	}
	if bytes.IndexAny(src, ";|&{") >= 0 {
		if bytes.Count(src, []byte(`\\`)) >= 4 {
			dblBS = true
		}
		if bytes.Contains(src, []byte(`''`)) || bytes.Contains(src, []byte(`""`)) {
			emptyQ = true
		}
	}
	return
}

type compiledPercentAlias struct {
	p1    [2]byte
	p2    [2]byte
	out   byte
	p1Hex bool
}

type percentAliasTable struct {
	count    uint8
	leadMask [4]uint64
	entries  [MaxPercentAliases]compiledPercentAlias
}

type splitPrefixTable struct {
	lenMask    uint32
	count      uint8
	words      [32][16]byte // words[i][0] = len (1..15), words[i][1:1+len] = lowercase ASCII
	b64Pfx     [3]byte
	b64PfxLen  uint8
	pctAliases percentAliasTable
}

func (p *Program) b64PriorityPrefix() ([3]byte, uint8) {
	if p == nil || p.splitPrefixes == nil {
		return [3]byte{}, 0
	}
	return p.splitPrefixes.b64Pfx, p.splitPrefixes.b64PfxLen
}

func matchPercentAlias(tbl *splitPrefixTable, src []byte) *compiledPercentAlias {
	if tbl == nil || tbl.pctAliases.count == 0 || len(src) < 6 || src[0] != '%' || src[3] != '%' {
		return nil
	}
	c1 := asciiLowerLUT[src[1]]
	if tbl.pctAliases.leadMask[c1>>6]&(uint64(1)<<(c1&63)) == 0 {
		return nil
	}
	c2 := asciiLowerLUT[src[2]]
	c4 := asciiLowerLUT[src[4]]
	c5 := asciiLowerLUT[src[5]]
	for idx := uint8(0); idx < tbl.pctAliases.count; idx++ {
		e := &tbl.pctAliases.entries[idx]
		if e.p1[0] == c1 && e.p1[1] == c2 && e.p2[0] == c4 && e.p2[1] == c5 {
			return e
		}
	}
	return nil
}

func compileSplitPrefixTable(prefixes []string) *splitPrefixTable {
	var t splitPrefixTable
	if pfx, ok := Base64PriorityPrefix(); ok {
		t.b64Pfx = pfx
		t.b64PfxLen = 3
	}
	if aliases := defaultPctAliasTable.Load(); aliases != nil {
		t.pctAliases = *aliases
	}
	for _, raw := range prefixes {
		if len(raw) == 0 || len(raw) > 15 {
			continue
		}
		var norm [15]byte
		valid := true
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if c < 'a' || c > 'z' {
				valid = false
				break
			}
			norm[i] = c
		}
		if !valid {
			continue
		}
		dup := false
		for j := uint8(0); j < t.count; j++ {
			if int(t.words[j][0]) == len(raw) && string(t.words[j][1:1+len(raw)]) == string(norm[:len(raw)]) {
				dup = true
				break
			}
		}
		if dup || int(t.count) >= len(t.words) {
			continue
		}
		t.words[t.count][0] = byte(len(raw))
		copy(t.words[t.count][1:], norm[:len(raw)])
		t.lenMask |= 1 << uint(len(raw))
		t.count++
	}
	if t.count == 0 && t.b64PfxLen == 0 && t.pctAliases.count == 0 {
		return nil
	}
	return &t
}

// isSplitPrefixAt checks whether embedded tab/CR/LF bytes before ':' sit inside
// a caller-declared prefix in tbl. Mirrors sd_is_split_prefix_at bit-for-bit.
func isSplitPrefixAt(tbl *splitPrefixTable, prevBytes []byte, src []byte) bool {
	if tbl == nil || tbl.count == 0 {
		return false
	}
	if len(prevBytes) == 0 || !isAlphaASCII(prevBytes[len(prevBytes)-1]) {
		return false
	}
	var word [16]byte
	back := len(prevBytes)
	for back > 0 && len(prevBytes)-back < 10 && isAlphaASCII(prevBytes[back-1]) {
		back--
	}
	wl := 0
	for k := back; k < len(prevBytes) && wl < 15; k++ {
		word[wl] = asciiLowerLUT[prevBytes[k]]
		wl++
	}
	j := 0
	foundColon := false
	n := len(src)
	for j < n && j < 24 && wl < 15 {
		c := src[j]
		if c == '\t' || c == '\r' || c == '\n' {
			j++
			continue
		}
		if c == ':' {
			foundColon = true
			break
		}
		if isAlphaASCII(c) {
			word[wl] = asciiLowerLUT[c]
			wl++
			j++
			continue
		}
		break
	}
	if !foundColon || wl <= 0 || wl > 15 {
		return false
	}
	if tbl.lenMask&(1<<uint(wl)) == 0 {
		return false
	}
	for idx := uint8(0); idx < tbl.count; idx++ {
		entry := &tbl.words[idx]
		if int(entry[0]) == wl {
			eq := true
			for k := 0; k < wl; k++ {
				if entry[1+k] != word[k] {
					eq = false
					break
				}
			}
			if eq {
				return true
			}
		}
	}
	return false
}

func cssHexEscapeAt(src []byte) (byte, int, bool) {
	if len(src) < 3 || src[0] != '\\' {
		return 0, 0, false
	}
	h1, h2 := unhexByte(src[1]), unhexByte(src[2])
	if h1 < 0 || h2 < 0 {
		return 0, 0, false
	}
	val := byte((h1 << 4) | h2)
	if val < 0x20 || val > 0x7e {
		return 0, 0, false
	}
	adv := 3
	if len(src) > 3 && src[3] == ' ' {
		adv = 4
	}
	return val, adv, true
}

func countConsecutiveCSSHex(src []byte) int {
	cnt := 0
	pos := 0
	for pos < len(src) && cnt < 4 {
		_, adv, ok := cssHexEscapeAt(src[pos:])
		if !ok {
			break
		}
		cnt++
		pos += adv
	}
	return cnt
}

func decodeHTMLEntity(s []byte) (byte, int) {
	if len(s) >= 4 && s[1] == '#' {
		if s[2] == 'x' || s[2] == 'X' {
			j := 3
			for j < len(s) && j < 40 && s[j] == '0' {
				j++
			}
			sigStart := j
			val := 0
			for j < len(s) && j-sigStart < 6 && s[j] != ';' {
				h := unhexByte(s[j])
				if h < 0 {
					break
				}
				if val < 0x10000 {
					val = (val << 4) | h
				}
				j++
			}
			if j > 3 && val > 0 && val < 128 {
				if j < len(s) && s[j] == ';' {
					return byte(val), j + 1
				}
				if j >= 5 && (j == len(s) || !isAlphaASCII(s[j])) {
					return byte(val), j
				}
			}
			return 0, 0
		}
		j := 2
		for j < len(s) && j < 40 && s[j] == '0' {
			j++
		}
		sigStart := j
		val := 0
		for j < len(s) && j-sigStart < 6 && s[j] != ';' {
			if s[j] < '0' || s[j] > '9' {
				break
			}
			if val < 100000 {
				val = val*10 + int(s[j]-'0')
			}
			j++
		}
		if j > 2 && val > 0 && val < 128 {
			if j < len(s) && s[j] == ';' {
				return byte(val), j + 1
			}
			if j >= 4 && (j == len(s) || !isAlphaASCII(s[j])) {
				return byte(val), j
			}
		}
		return 0, 0
	}
	switch {
	case hasPrefixFoldBytes(s, "&lt;"):
		return '<', 4
	case hasPrefixFoldBytes(s, "&gt;"):
		return '>', 4
	case hasPrefixFoldBytes(s, "&amp;"):
		return '&', 5
	case hasPrefixFoldBytes(s, "&quot;"):
		return '"', 6
	case hasPrefixFoldBytes(s, "&apos;"):
		return '\'', 6
	case hasPrefixFoldBytes(s, "&tab;"):
		return '\t', 5
	case hasPrefixFoldBytes(s, "&newline;"):
		return '\n', 9
	case hasPrefixFoldBytes(s, "&comma;"):
		return ',', 7
	case hasPrefixFoldBytes(s, "&colon;"):
		return ':', 7
	case hasPrefixFoldBytes(s, "&sol;"):
		return '/', 5
	case hasPrefixFoldBytes(s, "&lpar;"):
		return '(', 6
	case hasPrefixFoldBytes(s, "&rpar;"):
		return ')', 6
	}
	return 0, 0
}

func unrollLookupChar(s []byte) (byte, int) {
	limit := len(s)
	if limit > 36 {
		limit = 36
	}
	end := -1
	for i := 2; i < limit; i++ {
		if s[i] == '$' && i+1 < limit && s[i+1] == '{' {
			return 0, 0
		}
		if s[i] == '}' {
			end = i
			break
		}
	}
	if end < 4 {
		return 0, 0
	}
	inner := s[2:end]
	if len(inner) == 7 && inner[5] == ':' &&
		isAlphaASCII(inner[0]) && isAlphaASCII(inner[1]) && isAlphaASCII(inner[2]) &&
		isAlphaASCII(inner[3]) && isAlphaASCII(inner[4]) {
		return inner[6], end + 1
	}
	for i := 0; i+2 < len(inner); i++ {
		if inner[i] == ':' && inner[i+1] == '-' && i+3 == len(inner) {
			return inner[i+2], end + 1
		}
	}
	return 0, 0
}

// decodeStepResult describes the output of decoding at src[0..].
type decodeStepResult struct {
	consumed  int
	emitLen   int
	emit      [3]byte
	changed   bool
	inCSSHex  bool
	isComment bool // true if commentHits already incremented
	nonURL    bool
}

// decodeOneStep decodes a single escape or normalized token at src[0:].
// prevTrail holds up to 10 recently emitted bytes for lookbehind checks.
// Each of the three queues inlines the decodeLead == 0 case. It emits
// one folded byte, ends a CSS hex run and preserves the input endpoints.
// Keep the drain points and tag age transitions identical in both paths.
func decodeOneStep(
	splitPrefixes *splitPrefixTable,
	src []byte,
	prevTrail []byte,
	pass int,
	convertQueryPlus, stripDelimSplit, stripDoubledBS, stripEmptyQuotes, stripEscBraces bool,
	inCSSHexRun bool,
	tagOpenAge int,
	stats *StreamStats,
) decodeStepResult {
	n := len(src)
	b := src[0]
	var res decodeStepResult
	if decodeLead[b] == 0 {
		res.consumed, res.emitLen, res.emit[0] = 1, 1, asciiLowerLUT[b]
		return res
	}
	res.nonURL = true
	var lastByte byte
	hasLast := len(prevTrail) > 0
	if hasLast {
		lastByte = prevTrail[len(prevTrail)-1]
	}

	if b == 0 {
		stats.NullBytes++
		res.consumed = 1
		res.emitLen = 1
		res.emit[0] = ' '
		res.changed = true
		return res
	}
	// Raw 2-byte overlong UTF-8
	if (b == 0xc0 || b == 0xc1) && n > 1 && src[1] >= 0x80 && src[1] <= 0xbf {
		dec := src[1] & 0x3f
		if b == 0xc1 {
			dec |= 0x40
		}
		if dec == 0 {
			stats.NullBytes++
			dec = ' '
		}
		stats.HexUniEsc++
		stats.EvasionUnicodeHits++
		res.consumed = 2
		res.emitLen = 1
		res.emit[0] = asciiLowerLUT[dec]
		res.changed = true
		return res
	}
	// Raw 3-byte overlong UTF-8
	if b == 0xe0 && n > 2 && src[1] == 0x80 && src[2] >= 0x80 && src[2] <= 0xbf {
		dec := src[2] & 0x3f
		if dec == 0 {
			stats.NullBytes++
			dec = ' '
		}
		stats.HexUniEsc++
		stats.EvasionUnicodeHits++
		res.consumed = 3
		res.emitLen = 1
		res.emit[0] = asciiLowerLUT[dec]
		res.changed = true
		return res
	}
	// Raw 4-byte overlong UTF-8
	if b == 0xf0 && n > 3 && src[1] == 0x80 && src[2] == 0x80 && src[3] >= 0x80 && src[3] <= 0xbf {
		dec := src[3] & 0x3f
		if dec == 0 {
			stats.NullBytes++
			dec = ' '
		}
		stats.HexUniEsc++
		stats.EvasionUnicodeHits++
		res.consumed = 4
		res.emitLen = 1
		res.emit[0] = asciiLowerLUT[dec]
		res.changed = true
		return res
	}
	// UTF-8 CRLF truncation
	if b == 0xc4 && n > 1 && (src[1] == 0x8a || src[1] == 0x8d) {
		stats.HexUniEsc++
		stats.EvasionUnicodeHits++
		left := hasLast && (lastByte|32)-'a' < 26
		right := n > 2 && (src[2]|32)-'a' < 26
		if left || right {
			stats.LatinFoldHits++
			if left && right {
				stats.LatinInfixHits++
			}
		}
		res.consumed = 2
		res.emitLen = 1
		if src[1] == 0x8a {
			res.emit[0] = '\n'
		} else {
			res.emit[0] = '\r'
		}
		res.changed = true
		return res
	}
	if b == 0xe5 && n > 2 && src[1] == 0x98 && (src[2] == 0x8a || src[2] == 0x8d) {
		stats.HexUniEsc++
		stats.EvasionUnicodeHits++
		res.consumed = 3
		res.emitLen = 1
		if src[2] == 0x8a {
			res.emit[0] = '\n'
		} else {
			res.emit[0] = '\r'
		}
		res.changed = true
		return res
	}
	// UTF-8 zero-width and directional format marks
	if b == 0xe2 && n > 2 && src[1] == 0x80 && ((src[2] >= 0x8b && src[2] <= 0x8f) || (src[2] >= 0xaa && src[2] <= 0xae)) {
		asciiNeighbor := (hasLast && lastByte < 0x80 && lastByte > ' ') || (n > 3 && src[3] < 0x80 && src[3] > ' ')
		if asciiNeighbor {
			stats.HexUniEsc++
			stats.EvasionUnicodeHits++
			if src[2] == 0x8e || src[2] == 0x8f {
				stats.BidiMarkHits++
			}
		}
		res.consumed = 3
		res.changed = true
		return res
	}
	if b == 0xef && n > 2 {
		asciiNeighbor := (hasLast && lastByte < 0x80 && lastByte > ' ') || (n > 3 && src[3] < 0x80 && src[3] > ' ')
		if (src[1] == 0xbf && src[2] == 0xbd) || (src[1] == 0xbb && src[2] == 0xbf) {
			if asciiNeighbor {
				stats.HexUniEsc++
				stats.EvasionUnicodeHits++
			}
			res.consumed = 3
			res.changed = true
			return res
		}
		if src[1] == 0xbc && (src[2] == 0x8e || src[2] == 0x8f || src[2] == 0x9c || src[2] == 0x9e) {
			if asciiNeighbor {
				stats.HexUniEsc++
				stats.EvasionUnicodeHits++
			}
			switch src[2] {
			case 0x8e:
				res.emit[0] = '.'
			case 0x8f:
				res.emit[0] = '/'
			case 0x9c:
				res.emit[0] = '<'
			case 0x9e:
				res.emit[0] = '>'
			}
			res.consumed = 3
			res.emitLen = 1
			res.changed = true
			return res
		}
	}
	// Hex-literal path traversal 0x2e0x2e...
	if b == '0' && n >= 8 && (src[1] == 'x' || src[1] == 'X') && src[2] == '2' && (src[3] == 'e' || src[3] == 'E') &&
		src[4] == '0' && (src[5] == 'x' || src[5] == 'X') && src[6] == '2' && (src[7] == 'e' || src[7] == 'E') {
		stats.HexUniEsc += 2
		stats.EvasionUnicodeHits += 2
		res.emit[0] = '.'
		res.emit[1] = '.'
		res.emitLen = 2
		res.consumed = 8
		if n >= 12 && src[8] == '0' && (src[9] == 'x' || src[9] == 'X') {
			if src[10] == '2' && (src[11] == 'f' || src[11] == 'F') {
				res.consumed = 12
				res.emit[0] = '.'
				res.emit[1] = '.'
				res.emit[2] = '/'
				res.emitLen = 3
			} else if src[10] == '5' && (src[11] == 'c' || src[11] == 'C') {
				res.consumed = 12
				res.emit[0] = '.'
				res.emit[1] = '.'
				res.emit[2] = '\\'
				res.emitLen = 3
			}
		}
		res.changed = true
		return res
	}
	// Split prefix control chars
	if (b == '\t' || b == '\r' || b == '\n') && isSplitPrefixAt(splitPrefixes, prevTrail, src) {
		res.consumed = 1
		res.changed = true
		return res
	}
	if convertQueryPlus && b == '+' {
		stats.QueryPlusDecoded = true
		res.consumed = 1
		res.emitLen = 1
		res.emit[0] = ' '
		res.changed = true
		res.nonURL = false
		return res
	}
	// Dummy single-letter HTML tags <x>/<y>/<z>
	if b == '<' && n >= 3 && hasLast && isAlphaASCII(lastByte) &&
		(src[1]|0x20 == 'x' || src[1]|0x20 == 'y' || src[1]|0x20 == 'z') && src[2] == '>' {
		stats.HexUniEsc++
		stats.EvasionUnicodeHits++
		res.consumed = 3
		res.changed = true
		return res
	}
	// Adjacent empty quotes '' / ""
	if stripEmptyQuotes && (b == '\'' || b == '"') && n >= 2 && src[1] == b &&
		hasLast && (isAlphaASCII(lastByte) || lastByte == '/' || lastByte == '*') {
		stats.HexUniEsc++
		stats.EvasionUnicodeHits++
		res.consumed = 2
		res.changed = true
		return res
	}
	// Escaped quote-comma token split sequence: \",\"
	if stripDelimSplit && b == '\\' && n >= 6 && hasLast && isAlphaASCII(lastByte) &&
		src[1] == '"' && src[2] == ',' && src[3] == '\\' && src[4] == '"' && isAlphaASCII(src[5]) {
		stats.HexUniEsc++
		stats.EvasionUnicodeHits++
		res.consumed = 5
		res.changed = true
		return res
	}
	// 1. Percent encoding
	if b == '%' && n >= 3 {
		if alias := matchPercentAlias(splitPrefixes, src); alias != nil {
			if pass == 0 && alias.p1Hex {
				stats.URLEncBytes += 3
			}
			stats.HexUniEsc++
			stats.EvasionUnicodeHits++
			res.consumed = 6
			res.emitLen = 1
			res.emit[0] = alias.out
			res.changed = true
			return res
		}
		hi, lo := unhexByte(src[1]), unhexByte(src[2])
		if hi >= 0 && lo >= 0 {
			dec := byte((hi << 4) | lo)
			if pass == 0 {
				stats.URLEncBytes += 3
			}
			if (dec == 0xc0 || dec == 0xc1) && n >= 6 && src[3] == '%' {
				c4, c5 := asciiLowerLUT[src[4]], asciiLowerLUT[src[5]]
				hi2, lo2 := unhexByte(c4), unhexByte(c5)
				if hi2 >= 0 && lo2 >= 0 {
					b2 := byte((hi2 << 4) | lo2)
					if b2 >= 0x80 && b2 <= 0xbf {
						if pass == 0 {
							stats.URLEncBytes += 3
						}
						ov := b2 & 0x3f
						if dec == 0xc1 {
							ov |= 0x40
						}
						if ov == 0 {
							stats.NullBytes++
							ov = ' '
						}
						stats.HexUniEsc++
						stats.EvasionUnicodeHits++
						res.consumed = 6
						res.emitLen = 1
						res.emit[0] = asciiLowerLUT[ov]
						res.changed = true
						return res
					}
					if dec == 0xc0 && b2 == 0x2e {
						if pass == 0 {
							stats.URLEncBytes += 3
						}
						stats.HexUniEsc++
						stats.EvasionUnicodeHits++
						res.consumed = 6
						res.emitLen = 1
						res.emit[0] = '.'
						res.changed = true
						return res
					}
					if dec == 0xc1 && b2 == 0x1c {
						if pass == 0 {
							stats.URLEncBytes += 3
						}
						stats.HexUniEsc++
						stats.EvasionUnicodeHits++
						res.consumed = 6
						res.emitLen = 1
						res.emit[0] = '/'
						res.changed = true
						return res
					}
				}
			}
			if dec == 0xe0 && n >= 9 && src[3] == '%' && src[6] == '%' {
				h2a, h2b := unhexByte(src[4]), unhexByte(src[5])
				h3a, h3b := unhexByte(src[7]), unhexByte(src[8])
				if h2a == 8 && h2b == 0 && h3a >= 8 && h3a <= 11 && h3b >= 0 {
					b3 := byte((h3a << 4) | h3b)
					ov := b3 & 0x3f
					if pass == 0 {
						stats.URLEncBytes += 6
					}
					stats.HexUniEsc++
					stats.EvasionUnicodeHits++
					if ov == 0 {
						stats.NullBytes++
						ov = ' '
					}
					res.consumed = 9
					res.emitLen = 1
					res.emit[0] = asciiLowerLUT[ov]
					res.changed = true
					return res
				}
			}
			if dec == 0xf0 && n >= 12 && src[3] == '%' && src[6] == '%' && src[9] == '%' {
				if unhexByte(src[4]) == 8 && unhexByte(src[5]) == 0 && unhexByte(src[7]) == 8 && unhexByte(src[8]) == 0 {
					h4a, h4b := unhexByte(src[10]), unhexByte(src[11])
					if h4a >= 8 && h4a <= 11 && h4b >= 0 {
						ov := byte((h4a<<4)|h4b) & 0x3f
						if pass == 0 {
							stats.URLEncBytes += 9
						}
						stats.HexUniEsc++
						stats.EvasionUnicodeHits++
						if ov == 0 {
							stats.NullBytes++
							ov = ' '
						}
						res.consumed = 12
						res.emitLen = 1
						res.emit[0] = asciiLowerLUT[ov]
						res.changed = true
						return res
					}
				}
			}
			wasNul := dec == 0
			if dec == 0 {
				stats.NullBytes++
				dec = ' '
			}
			// A decoded tab usually separates tokens (including a tag and
			// its attributes). Only fold controls inside a declared split prefix.
			if (dec == '\t' || dec == '\r' || dec == '\n') && n > 3 && isSplitPrefixAt(splitPrefixes, prevTrail, src[3:]) {
				res.consumed = 3
				res.changed = true
				return res
			}
			res.consumed = 3
			res.emitLen = 1
			res.emit[0] = asciiLowerLUT[dec]
			res.changed = true
			res.nonURL = wasNul
			return res
		}
		if (src[1] == 'u' || src[1] == 'U') && n >= 6 {
			h1, h2, h3, h4 := unhexByte(src[2]), unhexByte(src[3]), unhexByte(src[4]), unhexByte(src[5])
			if h1 >= 0 && h2 >= 0 && h3 >= 0 && h4 >= 0 {
				cp := (h1 << 12) | (h2 << 8) | (h3 << 4) | h4
				var mapped byte
				switch {
				case cp > 0 && cp < 128:
					mapped = asciiLowerLUT[byte(cp)]
				case cp == 0xff0e:
					mapped = '.'
				case cp == 0x2215 || cp == 0xff0f:
					mapped = '/'
				case cp == 0x2216 || cp == 0xff3c:
					mapped = '\\'
				case cp == 0xff1c:
					mapped = '<'
				case cp == 0xff1e:
					mapped = '>'
				case cp == 0xff07:
					mapped = '\''
				case cp == 0xff02:
					mapped = '"'
				}
				if mapped != 0 {
					stats.HexUniEsc++
					stats.EvasionUnicodeHits++
					res.consumed = 6
					res.emitLen = 1
					res.emit[0] = mapped
					res.changed = true
					return res
				}
			}
		}
	}
	// 2. Backslash escapes
	if b == '\\' && n >= 2 {
		nx := src[1]
		if nx == '0' && hasLast && isAlphaASCII(lastByte) && n >= 3 && isAlphaASCII(src[2]) {
			stats.NullBytes++
			res.consumed = 2
			res.changed = true
			return res
		}
		if val, adv, ok := cssHexEscapeAt(src); ok && (inCSSHexRun || countConsecutiveCSSHex(src) >= 3) {
			stats.HexUniEsc++
			res.consumed = adv
			res.emitLen = 1
			res.emit[0] = asciiLowerLUT[val]
			res.changed = true
			res.inCSSHex = true
			return res
		}
		if stripDoubledBS && nx == '\\' && n >= 3 && (isAlphaASCII(src[2]) || src[2] == '/') {
			stats.HexUniEsc++
			res.consumed = 2
			res.changed = true
			return res
		}
		if stripEmptyQuotes && isAlphaASCII(nx) && hasLast && (lastByte == '{' || lastByte == ',' || isAlphaASCII(lastByte)) {
			stats.HexUniEsc++
			res.consumed = 1
			res.changed = true
			return res
		}
		if stripEscBraces && (nx == '{' || nx == '}') {
			stats.HexUniEsc++
			res.consumed = 2
			res.emitLen = 1
			res.emit[0] = nx
			res.changed = true
			return res
		}
		if tagOpenAge >= 0 && tagOpenAge <= 24 && (isAlphaASCII(nx) || nx == '>') {
			stats.HexUniEsc++
			res.consumed = 1
			res.changed = true
			return res
		}
		if pass == 0 && (nx == '"' || nx == '/') {
			res.consumed = 2
			res.emitLen = 1
			res.emit[0] = nx
			res.changed = true
			return res
		}
		if n >= 3 {
			if n >= 4 && (nx == 'x' || nx == 'X') {
				hi, lo := unhexByte(src[2]), unhexByte(src[3])
				if hi >= 0 && lo >= 0 {
					stats.HexUniEsc++
					res.consumed = 4
					res.emitLen = 1
					res.emit[0] = asciiLowerLUT[byte((hi<<4)|lo)]
					res.changed = true
					return res
				}
			}
			if n >= 6 && (nx == 'u' || nx == 'U') {
				h1, h2, h3, h4 := unhexByte(src[2]), unhexByte(src[3]), unhexByte(src[4]), unhexByte(src[5])
				if h1 == 0 && h2 == 0 && h3 >= 0 && h4 >= 0 {
					stats.HexUniEsc++
					if nx == 'u' && h3 >= 2 && (h3<<4|h4) < 127 {
						stats.JSONASCIIEscapes++
					}
					res.consumed = 6
					res.emitLen = 1
					res.emit[0] = asciiLowerLUT[byte((h3<<4)|h4)]
					res.changed = true
					return res
				}
			}
			if n >= 4 && nx == '1' && src[2] >= '0' && src[2] <= '7' && src[3] >= '0' && src[3] <= '7' {
				val := 64 + int(src[2]-'0')*8 + int(src[3]-'0')
				if val >= 64 && val < 127 {
					stats.HexUniEsc++
					res.consumed = 4
					res.emitLen = 1
					res.emit[0] = asciiLowerLUT[byte(val)]
					res.changed = true
					return res
				}
			}
			if nx == '7' && (src[2] == '4' || src[2] == '5' || src[2] == '6') {
				stats.HexUniEsc++
				res.consumed = 3
				res.emitLen = 1
				res.emit[0] = byte(56 + int(src[2]-'0'))
				res.changed = true
				return res
			}
		}
	}
	// 3. HTML entities
	if b == '&' && n >= 4 {
		if dec, adv := decodeHTMLEntity(src); adv > 0 {
			stats.HTMLEntCount++
			if src[1] == '#' && src[adv-1] == ';' && dec >= 32 && dec < 127 {
				stats.HTMLNumericASCII++
			}
			if dec < 0x20 && hasLast && isAlphaASCII(lastByte) {
				res.consumed = adv
				res.changed = true
				return res
			}
			res.consumed = adv
			res.emitLen = 1
			res.emit[0] = asciiLowerLUT[dec]
			res.changed = true
			return res
		}
	}
	// 4. Brace-delimited single-char template lookup (${op:ch} / ${var:-ch})
	if b == '$' && n >= 5 && src[1] == '{' {
		if ch, adv := unrollLookupChar(src); adv > 0 {
			stats.HexUniEsc++
			res.consumed = adv
			res.emitLen = 1
			res.emit[0] = asciiLowerLUT[ch]
			res.changed = true
			return res
		}
	}
	// 5. Inline block comments (/*...*/ and bang-prefixed /*!digits...*/)
	if b == '/' && n >= 4 && src[1] == '*' {
		if src[2] == '!' && src[3] != '\n' && src[3] != '\r' && src[3] != ' ' && src[3] != '*' {
			stats.CommentHits += 2
			j := 3
			for j < n && src[j] >= '0' && src[j] <= '9' {
				j++
			}
			res.consumed = j
			res.emitLen = 1
			res.emit[0] = ' '
			res.changed = true
			res.isComment = true
			return res
		}
		end := -1
		limit := inlineBlockCommentBytes
		if limit > n {
			limit = n
		}
		hasNL := false
		for j := 2; j+1 < limit; j++ {
			if src[j] == '\n' {
				hasNL = true
				break
			}
			if src[j] == '*' && src[j+1] == '/' {
				end = j + 2
				break
			}
		}
		if end > 0 && !hasNL {
			stats.CommentHits++
			res.consumed = end
			res.emitLen = 1
			res.emit[0] = ' '
			res.changed = true
			res.isComment = true
			return res
		}
	}
	if b == '*' && n >= 2 && src[1] == '/' && stats.CommentHits > 0 {
		res.consumed = 2
		res.emitLen = 1
		res.emit[0] = ' '
		res.changed = true
		res.isComment = true
		return res
	}

	res.consumed = 1
	res.emitLen = 1
	res.emit[0] = asciiLowerLUT[b]
	res.changed = false
	res.nonURL = false
	return res
}

// ==================== Streaming Base64 / Priority-Prefix Candidate Tracker ====================

var b64BodyLUT [256]bool

func init() {
	for i := 0; i < 256; i++ {
		c := byte(i)
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' {
			b64BodyLUT[i] = true
		}
	}
}

type b64Tracker struct {
	pfx        [3]byte
	pfxLen     uint8
	pfxPos     int
	pfxStart   int
	pfxEnd     int
	pfxMatched bool
	pfxActive  bool
	pfxInFence bool
	pfxBytes   uint16 // emitted prefix length, excluding the synthetic separator
	bestCut    bool   // emitted bytes from a candidate capped at 680 source bytes

	curStart    int
	curPad      int
	curInFence  bool
	bestFrom    int
	bestTo      int
	bestInFence bool
}

func (bt *b64Tracker) reset() {
	bt.resetWithPrefix([3]byte{}, 0)
}

func (bt *b64Tracker) resetWithPrefix(pfx [3]byte, pfxLen uint8) {
	bt.pfx = pfx
	bt.pfxLen = pfxLen
	bt.pfxPos = 0
	bt.pfxStart = -1
	bt.pfxEnd = -1
	bt.pfxMatched = false
	bt.pfxActive = false
	bt.pfxInFence = false
	bt.pfxBytes = 0
	bt.bestCut = false
	bt.curStart = -1
	bt.curPad = 0
	bt.curInFence = false
	bt.bestFrom = 0
	bt.bestTo = 0
	bt.bestInFence = false
}

func (bt *b64Tracker) step(b byte, i int, inFence bool) {
	// 1. Track first configured 3-byte priority prefix
	if bt.pfxLen == 3 && !bt.pfxMatched {
		if bt.pfxActive {
			if b64BodyLUT[b] {
				bt.pfxEnd = i + 1
			} else {
				l := bt.pfxEnd - bt.pfxStart
				if l >= 12 && l <= 320 {
					bt.pfxMatched = true
				}
				bt.pfxActive = false
				bt.pfxPos = 0
			}
		}
		if !bt.pfxMatched && !bt.pfxActive {
			p0, p1, p2 := bt.pfx[0], bt.pfx[1], bt.pfx[2]
			switch bt.pfxPos {
			case 0:
				if b == p0 {
					bt.pfxPos = 1
				}
			case 1:
				if b == p1 {
					bt.pfxPos = 2
				} else if b == p0 {
					bt.pfxPos = 1
				} else {
					bt.pfxPos = 0
				}
			case 2:
				if b == p2 {
					bt.pfxActive = true
					bt.pfxStart = i - 2
					bt.pfxEnd = i + 1
					bt.pfxInFence = inFence
					bt.pfxPos = 0
				} else if p0 == p1 && b == p0 {
					bt.pfxPos = 2
				} else if b == p0 {
					bt.pfxPos = 1
				} else {
					bt.pfxPos = 0
				}
			}
		}
	}

	// 2. Track longest Base64 run (matching tryDecodeBase64Peek)
	if b64BodyLUT[b] {
		if bt.curPad > 0 {
			// Previous token ended with '=' padding, start a new run here
			l := i - bt.curStart
			if l >= 12 && l > bt.bestTo-bt.bestFrom {
				bt.bestFrom, bt.bestTo, bt.bestInFence = bt.curStart, i, bt.curInFence
			}
			bt.curStart = i
			bt.curPad = 0
			bt.curInFence = inFence
		} else if bt.curStart < 0 {
			bt.curStart = i
			bt.curInFence = inFence
		}
	} else if b == '=' {
		if bt.curStart >= 0 {
			if bt.curPad < 2 {
				bt.curPad++
				if bt.curPad == 2 {
					end := i + 1
					l := end - bt.curStart
					if l >= 12 && l > bt.bestTo-bt.bestFrom {
						bt.bestFrom, bt.bestTo, bt.bestInFence = bt.curStart, end, bt.curInFence
					}
					bt.curStart = -1
					bt.curPad = 0
				}
			}
		}
	} else if bt.curStart >= 0 {
		l := i - bt.curStart
		if bt.curPad > 0 {
			if l >= 12 && l > bt.bestTo-bt.bestFrom {
				bt.bestFrom, bt.bestTo, bt.bestInFence = bt.curStart, i, bt.curInFence
			}
		} else if l > bt.bestTo-bt.bestFrom {
			bt.bestFrom, bt.bestTo, bt.bestInFence = bt.curStart, i, bt.curInFence
		}
		bt.curStart = -1
		bt.curPad = 0
	}
}

const (
	b64Upper byte = 1 << iota
	b64Other
	b64Punct
	b64URL
	b64Std
)

// Classify a bounded candidate once, including its alphabet. In particular
// a padded token uses the URL alphabet if '-' or '_' occurs, while an
// unpadded one uses standard encoding if '+' or '/' occurs.
var tokenClass = func() (table [256]byte) {
	for i := range table {
		switch c := byte(i); {
		case c >= 'A' && c <= 'Z':
			table[i] = b64Upper
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			table[i] = b64Other
		case c == '-' || c == '_':
			table[i] = b64Other | b64Punct | b64URL
		case c == '+' || c == '/':
			table[i] = b64Other | b64Punct | b64Std
		case c == '=':
			table[i] = b64Other | b64Punct
		}
	}
	return
}()

func tokenClasses(seg []byte) (classes byte) {
	for _, b := range seg {
		classes |= tokenClass[b]
	}
	return
}

// A sextet can force the next byte outside printable ASCII, tab, CR and
// LF regardless of the next sextet. The low byte keeps the token classes.
// The upper three bytes mark these proofs for positions 0, 1 and 2 in
// a quartet. Each lane can count at most 170 quartets on a bounded run.
var b64Quartet = func() (q [3][256]uint32) {
	for _, alphabet := range []string{
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
	} {
		for i := 0; i < len(alphabet); i++ {
			c := alphabet[i]
			// The three bytes have 6, 4 and 2 leading bits known.
			// 0x08..0x0f can still include a tab, CR or LF.
			if i >= 32 || i < 8 && i != 2 && i != 3 {
				q[0][c] = 1 << 8
			}
			if i&15 >= 8 || i&15 == 1 {
				q[1][c] = 1 << 16
			}
			if i&2 != 0 {
				q[2][c] = 1 << 24
			}
		}
	}
	for i := range q {
		for c, v := range tokenClass {
			q[i][c] |= uint32(v)
		}
	}
	return
}()

func b64ClassWord(s []byte) uint32 {
	return b64Quartet[0][s[0]] | b64Quartet[1][s[1]] | b64Quartet[2][s[2]] | uint32(tokenClass[s[3]])
}

func minNonPrintable(counts uint32) int {
	return int(byte(counts>>8)) + int(byte(counts>>16)) + int(byte(counts>>24))
}

// eligibleB64Classes returns zero for a provably ineligible candidate.
// The candidate contains only Base64 characters. When it accounts for
// every such byte of the raw input, even surrounding delimiters cannot
// change the character classes. Otherwise inspect the actual candidate.
func eligibleB64Classes(seg []byte, stats *StreamStats, haveHistogram bool) byte {
	if haveHistogram {
		if stats.Uppers == 0 || stats.Uppers == stats.B64Chars {
			return 0
		}
		if stats.B64Chars == len(seg) {
			v := byte(b64Upper | b64Other)
			if stats.Freq['-']|stats.Freq['_'] != 0 {
				v |= b64Punct | b64URL
			}
			if stats.Freq['+']|stats.Freq['/'] != 0 {
				v |= b64Punct | b64Std
			}
			if stats.Freq['='] != 0 {
				v |= b64Punct
			}
			return v
		}
	}
	// The tracked run has no CR/LF or internal padding. Leave its
	// final two possible '=' bytes outside complete quartets.
	n := len(seg) * 3 / 4
	var flags, counts uint32
	rem := seg
	for len(rem) >= 6 {
		word := b64ClassWord(rem)
		flags |= word
		counts += word &^ 255
		rem = rem[4:]
	}
	classes := byte(flags) | tokenClasses(rem)
	// 72% printable permits 7/25 exceptions. The plain alphanumeric
	// case requires 88%. Use the maximum possible decoded length and
	// preserve the binary magic exception, which starts with sextet 'r'.
	limit := 7
	if classes&b64Punct == 0 {
		limit = 3
	}
	if minNonPrintable(counts)*25 > n*limit && seg[0] != 'r' {
		return 0
	}
	return classes
}

// ComputeSketch12Into computes the normalized 12-bin character 3-gram sketch
// of data directly into dst, matching StreamStats.B64Sketch12 bit-for-bit.
func ComputeSketch12Into(data []byte, dst *[12]float32) {
	if len(data) >= 32 && sketchBytesBinsNative(data, dst) {
		normalizeSketch(dst, *dst)
		return
	}
	var sk sketchAccum
	sk.pushSlice(data)
	sk.finish(dst)
}

// HasEligibleBase64 reports whether raw contains any Base64 candidate run
// (>= 12 bytes) that can pass the stream decoder's printable Base64 peek
// eligibility proof. A false result guarantees Base64 peek emits no bytes.
func HasEligibleBase64(raw []byte) bool {
	n := len(raw)
	for i := 0; i < n; {
		if !b64BodyLUT[raw[i]] {
			i++
			continue
		}
		start := i
		i++
		for i < n && b64BodyLUT[raw[i]] {
			i++
		}
		pad := 0
		for i < n && raw[i] == '=' && pad < 2 {
			i++
			pad++
		}
		seg := raw[start:i]
		if len(seg) < 12 {
			continue
		}
		if seg[0] == 'r' || (seg[0] == 'e' && seg[1] == 'y' && seg[2] == 'J') {
			return true
		}
		if eligibleB64Classes(seg, nil, false) != 0 {
			return true
		}
	}
	return false
}

func (bt *b64Tracker) finish(raw []byte, limit int, b64Buf *[512]byte, stats *StreamStats, haveHistogram bool) bool {
	if limit > len(raw) {
		limit = len(raw)
	}
	if !bt.pfxMatched && bt.pfxActive {
		l := bt.pfxEnd - bt.pfxStart
		if l >= 12 && l <= 320 {
			bt.pfxMatched = true
		}
	}
	if bt.curStart >= 0 {
		l := limit - bt.curStart
		if bt.curPad > 0 {
			if l >= 12 && l > bt.bestTo-bt.bestFrom {
				bt.bestFrom, bt.bestTo, bt.bestInFence = bt.curStart, limit, bt.curInFence
			}
		} else if l > bt.bestTo-bt.bestFrom {
			bt.bestFrom, bt.bestTo, bt.bestInFence = bt.curStart, limit, bt.curInFence
		}
	}

	writePos := 0
	wrotePfx := false
	wroteBest := false
	if bt.pfxMatched {
		seg := raw[bt.pfxStart:bt.pfxEnd]
		nextPos := appendDecodedB64TokenInto(seg, b64Buf, writePos, false, tokenClasses(seg), stats)
		wrotePfx = nextPos > writePos
		bt.pfxBytes = uint16(nextPos)
		writePos = nextPos
	}
	bestLen := bt.bestTo - bt.bestFrom
	if bestLen < 16 {
		return wrotePfx && bt.pfxInFence
	}
	if bestLen > 680 {
		bestLen = 680
	}
	seg := raw[bt.bestFrom : bt.bestFrom+bestLen]
	// Even raw encoding needs at least two symbols in a final group.
	if bestLen%4 == 1 && seg[bestLen-1] != '=' {
		return wrotePfx && bt.pfxInFence
	}
	classes := eligibleB64Classes(seg, stats, haveHistogram)
	plain := classes&b64Punct == 0
	if classes&(b64Upper|b64Other) != b64Upper|b64Other || plain && bestLen < 24 ||
		classes&(b64Std|b64URL) == b64Std|b64URL {
		return wrotePfx && bt.pfxInFence
	}
	nextPos := appendDecodedB64TokenInto(seg, b64Buf, writePos, plain, classes, stats)
	wroteBest = nextPos > writePos
	bt.bestCut = wroteBest && bt.bestTo-bt.bestFrom > bestLen
	if !wrotePfx && !wroteBest {
		return false
	}
	if wrotePfx && !bt.pfxInFence {
		return false
	}
	if wroteBest && !bt.bestInFence {
		return false
	}
	return true
}

// There are at most 510 decoded bytes. Two 16-bit lanes count printable
// bytes and operator/space hits without a branch per byte or any carries.
var decodedClass = func() (table [256]uint32) {
	for i := range table {
		if i >= 0x20 && i < 0x7f || i == '\n' || i == '\r' || i == '\t' {
			table[i] = 1
		}
	}
	for _, b := range []byte(" '\"<>()=;/:$") {
		table[b] |= 1 << 16
	}
	return
}()

func appendDecodedB64TokenInto(seg []byte, dst *[512]byte, writePos int, requireSpaceOrOp bool, classes byte, stats *StreamStats) int {
	if writePos+8 >= len(dst) {
		return writePos
	}
	var decBuf [512]byte
	enc := base64.StdEncoding
	trimmed := seg[:min(len(seg), 680)]
	if len(trimmed)%4 != 0 {
		trimmed = bytes.TrimRight(trimmed, "=")
		enc = base64.RawURLEncoding
		if classes&b64Std != 0 {
			enc = base64.RawStdEncoding
		}
	} else if classes&b64URL != 0 {
		enc = base64.URLEncoding
	}
	if n := decodeB64Preview(trimmed, &decBuf, enc, requireSpaceOrOp); n > 0 {
		if writePos > 0 && writePos < len(dst) {
			dst[writePos] = ' '
			writePos++
		}
		avail := len(dst) - writePos
		if n > avail {
			n = avail
		}
		copy(dst[writePos:writePos+n], decBuf[:n])
		writePos += n
		stats.B64Len = writePos
	}
	return writePos
}

// Base64WordPunctuation tags the two URL-safe punctuation symbols.
const Base64WordPunctuation = b64Punct

// Base64WordTags supplies the low three tag bits of a WordSpec or
// RecordSpec for unpadded URL-alphabet tokens. Other bits remain free.
func Base64WordTags() (out [256]byte) {
	for c, t := range tokenClass {
		if t&b64Std == 0 && c != '=' {
			out[c] = t & (b64Upper | b64Other | b64Punct)
		}
	}
	return
}

// Base64WordPreview reports whether the stream's bounded text preview
// would open a derived view of one unpadded URL-alphabet word. tags is
// the OR of Base64WordTags on this exact spelling. For a long token the
// decision concerns only its bounded prefix, not its remaining suffix.
func Base64WordPreview(src []byte, tags byte) bool {
	n := len(src)
	if n < 16 || (n <= 680 && n%4 == 1) || tags&(b64Upper|b64Other) != b64Upper|b64Other || n < 24 && tags&b64Punct == 0 {
		return false
	}
	src = src[:min(n, 680)]
	classes := eligibleB64Classes(src, nil, false)
	if classes&(b64Upper|b64Other) != b64Upper|b64Other {
		return false
	}
	var buf [512]byte
	return decodeB64Preview(src, &buf, base64.RawURLEncoding, classes&b64Punct == 0) > 0
}

// Decoding, printable accounting and normalization are shared by
// streaming and word-level callers. No partial output can be admitted.
func decodeB64Preview(trimmed []byte, decBuf *[512]byte, enc *base64.Encoding, requireSpaceOrOp bool) int {
	n, err := enc.Decode(decBuf[:], trimmed)
	if err != nil || n < 4 {
		return 0
	}
	var counts uint32
	for i, c := range decBuf[:n] {
		counts += decodedClass[c]
		decBuf[i] = asciiLowerLUT[c]
	}
	printable, hasSpaceOrOp := counts&0xffff, counts>>16 != 0
	isJavaMagic := n >= 4 && decBuf[0] == 0xac && decBuf[1] == 0xed
	minPrintable := 0.72
	if requireSpaceOrOp {
		minPrintable = 0.88
	}
	if isJavaMagic || (float64(printable)/float64(n) >= minPrintable && (!requireSpaceOrOp || hasSpaceOrOp)) {
		return n
	}
	return 0
}

// ==================== 3-Layer Pipelined Streaming Transducer ====================

func updateTagAge(curAge int, outB byte) int {
	if outB == '<' {
		return 0
	}
	if outB == '>' || outB == ' ' || outB == '\n' {
		return -1
	}
	if curAge >= 0 {
		return curAge + 1
	}
	return -1
}

func pushTrail(trail *[10]byte, tlen *uint8, b byte) {
	if *tlen < 10 {
		trail[*tlen] = b
		*tlen++
		return
	}
	copy(trail[:9], trail[1:])
	trail[9] = b
}

func hasPctHexIn(src []byte) bool {
	for i := 0; i+2 < len(src); i++ {
		if src[i] == '%' && unhexByte(src[i+1]) >= 0 && unhexByte(src[i+2]) >= 0 {
			return true
		}
	}
	return false
}

var trimWSLUT = [256]bool{
	' ':  true,
	'\t': true,
	'\n': true,
	'\v': true,
	'\f': true,
	'\r': true,
}

type trimAccum struct {
	firstNonWS      int
	lastNonWS       int
	firstByte       byte
	lastByte        byte
	blanksSeen      int
	blanksCommitted int
	nlSeen          int
	nlCommitted     int
	curWSRun        int
	maxWSRun        int
	indentedLines   int
	lineState       uint8
}

func (ta *trimAccum) reset() {
	ta.firstNonWS = -1
	ta.lastNonWS = -1
	ta.firstByte = 0
	ta.lastByte = 0
	ta.blanksSeen = 0
	ta.blanksCommitted = 0
	ta.nlSeen = 0
	ta.nlCommitted = 0
	ta.curWSRun = 0
	ta.maxWSRun = 0
	ta.indentedLines = 0
	ta.lineState = 0
}

func (ta *trimAccum) step(i int, b byte) {
	if trimWSLUT[b] {
		ta.curWSRun++
		if ta.curWSRun > ta.maxWSRun {
			ta.maxWSRun = ta.curWSRun
		}
		if b == '\n' {
			ta.lineState = 0
		} else if (b == ' ' || b == '\t') && ta.lineState == 0 {
			ta.lineState = 1
		}
		if ta.firstNonWS >= 0 {
			if b == ' ' {
				ta.blanksSeen++
			} else if b == '\n' {
				ta.nlSeen++
			}
		}
		return
	}
	ta.curWSRun = 0
	if ta.lineState == 1 {
		ta.indentedLines++
	}
	ta.lineState = 2
	if ta.firstNonWS < 0 {
		ta.firstNonWS = i
		ta.firstByte = b
	} else if (ta.blanksSeen | ta.nlSeen) != 0 {
		ta.blanksCommitted += ta.blanksSeen
		ta.nlCommitted += ta.nlSeen
		ta.blanksSeen = 0
		ta.nlSeen = 0
	}
	ta.lastNonWS = i
	ta.lastByte = b
}

func (ta *trimAccum) finish(totalLen int) TrackTrimStats {
	if ta.firstNonWS < 0 {
		return TrackTrimStats{
			FirstNonWS: -1,
			LastNonWS:  -1,
			LeadWS:     totalLen,
		}
	}
	return TrackTrimStats{
		FirstNonWS:   ta.firstNonWS,
		LastNonWS:    ta.lastNonWS,
		TrimLen:      ta.lastNonWS - ta.firstNonWS + 1,
		LeadWS:       ta.firstNonWS,
		TrailWS:      totalLen - 1 - ta.lastNonWS,
		FirstByte:    ta.firstByte,
		LastByte:     ta.lastByte,
		TrimSpaces:   ta.blanksCommitted,
		TrimNewlines: ta.nlCommitted,
	}
}

func accumNormByteStats(b byte, idx int, sd *streamDecoder, stats *StreamStats) {
	sd.prefix.add(idx, b)
	if f := sd.contentFreq; f != nil {
		if idx == 0 {
			clear(f[:])
		}
		f[b]++
	}
	stats.NormByteMask[b>>6] |= uint64(1) << (b & 63)
	sd.normTrimAcc.step(idx, b)
	if sd.decUTF8State != 12 && (b >= 0x80 || sd.decUTF8State != 0) {
		if sd.decUTF8State == 0 {
			switch {
			case b < 0xe0:
				sd.decRune = rune(b & 31)
			case b < 0xf0:
				sd.decRune = rune(b & 15)
			default:
				sd.decRune = rune(b & 7)
			}
		} else {
			sd.decRune = sd.decRune<<6 | rune(b&63)
		}
		sd.decUTF8State = stepUTF8State(sd.decUTF8State, b)
		if sd.decUTF8State == 0 && unicode.IsLetter(sd.decRune) {
			stats.NormLetterBytes += utf8.RuneLen(sd.decRune)
		}
	}
	switch {
	case b >= '0' && b <= '9':
		stats.NormDigits++
	case b >= 'a' && b <= 'z':
		stats.NormAlphas++
		if b == 'a' || b == 'e' || b == 'i' || b == 'o' || b == 'u' {
			stats.NormVowels++
		}
	case b >= 'A' && b <= 'Z':
		stats.NormAlphas++
		if b == 'A' || b == 'E' || b == 'I' || b == 'O' || b == 'U' {
			stats.NormVowels++
		}
	case b == ' ':
		stats.NormBlanks++
		stats.NormSpaces++
	case b == '\t' || b == '\r' || b == '\v' || b == '\f':
		stats.NormSpaces++
	case b == '\n':
		stats.NormSpaces++
		stats.NormNewlines++
	case b == '/':
		stats.NormSlashes++
		stats.NormSymbols++
	case b >= 0x80:
		stats.NormHighBytes++
		if b&0xfe == 0xc0 {
			stats.NormOverlongLeads++
		}
	case b >= 0x20 && b != 0x7f:
		stats.NormSymbols++
	}
}

type streamDecoder struct {
	prefix        prefixAccum
	splitPrefixes *splitPrefixTable
	contentFreq   *[256]uint32
	forked        bool
	jsonString    bool
	seenSpace     bool
	seenPlus      bool
	s0Changed     bool
	urlHasUpper   bool
	s0NonURL      bool
	q1MayDecode   uint8
	s0NextIdx     int
	decLimit      int

	s0 stage0State
	q1 decodeStageBuf
	q2 decodeStageBuf

	s2Trail    [10]byte
	s2TrailLen uint8

	s1CSSHexRun        bool
	s1TagAge           int
	s2CSSHexRun        bool
	s2TagAge           int
	s1FlagsChecked     bool
	s1StripDelimSplit  bool
	s1StripDoubledBS   bool
	s1StripEmptyQuotes bool
	s1StripEscBraces   bool
	s2FlagsChecked     bool
	s2StripDelimSplit  bool
	s2StripDoubledBS   bool
	s2StripEmptyQuotes bool
	s2StripEscBraces   bool

	q2Changed    bool
	q3Changed    bool
	normOut      int
	decUTF8State uint8
	decRune      rune
	normTrimAcc  trimAccum
	q1ByteMask   [4]uint64
	q1Len        int
	q1NulCount   int
}

func (sd *streamDecoder) reset(decLimit int) {
	sd.contentFreq = nil
	sd.prefix = prefixAccum{}
	sd.forked = false
	sd.jsonString = false
	sd.seenSpace = false
	sd.seenPlus = false
	sd.s0Changed = false
	sd.urlHasUpper = false
	sd.s0NonURL = false
	sd.q1MayDecode = 0
	sd.s0NextIdx = 0
	sd.decLimit = decLimit
	sd.s0.reset()
	capacity := decodeStageCapacity(decLimit)
	sd.q1.ensure(capacity)
	sd.q2.ensure(capacity)
	sd.q1.reset()
	sd.q2.reset()
	sd.s2TrailLen = 0
	sd.s1CSSHexRun = false
	sd.s1TagAge = -1
	sd.s2CSSHexRun = false
	sd.s2TagAge = -1
	sd.s1FlagsChecked = false
	sd.s1StripDelimSplit = false
	sd.s1StripDoubledBS = false
	sd.s1StripEmptyQuotes = false
	sd.s1StripEscBraces = false
	sd.s2FlagsChecked = false
	sd.s2StripDelimSplit = false
	sd.s2StripDoubledBS = false
	sd.s2StripEmptyQuotes = false
	sd.s2StripEscBraces = false
	sd.q2Changed = false
	sd.q3Changed = false
	sd.normOut = 0
	sd.decUTF8State = 0
	sd.normTrimAcc.reset()
	sd.q1ByteMask = [4]uint64{}
	sd.q1Len = 0
	sd.q1NulCount = 0
}

func (sd *streamDecoder) pushNormByte(b byte, rf, rt int32, normBuf []byte, normRawFrom, normRawTo []int32, stats *StreamStats) {
	if sd.normOut >= len(normBuf) {
		return
	}
	idx := sd.normOut
	normBuf[idx] = b
	if len(normBuf) > denseNormLimit {
		putNormEndpoint(normRawFrom, len(normBuf), idx, rf)
		putNormEndpoint(normRawTo, len(normBuf), idx, rt)
	} else {
		normRawFrom[idx] = rf
		normRawTo[idx] = rt
	}
	accumNormByteStats(b, idx, sd, stats)
	sd.normOut = idx + 1
	stats.NormLen = sd.normOut
}

func (sd *streamDecoder) drainQ2(atEOF bool, normBuf []byte, normRawFrom, normRawTo []int32, stats *StreamStats) {
	minKeep := decodeLookahead
	if atEOF {
		minKeep = 0
	}
	if !sd.s2FlagsChecked && sd.q2.tail-sd.q2.head > minKeep {
		sd.s2FlagsChecked = true
		dSplit, dBS, emptyQ, escBraces := computeShortStripFlags(sd.q2.data[sd.q2.head:sd.q2.tail])
		sd.s2StripDelimSplit = sd.s1StripDelimSplit || dSplit
		sd.s2StripDoubledBS = sd.s1StripDoubledBS || dBS
		sd.s2StripEmptyQuotes = sd.s1StripEmptyQuotes || emptyQ
		sd.s2StripEscBraces = sd.s1StripEscBraces || escBraces
	}
	for sd.q2.tail-sd.q2.head > minKeep {
		h := sd.q2.head
		if ch := sd.q2.data[h]; decodeLead[ch] == 0 {
			out := asciiLowerLUT[ch]
			sd.q2.head++
			sd.s2CSSHexRun = false
			sd.s2TagAge = updateTagAge(sd.s2TagAge, out)
			pushTrail(&sd.s2Trail, &sd.s2TrailLen, out)
			sd.pushNormByte(out, sd.q2.rawFrom[h], sd.q2.rawTo[h], normBuf, normRawFrom, normRawTo, stats)
			continue
		}
		res := decodeOneStep(
			sd.splitPrefixes,
			sd.q2.data[h:sd.q2.tail],
			sd.s2Trail[:sd.s2TrailLen],
			2,
			false,
			sd.s2StripDelimSplit,
			sd.s2StripDoubledBS,
			sd.s2StripEmptyQuotes,
			sd.s2StripEscBraces,
			sd.s2CSSHexRun,
			sd.s2TagAge,
			stats,
		)
		if res.consumed <= 0 {
			res.consumed = 1
		}
		if h+res.consumed > sd.q2.tail {
			res.consumed = sd.q2.tail - h
		}
		rf := sd.q2.rawFrom[h]
		rt := sd.q2.rawTo[h+res.consumed-1]
		sd.q2.head += res.consumed
		sd.s2CSSHexRun = res.inCSSHex
		if res.changed {
			sd.q3Changed = true
			if sd.s2TagAge >= 0 {
				sd.s2TagAge += res.emitLen
			}
		} else if res.emitLen == 1 {
			sd.s2TagAge = updateTagAge(sd.s2TagAge, res.emit[0])
		}
		for e := 0; e < res.emitLen; e++ {
			b := res.emit[e]
			pushTrail(&sd.s2Trail, &sd.s2TrailLen, b)
			sd.pushNormByte(b, rf, rt, normBuf, normRawFrom, normRawTo, stats)
		}
	}
}

// stableQueue is a conservative finality check on the folded queue.
// Query plus substitution is only enabled for the raw stage. Other
// punctuation needs a neighbour before it can affect a later stage.
// An uncertain byte gives the entire queue to the regular decoder.
func stableQueue(data []byte) bool {
	for i, b := range data {
		if decodeLead[b] == 0 {
			continue
		}
		var next byte
		if i+1 < len(data) {
			next = data[i+1]
		}
		switch b {
		case '+':
		case '0':
			if next|32 == 'x' {
				return false
			}
		case '/':
			if next == '*' {
				return false
			}
		case '*':
			if next == '/' {
				return false
			}
		case '\'', '"':
			if next == b {
				return false
			}
		case '$':
			if next == '{' {
				return false
			}
		case '<':
			if i+2 < len(data) && data[i+2] == '>' {
				return false
			}
		case '&':
			if len(data)-i >= 4 {
				if _, n := decodeHTMLEntity(data[i:]); n > 0 {
					return false
				}
			}
		default:
			return false
		}
	}
	return true
}

func (sd *streamDecoder) drainQ1(atEOF bool, normBuf []byte, normRawFrom, normRawTo []int32, stats *StreamStats) {
	// Stage zero case-folded every emitted byte. If none can start a
	// conversion and no part of this queue reached stage one, both
	// subsequent stages are identities, including their source maps.
	if atEOF && !sd.s1FlagsChecked && sd.normOut == 0 &&
		(sd.q1MayDecode == 0 || stableQueue(sd.q1.data[sd.q1.head:sd.q1.tail])) {
		sd.finishStable(&sd.q1, normBuf, normRawFrom, normRawTo, stats)
		return
	}
	sd.drainStaged(atEOF, normBuf, normRawFrom, normRawTo, stats)
}

func (sd *streamDecoder) drainStaged(atEOF bool, normBuf []byte, normRawFrom, normRawTo []int32, stats *StreamStats) {
	minKeep := decodeLookahead
	if atEOF {
		minKeep = 0
	}
	if !sd.s1FlagsChecked && sd.q1.tail-sd.q1.head > minKeep {
		sd.s1FlagsChecked = true
		dSplit, dBS, emptyQ, escBraces := computeShortStripFlags(sd.q1.data[sd.q1.head:sd.q1.tail])
		sd.s1StripDelimSplit = sd.s0.stripDelimSplit || dSplit
		sd.s1StripDoubledBS = sd.s0.stripDoubledBS || dBS
		sd.s1StripEmptyQuotes = sd.s0.stripEmptyQuotes || emptyQ
		sd.s1StripEscBraces = sd.s0.stripEscBraces || escBraces
	}
	for sd.q1.tail-sd.q1.head > minKeep {
		h := sd.q1.head
		if ch := sd.q1.data[h]; decodeLead[ch] == 0 {
			out := asciiLowerLUT[ch]
			sd.q1.head++
			sd.s1CSSHexRun = false
			sd.s1TagAge = updateTagAge(sd.s1TagAge, out)
			if sd.q2.tail >= len(sd.q2.data)-4 {
				sd.drainQ2(false, normBuf, normRawFrom, normRawTo, stats)
			}
			sd.q2.push(out, sd.q1.rawFrom[h], sd.q1.rawTo[h])
			continue
		}
		res := decodeOneStep(
			sd.splitPrefixes,
			sd.q1.data[h:sd.q1.tail],
			sd.q2.trail(),
			1,
			false,
			sd.s1StripDelimSplit,
			sd.s1StripDoubledBS,
			sd.s1StripEmptyQuotes,
			sd.s1StripEscBraces,
			sd.s1CSSHexRun,
			sd.s1TagAge,
			stats,
		)
		if res.consumed <= 0 {
			res.consumed = 1
		}
		if h+res.consumed > sd.q1.tail {
			res.consumed = sd.q1.tail - h
		}
		rf := sd.q1.rawFrom[h]
		rt := sd.q1.rawTo[h+res.consumed-1]
		sd.q1.head += res.consumed
		sd.s1CSSHexRun = res.inCSSHex
		if res.changed {
			sd.q2Changed = true
			if sd.s1TagAge >= 0 {
				sd.s1TagAge += res.emitLen
			}
		} else if res.emitLen == 1 {
			sd.s1TagAge = updateTagAge(sd.s1TagAge, res.emit[0])
		}
		for e := 0; e < res.emitLen; e++ {
			b := res.emit[e]
			if sd.q2.tail >= len(sd.q2.data)-4 {
				sd.drainQ2(false, normBuf, normRawFrom, normRawTo, stats)
			}
			sd.q2.push(b, rf, rt)
		}
	}
	if atEOF && !sd.q2Changed && sd.normOut == 0 {
		sd.finishStable(&sd.q2, normBuf, normRawFrom, normRawTo, stats)
		return
	}
	sd.drainQ2(atEOF, normBuf, normRawFrom, normRawTo, stats)
}

// Derive the byte contribution from the scalar counter. A queue holds
// at most decodeStageBufCap bytes, so 16-bit additions never carry.
var normASCII [128]struct{ a, b, lo, hi uint64 }

func init() {
	for i := range normASCII {
		var st StreamStats
		var sd streamDecoder
		sd.normTrimAcc.reset()
		accumNormByteStats(byte(i), 0, &sd, &st)
		c := &normASCII[i]
		c.a = uint64(st.NormDigits) | uint64(st.NormAlphas)<<16 | uint64(st.NormVowels)<<32 | uint64(st.NormSymbols)<<48
		c.b = uint64(st.NormBlanks) | uint64(st.NormSpaces)<<16 | uint64(st.NormNewlines)<<32 | uint64(st.NormSlashes)<<48
		c.lo, c.hi = st.NormByteMask[0], st.NormByteMask[1]
	}
}

// Fold only the initial ASCII span. Snapshot whitespace totals at the
// first and last non-space so a UTF-8 continuation can resume trimming.
func (sd *streamDecoder) foldNormASCII(src []byte, st *StreamStats) int {
	var a, b, lo, hi, first, last uint64
	begin, end, i := -1, -1, 0
	t := &sd.normTrimAcc
	for ; i < len(src); i++ {
		v := src[i]
		if v >= 128 {
			break
		}
		sd.prefix.add(i, v)
		c := &normASCII[v]
		a += c.a
		b += c.b
		lo |= c.lo
		hi |= c.hi
		if !trimWSLUT[v] {
			t.curWSRun = 0
			if t.lineState == 1 {
				t.indentedLines++
			}
			t.lineState = 2
			if begin < 0 {
				begin, first = i, b
			}
			end, last = i, b
		} else {
			t.curWSRun++
			if t.curWSRun > t.maxWSRun {
				t.maxWSRun = t.curWSRun
			}
			if v == '\n' {
				t.lineState = 0
			} else if (v == ' ' || v == '\t') && t.lineState == 0 {
				t.lineState = 1
			}
		}
	}
	st.NormByteMask[0], st.NormByteMask[1] = lo, hi
	st.NormDigits += int(uint16(a))
	st.NormAlphas += int(uint16(a >> 16))
	st.NormVowels += int(uint16(a >> 32))
	st.NormSymbols += int(uint16(a >> 48))
	st.NormBlanks += int(uint16(b))
	st.NormSpaces += int(uint16(b >> 16))
	st.NormNewlines += int(uint16(b >> 32))
	st.NormSlashes += int(uint16(b >> 48))
	if begin >= 0 {
		t := &sd.normTrimAcc
		t.firstNonWS, t.lastNonWS = begin, end
		t.firstByte, t.lastByte = src[begin], src[end]
		t.blanksCommitted, t.nlCommitted = int(uint16(last-first)), int(uint16((last-first)>>32))
		t.blanksSeen, t.nlSeen = int(uint16(b-last)), int(uint16((b-last)>>32))
	}
	return i
}

// Called only while the output is empty and this queue is final.
func (sd *streamDecoder) finishStable(q *decodeStageBuf, normBuf []byte, normRawFrom, normRawTo []int32, stats *StreamStats) {
	n := min(q.tail-q.head, len(normBuf))
	copy(normBuf[:n], q.data[q.head:q.head+n])
	if len(normBuf) > denseNormLimit {
		for k := 0; k < n; k++ {
			putNormEndpoint(normRawFrom, len(normBuf), k, q.rawFrom[q.head+k])
			putNormEndpoint(normRawTo, len(normBuf), k, q.rawTo[q.head+k])
		}
	} else {
		copy(normRawFrom[:n], q.rawFrom[q.head:q.head+n])
		copy(normRawTo[:n], q.rawTo[q.head:q.head+n])
	}
	k := 0
	if n >= 8 && sd.contentFreq == nil {
		k = sd.foldNormASCII(normBuf[:n], stats)
	}
	for ; k < n; k++ {
		accumNormByteStats(normBuf[k], k, sd, stats)
	}
	sd.normOut, stats.NormLen = n, n
	q.head += n
}

// Complete hex escapes and an earlier translated plus always require
// a fork. Only ambiguous triggers need a bounded lookbehind probe.
// The actual decoder determines the output, counters and source spans.
func (sd *streamDecoder) changesAt(raw []byte, i int, stats *StreamStats) bool {
	if sd.s0.convertQueryPlus && sd.seenPlus ||
		raw[i] == '%' && sd.decLimit-i >= 3 && isHexByte(raw[i+1]) && isHexByte(raw[i+2]) {
		return true
	}
	var tmpTrail [10]byte
	tLen := 0
	startT := i - 10
	if startT < 0 {
		startT = 0
	}
	for k := startT; k < i; k++ {
		ch := asciiLowerLUT[raw[k]]
		if sd.s0.convertQueryPlus && ch == '+' {
			ch = ' '
		}
		tmpTrail[tLen] = ch
		tLen++
	}
	tagAge := -1
	if i > 0 {
		startTag := i - 25
		if startTag < 0 {
			startTag = 0
		}
		for k := startTag; k < i; k++ {
			tagAge = updateTagAge(tagAge, asciiLowerLUT[raw[k]])
		}
	}
	var probeStats StreamStats
	probeStats.CommentHits = stats.CommentHits
	res := decodeOneStep(
		sd.splitPrefixes,
		raw[i:sd.decLimit],
		tmpTrail[:tLen],
		0,
		sd.s0.convertQueryPlus,
		sd.s0.stripDelimSplit,
		sd.s0.stripDoubledBS,
		sd.s0.stripEmptyQuotes,
		sd.s0.stripEscBraces,
		false,
		tagAge,
		&probeStats,
	)
	return res.changed
}

func (sd *streamDecoder) stepRawByte(raw []byte, i int, normBuf []byte, normRawFrom, normRawTo []int32, stats *StreamStats) {
	if i >= sd.decLimit {
		return
	}
	b := raw[i]
	if !sd.forked {
		if b == '%' || b == '\\' {
			stats.RawDecodeFlags |= observeEscapeFlagsAt(raw, i)
		}
		// The heuristic for unframed text deliberately skips ordinary
		// quotes. In a known string this would leave a partly escaped
		// prefix if a later delimiter were the first decoder trigger.
		if escapeCandLUT[b] && (sd.jsonString && b == '\\' && i+1 < sd.decLimit &&
			(raw[i+1] == '"' || raw[i+1] == '/') || hasEscapeTriggerAt(sd.splitPrefixes, raw, i, sd.decLimit)) {
			if !sd.s0.queryPlusChecked {
				sd.s0.queryPlusChecked = true
				sd.s0.convertQueryPlus = !sd.seenSpace && bytes.IndexByte(raw[i:sd.decLimit], ' ') < 0 && hasPctHexIn(raw[i:sd.decLimit])
			}
			if !sd.s0.shortFlagsChecked {
				sd.s0.shortFlagsChecked = true
				sd.s0.stripDelimSplit, sd.s0.stripDoubledBS, sd.s0.stripEmptyQuotes, sd.s0.stripEscBraces = computeShortStripFlags(raw[:sd.decLimit])
			}
			if !sd.changesAt(raw, i, stats) {
				if b == ' ' {
					sd.seenSpace = true
				}
				return
			}
			// True decode fork: backfill [0..i) and apply step at i
			sd.forked = true
			for k := 0; k < i; k++ {
				rk := raw[k]
				if rk >= 'A' && rk <= 'Z' {
					sd.urlHasUpper = true
				}
				outB := asciiLowerLUT[rk]
				if sd.s0.convertQueryPlus && rk == '+' {
					stats.QueryPlusDecoded = true
					outB = ' '
					sd.s0Changed = true
				}
				if sd.q1.tail >= len(sd.q1.data)-4 {
					sd.drainQ1(false, normBuf, normRawFrom, normRawTo, stats)
				}
				sd.q1MayDecode |= decodeLead[outB]
				sd.q1ByteMask[outB>>6] |= uint64(1) << (outB & 63)
				sd.q1Len++
				sd.q1.push(outB, int32(k), int32(k+1))
				sd.s0.tagOpenAge = updateTagAge(sd.s0.tagOpenAge, outB)
			}
			sd.s0NextIdx = i
		} else {
			if b == ' ' {
				sd.seenSpace = true
			} else if b == '+' {
				sd.seenPlus = true
			}
			return
		}
	}

	if i == sd.s0NextIdx {
		if decodeLead[b] == 0 {
			if b >= 'A' && b <= 'Z' {
				sd.urlHasUpper = true
			}
			out := asciiLowerLUT[b]
			sd.s0.inCSSHexRun = false
			sd.s0.tagOpenAge = updateTagAge(sd.s0.tagOpenAge, out)
			if sd.q1.tail >= len(sd.q1.data)-4 {
				sd.drainQ1(false, normBuf, normRawFrom, normRawTo, stats)
			}
			sd.q1MayDecode |= decodeLead[out]
			sd.q1ByteMask[out>>6] |= uint64(1) << (out & 63)
			sd.q1Len++
			sd.q1.push(out, int32(i), int32(i+1))
			sd.s0NextIdx = i + 1
			if sd.q1.tail-sd.q1.head >= decodeLookahead {
				sd.drainQ1(false, normBuf, normRawFrom, normRawTo, stats)
			}
			return
		}
		if b == '%' || b == '\\' {
			stats.RawDecodeFlags |= observeEscapeFlagsAt(raw, i)
		}
		preNull := stats.NullBytes
		res := decodeOneStep(
			sd.splitPrefixes,
			raw[i:sd.decLimit],
			sd.q1.trail(),
			0,
			sd.s0.convertQueryPlus,
			sd.s0.stripDelimSplit,
			sd.s0.stripDoubledBS,
			sd.s0.stripEmptyQuotes,
			sd.s0.stripEscBraces,
			sd.s0.inCSSHexRun,
			sd.s0.tagOpenAge,
			stats,
		)
		if stats.NullBytes > preNull {
			sd.q1NulCount += stats.NullBytes - preNull
		}
		if res.nonURL {
			sd.s0NonURL = true
		} else if !res.changed {
			if b >= 'A' && b <= 'Z' {
				sd.urlHasUpper = true
			}
		} else if b == '%' && res.consumed == 3 && i+2 < sd.decLimit {
			dec := byte((unhexByte(raw[i+1]) << 4) | unhexByte(raw[i+2]))
			if dec >= 'A' && dec <= 'Z' {
				sd.urlHasUpper = true
			}
		}
		if res.consumed <= 0 {
			res.consumed = 1
		}
		if i+res.consumed > sd.decLimit {
			res.consumed = sd.decLimit - i
		}
		if res.consumed > 1 && !(b == '%' && res.consumed == 3) {
			for k := i + 1; k < i+res.consumed; k++ {
				if raw[k] == '%' || raw[k] == '\\' {
					stats.RawDecodeFlags |= observeEscapeFlagsAt(raw, k)
				}
			}
		}
		sd.s0.inCSSHexRun = res.inCSSHex
		if res.changed {
			sd.s0Changed = true
			if sd.s0.tagOpenAge >= 0 {
				sd.s0.tagOpenAge += res.emitLen
			}
		} else if res.emitLen == 1 {
			sd.s0.tagOpenAge = updateTagAge(sd.s0.tagOpenAge, res.emit[0])
		}
		rf := int32(i)
		rt := int32(i + res.consumed)
		for e := 0; e < res.emitLen; e++ {
			outB := res.emit[e]
			if sd.q1.tail >= len(sd.q1.data)-4 {
				sd.drainQ1(false, normBuf, normRawFrom, normRawTo, stats)
			}
			sd.q1MayDecode |= decodeLead[outB]
			sd.q1ByteMask[outB>>6] |= uint64(1) << (outB & 63)
			sd.q1Len++
			sd.q1.push(outB, rf, rt)
		}
		sd.s0NextIdx = i + res.consumed
		if sd.q1.tail-sd.q1.head >= decodeLookahead {
			sd.drainQ1(false, normBuf, normRawFrom, normRawTo, stats)
		}
	}
}

func (sd *streamDecoder) finish(normBuf []byte, normRawFrom, normRawTo []int32, stats *StreamStats) {
	if !sd.forked || !sd.s0Changed {
		stats.HasDecoded = false
		stats.SingleLayerURL = false
		stats.URLDecodedUpper = false
		stats.NormLen = 0
		stats.NestedLayers = 0
		stats.NormDecodeFlags = 0
		stats.NormTrim = TrackTrimStats{FirstNonWS: -1, LastNonWS: -1}
		stats.NormMaxWSRun = 0
		stats.NormIndentedLines = 0
		stats.NormValidUTF8 = true
		stats.Q1Changed = false
		stats.Q1Len = 0
		stats.Q1NulCount = 0
		stats.Q1ByteMask = [4]uint64{}
		return
	}
	sd.drainQ1(true, normBuf, normRawFrom, normRawTo, stats)
	stats.HasDecoded = true
	stats.NormLen = sd.normOut
	if (stats.NormByteMask[0]&(uint64(1)<<'%')) != 0 || (stats.NormByteMask[1]&(uint64(1)<<('\\'-64))) != 0 {
		stats.NormDecodeFlags = scanDecodeFlagsRange(normBuf[:sd.normOut], 0)
	} else {
		stats.NormDecodeFlags = 0
	}
	stats.NormPrefix = unpackPrefix(sd.prefix.sum)
	stats.NormTrim = sd.normTrimAcc.finish(sd.normOut)
	if sd.normOut >= 256 {
		stats.NormTrim.LeadIdent64 = hasLeadIdent64(normBuf[:sd.normOut])
	}
	stats.NormMaxWSRun = sd.normTrimAcc.maxWSRun
	stats.NormIndentedLines = sd.normTrimAcc.indentedLines
	stats.Q1Changed = true
	stats.Q1Len = sd.q1Len
	stats.Q1NulCount = sd.q1NulCount
	stats.Q1ByteMask = sd.q1ByteMask
	stats.NormValidUTF8 = sd.decUTF8State == 0
	layers := 1
	if sd.q2Changed {
		layers = 2
	}
	if sd.q3Changed {
		layers = 3
	}
	stats.NestedLayers = layers
	stats.SingleLayerURL = layers == 1 &&
		!sd.s0NonURL &&
		sd.decLimit == stats.BytesTotal &&
		sd.normOut < len(normBuf) &&
		stats.URLEncBytes > 0 &&
		(sd.decLimit-sd.normOut) == 2*(stats.URLEncBytes/3) &&
		(stats.NormByteMask[0]&(uint64(1)<<'%')) == 0
	stats.URLDecodedUpper = stats.SingleLayerURL && sd.urlHasUpper
}

// Includes both delimiters. The stream front end derives the minimum
// pending window from the same bound as the decoder.
const inlineBlockCommentBytes = 1026
