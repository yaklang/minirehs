package ragel

// FieldGrams is an optional presence sketch over the exact byte prefix
// observed by FieldProfile. Four banks of 1024 bits record byte bigrams,
// byte trigrams, words and adjacent word pairs, respectively. Bit k is
// word k/64, mask 1<<(k%64). Multiple inputs can set the same bit.
//
// ASCII case folds in every bank. Word runs contain letters, digits,
// underscore and bytes >= 128. Only in word banks, digits fold to '0'.
// Punctuation, CR, LF and bytes below TAB form single tokens. Remaining
// separators break runs without emitting a token. The final run counts
// even on a partial field. Check Profile.Complete and Mapping separately.
//
// These features are lossy, not anonymized. Treat them as input data.
type FieldGrams [64]uint64

// FieldGramsVersion identifies the bank layout and hashing convention.
const FieldGramsVersion = "ragel.field-grams.v1"

type fieldGramState struct {
	out                    FieldGrams
	window, word, previous uint32
	inWord, seen           bool
}

func (g *fieldGramState) record(bank, code uint32) {
	i := bank*1024 + ((code * 0x9e3779b1) >> 22)
	g.out[i>>6] |= uint64(1) << (i & 63)
}

func (g *fieldGramState) token(h uint32) {
	g.record(2, h)
	if g.seen {
		g.record(3, (g.previous*0x1b873593)^h)
	}
	g.previous, g.seen = h, true
}

func (g *fieldGramState) boundary() {
	if g.inWord {
		g.token(g.word)
		g.word, g.inWord = 0, false
	}
}

func (g *fieldGramState) push(i uint32, b byte) {
	if b >= 'A' && b <= 'Z' {
		b += 'a' - 'A'
	}
	g.window = g.window<<8 | uint32(b)
	if i >= 1 {
		g.record(0, g.window&0xffff)
	}
	if i >= 2 {
		g.record(1, g.window&0xffffff)
	}
	if b >= 'a' && b <= 'z' || b == '_' || b >= '0' && b <= '9' || b >= 128 {
		if b >= '0' && b <= '9' {
			b = '0'
		}
		g.inWord = true
		g.word = (g.word ^ uint32(b)) * 16777619
		return
	}
	g.boundary()
	if b > ' ' || b < '\t' || b == '\n' || b == '\r' {
		g.token(0x9dc50000 | uint32(b))
	}
}

func (g *fieldGramState) finish() {
	g.boundary()
	g.window, g.previous, g.seen = 0, 0, false
}
