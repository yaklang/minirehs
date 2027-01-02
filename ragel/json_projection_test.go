package ragel

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func BenchmarkJSONProjection(b *testing.B) {
	key := projectedText(b)
	var plain JSONStringSpec
	plain.RawTags['.'] = 1
	plain.BeforeEscapedQuote = ".."
	value, err := CompileJSONStrings(plain)
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct{ name, text string }{
		{"ASCII", `aLongDescriptiveMemberName"`},
		{"Long", strings.Repeat("notes", 21) + `book"`},
		{"Escape", `ordinary\u0020words and spaces"`},
		{"UTF8", `菜单里的茶水和糕点"`},
	} {
		raw := []byte(tc.text)
		for _, mode := range []string{"Plain", "Split", "Key", "SplitKey", "Fold"} {
			b.Run(tc.name+"/"+mode, func(b *testing.B) {
				var e JSONString
				var s JSONStringReader
				var v JSONSpelling
				var buf [128]byte
				width := len(raw)
				isKey := mode == "Key" || mode == "SplitKey" || mode == "Fold"
				if mode == "SplitKey" || mode == "Split" {
					width = 7
				}
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					var path *uint64
					seed := uint64(17)
					if isKey {
						_ = s.ResetSpelling(key, 0, buf[:], &v)
						if mode == "Fold" {
							s.key = jsonKeyProjection{hashing: true, hash: 19}
						}
						path = &seed
					} else {
						_ = s.Reset(value, 0, buf[:])
					}
					for pos := 0; pos < len(raw); {
						end := min(len(raw), pos+width)
						pos += s.consumeField(raw[pos:end], end == len(raw), nil, path)
					}
					e = s.facts
				}
				if !e.Closed || e.Status != 0 {
					b.Fatal(e)
				}
			})
		}
	}
}

// A component grammar requires an event for every input byte and uses
// the scalar decoder. Compare the compact runs with that independent
// consumption mode at every suspension, including an interrupted rune.
func TestJSONRunDifferential(t *testing.T) {
	p, err := CompileSchema(Schema{})
	if err != nil {
		t.Fatal(err)
	}
	var raw JSONStringSpec
	raw.BeforeEscapedQuote = ".."
	raw.RawTags['a'], raw.RawTags['\\'], raw.RawTags[0xe8] = 1, 2, 4
	plain, err := CompileJSONStrings(raw)
	if err != nil {
		t.Fatal(err)
	}
	key := projectedText(t)
	var g GrammarStream
	for _, text := range []string{
		`""`, `notebook"`, `name..\"display"`, `book\u0020shelf"`,
		`a\u0062booktail"`, `\u0062ook"`, `a\u0062b"`, `\u0101b"`,
		`title\x41page"`, `l\u00e9mon"`, `crop\uD83D\uDCD9label"`,
		`menu\uD800note"`, `Book\u00zx"`, `a\nb\tc\\last"`,
		`图书馆里的书"`, `AéB蓝色ＣD"`, `\u0061BÉ蓝"`,
		`KİÉḂ🌲图画"`, `longKName"`, `a\u0062É亮"`, `Книги📖"`, `a\xC3Écolored"`,
		"page\tend\"", "aa\xe8\x8a", "a\xe2z\"", "\xf0\x9f\"", "ab\xff\x80z\"",
		`ending\u002`, "trailing\\", strings.Repeat("a", 63) + `\u0061bc"`,
		strings.Repeat("B", 70) + `book"`, strings.Repeat("a", 257) + `\u0061"`,
	} {
		data := []byte(text)
		for _, n := range []int{-1, 0, 2, 8, 64, 256} {
			for mode := 0; mode < 3; mode++ {
				for cut := 0; cut <= len(data); cut++ {
					var left, right [256]byte
					var x, y []byte
					if n >= 0 {
						x, y = left[:n], right[:n]
					}
					var a, b JSONStringReader
					var av, bv JSONSpelling
					var h1, h2 *uint64
					hash, ref := uint64(31), uint64(31)
					if mode == 0 {
						_ = a.Reset(plain, 11, x)
						_ = b.Reset(plain, 11, y)
					} else {
						_ = a.ResetSpelling(key, 11, x, &av)
						_ = b.ResetSpelling(key, 11, y, &bv)
						a.key = jsonKeyProjection{recover: true, hashing: mode == 2, hash: 19}
						b.key = a.key
						h1, h2 = &hash, &ref
					}
					a.wantMarks, b.wantMarks = true, true
					g.Reset(p, nil)
					if err := g.Begin(1, 11); err != nil {
						t.Fatal(err)
					}
					for j, part := range [][]byte{data[:cut], data[cut:]} {
						u := a.consumeField(part, j == 1, nil, h1)
						v := b.consumeField(part, j == 1, &g, h2)
						if u != v || a.done != b.done || a.Status() != b.Status() || a.facts != b.facts ||
							a.marks != b.marks || a.key != b.key || hash != ref || av != bv || left != right {
							t.Fatalf("mode=%d size=%d %q cut=%d step=%d got %+v want %+v, state %+v/%+v, spelling %+v/%+v", mode, n, text, cut, j, a.facts, b.facts, a.key, b.key, av, bv)
						}
						if a.done {
							break
						}
					}
				}
			}
		}
	}
}

// A view which omits ordinary text must still advance through fragments,
// remember the last key and consume the first value in the same scope.
func TestJSONMemberMarkedProjection(t *testing.T) {
	p := jsonTestPlan(t, JSONContainerSpec{TextMarks: true})
	for _, raw := range []string{
		`{"title":"book","pag\u0065":4,"a\u0062":"line\u2028end","c\u0009":"ok"}`,
		`{"colors":["blue","green"],"details":{"rate":3.45e-2},"done":true}`,
		`{"label":"blue"   "second":true, "next":"line\u2029end"}`,
		"{\"first\":\"a\tb\", \"items\":[1,2}, \"final\":\"unfinished",
		`{"book":note, "day":2,"item":false}`,
	} {
		c := p.Read([]byte(raw), 0)
		var e JSONEvent
		var all JSONMemberView
		marked := JSONMemberView{MarkedTextOnly: true}
		for c.Next(&e) {
			var a, b JSONMemberToken
			for all.Next(&c, e, &a) {
				if a.Kind != JSONScalarValue && a.Marks == (JSONTextMarks{}) {
					continue
				}
				if !marked.Next(&c, e, &b) || a != b {
					t.Fatalf("%q event %+v got %+v want %+v", raw, e, b, a)
				}
			}
			if marked.Next(&c, e, &b) {
				t.Fatalf("%q event %+v unexpected %+v", raw, e, b)
			}
			want := all
			want.MarkedTextOnly = true
			if marked != want {
				t.Fatalf("%q event %+v got state %+v want %+v", raw, e, marked, want)
			}
		}
	}
}

// Cross the spelling and decoded budgets in different chunks. A
// later field must get a fresh dictionary, route and decoder.
func TestJSONContainerProjectionChunks(t *testing.T) {
	rng := rand.New(rand.NewSource(27))
	p := jsonTestPlan(t, JSONContainerSpec{
		Keys: projectedText(t), Paths: true, TextMarks: true,
		MaxKeyBytes: 80, MaxStringBytes: 12, RecoverKeys: true,
		FoldedKeySeed: 17, CheckDelimiters: true,
	})
	for _, src := range []string{
		`{"` + strings.Repeat("n", 64) + `book":{"a\u0062":"green\u0020tea"},"after":"done"}`,
		`{"KÉ书📖":"中文图书馆","n\u0061me":["leaf","flowers"],"e":3}`,
		`{"a\u0062` + strings.Repeat("n", 89) + `":"text","later":true}`,
		"{\"a\xe2\x82\":\"cut\",\"kept\":\"done\",\"last\":\"unfinished\\u00",
	} {
		b := []byte(src)
		want := jsonTestRead(t, p, 43, b)
		for width := 1; width <= 9; width++ {
			var cuts []int
			for i := 0; i < len(b); i += 1 + rng.Intn(width) {
				cuts = append(cuts, i)
			}
			got := jsonTestRead(t, p, 43, b, cuts...)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("inconsistent projection for %q at cuts %v", src, cuts)
			}
		}
	}
}
