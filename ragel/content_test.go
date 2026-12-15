package ragel

import (
	"bytes"
	"math"
	"math/rand"
	"testing"
	"unicode/utf8"
)

func contentProgram(t testing.TB) *Program {
	b := NewBuilder()
	h := b.Slot("callback")
	b.OnMatch(b.Lit("pause"), func(c *ActionCtx) { c.AddSlot(h, 1) })
	b.RuleFlag(b.Flag("keyword"), b.LitI("example"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

func newContentScratch(t testing.TB, p *Program) *Scratch {
	t.Helper()
	sc, err := p.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sc.Close() })
	return sc
}

func contentOptions() StreamOptions {
	var roles [256]uint8
	for i := range roles {
		roles[i] = uint8(i % 6)
	}
	return StreamOptions{ContentMinBytes: 1, CollectMorphology: true, RoleLUT: &roles,
		EnableSyntaxWindow: true, EnableWindowEntropy: true, EnableSketch12: true, EnableInlineDecode: true, EnableBase64Peek: true}
}

func TestContentFacts(t *testing.T) {
	p := contentProgram(t)
	sc := newContentScratch(t, p)
	opt := contentOptions()
	for _, raw := range []string{
		"a2b fooBar_here() := \"x\\\"y\"\n  中文，汉字好！ café //",
		"alpha := fn(42)\n\t/* 日本語 */\n",
	} {
		if _, err := p.ScanStream([]byte(raw), 0, opt, sc); err != nil {
			t.Fatal(err)
		}
		c := sc.ContentStats()
		if c == nil || c.Indented != 1 || c.OperatorPairs != 1 || c.CallStarts != 1 || c.MaxHan != 3 {
			t.Fatalf("syntax and runs: %+v", c)
		}
		if raw[0] == 'a' && raw[1] == '2' && (c.AlphaDigit != 2 || c.Camel != 1 || c.Underscore != 1 || c.Han != 5 || c.LatinExtended != 1 || c.Quoted != 4 || c.WidePunctuation != 1 || c.SentenceMarks != 1) {
			t.Fatalf("unexpected counters: %+v", c)
		}
	}
	opt.CollectMorphology = false
	raw := bytes.Repeat([]byte("a"), 70000)
	if _, err := p.ScanStream(raw, 0, opt, sc); err != nil {
		t.Fatal(err)
	}
	c := sc.ContentStats()
	if c.WordSquares != 4900000000 || c.WordLengths[7] != 1 || sc.ContentHistogram(TrackRaw)['a'] != 70000 || sc.Stats.Freq['a'] != 65535 || sc.ContentHistogram(TrackDecoded) != nil {
		t.Fatal("long run or missing decoder track")
	}
}

func TestRoleComplexity(t *testing.T) {
	s := StreamStats{BytesTotal: 5, HeadRoles: [6]int{1, 1}, TailRoles: [6]int{2, 1}}
	s.Trans[1], s.Trans[6] = 2, 2
	a := s.RoleComplexity()
	if a.Pairs != 4 || a.Bigram != 1 || a.Conditional != 0 || a.Prediction != 1 || math.Abs(a.HeadTailDistance-1.0/6) > 1e-12 {
		t.Fatal(a)
	}
	s.Trans = [36]int{1, 1, 0, 0, 0, 0, 1, 1}
	a = s.RoleComplexity()
	if a.Conditional != 1 || a.Prediction != .5 || a.Bigram != 2 || math.Abs(a.Entropy-.9709505944546686) > 1e-12 {
		t.Fatal(a)
	}
	s.Trans = [36]int{}
	if a = s.RoleComplexity(); a != (RoleComplexity{}) {
		t.Fatal(a)
	}
}

func checkContent(t testing.TB, raw []byte, got, ref *Scratch, opt StreamOptions) {
	t.Helper()
	best, run := 0, 0
	if opt.CollectMorphology || opt.ContentMinBytes > 0 && len(raw) >= opt.ContentMinBytes {
		for _, c := range raw {
			if c >= 0x80 {
				run = 0
				continue
			}
			run++
			best = max(best, run)
		}
	}
	if got.LongestASCIIRun() != best || ref.LongestASCIIRun() != best {
		t.Fatalf("longest ASCII run %d vs %d, expected %d", got.LongestASCIIRun(), ref.LongestASCIIRun(), best)
	}
	if got.Stats != ref.Stats || !bytes.Equal(got.NormBytes(), ref.NormBytes()) {
		t.Fatalf("legacy track divergence at %d bytes", len(raw))
	}
	a, b := got.ContentStats(), ref.ContentStats()
	if opt.ContentMinBytes <= 0 || len(raw) < opt.ContentMinBytes {
		if a != nil || b != nil || got.ContentHistogram(TrackDecoded) != nil {
			t.Fatal("leaked lane state")
		}
		return
	}
	if a == nil || b == nil || *a != *b || (a.Windows != 0) != got.Stats.HasWinEntropy {
		t.Fatalf("content state: %+v vs %+v", a, b)
	}
	if utf8.Valid(raw) && int(a.NonASCII) != utf8.RuneCount(raw)-(len(raw)-got.Stats.HighBytes) {
		t.Fatal("bad scalar count")
	}
	for _, track := range []TrackKind{TrackRaw, TrackDecoded} {
		data := raw
		if track == TrackDecoded {
			data = got.NormBytes()
		}
		var want [256]uint32
		for _, ch := range data {
			want[ch]++
		}
		for _, s := range []*Scratch{got, ref} {
			f := s.ContentHistogram(track)
			if len(data) == 0 && f != nil || len(data) > 0 && (f == nil || *f != want) {
				t.Fatalf("bad histogram track=%v size=%d", track, len(data))
			}
		}
	}
}

func TestContentBatchParity(t *testing.T) {
	p := contentProgram(t)
	q := p.PureGoView()
	inputs := make([][]byte, 9)
	lanes := make([]*Scratch, len(inputs))
	for i := range lanes {
		lanes[i] = newContentScratch(t, p)
	}
	ref := newContentScratch(t, q)
	before := newContentScratch(t, q)
	rnd := rand.New(rand.NewSource(73))
	parts := []string{"星空！", "Türkçe", "pause", "A0", "%2B", "%25", "%20", "x+y", "\\u3042", "&amp;", "😃", "a_b", "// ", ":=\n", " ", "'", "\"", "\\", "a", "𠀀", "?", "\xff", "0"}
	opt := contentOptions()
	for z := 0; z < 128; z++ {
		for i := range inputs {
			b := inputs[i][:0]
			for j := rnd.Intn(120); j > 0; j-- {
				b = append(b, parts[rnd.Intn(len(parts))]...)
			}
			inputs[i] = b
		}
		inputs[z%len(inputs)] = nil
		opt.ContentMinBytes = []int{1, 32, 0, 128, 1}[z%5]
		opt.MaxDecodeBytes = []int{0, 37, 1024}[z%3]
		if err := p.ScanStreamBatch(inputs, 0, opt, lanes); err != nil {
			t.Fatal(err)
		}
		for i, raw := range inputs {
			if _, err := q.ScanStream(raw, 0, opt, ref); err != nil {
				t.Fatal(err)
			}
			checkContent(t, raw, lanes[i], ref, opt)
			old := opt
			old.ContentMinBytes = 0
			if _, err := q.ScanStream(raw, 0, old, before); err != nil {
				t.Fatal(err)
			}
			if before.Stats != ref.Stats {
				t.Fatal("content affected legacy stats")
			}
		}
	}
}

func FuzzContentParity(f *testing.F) {
	p := contentProgram(f)
	q := p.PureGoView()
	a, b := newContentScratch(f, p), newContentScratch(f, q)
	opt := contentOptions()
	for _, seed := range []string{"a2B_c", "é中文𠀀", "a+b%20%252F", "fn(pause) != nil", "\x00\xfc", "", "foo%2bbar+%5c", "&#65;", "čaj ko%C4%8Dka", "xčĊyz%0d"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 32768 {
			t.Skip()
		}
		if _, err := p.ScanStream(raw, 0, opt, a); err != nil {
			t.Fatal(err)
		}
		if _, err := q.ScanStream(raw, 0, opt, b); err != nil {
			t.Fatal(err)
		}
		checkContent(t, raw, a, b, opt)
	})
}

func BenchmarkStreamContent(b *testing.B) {
	p := contentProgram(b)
	sc := newContentScratch(b, p)
	opt := contentOptions()
	for name, raw := range map[string][]byte{
		"short": []byte("Example_73+quick%20search"),
		"mixed": bytes.Repeat([]byte("Example. 这是测试 naïve fooBar := display(\"demo\");\n"), 20),
	} {
		for _, mode := range []string{"legacy", "content"} {
			b.Run(name+"/"+mode, func(b *testing.B) {
				opt.ContentMinBytes = 0
				if mode == "content" {
					opt.ContentMinBytes = 1
				}
				p.ScanStream(raw, 0, opt, sc)
				b.ReportAllocs()
				b.SetBytes(int64(len(raw)))
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					if _, err := p.ScanStream(raw, 0, opt, sc); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
