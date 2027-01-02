package ragel_test

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDecodedTokenBoundaries(t *testing.T) {
	b := ragel.NewBuilder()
	b.DecodeSplitPrefixes("javascript", "vbscript", "http", "https", "data", "file", "ftp", "gopher", "ldap", "ldaps", "jar", "rmi", "dict", "php")
	key := b.Chain("attribute", 0, ragel.Step(b.GuardPrevInSet(ragel.BuildByteSetMask(" \t\n\r"), b.Lit("class="))))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, engine := range []*ragel.Program{p, p.PureGoView()} {
		s, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			in, out string
			hit     bool
		}{
			{"%3Cspan%09class%3Dblue%3E", "<span\tclass=blue>", true},
			{"%253Cspan%2509class%253Dblue%253E", "<span\tclass=blue>", true},
			{"name%09status", "name\tstatus", false},
			{"column%09%6Eame", "column\tname", false},
			{"topic%09:notes", "topic\t:notes", false},
			{"ab%0D%0Aclass=x", "ab\r\nclass=x", true},
			{"tag%09class=x", "tag\tclass=x", true},
			{"tag%09notclass=x", "tag\tnotclass=x", false},
		} {
			_, err := engine.ScanStream([]byte(tc.in), 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, s)
			if err != nil {
				t.Fatal(err)
			}
			if string(s.NormBytes()) != tc.out || (s.TrackChainHits(ragel.TrackDecoded, key) != 0) != tc.hit {
				t.Errorf("input %q normalized=%q decoded hits=%d", tc.in, s.NormBytes(), s.TrackChainHits(ragel.TrackDecoded, key))
			}
			if i := strings.IndexByte(tc.out, '\t'); i >= 0 {
				start, end := s.NormRawRange(i, i+1)
				if start < 0 || end > len(tc.in) || end <= start || !strings.HasSuffix(tc.in[start:end], "09") {
					t.Errorf("%q invalid source span [%d,%d)", tc.in, start, end)
				}
			}
		}
		for _, scheme := range []string{"javascript", "vbscript", "http", "https", "data", "file", "ftp", "gopher", "ldap", "ldaps", "jar", "rmi", "dict", "php"} {
			for i := 1; i < len(scheme); i++ {
				in := scheme[:i] + "%09" + scheme[i:] + ":"
				_, err := engine.ScanStream([]byte(in), 0, ragel.StreamOptions{EnableInlineDecode: true}, s)
				if err != nil || string(s.NormBytes()) != scheme+":" {
					t.Errorf("%q normalized=%q err=%v", in, s.NormBytes(), err)
				}
			}
		}
		s.Close()
	}
}

func TestFoldedLettersKeepCanonicalEvidence(t *testing.T) {
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("word"), b.LitI("word"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, engine := range []*ragel.Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			input                           string
			total, letter, interior, cr, lf int
		}{
			{"čaj kočka", 2, 2, 1, 2, 0},
			{"%C4%8Daj ko%C4%8Dka", 2, 2, 1, 2, 0},
			{"p%C4%8Aq", 1, 1, 1, 0, 1},
			{"xčĊyz", 2, 2, 0, 1, 1},
			{"-č.Ċ/", 2, 0, 0, 1, 1},
			{"čaj%0D%0A", 1, 1, 0, 2, 1},
			{strings.Repeat("kočka ", 400), 400, 400, 400, 400, 0},
			{"simple", 0, 0, 0, 0, 0},
		} {
			_, err := engine.ScanStream([]byte(tc.input), 0, ragel.StreamOptions{EnableInlineDecode: true}, sc)
			s := &sc.Stats
			if err != nil || s.EvasionUnicodeHits != tc.total || s.LatinFoldHits != tc.letter || s.LatinInfixHits != tc.interior ||
				strings.Count(string(sc.NormBytes()), "\r") != tc.cr || strings.Count(string(sc.NormBytes()), "\n") != tc.lf {
				t.Fatalf("length %d: total=%d letter=%d interior=%d cr=%d lf=%d err=%v", len(tc.input), s.EvasionUnicodeHits, s.LatinFoldHits, s.LatinInfixHits, strings.Count(string(sc.NormBytes()), "\r"), strings.Count(string(sc.NormBytes()), "\n"), err)
			}
		}
		sc.Close()
	}
}

func TestBidiMarkHitsAreASubsetOfUnicodeHits(t *testing.T) {
	b := ragel.NewBuilder()
	b.RuleFlag(b.Flag("word"), b.LitI("word"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, engine := range []*ragel.Program{p, p.PureGoView()} {
		sc, err := engine.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			in           string
			marks, total int
		}{
			{"label:1\u200e2\u200f3", 2, 2},
			{"label:1%E2%80%8E2%E2%80%8F3", 2, 2},
			{"label:1%25E2%2580%258E2%E2%80%AE3", 1, 2},
			{"label:1\u200b2\u202e3", 0, 2},
			{"label:1\u200e2%EF%BC%8F3", 1, 2},
			{"label:سلام\u200fسلام", 0, 0},
			{"label:normal data", 0, 0},
			{strings.Repeat("label:1\u200e2", 350), 350, 350},
			{"plain", 0, 0},
		} {
			_, err = engine.ScanStream([]byte(c.in), 0, ragel.StreamOptions{EnableInlineDecode: true}, sc)
			if err != nil || sc.Stats.EvasionUnicodeHits != c.total || sc.Stats.BidiMarkHits != c.marks {
				t.Fatalf("length %d: marks/total %d/%d, want %d/%d, err %v", len(c.in), sc.Stats.BidiMarkHits, sc.Stats.EvasionUnicodeHits, c.marks, c.total, err)
			}
		}
		sc.Close()
	}
}

func TestRegionPlusByInput(t *testing.T) {
	b := ragel.NewBuilder()
	plus := b.Flag("literal_plus")
	b.RuleFlag(plus, b.Lit("first+second+tail+end"))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	const in = "first+second%2btail+end"
	for _, engine := range []*ragel.Program{p, p.PureGoView()} {
		s, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for pass := 0; pass < 2; pass++ {
			opts := ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true, EnableSketch12: true, MaxDecodeBytes: 2 * ragel.DefaultMaxDecodeBytes}
			literal := func(i int) bool { return (pass+i/8+i)%2 == 0 }
			next := 0
			err = s.Begin(0, opts, ragel.RegionLimits{}, func(i int, data []byte, sc *ragel.Scratch) {
				if next != i {
					t.Fatalf("input order: %d != %d", i, next)
				}
				next++
				if sc.Stats.QueryPlusDecoded != (len(data) != 0 && !literal(i)) {
					t.Fatalf("wrong conversion at input %d pass %d", i, pass)
				}
				if len(data) == 0 {
					return
				}
				want := "first second+tail end"
				if literal(i) {
					want = "first+second+tail+end"
				}
				if !strings.HasPrefix(string(sc.NormBytes()), want) || sc.TrackHasFlag(ragel.TrackDecoded, plus) != literal(i) || sc.TrackHasFlag(ragel.TrackRaw, plus) {
					t.Fatalf("lane %d literal=%v got %.22q", i, literal(i), sc.NormBytes())
				}
				for _, span := range [][3]int{{5, 5, 6}, {12, 12, 15}, {17, 19, 20}} {
					lo, hi := sc.NormRawRange(span[0], span[0]+1)
					if lo != span[1] || hi != span[2] {
						t.Fatalf("source %v got %d:%d", span, lo, hi)
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 19; i++ {
				v := in
				if i%8 == 1 {
					v = ""
				}
				if i == 5 || i == 10 {
					v += strings.Repeat("a", ragel.DefaultMaxDecodeBytes)
				}
				push := s.Push
				if literal(i) {
					push = s.PushLiteralPlus
				}
				if ok, err := push(i, []byte(v)); !ok || err != nil {
					t.Fatal("push", i, err)
				}
			}
			stats, err := s.Finish()
			if err != nil || next != 19 || stats.Batches != 3 {
				t.Fatal(stats, err)
			}
		}
	}
}
