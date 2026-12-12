package ragel_test

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDecodedTokenBoundaries(t *testing.T) {
	b := ragel.NewBuilder()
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
