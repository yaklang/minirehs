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
