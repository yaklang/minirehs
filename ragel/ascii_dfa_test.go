package ragel_test

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

var asciiLanguages = []string{
	`(ab|b)*a?`, `(?:a*|b?)*`, `[0-9]+(?:[.][0-9]{1,3})?`,
	`[a-z]+(?:_[a-z0-9]+)*`, `(?i:cat|dog|t[ae]st)`, `.[^b]*`,
	`(?s:.*)`, `(?:|hi)`, `(?i:[a-z])\d{2}`, `[ \t]*"(?:[a-z]+|[0-9]+)"[ \t]*`,
}

func asciiMatcher(t testing.TB) func(testing.TB, []byte) {
	t.Helper()
	b := ragel.NewBuilder()
	ids := make([]ragel.FlagID, len(asciiLanguages))
	refs := make([]*regexp.Regexp, len(ids))
	for k, expr := range asciiLanguages {
		ids[k] = b.Flag(expr)
		refs[k] = regexp.MustCompile(`\A(?:` + expr + `)\z`)
		if _, err := b.DefineASCIIDFA(expr, true, expr, 128, ragel.EffectSetFlag(ids[k])); err != nil {
			t.Fatal(expr, err)
		}
	}
	suffix := b.Flag("suffix")
	d, err := b.DefineASCIIDFA("suffix", false, `(ab|b)*a?`, 16, ragel.EffectSetFlag(suffix))
	if err != nil {
		t.Fatal(err)
	}
	b.OnPrefix(ragel.PrefixSOI, false, func(ctx *ragel.ActionCtx) { ctx.EnterDFA(d) }, "=")
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	progs := []*ragel.Program{p, p.PureGoView()}
	var scratch []*ragel.Scratch
	for _, pr := range progs {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sc.Close() })
		scratch = append(scratch, sc)
	}
	return func(t testing.TB, data []byte) {
		ascii := true
		for _, b := range data {
			if b >= 128 {
				ascii = false
				break
			}
		}
		for j, p := range progs {
			sc := scratch[j]
			if _, err := p.ScanStream(data, 0, ragel.StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			for k, re := range refs {
				want := ascii && re.Match(data)
				if got := sc.TrackHasFlag(ragel.TrackRaw, ids[k]); got != want {
					t.Fatalf("backend %d: %q on %q, got %t want %t", j, asciiLanguages[k], data, got, want)
				}
			}
			want := ascii && len(data) > 0 && data[0] == '=' && refs[0].Match(data[1:])
			if sc.TrackHasFlag(ragel.TrackRaw, suffix) != want {
				t.Fatalf("dormant suffix backend %d on %q, want %t", j, data, want)
			}
		}
	}
}

func TestASCIIDFA(t *testing.T) {
	check := asciiMatcher(t)
	for _, s := range []string{"", "a", "b", "ab", "ba", "baab", "=", "=abba", "=abbax", "=ab\n", "ABA", "dOg", "TeSt", "A99", "345.993", "aa_a3", "\"a\"\t", "\x00", "å", "a\xff", "a\n", "=%61", "a%62", "==="} {
		check(t, []byte(s))
	}
	gen := rand.New(rand.NewSource(107))
	const alphabet = "ababbbb=012345\t\n. _\""
	for i := 0; i < 5000; i++ {
		s := make([]byte, 1+gen.Intn(30))
		for j := range s {
			s[j] = alphabet[gen.Intn(len(alphabet))]
		}
		check(t, s)
	}
}

func TestASCIIDFALimits(t *testing.T) {
	b := ragel.NewBuilder()
	for _, r := range []struct {
		pattern string
		n       int
	}{
		{"a", 0}, {"a", 1025}, {`a\b`, 7}, {"(ab", 9}, {"^a", 4}, {"a$", 3}, {"a{4}", 4}, {"ö", 9},
		{strings.Repeat("a", 8193), 5}, {strings.Repeat("[a-c]", 1400) + "a{750}", 7},
		{"[ab]*a[ab]{7}", 64},
	} {
		if _, err := b.DefineASCIIDFA("bad", false, r.pattern, r.n); err == nil {
			t.Fatalf("accepted %q with budget %d", r.pattern, r.n)
		}
	}
	if id, err := b.DefineASCIIDFA("ok", false, "a{4}", 5); err != nil || id != 0 {
		t.Fatal("registration leaked after failure", id, err)
	}
	for i := 1; i < ragel.MaxParallelDFAs; i++ {
		b.DefineParallelDFA("", false, nil)
	}
	if _, err := b.DefineASCIIDFA("full", false, ".", 2); err == nil {
		t.Fatal("accepted too many machines")
	}
}

func TestASCIIDFATracks(t *testing.T) {
	b := ragel.NewBuilder()
	accepted := b.Flag("count")
	id, err := b.DefineASCIIDFA("count", false, `[0-9]+px[ \t]*`, 12, ragel.EffectSetFlag(accepted))
	if err != nil {
		t.Fatal(err)
	}
	b.OnPrefix(ragel.PrefixTrimSOI, false, func(c *ragel.ActionCtx) { c.EnterDFA(id) }, "size:")
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*ragel.Program{p, p.PureGoView()} {
		s, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for _, tt := range []struct {
			input        string
			raw, decoded bool
		}{
			{" size:12px ", true, false},
			{"size:1%32px", false, true},
			{"size:1%32px!", false, false},
			{"%73ize:12px", false, true},
			{"size%3A12px", false, true},
			{"1px", false, false},
			{"size:12px%09", false, true},
			{"size:12px%FF", false, false},
			{"", false, false},
			{"size:12px", true, false},
		} {
			if _, err := prog.ScanStream([]byte(tt.input), 0, ragel.StreamOptions{EnableInlineDecode: true}, s); err != nil {
				t.Fatal(err)
			}
			raw := s.TrackHasFlag(ragel.TrackRaw, accepted)
			dec := s.Stats.HasDecoded && s.TrackHasFlag(ragel.TrackDecoded, accepted)
			if raw != tt.raw || dec != tt.decoded {
				t.Fatalf("%q: raw %t dec %t", tt.input, raw, dec)
			}
		}
	}
}

func FuzzASCIIDFA(f *testing.F) {
	for _, s := range []string{"", "ab", "b", "=ababa", "=\x80", "=a", "1.00", "a\n", "\x00", "ab_7", "\"hi\""} {
		f.Add([]byte(s))
	}
	check := asciiMatcher(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) <= 4096 {
			check(t, b)
		}
	})
}
