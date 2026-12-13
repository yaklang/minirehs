package ragel_test

import (
	"regexp"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func asciiPrefixMatcher(t testing.TB) func(testing.TB, []byte) {
	t.Helper()
	b := ragel.NewBuilder()
	for _, expr := range []string{``, `a?`, `(?:ab|)`, `(?:a+|b*)+`, `^a`, `[^\x00-\x7f]`} {
		if _, err := b.DefineASCIIPrefixDFA("invalid", true, expr, 128); err == nil {
			t.Fatalf("accepted expression %q", expr)
		}
	}
	exprs := []string{`a|ab`, `[0-9]+`, `ab+[,:]`, `(?i:cat|dog)`, `(?s:.)`, `(?:ab|c)+d`, `[ \t]*"[a-z]+"`, `[^\n]*a`}
	slots := make([]ragel.SlotID, len(exprs))
	refs := make([]*regexp.Regexp, len(exprs))
	for k, expr := range exprs {
		slots[k] = b.Slot(expr)
		refs[k] = regexp.MustCompile(`\A(?:` + expr + `)`)
		if _, err := b.DefineASCIIPrefixDFA(expr, true, expr, 64, ragel.EffectAddSlot(slots[k], 1)); err != nil {
			t.Fatal(expr, err)
		}
	}
	start := b.Slot("activate")
	id, err := b.DefineASCIIPrefixDFA("explicit", false, `ab+`, 8, ragel.EffectAddSlot(start, 1))
	if err != nil {
		t.Fatal(err)
	}
	b.OnMatch(b.Lit("="), func(c *ragel.ActionCtx) { c.RestartDFA(id) })
	re := regexp.MustCompile(`=ab`)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	programs := []*ragel.Program{p, p.PureGoView()}
	var scratches []*ragel.Scratch
	for _, pr := range programs {
		s, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { s.Close() })
		scratches = append(scratches, s)
	}
	return func(t testing.TB, data []byte) {
		t.Helper()
		for j, pr := range programs {
			s := scratches[j]
			if _, err := pr.ScanStream(data, 0, ragel.StreamOptions{EnableInlineDecode: true}, s); err != nil {
				t.Fatal(err)
			}
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				buf := data
				if tr == ragel.TrackDecoded {
					if !s.Stats.HasDecoded {
						continue
					}
					buf = s.NormBytes()
				}
				prefix := buf
				for i, x := range buf {
					if x >= 128 {
						prefix = buf[:i]
						break
					}
				}
				for k, ref := range refs {
					want := int32(0)
					if ref.Match(prefix) {
						want = 1
					}
					if got := s.TrackSlot(tr, slots[k]); got != want {
						t.Fatalf("backend %d track %d %q %q: got %d want %d", j, tr, exprs[k], buf, got, want)
					}
				}
				if got, want := s.TrackSlot(tr, start), int32(len(re.FindAllIndex(buf, -1))); got != want {
					t.Fatalf("activation backend %d track %d %q: got %d want %d", j, tr, buf, got, want)
				}
			}
		}
	}
}

var asciiPrefixSeeds = []string{"", "ab", "a=abb=abb", "=a=ab=a", "=ab🎲=ab", "\xffa", "a\x00", "\xc1z", "=ab\n=ab", "%3Dab=ab", "71", "dOg!", "ababcdé", "ccc", "abba,", " \t\"test\"!", "===ab"}

func TestASCIIPrefixDFA(t *testing.T) {
	check := asciiPrefixMatcher(t)
	for _, s := range asciiPrefixSeeds {
		check(t, []byte(s))
	}
}

func TestPrefixActivationOrder(t *testing.T) {
	b := ragel.NewBuilder()
	// An earlier transition restarts an already running machine. It
	// must not see the triggering separator, even after a partial match.
	restart, count := b.Slot("restart"), b.Slot("count")
	var later, self ragel.DFAID
	b.DefineParallelDFA("first", true, func(d *ragel.ParallelDFABuilder) {
		d.OnAny(d.Start(), d.Start())
		d.OnByte(d.Start(), '=', d.Start(), ragel.EffectAction(func(c *ragel.ActionCtx) { c.RestartDFA(later) }))
		d.OnByte(d.Start(), '!', d.Start(), ragel.EffectAction(func(c *ragel.ActionCtx) { c.ParkDFA(later) }))
	})
	var err error
	later, err = b.DefineASCIIPrefixDFA("later", false, `a[!b]`, 4, ragel.EffectAddSlot(restart, 1))
	if err != nil {
		t.Fatal(err)
	}
	// An explicit restart issued by the accepting transition itself
	// survives the terminal transition and starts on the next byte.
	self, err = b.DefineASCIIPrefixDFA("self", false, `x`, 2, ragel.EffectAddSlot(count, 1), ragel.EffectAction(func(c *ragel.ActionCtx) { c.RestartDFA(self) }))
	if err != nil {
		t.Fatal(err)
	}
	b.OnMatch(b.Lit(":"), func(c *ragel.ActionCtx) { c.EnterDFA(self) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, pr := range []*ragel.Program{p, p.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, tc := range []struct {
			s              string
			restart, count int32
		}{
			{"=a=ab", 1, 0}, {"=a!", 0, 0}, {":xxx=ab", 1, 3}, {"=ab=ab=ab", 3, 0}, {":x", 0, 1}, {"=a", 0, 0},
		} {
			if _, err := pr.ScanStream([]byte(tc.s), 0, ragel.StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			if r, c := sc.TrackSlot(ragel.TrackRaw, restart), sc.TrackSlot(ragel.TrackRaw, count); r != tc.restart || c != tc.count {
				t.Errorf("%q: got %d,%d want %d,%d", tc.s, r, c, tc.restart, tc.count)
			}
		}
	}
}
func FuzzASCIIPrefixDFA(f *testing.F) {
	check := asciiPrefixMatcher(f)
	for _, s := range asciiPrefixSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) <= 4096 {
			check(t, b)
		}
	})
}
