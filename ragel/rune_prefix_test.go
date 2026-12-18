package ragel

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yaklang/minirehs"
)

const prefixPattern = `[^a-z0-9_]tag(?:ging|line|ged|name|width|number|limit|range|code|color|item|value)\s+=`

func compileRunePrefix(t testing.TB, opt, action bool) (*Program, ChainID, RegID) {
	t.Helper()
	b := NewBuilder()
	if opt {
		b.EnableRunePrefixes()
		b.EnableACLookbehind()
	}
	pos := b.Reg("start")
	re := b.Re(prefixPattern, minirehs.FlagCaseless)
	hit := b.Chain("item", 0, Step(re))
	if action {
		b.OnMatch(re, func(c *ActionCtx) { c.SetReg(pos, int32(c.MatchStart()+1)) })
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if len(p.machines) != 1 || len(p.machines[0].glushkovs) != 1 {
		t.Fatal("expected a streaming pattern")
	}
	gp := p.machines[0].glushkovs[0]
	if gp.acTriggered != opt || (gp.runePrefix != nil) != opt {
		t.Fatalf("trigger mismatch optimized=%t", opt)
	}
	return p, hit, pos
}

func runePrefixScratch(t testing.TB, p *Program) *Scratch {
	t.Helper()
	s, e := p.NewScratch()
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestRunePrefixes(t *testing.T) {
	pad := strings.Repeat("x", 129)
	for _, action := range []bool{false, true} {
		p, chain, pos := compileRunePrefix(t, true, action)
		for _, prog := range []*Program{p, p.PureGoView()} {
			sc := runePrefixScratch(t, prog)
			check := func(prefix, raw string, matched bool) {
				t.Helper()
				text := []byte(prefix + raw + "TaGname  =")
				to := len(text)
				text = append(text, pad...)
				if _, err := prog.ScanStream(text, 0, StreamOptions{CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				from, end := sc.TrackUnfencedSpan(TrackRaw, chain)
				if matched != (sc.TrackChainHits(TrackRaw, chain) == 1) || matched && (int(from) != len(prefix) || int(end) != to) ||
					action && matched && int(sc.TrackReg(TrackRaw, pos)) != len(prefix)+1 {
					t.Fatalf("bad match for %q with callback=%t: [%d,%d)", raw, action, from, end)
				}
				hits, err := prog.ScanAllMatches(text, sc)
				if err != nil || matched && (len(hits) != 1 || hits[0].From != len(prefix) || hits[0].To != to) || !matched && len(hits) != 0 {
					t.Fatalf("raw matches for %q: %v, %v", raw, hits, err)
				}
			}
			for _, prefix := range []string{"", pad} {
				for _, s := range []string{"!", "\x00", " ", "\u0080", "ß", "Σ", "语", "\ud7ff", "\ue000", "\U00010000", "🙂", "\U0010ffff"} {
					check(prefix, s, true)
				}
				for _, s := range []string{"", "Z", "5", "_", "ſ", "K", "\xbf", "\xc0\x80", "\xe0\x9f\xbf", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xc2", "\xf0\x9f\x98"} {
					check(prefix, s, false)
				}
			}
			escaped := []byte(pad + "%E8%AF%ADTAGname%20=" + pad)
			if _, err := prog.ScanStream(escaped, 0, StreamOptions{CollectMorphology: true, EnableInlineDecode: true}, sc); err != nil {
				t.Fatal(err)
			}
			from, to := sc.TrackUnfencedSpan(TrackDecoded, chain)
			if sc.TrackChainHits(TrackRaw, chain) != 0 || sc.TrackChainHits(TrackDecoded, chain) != 1 ||
				int(from) != len(pad) || int(to) != len(pad)+len("语tagname =") {
				t.Fatal("decoded offsets", from, to)
			}
		}
	}
}

func TestRunePrefixEligibility(t *testing.T) {
	for _, expr := range []string{prefixPattern + "$", `[^a-z]a\d+`, `[^a-z]abc\s*`, `[^a-z]ab(?:c|)`, `[^a-z]ab\b\d`, `[^a-z]a?bc\s+`, `(?:[^a-z]|cat)topic\d+`} {
		gp, root, ok := compileGlushkovPattern(expr, minirehs.FlagCaseless, 0)
		if !ok {
			t.Fatalf("invalid test %s", expr)
		}
		extractGlushkovPrefTriggers(root, &gp, true)
		if gp.runePrefix != nil {
			t.Errorf("unexpected optimization %s", expr)
		}
	}
}

func FuzzRunePrefixes(f *testing.F) {
	for _, s := range []string{"", "...", "语", "K", "top.tagline\t=", "-tagitem =!TAGcode  =", "\xf0\x9f\x98", "%E8%AF%ADtagline%20="} {
		f.Add([]byte(s))
	}
	p, chain, _ := compileRunePrefix(f, true, false)
	old, _, _ := compileRunePrefix(f, false, false)
	ref := old.PureGoView()
	baseline := runePrefixScratch(f, ref)
	matches := runePrefixScratch(f, ref)
	pure := p.PureGoView()
	engines := [2]*Program{p, pure}
	candidates := [2]*Scratch{runePrefixScratch(f, p), runePrefixScratch(f, pure)}
	oracle := regexp.MustCompile("(?i)" + prefixPattern)
	pad := bytes.Repeat([]byte("n"), 64)
	opts := StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 4096 {
			return
		}
		buf := append(slices.Clone(input), "TaGLine = "...)
		buf = append(buf, pad...)
		if _, err := ref.ScanStream(buf, 0, opts, baseline); err != nil {
			t.Fatal(err)
		}
		want, err := ref.ScanAllMatches(buf, matches)
		if err != nil {
			t.Fatal(err)
		}
		if utf8.Valid(buf) {
			ranges := oracle.FindAllIndex(buf, -1)
			// The engine also reports overlapping occurrences.
			if len(want) < len(ranges) {
				t.Fatal("missing regexp hits")
			}
			for _, r := range ranges {
				if !slices.ContainsFunc(want, func(h minirehs.Match) bool { return h.From == r[0] && h.To == r[1] }) {
					t.Fatal("bad regexp span")
				}
			}
		}
		for i, m := range engines {
			sc := candidates[i]
			if _, err := m.ScanStream(buf, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			for _, k := range []TrackKind{TrackRaw, TrackDecoded} {
				a, b := sc.TrackUnfencedSpan(k, chain)
				x, y := baseline.TrackUnfencedSpan(k, chain)
				if sc.TrackChainHits(k, chain) != baseline.TrackChainHits(k, chain) || a != x || b != y {
					t.Fatal("changed chain span", i, k)
				}
			}
			got, err := m.ScanAllMatches(buf, sc)
			if err != nil || !slices.Equal(got, want) {
				t.Fatal("changed match set", i, err)
			}
		}
	})
}

func TestACLookbehindEligibility(t *testing.T) {
	rows := func(enable, hook, machines bool) int {
		t.Helper()
		b := NewBuilder()
		b.EnableRunePrefixes()
		if enable {
			b.EnableACLookbehind()
		}
		if hook {
			b.InMachine(MachineMain, func(m *MachineBuilder) { m.OnAnyByte(func(*ActionCtx) {}) })
		}
		if machines {
			b.DefineMachine("child")
		}
		b.Chain("hit", 0, Step(b.Re(prefixPattern, minirehs.FlagCaseless)))
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		return p.machines[0].ac.numStates
	}
	base := rows(false, false, false)
	if rows(true, false, false) <= base || rows(true, true, false) != base || rows(true, false, true) != base {
		t.Fatal("AC lookbehind must be opt-in and confined to contiguous machines")
	}
}
