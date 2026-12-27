package ragel

import (
	"bytes"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

func oracleLiteralBounds(src []byte, terms []LiteralTerm) (out LiteralBounds) {
	lower := func(s []byte) []byte {
		b := bytes.Clone(s)
		for i, c := range b {
			if 'A' <= c && c <= 'Z' {
				b[i] += 'a' - 'A'
			}
		}
		return b
	}
	for i, x := range terms {
		b, term := src, []byte(x.Text)
		if x.FoldASCII {
			b, term = lower(b), lower(term)
		}
		if j := bytes.Index(b, term); j >= 0 {
			out[i] = LiteralRange{j + len(term), bytes.LastIndex(b, term)}
		}
	}
	return
}

func TestLiteralBoundsMargins(t *testing.T) {
	for _, terms := range [][]LiteralTerm{
		{{"_Oak", true}, {"_Oak", false}, {"_O", true}, {"_", false}},
		{{"ana", true}, {"ANA", false}, {"Na", true}, {"果", false}},
		{{strings.Repeat("a", 63), true}, {"a", false}},
	} {
		p, err := CompileLiteralBounds(terms...)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{"", "α_oaK__Oak_ 果", "bANANAna果", "___ooOak", "an", strings.Repeat("a", 65)} {
			src := []byte(text)
			for head := 0; head <= len(src); head++ {
				first := oracleLiteralBounds(src[:head], terms)
				for tail := 0; tail <= len(src); tail++ {
					last := oracleLiteralBounds(src[len(src)-tail:], terms)
					got := p.ReadMargins(src, head, tail)
					for i, r := range got {
						if r.InPrefix(head) != (first[i].FirstEnd > 0) || r.InSuffix(len(src)-tail) != (last[i].FirstEnd > 0) {
							t.Fatalf("width=%d, margins=%d/%d term=%d range=%+v", len(src), head, tail, i, r)
						}
					}
				}
			}
		}
	}
	p, _ := CompileLiteralBounds(LiteralTerm{"maple", true})
	if p.ReadMargins([]byte("ma plus ple"), 2, 3) != (LiteralBounds{}) {
		t.Fatal("match bridged gap")
	}
	for _, terms := range [][]LiteralTerm{
		nil, {{"", true}}, {{"Éclair", true}},
		{{strings.Repeat("t", 64), false}, {"y", true}},
		{{"a", true}, {"b", true}, {"c", true}, {"d", true}, {"e", true}},
	} {
		if _, err := CompileLiteralBounds(terms...); err == nil {
			t.Fatal("invalid plan accepted")
		}
	}
}

func TestLiteralBoundsTracks(t *testing.T) {
	terms := []LiteralTerm{{"_Oak", true}, {"_Oak", false}, {"ana", true}, {"na", false}}
	p, err := CompileLiteralBounds(terms...)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := CompileLiteralBounds(LiteralTerm{"rose", true}, LiteralTerm{"果Tea", true})
	unbound, _ := CompileLiteralBounds(terms...)
	b := NewBuilder()
	b.ObserveLiteralBounds(p)
	b.ObserveLiteralBounds(p)
	b.ObserveLiteralBounds(other)
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	if len(prog.bounds) != 2 || prog.NumSubMachines() != 0 || prog.NumFlags() != 0 {
		t.Fatal("non-passive binding")
	}
	for _, pr := range []*Program{prog, prog.PureGoView()} {
		r, err := pr.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		opts := StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true, CollectMorphology: true}
		inputs := []string{
			"_Oak Oak rose", "plain", "baNANAna", "oAk 果TEA", "_o", "ak",
			"%5FOak %72ose", "ROSE", "  ____Oak %41na",
			strings.Repeat("a", 4090) + "_Oak%20bANAna",
			base64.StdEncoding.EncodeToString([]byte(strings.Repeat("banana _Oak rose ", 5))),
			"ordinary document",
		}
		calls := 0
		var seen [3]bool
		visit := func(i int, raw []byte, sc *Scratch) {
			if calls != i || !sc.ZeroDecisionEffects() {
				t.Fatalf("effects/order %d", i)
			}
			calls++
			for k, v := range [][]byte{raw, sc.NormBytes(), sc.B64Bytes()} {
				m := sc.ProjectLiterals(TrackKind(k), len(v))
				got, known := m.Bounds(p)
				if len(v) == 0 {
					if known {
						t.Fatal("unavailable track reported")
					}
					continue
				}
				seen[k] = true
				want := oracleLiteralBounds(v, terms)
				if !known || got != want || p.ReadMargins(v, len(v), 0) != want {
					t.Fatalf("lane=%d track=%d got=%v known=%v want=%v", i, k, got, known, want)
				}
				if _, ok := m.FoldedOnly().Bounds(p); ok {
					t.Fatal("reused exact spelling after fold")
				}
				if out, ok := m.FoldedOnly().Bounds(other); !ok || out != oracleLiteralBounds(v, other.terms) {
					t.Fatal("wrong folded-only result")
				}
				if _, ok := m.Bounds(unbound); ok {
					t.Fatal("unbound plan reported")
				}
				if _, ok := sc.ProjectLiterals(TrackKind(k), len(v)-1).Bounds(p); ok {
					t.Fatal("subspan projected")
				}
			}
		}
		if err := r.Begin(0, opts, RegionLimits{}, visit); err != nil {
			t.Fatal(err)
		}
		r.EnableArena()
		for i := 0; i < 4*len(inputs); i++ {
			if ok, err := r.Push(i, []byte(inputs[i%len(inputs)])); err != nil || !ok {
				t.Fatal(i, err)
			}
		}
		if _, err := r.Finish(); err != nil || calls != 4*len(inputs) {
			t.Fatal(calls, err)
		}
		if seen != [3]bool{true, true, true} {
			t.Fatalf("incomplete track coverage %v", seen)
		}
		r.Close()
	}
}

func TestLiteralBoundsObservers(t *testing.T) {
	plan, err := CompileLiteralBounds(LiteralTerm{"_Maple", true}, LiteralTerm{"_Maple", false})
	if err != nil {
		t.Fatal(err)
	}
	type event struct {
		track    TrackKind
		from, to int
	}
	timeline := func(subscribe bool) ([]event, StreamStats) {
		var seq []event
		b := NewBuilder()
		b.OnMatch(b.LitI("_Maple"), func(c *ActionCtx) {
			seq = append(seq, event{c.Track(), c.MatchStart(), c.MatchEnd()})
		})
		if subscribe {
			b.ObserveLiteralBounds(plan)
		}
		pr, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()
		s, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		data := []byte(" _Maple %5Fmaple _Maple _mApLe " + strings.Repeat("garden ", 60) + "_Maple")
		opts := StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 20, CollectMorphology: true}
		if _, err := pr.ScanStream(data, 0, opts, s); err != nil {
			t.Fatal(err)
		}
		if !subscribe && cap(s.rawTrack.bounds) != 0 {
			t.Fatal("storage for unbound observer")
		}
		for i, src := range [][]byte{data, s.NormBytes()} {
			if len(src) == 0 {
				continue
			}
			got, ok := s.ProjectLiterals(TrackKind(i), len(src)).Bounds(plan)
			if ok != subscribe || ok && got != oracleLiteralBounds(src, plan.terms) {
				t.Fatalf("budgeted track %d", i)
			}
		}
		stats := s.Stats
		original := slices.Clone(seq)
		run := func() {
			seq = seq[:0]
			if _, err := pr.ScanStream(data, 0, opts, s); err != nil {
				t.Fatal(err)
			}
			got, ok := s.ProjectLiterals(TrackRaw, len(data)).Bounds(plan)
			if ok != subscribe || ok && got != plan.ReadMargins(data, 32, 32) {
				t.Fatal("unexpected observations")
			}
		}
		if n := testing.AllocsPerRun(12, run); n != 0 {
			t.Fatalf("steady state allocations: %g", n)
		}
		return original, stats
	}
	want, baseline := timeline(false)
	got, stats := timeline(true)
	if len(want) == 0 || !slices.Equal(got, want) || baseline != stats {
		t.Fatal("ordinary callback sequence or statistics changed")
	}
}
