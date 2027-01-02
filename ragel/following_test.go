package ragel

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

func TestFollowingTriggers(t *testing.T) {
	spec := []Following{
		{"id:", "[0-9]{1}", true, 1}, {"ID:", "[0-9]{3}", true, 2}, {"id:", "[0-9]{3}", true, 63},
		{"ok", "[a-c]+[0-9]", false, 3}, {"OK", "[A-C]", false, 0},
	}
	plan, e := CompileFollowing(spec, 64)
	if e != nil || len(plan.groups) != 3 {
		t.Fatal(e)
	}
	b := NewBuilder()
	if b.ObserveFollowing(plan) != nil || b.ObserveFollowing(plan) != nil || len(b.parallelDFAs) != 3 {
		t.Fatal("binding")
	}
	other, e := CompileFollowing([]Following{{"s-", "[A-Z]", false, 0}}, 64)
	if e != nil || b.ObserveFollowing(other) != nil {
		t.Fatal(e)
	}
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	upper := regexp.MustCompile("s-[A-Z]")
	var rules []*regexp.Regexp
	for _, s := range spec {
		trigger := regexp.QuoteMeta(s.Trigger)
		if s.FoldTrigger {
			trigger = "(?i:" + trigger + ")"
		}
		rules = append(rules, regexp.MustCompile(trigger+s.Expression))
	}
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		r := rand.New(rand.NewSource(5517))
		for i := 0; i < 5500; i++ {
			var s strings.Builder
			for j := 0; j < i%15+1; j++ {
				parts := []string{"ID:113", "id:", "0", "42", "ok", "abc1", "OK", "A", "s-A", "okb4", "iD:", "01", "9", "s-", "S-B", "%41", "%3A", "\t", "ほ", "%30", "c", "a9", "-"}
				s.WriteString(parts[r.Intn(len(parts))])
			}
			in := []byte(s.String())
			if _, err = pr.ScanStream(in, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
				t.Fatal(err)
			}
			for tr, view := range [][]byte{in, sc.NormBytes()} {
				if len(view) == 0 {
					continue
				}
				facts := sc.ProjectLiterals(TrackKind(tr), len(view))
				got, ok := facts.Following(plan)
				var want uint64
				for j, m := range rules {
					if m.Match(view) {
						want |= 1 << spec[j].Bit
					}
				}
				if !ok || got != want {
					t.Fatalf("sample %d track %d got %x expected %x", i, tr, got, want)
				}
				if _, ok = facts.FoldedOnly().Following(plan); ok {
					t.Fatal("borrowed case-sensitive result")
				}
				otherBits, ok := facts.Following(other)
				if !ok || (otherBits != 0) != upper.Match(view) {
					t.Fatalf("additional group, case %d", i)
				}
			}
			if !sc.ZeroDecisionEffects() {
				t.Fatalf("passive effects, case %d", i)
			}
		}
	}
}

func TestFollowingBounds(t *testing.T) {
	for _, s := range []Following{{"a", "a", false, 0}, {"ok", "a?", false, 0}, {"ok", "(", false, 0}, {"ok", "a", true, 64}} {
		if _, e := CompileFollowing([]Following{s}, 16); e == nil {
			t.Fatal("invalid declaration")
		}
	}
	b := NewBuilder()
	if b.ObserveFollowing(nil) == nil {
		t.Fatal("unbound")
	}
	p, e := CompileFollowing([]Following{{"AA", "a", false, 61}}, 4)
	if e != nil {
		t.Fatal(e)
	}
	if _, known := (LiteralProjection{}).Following(p); known {
		t.Fatal("empty")
	}
	b.numFlags = MaxFlags
	if b.ObserveFollowing(p) == nil || len(b.parallelDFAs) != 0 {
		t.Fatal("partial binding")
	}
}
