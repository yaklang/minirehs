package morpheme

import "testing"

// An overflow-only read can omit derived lanes and statistics. It still
// has to establish a fresh epoch before the next complete projection.
func TestProjectionsIndependentOfOverflowChecks(t *testing.T) {
	type signature struct {
		wire, content Semantic128
		language      LanguageSummary
	}
	project := func(w *Workspace, raw string, preFork bool) signature {
		cfg := DefaultConfig()
		cfg.Mode, cfg.DeclaredOnly, cfg.PreForkDerived = ModeForm, true, preFork
		w.Reset(cfg)
		w.FeedChunk([]byte(raw))
		w.InsertTransportBoundary()
		w.Finish()
		return signature{w.ProjectVector(), w.ProjectContentVector(), w.EffectiveLanguages()}
	}
	cases := []string{"", " ", "item", "10 + 21", "item%20one", "%28x%29", "a%2Bb", "1.25", "猫"}
	w := NewWorkspace()
	for _, preFork := range []bool{false, true} {
		for _, s := range cases {
			want := project(NewWorkspace(), s, preFork)
			for _, between := range cases {
				for _, single := range []bool{true, false} {
					project(w, "name 25 + (3.2) = 28.2", false)
					project(w, s, preFork)
					w.DeclaredFieldOverflowsSinglePrechecked([]byte(between), ModeForm, single)
					got := project(w, s, preFork)
					if got != want {
						var dims []int
						for i, v := range got.wire {
							if v != want.wire[i] {
								dims = append(dims, i)
							}
						}
						t.Fatalf("preFork=%t single=%t input=%q after check %q: changed coordinates %v", preFork, single, s, between, dims)
					}
				}
			}
		}
	}
}
