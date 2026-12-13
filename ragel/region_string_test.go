package ragel_test

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRegionJSONString(t *testing.T) {
	b := ragel.NewBuilder()
	quoted := b.Flag("quoted")
	b.RuleFlag(quoted, b.Lit(`"pair":`))
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	const input = `{\"pair\":\"r+g%2Bb\"}`
	const norm = `{"pair":"r+g+b"}`
	for _, engine := range []*ragel.Program{p, p.PureGoView()} {
		s, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		// Rotate all modes across the eight slots. Empty lanes do not
		// enter the compacted C batch. Large ones can exchange scratches.
		for pass := 0; pass < 3; pass++ {
			next := 0
			opts := ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true, EnableSketch12: true, MaxDecodeBytes: 2 * ragel.DefaultMaxDecodeBytes, CompactLargeOffsets: true}
			mode := func(i int) int { return (i + pass) % 3 }
			err = s.Begin(0, opts, ragel.RegionLimits{}, func(i int, data []byte, sc *ragel.Scratch) {
				if i != next {
					t.Fatalf("order %d, expected %d", i, next)
				}
				next++
				if len(data) == 0 {
					if sc.Stats.HasDecoded || sc.HasFlag(quoted) {
						t.Fatalf("empty input %d retained evidence", i)
					}
					return
				}
				if !strings.HasPrefix(string(data), input) || sc.TrackHasFlag(ragel.TrackRaw, quoted) || !sc.Stats.HasDecoded ||
					sc.Stats.QueryPlusDecoded != (mode(i) == 0) || sc.TrackHasFlag(ragel.TrackDecoded, quoted) != (mode(i) == 2) {
					t.Fatalf("input %d mode %d contaminated track", i, mode(i))
				}
				got := sc.NormBytes()
				if mode(i) != 2 {
					if !strings.HasPrefix(string(got), `{\"pair\":`) {
						t.Fatalf("unframed prefix changed at %d", i)
					}
					return
				}
				if !strings.HasPrefix(string(got), norm) || len(data)-len(got) != len(input)-len(norm) {
					t.Fatalf("input %d got %.24q", i, got)
				}
				for _, span := range [][4]int{{1, 2, 1, 3}, {1, 8, 1, 10}, {12, 13, 15, 18}, {14, 15, 19, 21}} {
					i, j := sc.NormRawRange(span[0], span[1])
					if i != span[2] || j != span[3] {
						t.Fatalf("span %v mapped to %d..%d", span, i, j)
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 19; i++ {
				raw := input
				if i == 2 || i == 9 {
					raw = ""
				} else if i == 5 || i == 10 {
					raw += strings.Repeat("a", ragel.DefaultMaxDecodeBytes)
				}
				push := []func(int, []byte) (bool, error){s.Push, s.PushLiteralPlus, s.PushJSONString}[mode(i)]
				if ok, err := push(i, []byte(raw)); !ok || err != nil {
					t.Fatal(i, err)
				}
			}
			stats, err := s.Finish()
			if err != nil || next != 19 || stats.Batches != 3 {
				t.Fatal(next, stats, err)
			}
		}
	}
}

func TestRegionJSONEscapeBounds(t *testing.T) {
	p, _ := regionProgram(t)
	for _, engine := range []*ragel.Program{p, p.PureGoView()} {
		s, err := engine.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		for _, tt := range []struct {
			raw, want string
			limit     int
			off       bool
		}{
			{`item\/blue`, "item/blue", 0, false},
			{`\"BLUE\"`, `"blue"`, 0, false},
			{`ab\"more`, "", 3, false},
			{`ab\"more`, `ab"`, 4, false},
			{`ab\`, "", 0, false},
			{`ab\"more`, "", 0, true},
			{`plain+text`, "", 0, false},
		} {
			opts := ragel.StreamOptions{EnableInlineDecode: !tt.off, MaxDecodeBytes: tt.limit, SkipLegacyMaterialize: true}
			err = s.Begin(0, opts, ragel.RegionLimits{MaxBytes: len(tt.raw)}, func(i int, raw []byte, sc *ragel.Scratch) {
				if i != 1 || string(raw) != tt.raw || string(sc.NormBytes()) != tt.want || sc.Stats.HasDecoded != (tt.want != "") {
					t.Errorf("%q limit %d off %v got %q", tt.raw, tt.limit, tt.off, sc.NormBytes())
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := s.PushJSONString(0, make([]byte, len(tt.raw)+1)); ok || err != nil {
				t.Fatal("budget", ok, err)
			}
			if ok, err := s.PushJSONString(1, []byte(tt.raw)); !ok || err != nil {
				t.Fatal(ok, err)
			}
			if z, err := s.Finish(); err != nil || z.Skipped != 1 || z.Scanned != 1 {
				t.Fatal(z, err)
			}
		}
	}
}

func FuzzRegionJSONString(f *testing.F) {
	b := ragel.NewBuilder()
	mark := b.Flag("key")
	b.RuleFlag(mark, b.Lit(`"key"`))
	p, err := b.Compile()
	if err != nil {
		f.Fatal(err)
	}
	defer p.Close()
	pure := p.PureGoView()
	for _, s := range []string{`{\"key\":\"x+y%2B\",\"v\":1}`, `%43\/\u00e9\`, "a\\\"\xff", `\"&amp;\\\"`} {
		f.Add([]byte(s), uint16(0))
		f.Add([]byte(s), uint16(4))
	}
	type span struct{ lo, hi int }
	f.Fuzz(func(t *testing.T, data []byte, budget uint16) {
		if len(data) > 4096 {
			t.Skip()
		}
		var norm string
		var spans []span
		var decoded, hit bool
		for k, engine := range []*ragel.Program{p, pure} {
			s, err := engine.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			opts := ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: int(budget), CompactLargeOffsets: budget&1 != 0, CollectMorphology: true, SkipLegacyMaterialize: true}
			called := false
			err = s.Begin(0, opts, ragel.RegionLimits{}, func(_ int, _ []byte, sc *ragel.Scratch) {
				called = true
				text := string(sc.NormBytes())
				has := sc.TrackHasFlag(ragel.TrackDecoded, mark)
				if k == 0 {
					norm, decoded, hit = text, sc.Stats.HasDecoded, has
					spans = make([]span, len(text))
				} else if text != norm || decoded != sc.Stats.HasDecoded || hit != has {
					t.Fatal("normalized text or key evidence differs")
				}
				if sc.Stats.QueryPlusDecoded {
					t.Fatal("inferred form decoding in a JSON string")
				}
				for j := 0; j < len(text); j++ {
					lo, hi := sc.NormRawRange(j, j+1)
					if k == 0 {
						spans[j] = span{lo, hi}
					} else if spans[j] != (span{lo, hi}) {
						t.Fatalf("raw range differs at %d", j)
					}
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := s.PushJSONString(0, data); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if _, err = s.Finish(); err != nil || !called {
				t.Fatal(called, err)
			}
		}
	})
}
