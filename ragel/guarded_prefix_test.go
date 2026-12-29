package ragel

import "testing"

func TestGuardedPrefixes(t *testing.T) {
	c, err := CompileASCIIClassifier([]string{"abc/", "abc/def", "abc", "xyz/"}, 32)
	if err != nil {
		t.Fatal(err)
	}
	m := TrackMaskRaw | TrackMaskDecoded
	h, err := CompileGuardedPrefixes(c, m, 1|8, [4]uint64{1<<'*' | 1<<'/'})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileGuardedPrefixes(c, m, 1<<9, [4]uint64{}); err == nil {
		t.Fatal("unknown output")
	}
	b := NewBuilder()
	if err := b.ObserveClassifier(h); err != nil {
		t.Fatal(err)
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, backend := range []*Program{p, p.PureGoView()} {
		sc, e := backend.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		defer sc.Close()
		for k, tc := range []struct {
			input     string
			raw, deco uint64
		}{
			{"abc/", 4, 0}, {"abc//", 4, 0}, {"abc/*", 4, 0}, {"abc/g", 5, 0}, {"abc/d", 5, 0}, {"abc/def", 7, 0},
			{"xyz/\x00", 8, 8}, {"xyz/\xff", 8, 0}, {"xyz/", 0, 0}, {"xyz/%2a", 8, 0}, {"abc%2fdef", 4, 7}, {"abc%2f", 4, 4},
		} {
			if _, e := backend.ScanStream([]byte(tc.input), 0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 128}, sc); e != nil {
				t.Fatal(e)
			}
			a := sc.Actions()
			if got, ok := a.Classes(TrackRaw, h); !ok || got != tc.raw {
				t.Fatalf("case %d raw=%d/%v", k, got, ok)
			}
			// Inline decode represents NUL as an actual space, not EOF.
			if tc.input == "xyz/\x00" && string(sc.NormBytes()) != "xyz/ " {
				t.Fatal("missing normalized follower")
			}
			if tc.deco != 0 || sc.Stats.HasDecoded {
				if got, ok := a.Classes(TrackDecoded, h); !ok || got != tc.deco {
					t.Errorf("case %d derived=%d/%v", k, got, ok)
				}
			}
		}
	}
}
