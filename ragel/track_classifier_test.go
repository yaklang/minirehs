package ragel

import (
	"math/rand"
	"strings"
	"testing"
)

func TestTrackClassifierPrefixAndEOF(t *testing.T) {
	q, e := CompileASCIIClassifier([]string{"mi", "milk", "mint", "[A-Z]", "[a-z]{3,5}", "m[a-z]+", "(?i:MiNT)", "a*"}, 128)
	if e != nil {
		t.Fatal(e)
	}
	const prefix = 1 | 2 | 8 | 64
	for _, mask := range []TrackMask{TrackMaskDecoded, TrackMaskRaw, TrackMaskRaw | TrackMaskDecoded} {
		b := NewBuilder()
		plan, e := CompileTrackClassifier(q, mask, prefix)
		if e != nil {
			t.Fatal(e)
		}
		eq, _ := CompileTrackClassifier(q, mask, prefix)
		for _, p := range []*TrackClassifier{plan, plan, eq} {
			if err := b.ObserveClassifier(p); err != nil {
				t.Fatal(err)
			}
		}
		if len(b.parallelDFAs) != 1 || len(b.classifiers) != 2 || b.numFlags != 64 {
			t.Fatal("duplicates")
		}
		for i := range b.trackStarts {
			if (b.trackStarts[i] == 1) != (mask&(1<<i) != 0) {
				t.Fatalf("unexpected activation on %d", i)
			}
		}
		p, e := b.Compile()
		if e != nil {
			t.Fatal(e)
		}
		defer p.Close()
		for _, pr := range []*Program{p, p.PureGoView()} {
			sc, e := pr.NewScratch()
			if e != nil {
				t.Fatal(e)
			}
			defer sc.Close()
			check := func(raw []byte, lane *Scratch) {
				for i, v := range [][]byte{raw, lane.NormBytes()} {
					if len(v) == 0 {
						continue
					}
					tr := TrackKind(i)
					facts := lane.ProjectLiterals(tr, len(v))
					if _, ok := facts.FoldedOnly().Classes(plan); ok {
						t.Fatal("borrowed case")
					}
					got, ok := facts.Classes(eq)
					actions := lane.Actions()
					if bits, committed := actions.Classes(tr, plan); bits != got || committed != ok {
						t.Fatalf("action differs for track %d: %x/%v vs %x/%v", tr, bits, committed, got, ok)
					}
					if mask&(1<<i) == 0 {
						if ok {
							t.Fatal("inactive track published")
						}
						continue
					}
					heads, _ := q.PrefixClasses(v)
					want := q.Classify(v)&^prefix | heads&prefix
					if !ok || got != want {
						t.Fatalf("mask=%x track %d input %.28q n=%d got %v/%x want %x", mask, i, raw, len(raw), ok, got, want)
					}
				}
			}
			r := rand.New(rand.NewSource(482))
			parts := []string{"mi", "milk", "mitt", "milk%61", "Mint", "%4diNT", "mi%6Et", "MiNt", "M", "a", "b", "c", "P", "%20", " + ", "aa", "%6D", "%69", "文", "?", "%", "%61", "!"}
			fixed := []string{"Mint", "milk", "mint", "milky", "a", "aa", "%6dint", "%6Dint!", "mi%6ck", "mi%4cK", "X%20", "%4dilk", "mi%6Ek", "%6d" + strings.Repeat("a", 6400), "n", "x"}
			opts := StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 8192}
			var batch [][]byte
			for i := 0; i < 480; i++ {
				var s strings.Builder
				if i < len(fixed) {
					s.WriteString(fixed[i])
				} else {
					for j := 0; j < i%9+1; j++ {
						s.WriteString(parts[r.Intn(len(parts))])
					}
				}
				data := []byte(s.String())
				if _, err := pr.ScanStream(data, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				check(data, sc)
				batch = append(batch, data)
			}
			s, err := pr.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err = s.Begin(0, opts, RegionLimits{}, func(i int, v []byte, lane *Scratch) { check(v, lane) }); err != nil {
				t.Fatal(err)
			}
			for i, v := range batch {
				if ok, err := s.Push(i, v); err != nil || !ok {
					t.Fatal(err)
				}
			}
			if _, err = s.Finish(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestTrackClassifierValidation(t *testing.T) {
	q, e := CompileASCIIClassifier([]string{"a*", "b"}, 16)
	if e != nil {
		t.Fatal(e)
	}
	for _, invalid := range []uint64{1, 4, 7} {
		if _, err := CompileTrackClassifier(q, TrackMaskRaw, invalid); err == nil {
			t.Fatal("nullable or unknown prefix")
		}
	}
	for _, invalid := range []TrackMask{0, 16} {
		if _, err := CompileTrackClassifier(q, invalid, 2); err == nil {
			t.Fatal("invalid track")
		}
	}
	b := NewBuilder()
	if b.ObserveClassifier(nil) == nil {
		t.Fatal("nil plan")
	}
	if _, err := CompileTrackClassifier(nil, TrackMaskRaw, 2); err == nil {
		t.Fatal("nil machine")
	}
	p, _ := CompileTrackClassifier(q, TrackMaskRaw, 2)
	b.numFlags = MaxFlags
	if b.ObserveClassifier(p) == nil || len(b.classifiers) != 0 || len(b.parallelDFAs) != 0 {
		t.Fatal("budget bypassed")
	}
}
