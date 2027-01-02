package ragel

import (
	"strings"
	"testing"
)

func TestTrackWindowsOriginsAndExpiry(t *testing.T) {
	q, err := CompileASCIIClassifier([]string{"u", "v"}, 16)
	if err != nil {
		t.Fatal(err)
	}
	compile := func(n, width int) *FieldWindows {
		p, e := CompileFieldWindows(FieldWindow{Start: n, Width: width, Classifier: q})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	a := TrackWindow{compile(257, 1), TrackMaskDecoded, PrefixSOI, 263}
	b := TrackWindow{compile(2, 1), TrackMaskDecoded | TrackMaskRaw, PrefixTrimSOI, 4}
	build := NewBuilder()
	for _, s := range []TrackWindow{a, b, a} {
		if err = build.ObserveWindows(s); err != nil {
			t.Fatal(err)
		}
	}
	if len(build.windows) != 2 {
		t.Fatal("duplicate window subscription")
	}
	for _, bad := range []TrackWindow{{}, {compile(0, 33), TrackMaskDecoded, PrefixSOI, 0}, {a.Windows, TrackMaskBase64, PrefixTrimSOI, 1}, {a.Windows, 0, PrefixSOI, 2}} {
		if build.ObserveWindows(bad) == nil {
			t.Fatal("invalid window accepted")
		}
	}
	p, err := build.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, pr := range []*Program{p, p.PureGoView()} {
		sc, e := pr.NewScratch()
		if e != nil {
			t.Fatal(e)
		}
		defer sc.Close()
		for _, s := range []string{"%20" + strings.Repeat("a", 256) + "umango", "abc", "   mix", "  blue", " %20xyv", "xyu ", "xx%75z", "xxu", "%20zzv", strings.Repeat("q", 257) + "%76apple", "%20" + strings.Repeat("a", 256) + "uu"} {
			data := []byte(s)
			if _, err = pr.ScanStream(data, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
				t.Fatal(err)
			}
			for i, v := range [][]byte{data, sc.NormBytes()} {
				if len(v) == 0 {
					continue
				}
				x := sc.ProjectLiterals(TrackKind(i), len(v))
				got, ok := x.Windows(a)
				if ok != (i == 1 && len(v) >= 263) || ok && got != a.Windows.Classify(v) {
					t.Fatalf("exact i=%d len=%d got=%d/%t", i, len(v), got, ok)
				}
				trim := strings.TrimLeft(string(v), " \t\n\r\f\v")
				got, ok = x.Windows(b)
				if ok != (len(v) >= 4 && len(trim) > 0) || ok && got != b.Windows.Classify([]byte(trim)) {
					t.Fatalf("trim i=%d len=%d got=%d/%t", i, len(v), got, ok)
				}
				if _, ok = x.FoldedOnly().Windows(b); ok {
					t.Fatal("accepted different view")
				}
			}
		}
	}
}
