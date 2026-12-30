package ragel

import (
	"fmt"
	"strings"
	"testing"
)

func TestCommittedKeyFacts(t *testing.T) {
	p := exampleKeys(t)
	b := NewBuilder()
	if err := b.ObserveKeyFacts(p, 1); err != nil {
		t.Fatal(err)
	}
	if err := b.ObserveKeyFacts(p, 2); err != nil {
		t.Fatal(err)
	}
	if b.ObserveKeyFacts(exampleKeys(t), 1) == nil {
		t.Fatal("conflicting plan replaced subscription")
	}
	flag := b.Flag("field")
	b.OnMatch(b.Lit("word"), func(c *ActionCtx) { c.SetFlag(flag) })
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	scanner, err := prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer scanner.Close()
	var many strings.Builder
	many.WriteByte('{')
	for j := 0; j < 66; j++ {
		fmt.Fprintf(&many, "\"key%d\":%d,", j, j)
	}
	many.WriteString("\"key33\":2}")
	cases := []string{"x", "word", " \t", "  {", "{\"Count\":3}", "  {\\\"Count\\\":\\\"Label\\\"} ", "{\\n\\\"Label\\\":4}", "{\"one\":1,\"one\":2}", "%7b%22a%22%3a1%7d", "[{},{}]", "[1,2,3]", "[[[[[]]]]]", many.String(), strings.Repeat(" ", p.spec.MaxBytes+1), " [\"label\" ] "}
	var leaked RegionFacts
	for i, text := range cases {
		for role := 0; role < 3; role++ {
			data := []byte(text)
			delivered := false
			err = scanner.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, RegionLimits{MaxRegions: 3, MaxBytes: len(data) + 1}, func(out RegionOutput) {
				leaked = out.Facts()
				delivered = true
				for _, track := range []TrackKind{TrackRaw, TrackDecoded} {
					view := data
					if track == TrackDecoded {
						view = out.activeNorm()
						if !out.BorrowStats().HasDecoded || len(view) == 0 {
							continue
						}
					}
					for _, layout := range []bool{false, true} {
						want := p.Project(view, layout)
						v, ok := p.ReadKeys(leaked, track, layout)
						if ok != (role < 2) || ok && v != want {
							t.Fatalf("case=%d track=%v layout=%v role=%d got (%+v,%v) want %+v", i, track, layout, role, v, ok, want)
						}
					}
				}
				if _, ok := p.ReadKeys(leaked, TrackBase64, false); ok {
					t.Fatal("unsubscribed track")
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			scanner.SetNextFieldRole(FieldRole(role))
			if _, err := scanner.Push(0, data); err != nil {
				t.Fatal(err)
			}
			if _, err := scanner.Finish(); err != nil || !delivered {
				t.Fatalf("delivery=%t err=%v", delivered, err)
			}
			if _, ok := p.ReadKeys(leaked, TrackRaw, false); ok {
				t.Fatal("expired delivery")
			}
		}
	}
}
