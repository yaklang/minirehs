package ragel

import (
	"bytes"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestTrailingClassDelivery(t *testing.T) {
	b := NewBuilder()
	m, _ := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "@"}})
	b.ObserveMasks(m)
	p, e := b.Compile()
	if e != nil {
		t.Fatal(e)
	}
	defer p.Close()
	spec := WindowPrefix{Initial: "@", TailASCII: "abc[] ", MaxInput: 2048, Letters: true, Numbers: true}
	plan, e := CompileTrailingClass(spec)
	if e != nil {
		t.Fatal(e)
	}
	another, _ := CompileTrailingClass(spec)
	for _, q := range []*Program{p, p.PureGoView()} {
		w, err := q.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		for _, sample := range []string{"@ab", "@bad!!a", "@abc界２", "@%61b%32b", "@[]%20aa%2B", "@[]%E4%B8%AD", "@\xff\xe4\xb8\xad", "@\xc0", "@\xc3%41a", "a]", "", "@ab" + strings.Repeat("a", 2046), "@" + strings.Repeat("a", 2047), "@" + strings.Repeat("z", 64) + "éa", "@" + strings.Repeat("z", 510) + "好", "@" + strings.Repeat("%61", 1800)} {
			data := []byte(sample)
			if _, e := q.ScanStream(data, 0, StreamOptions{CollectMorphology: true, EnableInlineDecode: true, MaxDecodeBytes: 8192, Trailing: plan}, w); e != nil {
				t.Fatal(e)
			}
			acts := w.Actions()
			for _, tr := range []TrackKind{TrackRaw, TrackDecoded} {
				a, ok := acts.TrailingClass(plan, tr)
				if _, bad := acts.TrailingClass(another, tr); bad {
					t.Fatal("unbound subscription")
				}
				ref := sample
				if tr == TrackDecoded {
					ref = string(w.NormBytes())
				}
				active := len(sample) > 0 && sample[0] == '@' && (tr == TrackRaw || w.Stats.HasDecoded) && len(ref) > 0 && len(ref) <= spec.MaxInput
				if active != ok {
					t.Fatalf("length %d track %d known %v expected %v", len(sample), tr, ok, active)
				}
				if !ok {
					continue
				}
				if tr == TrackRaw {
					clear(data)
				} else {
					clear(w.NormBytes())
				}
				for i := 1; i <= min(len(ref), 512); i++ {
					want := utf8.ValidString(ref[i:])
					for _, c := range ref[i:] {
						if c < 128 {
							want = want && bytes.IndexByte([]byte(spec.TailASCII), byte(c)) >= 0
						} else {
							want = want && (unicode.IsLetter(c) || unicode.IsNumber(c))
						}
					}
					if a.Accepts(i) != want {
						t.Fatalf("length %d track %d offset %d want %v", len(sample), tr, i, want)
					}
				}
				if a.Accepts(-1) || a.Accepts(0) || a.Accepts(513) || a.Accepts(len(ref)+1) {
					t.Fatal("out of range")
				}
			}
		}
	}
}
