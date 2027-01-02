package ragel

import (
	"reflect"
	"strings"
	"testing"
)

type testLinePairs struct {
	Values [4]LineBinding
	N      int
}

func (a *testLinePairs) add(e LineBinding) {
	if a.N < len(a.Values) {
		a.Values[a.N] = e
	}
	a.N++
}

func TestCommittedLineReduction(t *testing.T) {
	spec := exampleBindings(t, 80)
	reduction := NewLineReduction(spec, (*testLinePairs).add)
	other := NewLineReduction(spec, (*testLinePairs).add)
	b := NewBuilder()
	reduction.Register(b)
	reduction.Register(b)
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if p.NumSubMachines() != 1 {
		t.Fatal("duplicate subscription")
	}
	line := func(k, v string) string { return "Label: group; key=[" + k + "]\n\n" + v }
	k := strings.Repeat("long", 12)
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for _, sample := range []string{
			"plain", line("Code", "alpha") + "\n" + line("Code", "beta"), "again",
			line(k, "   2") + "\n" + line(k, "-0.05"), "label:", "Label: group; key=[abc]\n",
			"label: key=[unclosed\n" +
				line("code", "alpha") + "\nLabel:key=[code];\nmissing\n" + line("code", "beta"),
			line("CODE", "alpha") + "\n" + line("code", "beta"),
			strings.Repeat("p", 202) + line("Code", "alpha") + "\n" + line("Code", "beta") + "\n",
			strings.ReplaceAll(line("Code", "alpha")+"\n"+line("Code", "%62eta"), "\n", "%0A"),
		} {
			data := []byte(sample)
			if _, err := prog.ScanStream(data, 0, StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, s); err != nil {
				t.Fatal(err)
			}
			for tr, src := range [][]byte{data, s.NormBytes()} {
				if len(src) == 0 {
					continue
				}
				var ref LineBindingReader
				if err := ref.Reset(spec, 0); err != nil {
					t.Fatal(err)
				}
				var want testLinePairs
				if err := ref.Feed(src, true, func(e LineBinding) {
					if tr != 0 {
						for _, q := range []*GrammarSpan{&e.KeySpan, &e.ValueSpan, &e.FirstSpan} {
							if q.Start < q.End {
								q.RawStart, q.RawEnd = s.NormRawRange(q.Start, q.End)
							}
						}
					}
					want.add(e)
				}); err != nil {
					t.Fatal(err)
				}
				view := s.ProjectLiterals(TrackKind(tr), len(src))
				got, f, ok := reduction.Committed(view)
				if !ok || !reflect.DeepEqual(got, want) || f != ref.Facts() {
					t.Fatalf("tr=%d width=%d known=%t facts=%+v/%+v rows=%d/%d first=%+v/%+v", tr, len(src), ok, f, ref.Facts(), got.N, want.N, got.Values[0], want.Values[0])
				}
				if _, _, ok := other.Committed(view); ok {
					t.Fatal("foreign subscription")
				}
				if _, _, ok := reduction.Committed(view.FoldedOnly()); ok {
					t.Fatal("folded spelling reused as exact identity")
				}
			}
		}
		data := []byte(line("code", "alpha") + "\n" + line("code", "beta"))
		if n := testing.AllocsPerRun(100, func() {
			if _, err := prog.ScanStream(data, 0, StreamOptions{}, s); err != nil {
				panic(err)
			}
			keys, _, ok := reduction.Committed(s.ProjectLiterals(TrackRaw, len(data)))
			if !ok || keys.N != 2 {
				panic("missing projection")
			}
		}); n != 0 {
			t.Fatalf("reused cursor allocated %g", n)
		}
	}
}

func TestInterruptedLineSubscription(t *testing.T) {
	reduction := NewLineReduction(exampleBindings(t, 80), (*testLinePairs).add)
	b := NewBuilder()
	reduction.Register(b)
	// Simulate a surrounding grammar ending the subscription early. The
	// full track continues and still has a valid literal projection.
	id := b.lineReducers[0].id
	b.OnMatch(b.LitI("!"), func(c *ActionCtx) { c.ParkSubMachine(id) })
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		s, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		for i, body := range []string{"Label: group; key=[code]\n\nalpha\n!stop", "clean", "Label: group; key=[code]\n\nbeta"} {
			if _, err := prog.ScanStream([]byte(body), 0, StreamOptions{}, s); err != nil {
				t.Fatal(err)
			}
			got, f, ok := reduction.Committed(s.ProjectLiterals(TrackRaw, len(body)))
			if !ok || (f.Status&Truncated != 0) != (i == 0) || got.N != []int{1, 0, 1}[i] {
				t.Fatalf("case %d subscribed=%t rows=%d status=%v", i, ok, got.N, f.Status)
			}
		}
		s.Close()
	}
}
