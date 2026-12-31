package ragel

import "testing"

func TestDeclaredEndSeparatesTrailingChannel(t *testing.T) {
	p := MustCompileMachine(MachineSpec{Start: "a", States: States{
		"a": {On(";", "", Flush(), Stop()), Otherwise("", Take(1)), AtEnd(Flush())},
	}})
	word, e := CompileASCIIClassifier([]string{"[A-Z]+:"}, 32)
	if e != nil {
		t.Fatal(e)
	}
	before, e := CompileASCIIClassifier([]string{"[0-9]+/"}, 32)
	if e != nil {
		t.Fatal(e)
	}
	q, e := CompileLeading(before, word, 10)
	if e != nil {
		t.Fatal(e)
	}
	src := FlowSource{Plan: p, Trailing: q, Bindings: []FlowPort{{Role: 1, Part: 1}}}
	plan, e := CompileFlow(FlowSchema{Sources: []FlowSource{src}, Bindings: []FlowBinding{{Part: 1, Role: 1}}})
	if e != nil {
		t.Fatal(e)
	}
	var c FlowCursor
	for _, tc := range []struct {
		text string
		want LeadingFacts
	}{
		{"13/NEXT:a", LeadingFacts{Start: 3, End: 8, Classes: 1, Examined: 8}},
		{"X13/NEXT:", LeadingFacts{Examined: 1}},
		{"13/NEX", LeadingFacts{Start: 3, Examined: 6, Status: Partial}},
		{"12345/ABCDE:", LeadingFacts{Start: 6, Examined: 10, Status: Overflow}},
		{"", LeadingFacts{}},
	} {
		data := "abc;" + tc.text
		for i := 0; i <= len(data); i++ {
			if e := c.Reset(plan, 0, 5, nil); e != nil {
				t.Fatal(e)
			}
			first := []byte(data[:i])
			n, e := c.FeedIsolated(first, false)
			if n != min(i, 4) || e != nil {
				t.Fatal(n, e)
			}
			clear(first)
			k, e := c.FeedIsolated([]byte(data[i:]), true)
			if n+k != 4 || e != nil {
				t.Fatal(k, e)
			}
			if tail := c.Remainder(); tail.Start != 9 || tail.Bytes != len(tc.text) || tail.Leading != tc.want {
				t.Fatalf("cut=%d want %+v got %+v", i, tc.want, tail)
			}
			if _, err := c.FeedIsolated(nil, true); err == nil {
				t.Fatal("accepted after EOF")
			}
		}
		if e := c.Reset(plan, 0, 0, nil); e != nil {
			t.Fatal(e)
		}
		if n, e := c.Feed([]byte(data), true); n != 4 || e != nil || c.Remainder() != (RemainderFacts{}) {
			t.Fatal("ordinary feed consumed surplus")
		}
	}
}
