package ragel

import (
	"bytes"
	"testing"
)

func TestMachineProvisionalLeadingSpan(t *testing.T) {
	const field Role = 3
	p := MustCompileMachine(MachineSpec{Start: "open", States: States{
		"open": {On("abc", "", Withhold()), On(":", "rest", DropPrefix()), Otherwise("rest", PublishPrefix(field), Take(field)), AtEnd(PublishPrefix(field), Flush())},
		"rest": {Otherwise("", Take(field)), AtEnd(Emit(field))},
	}})
	var c MachineCursor
	for _, tc := range []struct {
		raw   string
		start int
	}{{"abc:abcx", 4}, {"aax", 0}, {"abc", 0}, {"ab:", 3}, {"abc:bc", 4}} {
		for cut := 0; cut <= len(tc.raw); cut++ {
			var got []MachineField
			if err := c.Reset(p, 17, func(f MachineField) { got = append(got, f) }); err != nil {
				t.Fatal(err)
			}
			x := []byte(tc.raw)
			if n, e := c.Feed(x[:cut], false); n != cut || e != nil {
				t.Fatal(n, e)
			}
			clear(x[:cut])
			if n, e := c.Feed(x[cut:], true); n != len(tc.raw)-cut || e != nil {
				t.Fatal(n, e)
			}
			if c.Status() != 0 || len(got) != 1 || got[0].RawStart != 17+tc.start || got[0].RawEnd != 17+len(tc.raw) || c.Stats().RawBytes != len(tc.raw)-tc.start || got[0].Raw.Bytes != len(tc.raw)-tc.start {
				t.Fatalf("cut=%d width=%d status=%v stats=%+v", cut, len(tc.raw), c.Status(), c.Stats())
			}
			if tc.start == 0 && !got[0].Raw.ContainsByte('a') {
				t.Fatal("held letter was borrowed")
			}
		}
	}
	if err := c.Reset(p, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Feed(bytes.Repeat([]byte("a"), 33), true); err != nil || c.Status()&Overflow == 0 {
		t.Fatal("overflow unreported", err, c.Status())
	}
	if err := c.Reset(p, 0, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Feed([]byte("aa"), true); err != nil || c.Status() != 0 || c.Stats().RawBytes != 2 {
		t.Fatal(err, c.Status())
	}
	for _, e := range []Edge{AtEnd(Withhold()), Otherwise("", Take(field), Withhold()), Otherwise("", Withhold(), Take(field)), AtEnd(PublishPrefix(0))} {
		if _, err := CompileMachine(MachineSpec{Start: "s", States: States{"s": {e}}}); err == nil {
			t.Fatal("invalid consumer accepted")
		}
	}
}
