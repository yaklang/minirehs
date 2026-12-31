package ragel

import "testing"

func TestHeldBoundaryOwnership(t *testing.T) {
	p := MustCompileMachine(MachineSpec{Start: "a", States: States{
		"a":     {On(":", "gap", Delay()), Otherwise("", Take(1)), AtEnd(Emit(1))},
		"gap":   {On("r", "stem", Delay()), Otherwise("a", Resume(1), Take(1)), AtEnd(Resume(1), Emit(1))},
		"stem":  {On("/", "right", Separate(1, 2, 1), Take(2)), Otherwise("a", Resume(1), Take(1)), AtEnd(Resume(1), Emit(1))},
		"right": {Otherwise("", Take(2)), AtEnd(Emit(2))},
	}})
	var c MachineCursor
	for _, raw := range []string{":r/", "a:r/b", "a:rx:r/b", ":rx:r/cde", "a:", ":r", "a:rq"} {
		end := -1
		for i := 0; i+3 <= len(raw); i++ {
			if raw[i:i+3] == ":r/" {
				end = i
				break
			}
		}
		for cut := 0; cut <= len(raw); cut++ {
			var fields []MachineField
			if err := c.Reset(p, 23, func(f MachineField) { fields = append(fields, f) }); err != nil {
				t.Fatal(err)
			}
			data := []byte(raw)
			if n, err := c.Feed(data[:cut], false); err != nil || n != cut {
				t.Fatal(n, err)
			}
			clear(data[:cut])
			if n, err := c.Feed(data[cut:], true); err != nil || n != len(raw)-cut {
				t.Fatal(n, err)
			}
			want, split, used := 1, len(raw), len(raw)
			if end >= 0 {
				want, split, used = 2, end, len(raw)-1
			}
			if len(fields) != want || fields[0].Role != 1 || fields[0].RawStart != 23 || fields[0].RawEnd != 23+split || c.Stats().RawBytes != used || c.Status() != 0 || want == 2 && (fields[1].Role != 2 || fields[1].RawStart != 24+split || fields[1].RawEnd != 23+len(raw)) {
				t.Fatalf("input %q cut %d fields=%d bytes=%d status=%v", raw, cut, len(fields), c.Stats().RawBytes, c.Status())
			}
		}
	}
	for _, op := range []Op{Resume(0), Separate(1, 0, 1), Separate(1, 2, 33), Delay()} {
		if _, err := CompileMachine(MachineSpec{Start: "a", States: States{"a": {AtEnd(op)}}}); err == nil {
			t.Fatal("invalid boundary accepted")
		}
	}
	limit := MustCompileMachine(MachineSpec{Start: "a", States: States{"a": {Otherwise("", Delay()), AtEnd(Resume(1), Flush())}}})
	for _, n := range []int{32, 33, 31} {
		count := 0
		if err := c.Reset(limit, 0, func(MachineField) { count++ }); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Feed(make([]byte, n), true); err != nil {
			t.Fatal(err)
		}
		if n <= 32 && (count != 1 || c.Status()&Overflow != 0) || n > 32 && (count != 0 || c.Status()&(Overflow|Partial) != Overflow|Partial) {
			t.Fatal(n, count, c.Status())
		}
	}
}
