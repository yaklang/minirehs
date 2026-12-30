package ragel

import "testing"

func TestTerminalRuns(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"[a-z +]+"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	word, err := CompileWordPlan(WordSpec{Stride: 2})
	if err != nil {
		t.Fatal(err)
	}
	roll, err := CompileRollup(RollupSpec{MaxWidth: 32, Symbols: [256]RollupSymbol{'a': {Class: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	base, err := CompileSchema(Schema{Terminal: &TerminalSpec{Forms: forms, Word: word, Rollup: roll}})
	if err != nil {
		t.Fatal(err)
	}
	g, err := base.WithTerminalSelection(2, 1)
	if err != nil {
		t.Fatal(err)
	}
	mapping := map[byte]byte{'+': ' '}
	plan, err := CompileTerminalRuns(nil, 8, mapping)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CompileTerminalRuns(nil, 65, nil); err == nil {
		t.Fatal("unbounded identity")
	}
	mapper := FormComponents{Plan: g, Key: 1, Value: 2}
	p := newFormProjection(t)
	raw := "a=x+y&b=x y&c=x z&d=x z&e=x&f=x&g=x&h=xx&j=longvalue&k=xx&l=x1&m=xx&n=xx"
	var d TerminalActions
	var reader FormReader
	for _, size := range []int{1, 2, 5, 11, len(raw)} {
		if reader.Reset(p, 19, mapper, nil) != nil || reader.SubscribeTerminal(plan, &d) != nil {
			t.Fatal("subscription")
		}
		n := 0
		for at := 0; at < len(raw); {
			end := min(len(raw), at+size)
			var e FormEvent
			used, ok, err := reader.Next([]byte(raw[at:end]), end == len(raw), &e)
			if used == 0 || err != nil {
				t.Fatal(err)
			}
			at += used
			if !ok {
				continue
			}
			id := n
			if n >= 5 {
				id++
			} // One unrelated field passed the output consumer.
			a, z := e.Value.RawStart, e.Value.RawEnd
			valid, same := d.Claim(id, a, z)
			if valid != (n != 8 && n != 10) || same != (n == 1 || n == 3 || n == 6 || n == 12) {
				t.Fatalf("split %d field %d: claim=%v equal=%v", size, n, valid, same)
			}
			if again, _ := d.Claim(id, a, z); again {
				t.Fatal("double claim")
			}
			if _, ok := d.Output(a, z); ok || d.reader != nil {
				t.Fatal("identity enabled action evaluator")
			}
			n++
		}
		if n != 13 || d.Stats().OverLimit != 1 {
			t.Fatalf("fields=%d, stats=%+v", n, d.Stats())
		}
	}
}
