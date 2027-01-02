package ragel

import "testing"

func TestTerminalActionsOwnership(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"[a-z]+([+][a-z]+)*", "[0-9]+"}, 128)
	if err != nil {
		t.Fatal(err)
	}
	word, err := CompileWordPlan(WordSpec{Stride: 2})
	if err != nil {
		t.Fatal(err)
	}
	roll, err := CompileRollup(RollupSpec{MaxWidth: 64, Symbols: [256]RollupSymbol{'a': {Class: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	base, err := CompileSchema(Schema{Terminal: &TerminalSpec{Forms: forms, Word: word, Rollup: roll}})
	if err != nil {
		t.Fatal(err)
	}
	g, err := base.WithTerminalSelection(7, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, program, opts, hit := newActionProbe(t, 64)
	a, err := CompileFlowActions(program, FlowActionSpec{Options: opts, MaxBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	mapper := map[byte]byte{'+': ' '}
	plan, err := CompileTerminalActions(a, mapper)
	if err != nil {
		t.Fatal(err)
	}
	mapper['+'] = '-'
	names, err := CompileNamePlan(NameSpec{Exact: []string{"name"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileFormPlan(FormSpec{Names: names})
	if err != nil {
		t.Fatal(err)
	}
	raw := "a=green&b=green+ab&green&x=&c=4&n=a+&k=longvalue&z=xx"
	parts := FormComponents{Plan: g, Key: 1, Value: 7}
	var r FormReader
	var d TerminalActions
	for step := 1; step <= len(raw); step++ {
		if r.Reset(p, 11, parts, nil) != nil || r.SubscribeTerminal(plan, &d) != nil || r.SubscribeTerminal(plan, &d) == nil {
			t.Fatal("subscription")
		}
		at, n := 0, 0
		for at < len(raw) {
			end := min(len(raw), at+step)
			chunk := []byte(raw[at:end])
			var event FormEvent
			used, ok, err := r.Next(chunk, end == len(raw), &event)
			clear(chunk)
			if err != nil || used <= 0 {
				t.Fatal(err)
			}
			at += used
			if !ok {
				continue
			}
			f := event.Value
			got, ok := d.Output(f.RawStart, f.RawEnd)
			if ok != (n == 0 || n == 1 || n == 7) {
				t.Fatalf("chunk %d field %d selected %v", step, n, ok)
			}
			if _, bad := d.Output(f.RawStart+1, f.RawEnd); bad {
				t.Fatal("cross-span reuse")
			}
			if ok {
				st := got.Statistics()
				acts := got.Results()
				if got.Status() != 0 || st.BytesTotal != f.Raw.Bytes || acts.Flag(TrackRaw, hit) != (n < 2) || st.Spaces != map[bool]int{true: 1}[n == 1] || st.Freq['+'] != 0 {
					t.Fatalf("bad role or action %d", n)
				}
			}
			n++
		}
		stats := d.Stats()
		if n != 8 || stats.Committed != 3 || stats.OverLimit != 1 || stats.Pruned != 2 || stats.Symbols != 5+8+2+8+2 {
			t.Fatalf("step %d events %d stats %+v", step, n, stats)
		}
	}
	if r.Reset(p, 0, FormComponents{Plan: base, Key: 1, Value: 7}, nil) != nil || r.SubscribeTerminal(plan, &d) == nil {
		t.Fatal("selection required")
	}
}

func TestTerminalActionsPendingPadding(t *testing.T) {
	_, program, opts, _ := newActionProbe(t, 16)
	act, err := CompileFlowActions(program, FlowActionSpec{Options: opts, MaxBytes: 16})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileTerminalActions(act, nil)
	if err != nil {
		t.Fatal(err)
	}
	forms, err := CompileASCIIClassifier([]string{"[a-z]+( +[a-z]+)*"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	words, err := CompileWordPlan(WordSpec{Stride: 2})
	if err != nil {
		t.Fatal(err)
	}
	roll, err := CompileRollup(RollupSpec{MaxWidth: 32, Symbols: [256]RollupSymbol{'a': {Class: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	base, err := CompileSchema(Schema{Terminal: &TerminalSpec{Forms: forms, Word: words, Rollup: roll}})
	if err != nil {
		t.Fatal(err)
	}
	vp, err := base.WithTerminalSelection(12, 1)
	if err != nil {
		t.Fatal(err)
	}
	p := contractList(t, contractListSchema())
	raw := "a@green  tea   |key|b@x    y |d@z"
	var d TerminalActions
	var pjt ListProjection
	parts := ListComponents{Key: FieldProgram{Role: 11, Plan: base}, Value: FieldProgram{Role: 12, Plan: vp}, TrimTail: true}
	for cut := 0; cut <= len(raw); cut++ {
		var e ListEvent
		r := p.Reader(nil)
		if r.Project(parts, 73, &pjt, nil) != nil || pjt.SubscribeTerminal(plan, &d) != nil {
			t.Fatal("setup")
		}
		i := 0
		for j, b := range [][]byte{[]byte(raw[:cut]), []byte(raw[cut:])} {
			for {
				n, ok := r.Next(b, j == 1, false, &e)
				if !ok {
					if n != len(b) {
						t.Fatal("dropped suffix")
					}
					break
				}
				b = b[n:]
				_, v := pjt.Fields()
				o, ok := d.Output(v.RawStart, v.RawEnd)
				if ok != (i != 1) {
					t.Fatalf("stale result at %d/%d", cut, i)
				}
				if ok {
					s := o.Statistics()
					if s.Spaces != [...]int{2, 0, 4, 0}[i] || s.BytesTotal != v.Raw.Bytes {
						t.Fatalf("padding or width at %d/%d", cut, i)
					}
				}
				i++
			}
		}
		if i != 4 || d.Stats().Committed != 3 {
			t.Fatal("missing field")
		}
	}
}
