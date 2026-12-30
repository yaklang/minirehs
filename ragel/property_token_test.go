package ragel

import "testing"

func TestPropertyTokenColumns(t *testing.T) {
	_, prog, opt, green := newActionProbe(t, 256)
	a, err := CompileFlowActions(prog, FlowActionSpec{Options: opt, MaxBytes: 256})
	if err != nil {
		t.Fatal(err)
	}
	g, err := CompileSchema(Schema{Surface: &SurfaceSpec{CheckUTF8: true}})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := CompileTokenColumn(TokenColumnSpec{Grammar: g, Actions: a, Role: 15, Kind: 2, Part: FlowContent})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompilePropertyPlan(PropertySpec{End: '|', Tail: '~', Assign: '@', Trim: " \t~", NameBytes: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", Keys: []PropertyKey{{Name: "shade", Role: 1}, {Name: "next", Role: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	pg, err := p.Bind(nil)
	if err != nil {
		t.Fatal(err)
	}
	cols, err := pg.CompilePropertyColumns(PropertySelection{Role: 1, Form: contractForms(t, "green")})
	if err != nil {
		t.Fatal(err)
	}
	values, err := pg.CompileTokens(PropertyTokenSpec{Column: tok, MaxPending: 3, FoldedPrefixes: []string{"mix ", "run "}, Select: func(p PropertyIdentity) PropertyTokenMode {
		if p.Role == 1 {
			return SuffixToken
		}
		if p.Role == 2 {
			return WholeToken
		}
		return OmitToken
	}})
	if err != nil {
		t.Fatal(err)
	}
	var rows PropertyColumns
	var r PropertyReader
	var w PropertyTokens
	const base = 71
	raw := "shade@  MiX   green \t~|other@green|next@mix red|shade@mi |next@red \t x|next@abc    x|next@green      ~|shade@mix |shade@run  a|next@~|"
	want := []string{"green", "", "mix red", "mi", "red \t x", "", "green", "mix", "a", ""}
	for cut := 1; cut <= len(raw); cut++ {
		rows.Reset(cols)
		if err := rows.SubscribeTokens(values, &w, nil); err != nil {
			t.Fatal(err)
		}
		if rows.SubscribeTokens(values, &w, nil) == nil {
			t.Fatal("duplicate attachment")
		}
		if err := r.Reset(pg, base, 1024, &rows); err != nil {
			t.Fatal(err)
		}
		for i, at := 0, 0; at < len(raw); {
			buf := []byte(raw[at:min(len(raw), at+cut)])
			var e PropertyEvent
			var facts PropertyFacts
			n, ok, err := r.Next(buf, at+len(buf) == len(raw), &e, &facts)
			if err != nil || n == 0 {
				t.Fatal("progress", at, n, err)
			}
			clear(buf)
			at += n
			x, ready := w.Output()
			if !ok {
				if ready {
					t.Fatal("premature output")
				}
				continue
			}
			s, end, st, active := w.Selected()
			if ready != (i != 1 && i != 5) || active != (i != 1) || (st == Overflow) != (i == 5) {
				t.Fatalf("cut %d row %d ready=%t active=%t status=%d", cut, i, ready, active, st)
			}
			_, original := rows.Result()
			if original != (e.Role == 1) {
				t.Fatal("sibling subscription displaced")
			}
			if ready {
				f := x.Facts()
				if end != e.ValueEnd || s < e.ValueStart || raw[s-base:end-base] != want[i] || f.RawStart != s || f.RawEnd != end || f.Raw.Bytes != len(want[i]) {
					t.Fatalf("cut %d row %d [%d,%d)", cut, i, s, end)
				}
				if len(want[i]) != 0 {
					witness := actionWitness{green: green}
					witness.CommitField(x)
					if witness.at != 1 || witness.raw != (want[i] == "green") {
						t.Fatal("cross-property actions", i)
					}
				}
			}
			i++
			if at == len(raw) && (i != len(want) || w.Stats().Fields != len(want)-2) {
				t.Fatal("column count")
			}
		}
	}
}
