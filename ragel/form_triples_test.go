package ragel

import "testing"

func tripleAssignments(t *testing.T) *AssignmentPlan {
	t.Helper()
	spec := AssignmentSpec{
		Keys: []Word{{ID: 1, Text: "color", Class: 1, Match: WordExact, FoldASCII: true}},
		Fragments: []LiteralBit{
			{Bit: 0, Text: "%"}, {Bit: 1, Text: "%2"}, {Bit: 2, Text: "%2B"},
			{Bit: 3, Text: "%25AB"}, {Bit: 4, Text: "%%2"},
			{Bit: 5, Text: "%2b%2"}, {Bit: 63, Text: "%a0"},
		},
		Followed: 1<<0 | 1<<1 | 1<<2,
	}
	for i := range spec.Tags {
		spec.Tags[i] = 1 << uint(i%16)
	}
	p, err := CompileAssignments(spec)
	if err != nil {
		t.Fatal(err)
	}
	if p.triples == nil {
		t.Fatal("missing compiled assignment transitions")
	}
	return p
}

func TestFormTripleTransitions(t *testing.T) {
	p := tripleAssignments(t)
	for b := 0; b < 256; b++ {
		for c := 0; c < 256; c++ {
			var want, got assignmentState
			want.facts.ValueTokens = want.fragment(p, '%')
			want.facts.ValueTokens |= want.fragment(p, byte(b))
			want.facts.ValueTokens |= want.fragment(p, byte(c))
			live := got.acceptTriple(p, byte(b), byte(c))
			if want != got || live != (want.ac != 0 || want.deferred != 0) {
				t.Fatalf("transition mismatch at %02x %02x", b, c)
			}
		}
	}
	for _, decl := range [][]LiteralBit{
		{{Bit: 0, Text: "%abc"}, {Bit: 1, Text: "!ab"}},
		{{Bit: 0, Text: "%abcdefghijklmnop"}},
	} {
		q, err := CompileAssignments(AssignmentSpec{Fragments: decl})
		if err != nil || q.triples != nil {
			t.Fatalf("expected ordinary transitions, err=%v", err)
		}
	}
}

func TestFormTripleCuts(t *testing.T) {
	a := tripleAssignments(t)
	var spec FormSpec
	spec.Root = '/'
	spec.MaxDepth, spec.MaxPartBytes = 4, 15
	for i := range spec.ValueFlags {
		spec.ValueFlags[i] = 1 << uint((i+3)%16)
	}
	var padding [256]bool
	padding[' '], padding['\t'] = true, true
	for _, compile := range []func(FormSpec) (*FormPlan, error){CompileFormPlan, CompileQueryPlan} {
		p, err := compile(spec)
		if err != nil {
			t.Fatal(err)
		}
		p, err = p.WithAssignments(a).WithAssignmentPadding(padding)
		if err != nil {
			t.Fatal(err)
		}
		ordinary := *a
		ordinary.triples = nil
		q := *p
		q.assignment = &ordinary
		for _, text := range []string{
			" color=/%2b%25Ab%2B &b[3]=pq%2b%2+%%2&z=%2",
			"color=ab%2B&k=x%a0%2b%2B&k+q=%+%2+%2   ",
			"z=aa%2b%25Ab%2B\t\t", "x=abc%2b%2b%2B%2B%2B&=a%%2&",
			"q=+1+2+3+4+5+6+7+8+9+%2b%2b&k=az%2 \t",
		} {
			raw := []byte(text)
			for cut := 0; cut <= len(raw); cut++ {
				var x, y FormReader
				if err = x.Reset(p, 9, FormComponents{}, nil); err != nil {
					t.Fatal(err)
				}
				if err = y.Reset(&q, 9, FormComponents{}, nil); err != nil {
					t.Fatal(err)
				}
				for j, part := range [][]byte{raw[:cut], raw[cut:]} {
					for {
						var u, v FormEvent
						n, got, err := x.Next(part, j == 1, &u)
						m, want, refErr := y.Next(part, j == 1, &v)
						if err != nil || refErr != nil || n != m || got != want ||
							u.FormPair != v.FormPair || u.FormDetails != v.FormDetails ||
							x.assignment != y.assignment || x.edge != y.edge || *x.Index() != *y.Index() ||
							x.Status() != y.Status() || x.plus != y.plus || x.count != y.count || x.extraAt != y.extraAt {
							t.Fatalf("assignment mismatch at split %d part %d", cut, j)
						}
						if n == len(part) {
							break
						}
						if n <= 0 {
							t.Fatal("reader stalled")
						}
						part = part[n:]
					}
				}
			}
		}
	}
}
