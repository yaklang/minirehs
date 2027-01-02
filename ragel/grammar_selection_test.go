package ragel

import "testing"

func TestTerminalSelectionSkipsDeadSuffix(t *testing.T) {
	forms, err := CompileASCIIClassifier([]string{"ab+c|ab%20c", "[a-z]+", "xxx"}, 48)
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
	p, err := base.WithTerminalSelection(7, 1)
	if err != nil || base.selection != nil || p.terminal != base.terminal {
		t.Fatal("mutable selection", err)
	}
	p, err = p.WithView(PercentView)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []struct {
		p    *GrammarPlan
		r    Role
		mask uint64
	}{{nil, 7, 1}, {new(GrammarPlan), 7, 1}, {base, 0, 1}, {base, 7, 0}, {base, 7, 9}, {p, 7, 1}} {
		if _, err := b.p.WithTerminalSelection(b.r, b.mask); err == nil {
			t.Fatal("invalid selection")
		}
	}
	var s GrammarStream
	s.Reset(p, nil)
	for _, x := range []struct {
		role          Role
		prefix, tail  string
		live, deliver bool
	}{
		{7, "ab", "bbbbc", true, true},
		{7, "abc", "d", true, false},
		{7, "ab%20", "c", true, true},
		{7, "abbb", "", true, false},
		{7, "ab%2f", "c", false, false},
		{7, "x", "xx", false, false},
		{7, "ax", "abc", false, false},
		{8, "ab", "c", false, false},
		{7, "ab", "c", true, true},
	} {
		if err := s.Begin(x.role, 0); err != nil {
			t.Fatal(err)
		}
		if err := s.Feed([]byte(x.prefix)); err != nil {
			t.Fatal(err)
		}
		state := s.raw.terminal.state
		if s.terminalActive != x.live {
			t.Fatalf("case %+v live=%v", x, s.terminalActive)
		}
		if err := s.Feed([]byte(x.tail)); err != nil {
			t.Fatal(err)
		}
		if !x.live && state != s.raw.terminal.state {
			t.Fatal("discarded recognizer kept running")
		}
		f, err := s.End()
		if err != nil || f.Raw.HasTerminal != x.deliver || f.Derived.HasTerminal != x.deliver || f.Raw.Bytes != len(x.prefix)+len(x.tail) {
			t.Fatalf("case %+v raw=%v derived=%v err=%v", x, f.Raw.HasTerminal, f.Derived.HasTerminal, err)
		}
	}
}
