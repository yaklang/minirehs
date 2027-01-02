package ragel

import "testing"

func TestBoundedOperandPairs(t *testing.T) {
	spec := OperandSpec{Prefix: 1, Alphabet: "abcd", Pairs: [][2]string{{"ab", "cd"}, {"c", "d"}}, Codes: []OperandCode{
		{Bytes: "p", Kind: OperandPair}, {Bytes: "v", Kind: OperandString, Width: 1}, {Bytes: "x", Kind: OperandBlock, Width: 8},
		{Bytes: "l", Kind: OperandLoad, Width: 1}, {Bytes: "n", Kind: OperandNext}, {Bytes: "s", Kind: OperandStop},
	}}
	p, e := CompileBinaryLexicon(BinarySpec{Operands: &spec, Prefixes: [][]string{{"!"}}})
	if e != nil {
		t.Fatal(e)
	}
	spec.Pairs[0][0] = "a"
	for _, c := range []struct {
		text string
		want OperandFacts
	}{
		{"!v\x02abv\x02cdp", OperandFacts{Matched: true}},
		{"!v\x02abnv\x01dl\x00p", OperandFacts{Other: true}},
		{"!v\x02abnv\x02cdnpl\x01l\x00p", OperandFacts{Matched: true, Other: true}},
		{"!v\x02abv\x02xdp", OperandFacts{}},
		{"!v\x03abcv\x02cdp", OperandFacts{Other: true}},
		{"!v\x02abv\x01", OperandFacts{Status: Partial}},
		{"!x\x08\x00\x00\x00\x00\x00\x00\x00v\x01cv\x01dpp", OperandFacts{}},
		{"!x\xff\xff\xff\xff\xff\xff\xff\xffv\x01cv\x01dpp", OperandFacts{Status: Partial}},
		{"?v\x02abv\x02cdp", OperandFacts{}},
		{"!sv\x02abv\x02cdp", OperandFacts{End: true}},
	} {
		var o binaryObserver
		for i := 0; i < len(c.text); i++ {
			o.put(p, c.text[i])
		}
		if got := o.facts.Operands; got != c.want {
			t.Errorf("%q: %+v, want %+v", c.text, got, c.want)
		}
	}
	spec.Codes = append(spec.Codes, spec.Codes[0])
	if _, e = compileOperands(&spec, 1); e == nil {
		t.Fatal("accepted duplicate reduction")
	}
}

func TestOperandUnboundPosition(t *testing.T) {
	m, err := CompileLiteralMask([]LiteralBit{{Bit: 0, Text: "ab"}, {Bit: 3, Text: "cd"}})
	if err != nil {
		t.Fatal(err)
	}
	p, err := CompileBinaryLexicon(BinarySpec{Terms: m, Prefixes: [][]string{{"!"}}, Operands: &OperandSpec{
		Prefix: 1, CaptureUnbound: true, Alphabet: "abcd",
		Codes: []OperandCode{{Bytes: "p", Kind: OperandPair}, {Bytes: "r", Kind: OperandBlock, Width: 1}, {Bytes: ".", Kind: OperandStop}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		in      string
		unbound bool
		tags    uint64
	}{
		{"!abpcd", true, 1}, {"!cdpab", true, 8}, {"!pabcd", true, 0}, {"!r\x03abpcd", false, 0}, {"!ab.p", false, 0},
	} {
		var o binaryObserver
		for j := range tc.in {
			o.put(p, tc.in[j])
		}
		if v := o.facts.Operands; v.Unbound != tc.unbound || v.BeforeUnbound[0] != tc.tags {
			t.Errorf("%q %+v", tc.in, v)
		}
	}
}
