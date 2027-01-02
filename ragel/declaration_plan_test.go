package ragel

import (
	"fmt"
	"strings"
	"testing"
)

func TestDeclarationDelivery(t *testing.T) {
	words := func(expr ...string) *ASCIIClassifier {
		v, e := CompileASCIIClassifier(expr, 256)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	keys := words("(?i:card)", "(?i:title)", "(?i:k-[a-z0-9-]{1,20})")
	a, err := CompileDeclarations(DeclarationSpec{FirstLine: true, StrongKeys: 4, ConflictKeys: 1, Block: DeclBlockSpec{
		KeyClassifier: keys, LinePrefixClass: words("(?i:note)"), MaxBytes: 512,
		PairRules: []DeclPairRule{{KeyBits: 2, ValMaskIdx: -1, RequireStrongSep: true, OutBit: 1}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	mask, err := CompileLiteralMask([]LiteralBit{{Text: "lake"}, {Text: "snowflake"}})
	if err != nil {
		t.Fatal(err)
	}
	d, err := CompileDeclarations(DeclarationSpec{Block: DeclBlockSpec{
		KeyClassifier: keys, MaxBytes: 384, Delim: ' ', AllowEqFallback: true,
		ValMasks: [4]*LiteralMask{mask}, PairRules: []DeclPairRule{{KeyBits: 1, ValMaskIdx: 0, OutBit: 4}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if b.ObserveDeclarations(a) != nil || b.ObserveDeclarations(d) != nil || b.ObserveDeclarations(a) != nil {
		t.Fatal("binding")
	}
	if b.viewTerms.scopes.declarations.size != 2 {
		t.Fatal("duplicate grammar")
	}
	if b.ObserveJSONMasks(640, mask) != nil {
		t.Fatal("view")
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, q := range []*Program{p, p.PureGoView()} {
		r, e := q.NewRegionScanner()
		if e != nil {
			t.Fatal(e)
		}
		defer r.Close()
		var first, second DeclarationFacts
		var firstOK, secondOK bool
		var v ViewSpec
		consume := func(o RegionOutput) {
			raw, dec, esc := o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data
			o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data = nil, nil, nil
			f := o.Facts()
			first, firstOK = a.Capture(f, v)
			second, secondOK = d.Capture(f, v)
			o.delivery.activeData, o.lane.normBuf, o.lane.escaped.data = raw, dec, esc
		}
		read := func(s string, kind ViewKind) {
			firstOK, secondOK = false, false
			v = ViewSpec{Kind: kind, JSONStrict: true}
			if e := r.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 640}, RegionLimits{}, consume); e != nil {
				t.Fatal(e)
			}
			if _, e := r.Push(0, []byte(s)); e != nil {
				t.Fatal(e)
			}
			if _, e := r.Finish(); e != nil {
				t.Fatal(e)
			}
		}
		raw := "Note page\r\nCARD: blue  \r\ncard: blue\r\ntitle: one\r\nK-list: two\ncard snowflake"
		read(raw, ViewRaw)
		if !firstOK || !secondOK || first.FirstClass != 1 || first.FirstColon || !first.HasCRLF || first.ConflictBits != 0 || !first.StrongKey || first.MatchedPairBits != 2 || second.MatchedPairBits != 16 {
			t.Fatalf("initial columns %+v %+v", first, second)
		}
		one, two := first, second
		for i := range raw {
			// Make one chosen raw position the first divergent escape,
			// including boundaries inside CRLF and inside a duplicate.
			sample := raw[:i] + fmt.Sprintf("\\u%04x", raw[i]) + raw[i+1:]
			read(sample, ViewJSON)
			if !firstOK || !secondOK || first != one || second != two {
				t.Fatalf("escaped fork %d: %+v %+v", i, first, second)
			}
		}
		for _, v := range []struct {
			key  string
			want bool
		}{
			{"blue", false}, {"blue \t", false}, {"blue x", true}, {"Blue", true}, {"blu", true}, {"", true}, {"bl ue", true},
		} {
			read("card: blue\ncard:\t"+v.key+"\n", ViewRaw)
			if !firstOK || (first.ConflictBits != 0) != v.want {
				t.Fatalf("conflict %q: %+v", v.key, first)
			}
		}
		read(strings.Repeat("title:a\n", 16)+"card:a\ncard:b", ViewRaw)
		if first.ConflictBits != 0 {
			t.Fatal("exceeded the declaration identity budget")
		}
		read("card:a\n"+strings.Repeat("title:a\n", 17)+"card:b", ViewRaw)
		if first.ConflictBits != 1 {
			t.Fatal("lost the first committed class")
		}
		read("note\v : test\u2028title: b", ViewRaw)
		if first.FirstClass != 0 || !first.FirstColon || !first.HasUnicodeLineSep || first.MatchedPairBits != 2 {
			t.Fatal(first)
		}
		read("note\v \nother", ViewRaw)
		if first.FirstClass != 1 {
			t.Fatal("discarded a trimmed prefix")
		}
		read("card=lake ", ViewRaw)
		if second.MatchedPairBits != 16 {
			t.Fatal(second)
		}
		read("card=lake sample", ViewRaw)
		if second.MatchedPairBits != 0 {
			t.Fatal("fallback precedence")
		}
		read("card: "+strings.Repeat("x", 420), ViewRaw)
		if !firstOK || secondOK {
			t.Fatal("mixed budgets")
		}
		read("test\n", ViewRaw)
		if !firstOK || !secondOK || first != (DeclarationFacts{}) || second != (DeclarationFacts{}) {
			t.Fatal("stale result")
		}
	}
}
