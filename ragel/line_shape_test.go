package ragel

import (
	"strings"
	"testing"
)

func TestLineShapes(t *testing.T) {
	extras, err := CompileLiteralMask([]LiteralBit{{Bit: 97, Text: "text"}, {Bit: 0, Text: "code"}})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileLineShapes(LineShapeSpec{
		Limit: 512, SampleAt: 3,
		Lead:     []LiteralBit{{Bit: 2, Text: "row "}, {Bit: 0, Text: "row x"}},
		Contains: []LiteralBit{{Bit: 0, Text: " next"}},
		Labels:   []LiteralBit{{Bit: 3, Text: "kind:"}},
		Values:   []LineValuePrefix{{Label: 3, Prefix: "text", Bit: 5}},
		Groups:   []LineTermGroup{{Bit: 6, Terms: extras}},
	})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	mask, _ := CompileLiteralMask([]LiteralBit{{Text: "kind:"}})
	pct := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	if b.ObserveJSONMasks(512, mask) != nil || b.ObservePercentMasks(pct, 512, mask) != nil || b.ObserveLineShapes(plan, 1, 2) != nil || b.ObserveLineShapes(plan, 1, 2) != nil {
		t.Fatal("subscribe")
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		r, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		var role FieldRole
		var expired RegionFacts
		read := func(body []byte, v ViewSpec) (got LineShapeFacts, known bool) {
			if e := r.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, func(o RegionOutput) {
				expired = o.Facts()
				got, known = plan.Capture(expired, v)
				if _, ok := plan.Capture(o.Facts(), ViewSpec{Kind: ViewRaw, MaxBytes: 2}); ok {
					t.Fatal("ignored view limit")
				}
			}); e != nil {
				t.Fatal(e)
			}
			r.SetNextFieldRole(role)
			if _, e := r.Push(0, body); e != nil {
				t.Fatal(e)
			}
			if _, e := r.Finish(); e != nil {
				t.Fatal(e)
			}
			return
		}
		raw := "  ROW X NEXT\nKind: TEXT\nkind: other\n\n row 42  "
		data := []byte(raw)
		got, ok := read(data, ViewSpec{})
		if !ok || !got.Rows || got.Headers != 3 || !got.HeaderTokens || got.PairHeaders || !got.Body || got.Lead != 5 || got.BodyLead != 4 || got.Labels != 8 || got.Repeated != 8 || got.Values != 32 || got.Terms != 65 || got.Sample != ' ' {
			t.Fatalf("initial %+v %v", got, ok)
		}
		clear(data)
		for _, v := range []ViewSpec{{Kind: ViewPercent, Percent: pct}, {Kind: ViewJSON, JSONStrict: true}, {Kind: ViewDecoded}} {
			replace := "%0A"
			if v.Kind == ViewJSON {
				replace = "\\n"
			}
			next, ok := read([]byte(strings.ReplaceAll(raw, "\n", replace)), v)
			if !ok || next != got {
				t.Fatalf("fork %d %+v != %+v, known %t", v.Kind, next, got, ok)
			}
		}
		for _, tc := range []struct {
			body                      string
			csv, pairs, group, object bool
		}{
			{"a=1\nb: 2\n", false, true, false, false}, {"#comment\n x.Y =1\nb:two", false, true, false, false},
			{"a,b\nc,d", true, false, false, false}, {"a,b\nc,d,e", false, false, false, false},
			{" (a ['}']) ", false, false, true, false}, {"(a[)]", false, false, false, false},
			{"{\"name\":\"}\"}  ", false, false, false, true}, {"{} {}", false, false, false, false},
		} {
			g, ok := read([]byte(tc.body), ViewSpec{})
			if !ok || g.BalancedGroup != tc.group || g.BalancedObject != tc.object || g.UniformCommas != tc.csv || g.Pairs != tc.pairs || g.Labels|g.Lead|g.Repeated != 0 || g.Body {
				t.Fatalf("structure %+v known=%t", g, ok)
			}
		}
		if _, ok := read([]byte(strings.Repeat("x", 513)), ViewSpec{}); ok {
			t.Fatal("over budget")
		}
		if _, ok := read([]byte("bad\\z"), ViewSpec{Kind: ViewJSON, JSONStrict: true}); ok {
			t.Fatal("invalid escape")
		}
		role = 1
		for _, tc := range []struct {
			text               string
			status             GrammarStatus
			balanced, selected bool
		}{
			{" (x) ", 0, true, true},
			{"note (other)", 0, false, false},
			{"(other", Partial, false, true},
			{"(x]xx", Invalid, false, true},
			{strings.Repeat("(", 32) + strings.Repeat(")", 32), 0, true, true},
			{strings.Repeat("(", 33) + strings.Repeat(")", 33), Overflow, false, true},
			{"(x text)", 0, true, true},
		} {
			x, ok := read([]byte(tc.text), ViewSpec{})
			if ok != tc.selected || x.Rows || x.GroupStatus != tc.status || x.BalancedGroup != tc.balanced {
				t.Fatalf("role %d length %d selection %t facts %+v", role, len(tc.text), ok, x)
			}
			if _, ok := plan.Capture(expired, ViewSpec{}); ok {
				t.Fatal("expired observation")
			}
		}
		role = 2
		if _, ok := read([]byte(" (text) "), ViewSpec{}); ok {
			t.Fatal("unsubscribed role")
		}
	}
}
