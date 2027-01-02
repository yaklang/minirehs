package ragel

import (
	"fmt"
	"strings"
	"testing"
)

func TestElementSubscriptions(t *testing.T) {
	mask, err := CompileLiteralMask([]LiteralBit{{Text: "green"}, {Text: "evergreen"}})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileElements(ElementSpec{Limit: 512, MaxDepth: 3, Instruction: "dialect", InAttributes: mask, Markers: []string{"<Box", "</Box>", "<node"}})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	pct := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
	if b.ObserveElements(plan) != nil || b.ObserveElements(plan) != nil || b.ObserveJSONMasks(640, mask) != nil || b.ObservePercentMasks(pct, 640, mask) != nil {
		t.Fatal("compatible scopes rejected")
	}
	other, _ := CompileElements(ElementSpec{Limit: 32})
	if b.ObserveElements(other) == nil {
		t.Fatal("overwrote subscription")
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
		var view ViewSpec
		var got ElementFacts
		var present bool
		consume := func(o RegionOutput) {
			f := o.Facts()
			if f.lane == nil || f.delivery == nil {
				t.Fatal("missing lane")
			}
			oldRaw, oldDec, oldEsc, oldPct := f.delivery.activeData, f.lane.normBuf, f.lane.escaped.data, f.lane.percentTerms.data
			f.delivery.activeData, f.lane.normBuf, f.lane.escaped.data, f.lane.percentTerms.data = nil, nil, nil, nil
			got, present = plan.Capture(f, view)
			if _, ok := other.Capture(f, view); ok {
				t.Fatal("foreign plan accepted")
			}
			f.delivery.activeData, f.lane.normBuf, f.lane.escaped.data, f.lane.percentTerms.data = oldRaw, oldDec, oldEsc, oldPct
		}
		check := func(s string, v ViewSpec) (ElementFacts, bool) {
			view = v
			present = false
			got = ElementFacts{}
			if e := r.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: 640}, RegionLimits{}, consume); e != nil {
				t.Fatal(e)
			}
			if _, e := r.Push(0, []byte(s)); e != nil {
				t.Fatal(e)
			}
			if _, e := r.Finish(); e != nil {
				t.Fatal(e)
			}
			return got, present
		}
		src := " \t<Box name='evergreen'><node n='1>0'/>word</Box> "
		want, ok := check(src, ViewSpec{})
		if !ok || !want.Balanced || !want.AttributeMatch || want.Head != 1 || want.Tail != 2 || want.Found != 7 || want.From != 2 || want.To != strings.IndexByte(src, '>')+1 {
			t.Fatalf("facts %+v %t", want, ok)
		}
		for i := range src {
			// Every byte, including a still-open name and each position in
			// the value's AC prefix, can be a first divergence.
			for _, v := range []ViewSpec{{Kind: ViewPercent, Percent: pct}, {Kind: ViewJSON, JSONStrict: true}} {
				rep := fmt.Sprintf("%%%02x", src[i])
				if v.Kind == ViewJSON {
					rep = fmt.Sprintf("\\u%04x", src[i])
				}
				actual, ok := check(src[:i]+rep+src[i+1:], v)
				if !ok || actual != want {
					t.Fatalf("fork %d byte %d got %+v want %+v", v.Kind, i, actual, want)
				}
			}
		}
		if _, ok := check("untagged", ViewSpec{}); ok {
			t.Fatal("prior branch leaked")
		}
		if _, ok := check(src, ViewSpec{MaxBytes: len(src) - 1}); ok {
			t.Fatal("source budget ignored")
		}
		if x, ok := check("<Box>"+strings.Repeat("a", 512), ViewSpec{}); ok || !x.Overflow {
			t.Fatal("missing overflow")
		}
		if _, ok := check("<Box>%zz</Box>", ViewSpec{Kind: ViewPercent, Percent: pct}); ok {
			t.Fatal("invalid decoding published")
		}
		for _, v := range []struct {
			text                        string
			balanced, pending, overflow bool
		}{
			{"<Box>word</box>", false, false, false},
			{"<Box>word</Box>", true, false, false},
			{"<Box attr='", false, true, false},
			{"<a><a><b><c></c></b></a></a>", false, true, true},
			{"<a><a><b/></a></a>", true, false, false},
			{"<?Dialect x?><A/>", true, false, false},
			{"<?other x?><A/>", false, false, false},
			{"<!--<ignored>--><A/>", true, false, false},
			{"<A attr='no>problem'/>", true, false, false},
		} {
			x, ok := check(v.text, ViewSpec{})
			if !ok || x.Balanced != v.balanced || x.Pending != v.pending || x.Overflow != v.overflow {
				t.Errorf("%s: %+v %t", v.text, x, ok)
			}
		}
	}
}
