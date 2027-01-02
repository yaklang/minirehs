package ragel

import (
	"net/url"
	"strings"
	"testing"
)

func TestRecordSubscriber(t *testing.T) {
	spec := recordExample()
	spec.AllowArrayTrailingComma = true
	spec.AllowPaddedNestedIntegers = true
	plan, err := CompileRecordProfiles(spec, RecordProfile{KeyInitial: spec.KeyInitial + "_", KeyBytes: spec.KeyBytes + ".", KeyNames: []string{"team"}})
	if err != nil {
		t.Fatal(err)
	}
	suffix, _ := CompileLiteralMask([]LiteralBit{{Text: "txt"}})
	term, _ := CompileLiteralMask([]LiteralBit{{Text: "pear"}})
	q, err := CompileRecordSubscription(plan, RecordSpanRule{
		TriggerMask: [4]uint64{1<<'.' | 1<<'/'}, RejectTerminals: suffix, RejectMask: term,
	})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	if b.ObserveRecords(q) != nil || b.ObserveRecords(q) != nil {
		t.Fatal("bind")
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	cases := []struct {
		input    string
		profiles uint64
		matched  bool
	}{
		{"{}", 3, false},
		{"{ }", 0, false},
		{"{\"x\":\"pear\",\"v\":\"a.b\"}", 3, false},
		{"{\"x\":\"a.pEAr\"}", 3, true},
		{"{\"x\":\"read.TXT\"}", 3, true},
		{"{\"x\":\"txt\"}", 3, false},
		{"{\"x\":\"read.TxtX\"}", 3, false},
		{"{\"x\":\"read.\",\"y\":\"txt\"}", 3, false},
		{"{\"team\":[\"b/c\",01,]}", 1, false},
		{"{\"owner\":\"b/c\"}", 2, false},
		{"{\"name\":true,\"NAME\":false}", 0, false},
		{"[{\"name\":true},{\"NAME\":false}]", 3, false},
		{"[1,-10.5,false,null]", 3, false},
		{"[1,-10.,false,null]", 0, false},
		{"[\"a;b\"]", 1, false},
		{"[\"a;\"]", 0, false},
		{"{\"title\":[1}", 0, false},
		{"{\"title\":0} ", 0, false},
		{"{\"key\":\"" + strings.Repeat("a", spec.MaxBytes) + "\"}", 0, false},
	}
	for _, backend := range []*Program{p, p.PureGoView()} {
		scan, err := backend.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer scan.Close()
		for j, item := range cases {
			for _, kind := range []ViewKind{ViewRaw, ViewDecoded} {
				in := item.input
				if kind == ViewDecoded {
					in = url.QueryEscape(in)
				}
				var got RecordViewFacts
				var ok bool
				if err := scan.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, func(o RegionOutput) {
					got, ok = q.Capture(o.Facts(), ViewSpec{Kind: kind})
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := scan.Push(0, []byte(in)); err != nil {
					t.Fatal(err)
				}
				if _, err := scan.Finish(); err != nil {
					t.Fatal(err)
				}
				if !ok || got.AcceptedProfiles != item.profiles || got.SuspiciousSpan != item.matched {
					t.Fatalf("case %d view %d available=%v facts=%+v", j, kind, ok, got)
				}
			}
		}
	}
}
