package ragel

import "testing"

func TestDelimitedBlockPlanStripAndFind(t *testing.T) {
	p, err := CompileDelimitedBlockPlan(DelimitedBlockSpec{
		RespectTagQuotes: true,
		Rules: []DelimitedBlockRule{
			{ID: 0, Open: []byte("<!--"), Close: []byte("-->"), Mode: DelimitedStrip, SpaceOnCut: true, BreakOnUnclosed: true},
			{ID: 1, Open: []byte("<![CDATA["), Close: []byte("]]>"), Mode: DelimitedPreserve},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	var dst [256]byte
	src := []byte(`<root a="<!--keep-->">hi<!--drop-->there<![CDATA[<!--raw-->]]></root>`)
	out, st := p.StripInto(dst[:], src)
	want := `<root a="<!--keep-->">hi there<![CDATA[<!--raw-->]]></root>`
	if string(out) != want || st.Matched[0] != 1 || st.Matched[1] != 1 {
		t.Fatalf("StripInto = %q stats=%+v, want %q", out, st, want)
	}

	// Unclosed comment with BreakOnUnclosed stops cleanly.
	out2, st2 := p.StripInto(dst[:], []byte("abc<!--unclosed"))
	if string(out2) != "abc" || !st2.Unclosed {
		t.Fatalf("unclosed = %q stats=%+v, want %q", out2, st2, "abc")
	}

	// FindNext locates delimited spans in order.
	spPlan, err := CompileDelimitedBlockPlan(DelimitedBlockSpec{
		Rules: []DelimitedBlockRule{
			{ID: 1, Open: []byte("{{"), Close: []byte("}}")},
			{ID: 2, Open: []byte("#{"), Close: []byte("}")},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	sp, ok := spPlan.FindNext([]byte("pre {{val}} #{x}"), 0)
	if !ok || sp.RuleID != 1 || sp.OpenStart != 4 || sp.BodyStart != 6 || sp.BodyEnd != 9 || sp.CloseEnd != 11 {
		t.Fatalf("FindNext 1 = %+v ok=%v", sp, ok)
	}
	sp2, ok2 := spPlan.FindNext([]byte("pre {{val}} #{x}"), sp.CloseEnd)
	if !ok2 || sp2.RuleID != 2 || sp2.OpenStart != 12 || sp2.BodyStart != 14 || sp2.BodyEnd != 15 || sp2.CloseEnd != 16 {
		t.Fatalf("FindNext 2 = %+v ok=%v", sp2, ok2)
	}
}

func TestLabelSequencePlan(t *testing.T) {
	dots := CompileLabelSequencePlan(LabelSequenceSpec{Sep: '.', TrimOuter: '.'})
	st := dots.InspectString(".sub.longlabel.example.com.")
	if st.Count != 4 || st.HasEmpty || st.HasDoubleSep {
		t.Fatalf("InspectString = %+v", st)
	}
	s := ".sub.longlabel.example.com."
	if got := s[st.LongestStart:st.LongestEnd]; got != "longlabel" {
		t.Fatalf("longest = %q, want longlabel", got)
	}
	if got := s[st.SecondLastStart:st.SecondLastEnd]; got != "example" {
		t.Fatalf("secondLast = %q, want example", got)
	}

	var labels []string
	dots.ForEachString("a.b.c", func(_ int, lbl string, _ bool) bool {
		labels = append(labels, lbl)
		return true
	})
	if len(labels) != 3 || labels[0] != "a" || labels[1] != "b" || labels[2] != "c" {
		t.Fatalf("labels = %v", labels)
	}

	if !IsIPv4OrIPv6Literal("192.0.2.1") || !IsIPv4OrIPv6Literal("::1") || IsIPv4OrIPv6Literal("host.example.com") || IsIPv4OrIPv6Literal("1.2.3") {
		t.Fatal("IsIPv4OrIPv6Literal mismatch")
	}
}
