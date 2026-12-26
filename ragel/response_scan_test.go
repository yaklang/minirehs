package ragel

import (
	"strings"
	"testing"
)

// Compare shared traversal with separate consumers. Match actions inspect
// the live context, so a lost quote or bracket before a native handoff also
// fails this test when the final depths happen to be equal.
func TestResponseProgramProjection(t *testing.T) {
	b := NewBuilder()
	hit, flag, order := b.Slot("days"), b.Flag("note"), b.Reg("order")
	b.RuleFlag(flag, b.GuardNextInSet(BuildByteSetMask(" :"), b.LitI("note")))
	b.RuleCount(hit, 1, b.Re("day[0-9]+end", 0))
	b.OnMatch(b.Lit("!"), func(c *ActionCtx) {
		c.SetReg(order, c.Reg(order)*31+int32(c.MatchEnd()+17*c.BracketDepth()+4096*int(c.QuoteState())))
	})
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	if !prog.rawACMachine(StreamOptions{}) {
		t.Fatal("expected raw AC dispatch")
	}
	plan := testResponsePlan(t, 4096)
	ref := prog.PureGoView()
	want, err := ref.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer want.Close()
	var prefix ResponseProgramReader
	if err := prefix.Reset(plan, 0, nil, ref, want); err == nil {
		t.Fatal("accepted lookahead on an incomplete view")
	}
	for _, p := range []*Program{prog, ref} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(text string) {
			t.Helper()
			data := []byte(text)
			raw := data[:min(len(data), plan.sample)]
			var keys, other [3]ResponseKey
			got, err := plan.Scan(data, 0, keys[:], p, sc)
			if err != nil {
				t.Fatal(err)
			}
			var standalone ResponseReader
			if err := standalone.Reset(plan, 0, 0, other[:]); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(data); i += 13 {
				if err := standalone.Feed(data[i:min(i+13, len(data))], false); err != nil {
					t.Fatal(err)
				}
			}
			if err := standalone.Feed(nil, true); err != nil {
				t.Fatal(err)
			}
			if got != standalone.Facts() || keys != other {
				t.Fatalf("length %d: got %+v %v want %+v %v", len(data), got, keys, standalone.Facts(), other)
			}
			opts := StreamOptions{SkipLegacyMaterialize: true}
			if _, err := ref.ScanStream(raw, 0, opts, want); err != nil {
				t.Fatal(err)
			}
			if sc.Reg(order) != want.Reg(order) || sc.HasFlag(flag) != want.HasFlag(flag) || sc.Slot(hit) != want.Slot(hit) ||
				sc.Stats.RawTrim != want.Stats.RawTrim || sc.Stats.BytesTotal != len(raw) ||
				sc.curQuoteByte != want.curQuoteByte || sc.curBracketDepth != want.curBracketDepth {
				t.Fatalf("length %d: reg %d/%d, slot %d/%d flag %v/%v trim %+v/%+v depth %d/%d quote %d/%d", len(raw),
					sc.Reg(order), want.Reg(order), sc.Slot(hit), want.Slot(hit), sc.HasFlag(flag), want.HasFlag(flag),
					sc.Stats.RawTrim, want.Stats.RawTrim, sc.curBracketDepth, want.curBracketDepth, sc.curQuoteByte, want.curQuoteByte)
			}
			if sc.actx.raw != nil || sc.actx.trackBuf != nil {
				t.Fatal("retained response")
			}
		}
		for _, n := range []int{0, 1, 4, 5, 6, 60, 61, 62, 63, 64, 65, 66, 249, 250, 254, 255, 256, 257, 400, 4078, 4094, 4095, 4096} {
			for _, tail := range []string{"<page>Calendar: day20end!", "Note: Monday!\r\n", "day5end day6end", "a,b,c\none:two:three:four\n", "月 \v\f!", " \n  \r\t"} {
				check("prefix " + strings.Repeat("s", n) + tail + strings.Repeat("calendar", 40))
				check("prefix " + strings.Repeat(",", n) + "{'" + tail + strings.Repeat("calendar", 40))
			}
		}
		for _, s := range []string{
			"", "\t \r\n", strings.Repeat(" ", 4097),
			"{\"month\":\"June\",\"day\":2,\"note\":\"hello\",\"other\":3}" + strings.Repeat("   day21end!", 31),
			"[\"day12end!\", \"Note: 8\"]" + strings.Repeat("June", 100),
			"  Day " + strings.Repeat("m", 512) + "  \n  ",
			" \r\t" + strings.Repeat("note", 100),
		} {
			check(s)
		}
	}
}

func TestResponseProgramStorage(t *testing.T) {
	p := testResponsePlan(t, 4096)
	b := NewBuilder()
	b.RuleFlag(b.Flag("m"), b.LitI("month"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	for _, s := range []string{
		" {\"Month\":\"June\",\"日期\":3}",
		" {\"Calendar\\\"key\":3}",
		strings.Repeat("weekly calendar,day,hour\n", 44),
		strings.Repeat("x", 1024) + " Month",
	} {
		data := []byte(s)
		n := testing.AllocsPerRun(5, func() {
			var keys [16]ResponseKey
			v, err := p.Scan(data, 0, keys[:], prog, sc)
			if err != nil || v.End != len(data) {
				t.Fatal(v, err)
			}
		})
		if n != 0 {
			t.Fatalf("size %d: %.1f allocations", len(data), n)
		}
	}
}

func TestResponseProgramGeneral(t *testing.T) {
	b := NewBuilder()
	tail, title := b.Flag("tail"), b.Flag("title")
	b.TrimSuffixFlag(true, tail, "calendar")
	b.LinePrefixFlag(true, true, title, "month")
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	opts := StreamOptions{SkipLegacyMaterialize: true}
	if prog.rawACMachine(opts) {
		t.Fatal("expected general dispatch")
	}
	p, err := CompileResponsePlan(ResponseSpec{SampleBytes: 1024, CommaWindow: 2, MinCommas: 1, CommaExclude: "X"})
	if err != nil {
		t.Fatal(err)
	}
	a, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	baseline, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer baseline.Close()
	for _, src := range []string{"Month, June\n  Calendar \t", "  month: May\r\n", "   ", "", "Next: calendar month", "May,X\n{June,July}" + strings.Repeat("day", 120) + " Calendar", "month " + strings.Repeat("day", 340) + " Calendar"} {
		data := []byte(src)
		raw := data[:min(len(data), p.sample)]
		if _, err := prog.ScanStream(raw, 0, opts, baseline); err != nil {
			t.Fatal(err)
		}
		f, err := p.Scan(data, 0, nil, prog, a)
		if err != nil || f.End != len(raw) || a.HasFlag(tail) != baseline.HasFlag(tail) || a.HasFlag(title) != baseline.HasFlag(title) || a.Stats.RawTrim != baseline.Stats.RawTrim {
			t.Fatalf("size %d: %v %+v, suffix %v/%v, prefix %v/%v, trim %+v/%+v", len(src), err, f, a.HasFlag(tail), baseline.HasFlag(tail), a.HasFlag(title), baseline.HasFlag(title), a.Stats.RawTrim, baseline.Stats.RawTrim)
		}
	}
}

func TestResponseProgramPrefixes(t *testing.T) {
	b := NewBuilder()
	events, months := b.Reg("events"), b.Slot("months")
	b.OnMatch(b.Lit("June"), func(c *ActionCtx) {
		c.SetReg(events, c.Reg(events)*17+int32(c.MatchEnd()))
	})
	b.RuleCount(months, 1, b.Re("mon[0-9]+th", 0))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	a, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	full, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close()
	var x ResponseProgramReader
	p := testResponsePlan(t, 512)
	for _, text := range []string{
		"", "  {\"June\":1,\"Month\":\"mon23th\",\"Date\\\"Name\":3}\n",
		"June,July,month\r\nmon5th,June,日历\n",
		" {\"Jan\":1,\"Feb\":2,\"Mar\":3,\"Apr\":4}" + strings.Repeat(" ", 268) + "June\n",
		"  " + strings.Repeat("x", 304) + "June,mon13th,June\n" + strings.Repeat("z", 218),
	} {
		data := []byte(text)
		var want [3]ResponseKey
		facts, err := p.Scan(data, 0, want[:], prog, full)
		if err != nil {
			t.Fatal(err)
		}
		for cut := -1; cut <= len(text); cut++ {
			var got [3]ResponseKey
			if err := x.Reset(p, 0, got[:], prog, a); err != nil {
				t.Fatal(err)
			}
			offer := func(n int) {
				t.Helper()
				buf := []byte(text[:n])
				f, err := x.FeedPrefix(buf, false)
				clear(buf)
				if err != nil || f.Status&Partial == 0 || f.End != min(n, p.sample) || a.actx.raw != nil || a.actx.trackBuf != nil {
					t.Fatal(cut, n, err, f)
				}
			}
			if cut < 0 {
				for end := 0; end <= len(text); end++ {
					offer(end)
				}
			} else {
				offer(cut)
				offer(cut)
				if cut > 0 && cut <= p.sample {
					if _, err := x.FeedPrefix(data[:cut-1], false); err == nil {
						t.Fatal("accepted rewind")
					}
				}
			}
			f, err := x.FeedPrefix(data, true)
			if err != nil || f != facts || got != want || a.Reg(events) != full.Reg(events) || a.Slot(months) != full.Slot(months) || a.Stats.RawTrim != full.Stats.RawTrim || a.Stats.BytesTotal != full.Stats.BytesTotal {
				t.Fatalf("cut=%d size=%d: %v %+v/%+v keys %v/%v actions %d/%d months %d/%d", cut, len(data), err, f, facts, got, want, a.Reg(events), full.Reg(events), a.Slot(months), full.Slot(months))
			}
			if _, err := x.FeedPrefix(data, true); err == nil {
				t.Fatal("accepted second EOF")
			}
		}
	}
}

func TestResponseProgramLineEvents(t *testing.T) {
	p, err := CompileResponsePlan(ResponseSpec{
		SampleBytes: 1024, CommaWindow: 3, MinCommas: 1, MinColons: 2, CommaExclude: "X",
	})
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder()
	id := b.Flag("month")
	b.RuleFlag(id, b.LitI("month"))
	prog, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	sc, err := prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	// X is an ordinary letter outside this declaration. Both raw
	// dispatchers must materialize it between otherwise plain runs.
	data := []byte(strings.Repeat("abc", 100) + ",X\n{May,June}::\nMonth")
	f, err := p.Scan(data, 0, nil, prog, sc)
	if err != nil || f.Lines != 3 || f.CommaLines != 1 || f.ColonLines != 1 || !sc.HasFlag(id) {
		t.Fatal(err, f)
	}
}
