package ragel

import (
	"bytes"
	"math/rand"
	"testing"
)

func TestRegionEdgeEvidence(t *testing.T) {
	h, err := CompileTransferPlan(TransferSpec{MaxBase64: 344, HexLead: "ABC", Reject: [4]uint64{0xffffffff, 1 << 63, ^uint64(0), ^uint64(0)}})
	if err != nil {
		t.Fatal(err)
	}
	q, err := h.CompilePrefix(TransferPrefix{Hex: 1, Base64: 2, Preview: 4}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	spec := EdgeSpec{
		MinWidth: 2, MaxWidth: 99, Reject: BuildByteSetMask("="), Prefix: q, PrefixBytes: 8,
		Transfers: []HeadTest{{Plan: h, Hex: true}, {Plan: h, Strict: true}, {Plan: h, Groups: 2}, {Plan: h, UTF8: true}, {Plan: h}},
		Suffix:    []Anchor{{Text: ".doc", FoldASCII: true}, {Text: "cd", Bit: 1}, {Text: "d", Bit: 2}, {Text: "xy", Bit: 1}},
	}
	plan, err := CompileEdges(spec)
	if err != nil {
		t.Fatal(err)
	}
	spec.Suffix[0].Text = "other"
	spec.Transfers[0].Plan = nil
	for _, bad := range []EdgeSpec{{}, {MaxWidth: 13, Transfers: []HeadTest{{Plan: h}}}, {MaxWidth: 32, Suffix: []Anchor{{Text: ""}}}, {MaxWidth: 32, Prefix: q, PrefixBytes: 33}} {
		if _, err := CompileEdges(bad); err == nil {
			t.Fatal("invalid budget")
		}
	}
	var d positionStream
	var sc Scratch
	validate := func(t *testing.T, x []byte, got EdgeResult) {
		t.Helper()
		a, _ := q.PrefixClasses(x)
		b := uint64(0)
		if bytes.HasSuffix(bytes.ToLower(x), []byte(".doc")) {
			b |= 1
		}
		if bytes.HasSuffix(x, []byte("cd")) || bytes.HasSuffix(x, []byte("xy")) {
			b |= 2
		}
		if bytes.HasSuffix(x, []byte("d")) {
			b |= 4
		}
		head := Base64Lookahead(x)
		want := uint32(a)
		if h.UTF8Prefix(&head) {
			want |= 8
		}
		if h.Groups(&head, min(len(x)/4, 3)) {
			want |= 16
		}
		if got.Suffix != b || got.Prefix != a || got.Transfer != want {
			t.Fatalf("length %d got %+v, want %d %d %d", len(x), got, a, b, want)
		}
	}
	r := rand.New(rand.NewSource(1206))
	const symbols = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/-_."
	for i := 0; i < 16000; i++ {
		x := make([]byte, 2+r.Intn(62))
		for j := range x {
			x[j] = symbols[r.Intn(len(symbols))]
		}
		ending := []string{"", "xy", ".DoC", "cd", "d", "41"}[i%6]
		if len(ending) <= len(x) {
			copy(x[len(x)-len(ending):], ending)
		}
		sc.Stats.BytesTotal = len(x)
		sc.Stats.RawByteMask = BuildByteSetMask(string(x))
		d.begin(positionSpec{edges: plan}, len(x))
		for i, c := range x {
			d.emit(c, i)
		}
		if d.token != (edgeTransfer{}) {
			t.Fatal("transfer bytes retained through delivery")
		}
		d.suffix = 0 // a captured mask cannot depend on a live DFA state
		v, ok := d.completeEdge(plan, &sc.Stats, len(x))
		if !ok {
			t.Fatal("not committed")
		}
		validate(t, x, v)
	}
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{Text: "ready"})
	program, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer program.Close()
	for _, p := range []*Program{program, program.PureGoView()} {
		scanner, err := p.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		cases := []string{"", "A", "42", "abc.doc", "abc.doc", "dxy", "XXcd", "XXcd", "a\xff.doc", "a\x00cd", "a\ncd", "A\rcd", "YWJjZGVm", "YWJjZGVm", "YXo="}
		seen := 0
		if err = scanner.Begin(0, StreamOptions{CollectMorphology: true}, RegionLimits{}, func(int, []byte, *Scratch) { t.Fatal("old visitor") }); err != nil {
			t.Fatal(err)
		}
		if err = scanner.ResolveFields(func(o RegionOutput) RegionDemand {
			x := []byte(cases[o.Index()])
			saved := o.delivery.activeData
			o.delivery.activeData = nil
			v, ok := plan.Capture(o.Facts())
			o.delivery.activeData = saved
			if ok != (len(x) >= 2 && bytes.IndexByte(x, '=') < 0) {
				t.Fatalf("bad completeness %d %t %#v", o.Index(), ok, o.lane.Stats.RawByteMask)
			}
			if ok {
				validate(t, x, v)
			}
			if _, ok := (*EdgePlan)(nil).Capture(o.Facts()); ok {
				t.Fatal("unbound facts")
			}
			if st := o.BorrowStats(); st != nil {
				a := *st
				a.BytesTotal = -1
				if b := o.BorrowStats(); b == nil || b.BytesTotal != len(x) || a.BytesTotal != -1 {
					t.Fatal("mutable result")
				}
			}
			seen++
			return RegionResolved
		}); err != nil {
			t.Fatal(err)
		}
		if err = scanner.SelectEdges(plan); err != nil {
			t.Fatal(err)
		}
		if scanner.SelectEdges(plan) == nil {
			t.Fatal("duplicate subscription")
		}
		scanner.ReuseEqualRegions()
		for i, x := range cases {
			if _, err = scanner.Push(i, []byte(x)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = scanner.Finish(); err != nil || seen != len(cases) {
			t.Fatal(err, seen)
		}
		scanner.Close()
	}
}
