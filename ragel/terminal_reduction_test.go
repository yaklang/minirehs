package ragel

import "testing"

type columnSymbolProbe struct {
	width, seen, seals int
	limit              uint64
	invalid            bool
	digest             uint64
}

func (o *columnSymbolProbe) BeginRegion(n int, variant uint64) {
	*o = columnSymbolProbe{width: n, limit: variant}
}
func (o *columnSymbolProbe) ConsumeSymbol(s RegionSymbol) bool {
	o.invalid = o.invalid || s.Offset != o.seen || o.seals != 0
	o.seen++
	o.digest = o.digest*31 + uint64(s.Byte)
	return uint64(o.seen) != o.limit
}
func (o *columnSymbolProbe) EndRegion() { o.seals++ }
func TestTerminalReductionSubscription(t *testing.T) {
	col := testColumnPlan(t)
	text, e := CompileTextPlan(TextSpec{Forms: col.fields[FlowContent].forms})
	if e != nil {
		t.Fatal(e)
	}
	wire := CompilePercentPlan(PercentOptions{AllowMalformed: true, PlusAsSpace: true})
	roll, err := CompileRollup(testRollupSpec(16))
	if err != nil {
		t.Fatal(err)
	}
	col.fields[FlowContent].rollup = roll
	var slot ColumnReader
	var probe columnSymbolProbe
	var storage [256]byte
	for _, v := range []string{"aB+cd", "ab%2Bcd", "a%b", "aB%", "Hello, this should exhaust the small terminal"} {
		src := []byte(v)
		for _, limit := range []uint64{0, 1, 4} {
			var ref columnSymbolProbe
			ref.BeginRegion(len(src), limit)
			for i, c := range src {
				if !ref.ConsumeSymbol(RegionSymbol{Offset: i, Byte: c}) {
					break
				}
			}
			ref.EndRegion()
			want, valid := col.ProjectTerminal(FlowContent, src)
			x, ok := col.ProjectTerminalReduced(FlowContent, src, &probe, limit)
			if !valid || !ok || x != want || probe != ref {
				t.Fatalf("terminal reduction width=%d limit=%d %+v", len(src), limit, probe)
			}
			for _, pct := range []bool{false, true} {
				for k := 0; k <= len(src); k++ {
					r := text.Start(nil)
					if pct {
						r = text.StartPercent(nil, wire, storage[:], nil)
					}
					if r.ObserveColumn(col, FlowContent, &slot, len(src)) != nil || r.ObserveColumnReduction(&probe, limit) != nil || r.ObserveColumnReduction(&probe, limit) == nil {
						t.Fatal("declaration order")
					}
					r.Feed(src[:k], false, nil)
					if probe.seals != 0 {
						t.Fatal("partial delivery")
					}
					status := r.Feed(src[k:], true, nil)
					expected := ref
					var wantStatus GrammarStatus
					if pct && (v == "a%b" || v == "aB%") {
						wantStatus = Invalid | Recovered
						expected.seals = 0
					}
					if status != wantStatus || probe != expected {
						t.Fatalf("column width=%d split=%d pct=%v status=%v probe=%+v", len(src), k, pct, status, probe)
					}
				}
			}
		}
	}
	r := text.Start(nil)
	if r.ObserveColumn(col, FlowContent, &slot, 3) != nil || r.ObserveColumnReduction(&probe, 0) != nil {
		t.Fatal("attach")
	}
	if r.Feed([]byte("ABCD"), true, nil)&Invalid == 0 || probe.seals != 0 {
		t.Fatal("sealed a mismatched column")
	}
}
