package ragel_test

import (
	"bytes"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestPairOfProducts(t *testing.T) {
	b := ragel.NewBuilder()
	// Coprime periods force two products. Both wrap at byte 667.
	slot := b.Slot("ticks")
	reg := b.Reg("last")
	for _, q := range []struct {
		name   string
		period int
		skip   byte
		value  int32
	}{{"left", 23, 'x', 1}, {"right", 29, 'y', 100}} {
		b.DefineParallelDFA(q.name, true, func(d *ragel.ParallelDFABuilder) {
			st := d.Start()
			for i := 1; i <= q.period; i++ {
				dst := d.Start()
				if i == q.period {
					d.OnByte(st, 'a', dst, ragel.EffectAddSlot(slot, q.value), ragel.EffectSetReg(reg, q.value))
				} else {
					dst = d.NewState("tick")
					d.OnByte(st, 'a', dst)
				}
				d.OnByte(st, q.skip, st)
				st = dst
			}
		})
	}
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if n := p.NumProductDFAs(); n != 2 {
		t.Fatalf("need exactly two products, got %d", n)
	}
	for _, pr := range []*ragel.Program{p, p.PureGoView()} {
		sc, err := pr.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		for _, test := range []struct {
			prefix    int
			split     string
			suffix    int
			sum, last int32
		}{
			{22, "", 0, 0, 0}, {23, "", 0, 1, 1}, {29, "", 0, 101, 100},
			{667, "", 0, 2329, 100}, {22, "x", 24, 2, 1}, {28, "y", 30, 201, 100},
			{22, "!", 100, 0, 0}, {29, "!", 100, 101, 100}, {1, "", 0, 0, 0},
		} {
			raw := append(bytes.Repeat([]byte{'a'}, test.prefix), test.split...)
			raw = append(raw, bytes.Repeat([]byte{'a'}, test.suffix)...)
			if _, err := pr.ScanStream(raw, 0, ragel.StreamOptions{}, sc); err != nil {
				t.Fatal(err)
			}
			sum, last := sc.TrackSlot(ragel.TrackRaw, slot), sc.TrackReg(ragel.TrackRaw, reg)
			if sum != test.sum || last != test.last {
				t.Fatalf("%+v: got sum=%d last=%d", test, sum, last)
			}
		}
	}
}
