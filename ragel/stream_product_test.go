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

func TestProductStateReadersAtEOF(t *testing.T) {
	// Exercise both the product-only path and a standalone EOF callback
	// reading a product after its EOF effects, across scratch reuse.
	for _, standalone := range []bool{false, true} {
		b := ragel.NewBuilder()
		score := b.Slot("score")
		var ids [2]ragel.DFAID
		for j, hit := range []byte{'a', 'b'} {
			ids[j] = b.DefineParallelDFA(string(hit), true, func(d *ragel.ParallelDFABuilder) {
				yes := d.NewState("last")
				for _, st := range []ragel.DFAState{d.Start(), yes} {
					d.OnByte(st, hit, yes)
					d.OnDefault(st, d.Start())
				}
				d.EOFAddSlot(yes, score, int32(j+1))
			})
		}
		var seen [2][2]bool
		observe := func(pos int) ragel.ActionFunc {
			return func(ctx *ragel.ActionCtx) {
				raw := ctx.TrackBytes()
				want := int32(0)
				for j, hit := range []byte{'a', 'b'} {
					last := len(raw) > 0 && raw[len(raw)-1] == hit
					state := ragel.DFAStart
					if last {
						want = int32(j + 1)
						state++
					}
					if got := ctx.DFAState(ids[j]); got != state {
						t.Fatalf("callback=%d track=%d byte=%q state=%d raw=%q", pos, ctx.Track(), hit, got, raw)
					}
				}
				if got := ctx.Slot(score); got != want {
					t.Fatalf("callback=%d score=%d want %d", pos, got, want)
				}
				seen[ctx.Track()][pos] = true
			}
		}
		if standalone {
			b.DefineParallelDFA("reader", true, func(d *ragel.ParallelDFABuilder) {
				d.OnAny(d.Start(), d.Start())
				d.EOFAction(d.Start(), observe(0))
			})
		}
		b.InMachine(ragel.MachineMain, func(m *ragel.MachineBuilder) { m.OnEOF(observe(1)) })
		p, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		if p.NumProductDFAs() != 1 {
			t.Fatalf("unexpected product count %d", p.NumProductDFAs())
		}
		for _, pr := range []*ragel.Program{p, p.PureGoView()} {
			sc, err := pr.NewScratch()
			if err != nil {
				t.Fatal(err)
			}
			for _, data := range []string{"ab", "ax", "%61", "%62", "a", "z", "ba", "a%62", "a%61"} {
				seen = [2][2]bool{}
				if _, err := pr.ScanStream([]byte(data), 0, ragel.StreamOptions{EnableInlineDecode: true}, sc); err != nil {
					t.Fatal(err)
				}
				for tr := ragel.TrackRaw; tr <= ragel.TrackDecoded; tr++ {
					if tr == ragel.TrackDecoded && !sc.Stats.HasDecoded {
						continue
					}
					if seen[tr] != [2]bool{standalone, true} {
						t.Fatalf("missing EOF for track %d on %q", tr, data)
					}
					for j, id := range ids {
						want := ragel.DFAStart
						if sc.TrackSlot(tr, score) == int32(j+1) {
							want++
						}
						if got := sc.TrackDFAState(tr, id); got != want {
							t.Fatalf("after EOF track=%d id=%d state=%d want %d", tr, id, got, want)
						}
					}
				}
			}
			sc.Close()
		}
		p.Close()
	}
}
