package ragel

import (
	"bytes"
	"math"
	"testing"
)

// Expire every spelling after the last source event. Deferred projection
// must still depend on the same sufficient statistics as eager projection.
func TestSpectrumWithoutSource(t *testing.T) {
	p := contentProgram(t)
	for _, prog := range []*Program{p, p.PureGoView()} {
		sc, ref := newContentScratch(t, prog), newContentScratch(t, prog)
		opts := contentOptions()
		opts.ContentMinBytes = 0
		opts.EnableInlineDecode = true
		opts.EnableBase64Peek = true
		opts.EnableWindowEntropy = true
		opts.EnableSketch12 = true
		for _, n := range []int{0, 1, 2, 3, 23, 24, 47, 48, 49, 127, 128, 129, 503, 504, 505, 511, 512, 513, 2047, 2048, 4097, 65536, 4, 2, 0} {
			for _, token := range []string{"A10b", "tea+%20%41c", "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="} {
				text := bytes.Repeat([]byte(token), n/len(token)+1)[:n]
				opts.LazySpectrum = false
				if _, err := prog.ScanStream(text, 0, opts, ref); err != nil {
					t.Fatal(err)
				}
				opts.LazySpectrum = true
				if _, err := prog.ScanStream(text, 0, opts, sc); err != nil {
					t.Fatal(err)
				}
				clear(text)
				clear(sc.normBuf)
				clear(sc.b64Buf[:])
				prog.EnsureSpectrum(sc, nil)
				prog.EnsureSpectrum(sc, nil)
				if sc.Stats != ref.Stats {
					t.Fatalf("n=%d: projection depends on expired input: raw=%t norm=%t radix=%t window=%t", n, sc.Stats.RawSketch12 == ref.Stats.RawSketch12, sc.Stats.NormSketch12 == ref.Stats.NormSketch12, sc.Stats.B64Sketch12 == ref.Stats.B64Sketch12, sc.Stats.HasWinEntropy == ref.Stats.HasWinEntropy)
				}
			}
		}
	}
}

func TestRegionDeferredSummaryLifetime(t *testing.T) {
	p := contentProgram(t)
	for _, prog := range []*Program{p, p.PureGoView()} {
		ref := newContentScratch(t, prog)
		opts := contentOptions()
		opts.ContentMinBytes = 0
		opts.EnableSketch12 = true
		opts.EnableWindowEntropy = true
		opts.EnableInlineDecode = true
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		type row struct {
			v    KeptSketch12
			want [12]float32
		}
		var kept []row
		cmp := func(a, b [12]float32) {
			t.Helper()
			for i, x := range a {
				if math.Float32bits(x) != math.Float32bits(b[i]) {
					t.Fatalf("sketch differs at bin %d", i)
				}
			}
		}
		copies := 0
		var previous DeferredSketch12
		opts.LazySpectrum = true
		if err := s.BeginOptionsOutputs(0, opts, RegionLimits{}, func(o RegionOutput) {
			copies++
			lane := o.lane
			st := o.BorrowStats()
			width := st.BytesTotal
			clear(o.delivery.activeData)
			o.delivery.activeData = nil
			if copies > 1 {
				var stale KeptSketch12
				if previous.Width() != 0 || previous.KeepView(&stale, false) || previous.Write(&[12]float32{}, false) {
					t.Fatal("expired sketch borrowed another field")
				}
			}
			clear(lane.normBuf)
			clear(lane.b64Buf[:])
			d := o.Facts().DeferredSketch()
			previous = d
			if d.Width() != width {
				t.Fatalf("deferred response width %d / %d", d.Width(), width)
			}
			o.Ensure(EnsureSpectrumReq())
			if st.MinWinEntropy != ref.Stats.MinWinEntropy || st.MaxWinEntropy != ref.Stats.MaxWinEntropy || st.HasWinEntropy != ref.Stats.HasWinEntropy || st.B64Sketch12 != ref.Stats.B64Sketch12 {
				t.Fatalf("window or radix depends on source at %d", width)
			}
			for _, decoded := range []bool{true, false} {
				want, n := ref.Stats.RawSketch12, width
				if decoded {
					want, n = ref.Stats.NormSketch12, ref.Stats.NormLen
				}
				var got [12]float32
				if n == 0 {
					if d.Write(&got, decoded) {
						t.Fatal("absent view published")
					}
					continue
				}
				if !d.Write(&got, decoded) {
					t.Fatalf("missing view n=%d decoded=%v", n, decoded)
				}
				cmp(got, want)
				var k KeptSketch12
				if kOK := d.KeepView(&k, decoded); kOK != (n <= 504) {
					t.Fatalf("changed kept width %d", n)
				} else if kOK {
					kept = append(kept, row{k, want})
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		s.EnableArena()
		for i, n := range []int{42, 1, 2, 47, 48, 504, 505, 2049, 511, 64, 3} {
			text := bytes.Repeat([]byte("Ab+%41%20_12"), n/12+1)[:n]
			opt := opts
			opt.LazySpectrum = false
			if _, err := prog.ScanStream(text, 0, opt, ref); err != nil {
				t.Fatal(err)
			}
			if ok, err := s.Push(i, text); !ok || err != nil {
				t.Fatalf("push %d %v", i, err)
			}
			if err := s.Flush(); err != nil {
				t.Fatal(err)
			}
		}
		if copies != 11 || len(kept) < 10 {
			t.Fatal("missing deliveries", copies, len(kept))
		}
		for i := len(kept) - 1; i >= 0; i-- {
			var a [12]float32
			if !kept[i].v.Write(&a) {
				t.Fatal("missing retained counts")
			}
			cmp(a, kept[i].want)
		}
	}
}
