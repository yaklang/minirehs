package ragel

import (
	"slices"
	"testing"
)

func TestRegionReadOnlyDelivery(t *testing.T) {
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "fruit"})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	for _, prog := range []*Program{p, p.PureGoView()} {
		plan, err := prog.CompileRegionPlan(StreamOptions{CollectMorphology: true, EnableInlineDecode: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"shared", "arena", "batch"} {
			r, err := prog.NewRegionScanner()
			if err != nil {
				t.Fatal(err)
			}
			var got, want []int
			recv := func(o RegionOutput) {
				i := o.Index()
				got = append(got, i)
				if i == 90 {
					if o.Width() != 0 || o.Meta().Length(TrackRaw) != 0 {
						t.Fatal("empty alias")
					}
					if _, ok := o.Literals(TrackRaw).Bits(); ok {
						t.Fatal("stale empty facts")
					}
					return
				}
				meta := o.Meta()
				if meta != ReadRegionMeta(o) || meta.Role != Role(i+3) || meta.Width != 10 || meta.RawLen != 10 || meta.Index != i || meta.Length(TrackRaw) != 10 || o.Width() != 10 {
					t.Fatalf("identity %s %d", mode, i)
				}
				facts := o.Facts()
				trim, ok := facts.Envelope(TrackRaw)
				if !ok || trim.TrimLen != 7 || trim.FirstNonWS != 1 {
					t.Fatalf("trim %s %d %+v", mode, i, trim)
				}
				if bits, ok := o.Literals(TrackDecoded).Bits(); !ok || bits != 1 {
					t.Fatalf("%s %d decoded %x %t", mode, i, bits, ok)
				}
				if bits, ok := o.Literals(TrackRaw).Bits(); !ok || bits != 0 {
					t.Fatal("views merged")
				}
				span, ok := facts.Range(TrackDecoded, 1, 6)
				if !ok || span.RawStart != 100*i+1 || span.RawEnd != 100*i+8 || span.Start != 1 || span.End != 6 {
					t.Fatalf("span %s %d %+v", mode, i, span)
				}
				if _, ok := facts.Range(TrackRaw, 1, 11); ok {
					t.Fatal("overflow position")
				}
			}
			if err := r.BeginOutputs(0, plan, RegionLimits{}, recv); err != nil {
				t.Fatal(err)
			}
			if r.BeginOutputs(0, plan, RegionLimits{}, recv) == nil {
				t.Fatal("double begin")
			}
			if mode == "shared" && !r.ReuseEqualRegions() {
				t.Fatal("sharing")
			}
			if mode == "arena" && !r.EnableArena() {
				t.Fatal("arena")
			}
			src := []byte(" f%72uit  ")
			for i := 1; i <= 58; i++ {
				if err := r.OutputNext(RegionIdentity{Role: Role(i + 3), RawStart: 100 * i}, true); err != nil {
					t.Fatal(err)
				}
				if ok, err := r.Push(i, src); !ok || err != nil {
					t.Fatal(err)
				}
				want = append(want, i)
			}
			if ok, err := r.Push(90, nil); !ok || err != nil {
				t.Fatal(err)
			}
			want = append(want, 90)
			st, err := r.Finish()
			if err != nil || st.Scanned != len(want) || !slices.Equal(got, want) {
				t.Fatalf("output order %v %+v", err, st)
			}
			if err := r.OutputNext(RegionIdentity{}, true); err == nil {
				t.Fatal("inactive receiver")
			}
			got = got[:0]
			if err := r.BeginPlan(0, plan, RegionLimits{MaxBytes: 40}, func(i int, _ []byte, _ *Scratch) {
				if i == 1 {
					t.Fatal("exclusive field reached legacy visitor")
				}
				got = append(got, -i)
			}); err != nil {
				t.Fatal(err)
			}
			if err := r.SelectOutputs(recv); err != nil {
				t.Fatal(err)
			}
			for i := 1; i <= 5; i++ {
				if i != 3 && i != 5 {
					if err := r.OutputNext(RegionIdentity{Role: Role(i + 3), RawStart: 100 * i}, i != 2); err != nil {
						t.Fatal(err)
					}
				}
				data := src
				if i == 4 {
					data = make([]byte, 20)
				}
				if ok, err := r.Push(i, data); ok != (i != 4) || err != nil {
					t.Fatal(i, err)
				}
			}
			if st, err := r.Finish(); err != nil || st.Skipped != 1 || !slices.Equal(got, []int{1, 2, -2, -3, -5}) {
				t.Fatalf("%v %v", err, got)
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestZeroRegionOutput(t *testing.T) {
	var o RegionOutput
	if _, ok := o.Facts().Envelope(TrackRaw); ok {
		t.Fatal("zero trim")
	}
	if _, ok := o.Literals(TrackDecoded).Bits(); ok {
		t.Fatal("zero literals")
	}
	if _, ok := o.Facts().Range(TrackRaw, 0, 1); ok {
		t.Fatal("zero range")
	}
	meta := o.Meta()
	if meta != ReadRegionMeta(o) || meta.Width != 0 || meta.HasFastScalar || meta.HasWindow || meta.HasHealth {
		t.Fatalf("zero meta: %+v", meta)
	}
	// Ensure must be a safe zero-allocation no-op on zero RegionOutput.
	o.Ensure(EnsureSubEOFReq(TrackRaw, 0))
	o.Ensure(EnsureSpectrumReq())
	o.Ensure(EnsureMorphemeReq())
	if allocs := testing.AllocsPerRun(100, func() {
		_ = o.Meta()
		_ = ReadRegionMeta(o)
		_ = o.Facts()
		_ = o.RescanViews()
		o.Ensure(EnsureSubEOFReq(TrackRaw, 0))
		o.Ensure(EnsureSpectrumReq())
		o.Ensure(EnsureMorphemeReq())
	}); allocs != 0 {
		t.Fatalf("Meta/ReadRegionMeta/Facts/RescanViews/Ensure allocated %g times per call", allocs)
	}
}

func TestRegionOutputHandlesZeroAlloc(t *testing.T) {
	b := NewBuilder()
	b.ObserveLiterals(LiteralBit{0, "fruit"})
	p, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	plan, err := p.CompileRegionPlan(StreamOptions{CollectMorphology: true, EnableInlineDecode: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	src := []byte(" f%72uit  ")
	var liveAllocs float64 = -1
	if err := r.BeginOutputs(0, plan, RegionLimits{}, func(o RegionOutput) {
		liveAllocs = testing.AllocsPerRun(200, func() {
			m := o.Meta()
			_ = m.Length(TrackRaw)
			_ = m.ChainFree(TrackRaw)
			f := o.Facts()
			_, _ = f.Profile(TrackRaw)
			_, _ = f.Transforms()
			_, _ = f.Envelope(TrackRaw)
			_ = f.Narrowing()
			_ = f.Activity()
			_, _ = f.Relation()
			_ = f.Coordinates()
			_, _, _ = f.NormRawRange(0, 1)
			_, _ = f.Range(TrackDecoded, 1, 5)
			_ = f.DeferredSketch()
			_ = o.RescanViews()
		})
	}); err != nil {
		t.Fatal(err)
	}
	if err := r.OutputNext(RegionIdentity{Role: 5, RawStart: 100}, true); err != nil {
		t.Fatal(err)
	}
	if ok, err := r.Push(0, src); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if _, err := r.Finish(); err != nil {
		t.Fatal(err)
	}
	if liveAllocs != 0 {
		t.Fatalf("live RegionOutput Meta/Facts/RescanViews allocated %g times per call", liveAllocs)
	}
}
