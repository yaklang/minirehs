package ragel

import "testing"

func TestClosedActions(t *testing.T) {
	p, _ := positionProgram(t)
	plan, err := CompileFlowActions(p, FlowActionSpec{MaxBytes: 32, Options: StreamOptions{EnableInlineDecode: true, EnableWindowEntropy: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, pure := range []bool{false, true} {
		c, err := plan.NewClosedActions(pure)
		if err != nil {
			t.Fatal(err)
		}
		if c.HasC99Kernel() != (!pure && p.HasC99Kernel()) {
			t.Fatal("incorrect program choice")
		}
		calls := 0
		var borrowed FlowActions
		var callback func(FlowActions)
		callback = func(a FlowActions) {
			calls++
			if a.Status() != 0 || a.Statistics().BytesTotal != 6 {
				t.Error("invalid action delivery")
			}
			if _, ok := a.Chain(TrackDecoded, "pair"); !ok {
				t.Error("missing named result")
			}
			if _, ok := a.Chain(TrackRaw, "unknown"); ok {
				t.Error("undeclared chain returned a measurement")
			}
			if c.Scan([]byte("b"), callback) == nil || c.Close() == nil {
				t.Error("reentrant mutation allowed")
			}
			borrowed = a
		}
		if c.Scan(make([]byte, 33), callback) == nil || c.Scan(nil, nil) == nil || calls != 0 {
			t.Fatal("invalid delivery")
		}
		if err = c.Scan([]byte("(%61b)"), callback); err != nil || calls != 1 {
			t.Fatal(err, calls)
		}
		if _, ok := borrowed.Chain(TrackRaw, "pair"); ok {
			t.Fatal("delivery escaped")
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("lost callback failure")
				}
			}()
			_ = c.Scan([]byte("ab"), func(a FlowActions) { panic("stop") })
		}()
		if err = c.Scan([]byte("(%61b)"), callback); err != nil || calls != 2 {
			t.Fatal("not reusable")
		}
		if c.Close() != nil || c.Close() != nil || c.Scan(nil, callback) == nil {
			t.Fatal("close state")
		}
	}
}

func TestActionScope(t *testing.T) {
	p, _ := positionProgram(t)
	plan, err := CompileFlowActions(p, FlowActionSpec{MaxBytes: 32, Options: StreamOptions{EnableInlineDecode: true}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := plan.NewClosedActions(false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.Scan([]byte("(%61b)"), func(a FlowActions) {
		if l, h, ok := a.UnfencedSpan(TrackRaw, "pair"); !ok || l != -1 || h != -1 {
			t.Error("known empty result", l, h, ok)
		}
		if l, h, ok := a.UnfencedSpan(TrackDecoded, "pair"); !ok || l != 1 || h != 3 {
			t.Error("decoded interval", l, h, ok)
		}
		if _, _, ok := a.UnfencedSpan(TrackRaw, "unknown"); ok {
			t.Error("absent chain")
		}
		if _, ok := a.UnfencedFlag(TrackRaw, "unknown"); ok {
			t.Error("absent flag")
		}
		if _, _, ok := a.UnfencedSpan(TrackBase64, "pair"); ok {
			t.Error("absent track")
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestClosedActionsContexts(t *testing.T) {
	p, _ := positionProgram(t)
	a, err := CompileFlowActions(p, FlowActionSpec{MaxBytes: 48, Options: StreamOptions{EnableInlineDecode: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, pure := range []bool{false, true} {
		c, err := a.NewClosedActions(pure)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fence := []byte("%%")
		ctx, err := c.ScanFrom(fence, 0, func(FlowActions) {})
		if err != nil || ctx&CtxCodeFenceMask == 0 {
			t.Fatal("fence open", ctx, err)
		}
		if kept, err := c.ScanFrom(make([]byte, 49), ctx, func(FlowActions) { t.Error("delivered overflow") }); err == nil || kept != ctx {
			t.Fatal("lost input context")
		}
		if end, err := c.ScanFrom(fence, ctx, func(FlowActions) {}); err != nil || end&CtxCodeFenceMask != 0 {
			t.Fatal("fence close", end, err)
		}
		count := 0
		batch := [][]byte{[]byte("ab"), []byte("b"), []byte("x%61b"), {}, []byte("ab"), []byte("ab"), []byte("ab"), []byte("ab")}
		var prior FlowActions
		check := func(i int, f FlowActions) {
			if prior.Status() != Invalid {
				t.Error("prior lane still active")
			}
			prior = f
			if i != count || f.Status() != 0 || f.Statistics().BytesTotal != len(batch[i]) {
				t.Errorf("invalid delivery %d", i)
			}
			count++
			if c.Close() == nil || c.Scan(nil, func(FlowActions) {}) == nil {
				t.Error("reentrant delivery")
			}
			if v, ok := f.Chain(TrackRaw, "pair"); !ok || v.Unfenced != 0 || (len(batch[i]) == 2 && v.Hits != 1) {
				t.Error(i, ok, v)
			}
		}
		if c.ScanBatch(nil, ctx, check) == nil || c.ScanBatch(append(batch, nil), ctx, check) == nil || c.ScanBatch([][]byte{nil, make([]byte, 49)}, ctx, check) == nil || count != 0 {
			t.Fatal("invalid batch")
		}
		if err := c.ScanBatch(batch, ctx, check); err != nil || count != len(batch) {
			t.Fatal("missing batch results", err, count)
		}
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("lost callback failure")
				}
			}()
			_ = c.ScanBatch(batch[:2], 0, func(i int, _ FlowActions) {
				if i == 1 {
					panic("stop")
				}
			})
		}()
		if err := c.Scan([]byte("ab"), func(f FlowActions) {
			if v, ok := f.Chain(TrackRaw, "pair"); !ok || v.Unfenced != 1 {
				t.Error("stale lane", v)
			}
		}); err != nil {
			t.Fatal("reuse", err)
		}
	}
}
