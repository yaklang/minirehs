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

func TestClosedActionsDerived(t *testing.T) {
	p, _ := positionProgram(t)
	plan, err := CompileFlowActions(p, FlowActionSpec{MaxBytes: 32, Options: StreamOptions{EnableInlineDecode: true, EnableBase64Peek: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, pure := range []bool{false, true} {
		c, err := plan.NewClosedActions(pure)
		if err != nil {
			t.Fatal(err)
		}
		if c.ScanDerived(nil, nil) == nil {
			t.Fatal("nil delivery accepted")
		}
		var borrowed FlowActions
		var first DerivedViews
		called := 0
		check := func(a FlowActions, v DerivedViews) {
			called++
			borrowed, first = a, v
			if !a.Statistics().HasDecoded || string(v.Normalized) != "abc" {
				t.Fatalf("derived field %q", v.Normalized)
			}
			if c.ScanDerived(nil, func(FlowActions, DerivedViews) {}) == nil {
				t.Fatal("reentrant reader")
			}
			v.Normalized[0] = 'Z'
			if c.reader.lane.NormBytes()[0] != 'a' {
				t.Fatal("mutable alias")
			}
		}
		if err = c.ScanDerived([]byte("%61bc"), check); err != nil || called != 1 {
			t.Fatal(err, called)
		}
		if _, ok := borrowed.Chain(TrackRaw, "pair"); ok {
			t.Fatal("expired actions")
		}
		if err = c.ScanDerived([]byte("%63de"), func(a FlowActions, v DerivedViews) {
			if string(v.Normalized) != "cde" || string(first.Normalized) != "Zbc" {
				t.Fatal("derived snapshot reused")
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err = c.ScanDerived(nil, func(a FlowActions, v DerivedViews) {
			if len(v.Base64)+len(v.Normalized) != 0 || a.Statistics().HasDecoded {
				t.Fatal("stale views")
			}
		}); err != nil {
			t.Fatal(err)
		}
		if err = c.Close(); err != nil || c.ScanDerived(nil, check) == nil || called != 1 {
			t.Fatal("closed reader")
		}
	}
}

func TestClosedActionsContent(t *testing.T) {
	p, _ := positionProgram(t)
	other, _ := positionProgram(t)
	if _, err := p.NewClosedActions(StreamOptions{}, 0, false); err == nil {
		t.Fatal("zero limit")
	}
	var roles [256]uint8
	roles['a'] = 8
	if _, err := p.NewClosedActions(StreamOptions{CollectMorphology: true, RoleLUT: &roles}, 32, false); err == nil {
		t.Fatal("invalid roles")
	}
	for _, pure := range []bool{false, true} {
		for _, minBytes := range []int{0, 1} {
			roles['a'] = 2
			c, err := p.NewClosedActions(StreamOptions{CollectMorphology: true, RoleLUT: &roles, EnableInlineDecode: true, ContentMinBytes: minBytes}, 32, pure)
			if err != nil {
				t.Fatal(err)
			}
			roles['a'] = 9
			var retained FlowActions
			var raw, dec [256]uint32
			if err := c.Scan([]byte("a%20a"), func(a FlowActions) {
				retained = a
				if !a.FromProgram(p) || a.FromProgram(other) || a.FromProgram(nil) {
					t.Error("wrong program")
				}
				if !a.ContentHistogram(TrackRaw, &raw) || raw['a'] != 2 || raw['%'] != 1 || a.ContentHistogram(TrackRaw, nil) {
					t.Error("raw")
				}
				hasDecoded := a.ContentHistogram(TrackDecoded, &dec)
				st, hasStats := a.ContentStats()
				if hasDecoded != (minBytes > 0) || hasStats != hasDecoded || hasStats && (st.Words == 0 || dec[' '] != 1 || dec['a'] != 2) {
					t.Error("unexpected content availability or measurements")
				}
				raw['a'] = 0
				if !a.ContentHistogram(TrackRaw, &raw) || raw['a'] != 2 {
					t.Error("shared histogram")
				}
			}); err != nil {
				t.Fatal(err)
			}
			if _, ok := retained.ContentStats(); ok || retained.FromProgram(p) || retained.ContentHistogram(TrackRaw, &raw) || raw['a'] != 2 {
				t.Fatal("expired content")
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
