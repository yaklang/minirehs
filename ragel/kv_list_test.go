package ragel

import (
	"strings"
	"testing"
)

func listFixture(t *testing.T, limit int) *KVListPlan {
	t.Helper()
	keys, err := CompileTextVocabulary([]string{"k", "z%4A", "qty"}, false, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	cl, err := CompileASCIIClassifier([]string{"UP", "down", "%4A", "up"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := CompileKVList(KVListSpec{
		MaxBytes: limit, KeyVocab: keys, KeyRoleByID: []uint64{0, 1, 2, 4},
		ExcludedPrefixes: []string{"note:"},
		ValClassifier:    cl, Percent: CompilePercentPlan(PercentOptions{PlusAsSpace: true, AllowMalformed: true, PreserveEscapedNUL: true}),
		Rules: []KVPairRule{
			{KeyRole: 1, ValClassA: 1, ValClassB: 2, OutBit: 0},
			{KeyRole: 2, ValClassA: 1, ValClassB: 2, OutBit: 1},
			{KeyRole: 1, ValClassA: 4, RequireDistinctVals: true, OutBit: 2},
			{KeyRole: 4, MinNumericRatio: 10, OutBit: 3},
			{KeyRole: 1, ValClassA: 8, ValClassB: 2, OutBit: 4},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestKVListCommittedSpellings(t *testing.T) {
	p := listFixture(t, 1024)
	var r KVListReader
	for _, tc := range []struct {
		input string
		bits  uint64
	}{
		{"k=UP&k=down", 1}, {"k=up&k=down", 16}, {"k=UP&K=down", 0}, {"k[]=UP;k[]=down", 1},
		{"k=UP,down", 1}, {"k=UP%2Cdown", 1}, {"k=UP%2cdown", 1},
		{"z%4A=UP,down", 2}, {"z%4a=UP,down", 0},
		{"k=%4A," + strings.Repeat("a", 509), 4}, {"k=%4a," + strings.Repeat("a", 509), 0},
		{"k=%4A," + strings.Repeat("a", 508), 0},
		{"qty=0.10&qty=1.00", 8}, {"qty=0.11&qty=1.00", 0},
		{"?k=UP;k=down  ", 1}, {"  NoTe:;k=UP;k=down", 0}, {"x=%&k=UP;k=down\r\n", 1},
		{"x=%00&k=UP;k=down", 1}, {"x=1\nk=UP;k=down", 0},
	} {
		b := []byte(tc.input)
		for cut := 0; cut <= len(b); cut++ {
			r.Reset(p)
			if r.Feed(b[:cut]) != nil || r.Feed(b[cut:]) != nil {
				t.Fatal("unexpected lifecycle error")
			}
			x := r.Finish()
			if x.Width != len(b) || x.Status != 0 || x.Facts.RuleHits != tc.bits || r.Finish() != x || r.Feed(nil) == nil {
				t.Errorf("prefix %.12q len=%d cut=%d got %+v want bits=%d", b, len(b), cut, x, tc.bits)
				break
			}
		}
	}
}

func TestKVListViewOwnership(t *testing.T) {
	plan := listFixture(t, 1024)
	for _, coupled := range []bool{false, true} {
		b := NewBuilder()
		m, err := CompileLiteralMask([]LiteralBit{{Text: "down", Bit: 0}})
		if err != nil {
			t.Fatal(err)
		}
		if coupled {
			strict := CompilePercentPlan(PercentOptions{PlusAsSpace: true, RequireUTF8: true})
			if b.ObservePercentMasks(strict, 1024, m) != nil || b.ObservePercentContinuation(plan.percent, 1024, m) != nil {
				t.Fatal("percent subscription")
			}
		}
		if err = b.ObserveJSONMasks(1024, m); err != nil {
			t.Fatal(err)
		}
		if err = b.ObserveKVList(plan, 1<<1); err != nil {
			t.Fatal(err)
		}
		prog, err := b.Compile()
		if err != nil {
			t.Fatal(err)
		}
		s, err := prog.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		var snap KVListObservation
		var borrowed RegionFacts
		for _, tc := range []struct {
			input   string
			role    FieldRole
			view    ViewSpec
			bits    uint64
			present bool
		}{
			{"k=UP&k=down", 1, ViewSpec{}, 1, true},
			{"k=UP&k=down", 2, ViewSpec{}, 0, false},
			{"k=UP&k=down", 1, ViewSpec{MaxBytes: 5}, 0, false},
			{"k=UP%26k%3Ddown", 1, ViewSpec{Kind: ViewRaw}, 0, true},
			// The decoded track has lowercased the literal prefix, unlike a
			// JSON escape view. Require the separate lowercase relation.
			{"k=UP%26k%3Ddown", 1, ViewSpec{Kind: ViewDecoded}, 16, true},
			{"z%4A=UP,down", 1, ViewSpec{}, 2, true},
			{"z%4a=UP,down", 1, ViewSpec{}, 0, true},
			{"k=UP\\u0026k=down", 1, ViewSpec{Kind: ViewJSON}, 1, true},
			{"k=UP\\u0026k=down", 2, ViewSpec{Kind: ViewJSON}, 0, false},
			{"x=1&k=UP", 1, ViewSpec{}, 0, true},
			{"k=down", 1, ViewSpec{}, 0, true},
		} {
			seen := 0
			err = s.BeginOptionsOutputs(0, StreamOptions{EnableInlineDecode: true}, RegionLimits{}, func(out RegionOutput) {
				seen++
				if _, ok := plan.Capture(borrowed, ViewSpec{}); ok {
					t.Error("prior field became active again on a reused lane")
				}
				borrowed = out.Facts()
				v, ok := plan.Capture(borrowed, tc.view)
				if ok != tc.present || v.Facts.RuleHits != tc.bits {
					t.Errorf("shared=%v role=%d input=%q view=%+v got %+v %v", coupled, tc.role, tc.input, tc.view, v, ok)
				}
				if snap.Width == 0 && ok {
					snap = v
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			s.SetNextFieldRole(tc.role)
			data := []byte(tc.input)
			if _, err = s.Push(0, data); err != nil {
				t.Fatal(err)
			}
			if _, err = s.Finish(); err != nil {
				t.Fatal(err)
			}
			clear(data)
			if _, ok := plan.Capture(borrowed, tc.view); ok || seen != 1 {
				t.Fatalf("borrow escaped or notification count=%d", seen)
			}
		}
		if snap.Facts.RuleHits != 1 || snap.Facts.Count != 2 {
			t.Fatal("lost detached value")
		}
		s.Close()
		prog.Close()
	}
}

func TestKVListBudgetsAndReuse(t *testing.T) {
	p := listFixture(t, 256)
	var r KVListReader
	if r.Finish().Status != Invalid || r.Feed(nil) == nil {
		t.Fatal("an unbound reader must reject input")
	}
	prefix := "k=UP&k=down"
	for _, width := range []int{255, 256, 257, 12} {
		b := []byte(prefix + strings.Repeat(" ", width-len(prefix)))
		r.Reset(p)
		for i := range b {
			if err := r.Feed(b[i : i+1]); err != nil {
				t.Fatal(err)
			}
		}
		x := r.Finish()
		if x.Width != width || (x.Status&Overflow != 0) != (width > 256) || (x.Facts.RuleHits == 1) != (width <= 256) {
			t.Fatalf("width %d facts %+v", width, x)
		}
	}
	for _, n := range []int{32, 33, 31} {
		b := []byte(strings.Repeat("a=3&", n) + "bare")
		r.Reset(p)
		if err := r.Feed(b); err != nil {
			t.Fatal(err)
		}
		x := r.Finish()
		if x.Excess != (n > 32) || int(x.Facts.Count) != min(32, n) || x.Status != 0 {
			t.Fatalf("entry budget %d: %+v", n, x)
		}
	}
	r.Reset(p)
	input := []byte("k=up%26k%3Ddown")
	if n := testing.AllocsPerRun(200, func() {
		r.Reset(p)
		if r.Feed(input) != nil || !r.Finish().Facts.HasNestedSepInValue {
			panic("unexpected result")
		}
	}); n != 0 {
		t.Fatalf("allocations per list %g", n)
	}
}
func TestKVListCompilation(t *testing.T) {
	b := NewBuilder()
	p := listFixture(t, 32)
	if b.ObserveKVList(nil, 1) == nil || b.ObserveKVList(p, 0) == nil {
		t.Fatal("invalid subscription accepted")
	}
	if b.ObserveKVList(p, 1) != nil || b.ObserveKVList(p, 2) != nil {
		t.Fatal("equivalent plan rejected")
	}
	if b.ObserveKVList(listFixture(t, 64), 1) == nil {
		t.Fatal("conflicting plan accepted")
	}
	for _, spec := range []KVListSpec{
		{MaxBytes: -1}, {MaxBytes: kvListLimit + 1}, {Rules: []KVPairRule{{OutBit: 64}}},
		{Percent: CompilePercentPlan(PercentOptions{RequireUTF8: true})},
	} {
		if _, err := CompileKVList(spec); err == nil {
			t.Fatal("accepted an unsupported declaration")
		}
	}
}
