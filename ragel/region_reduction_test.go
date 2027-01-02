package ragel_test

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"testing"
)

type cursorSum struct {
	passes                 *int
	width, position, seals int
	kind                   uint64
	sum                    uint64
}

func (x *cursorSum) BeginRegion(n int, kind uint64) {
	*x.passes++
	*x = cursorSum{passes: x.passes, width: n, kind: kind}
}
func (x *cursorSum) ConsumeSymbol(v ragel.RegionSymbol) bool {
	b := v.Byte
	x.sum = x.sum*131 + uint64(b)
	x.position++
	return true
}
func (x *cursorSum) EndRegion() { x.seals++ }

func TestRegionReductionLifetimes(t *testing.T) {
	p, _ := regionProgram(t)
	rs, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	builds := 0
	plan, err := ragel.CompileRegionReduction(3, func() *cursorSum { return &cursorSum{passes: &builds} })
	if err != nil {
		t.Fatal(err)
	}
	other, err := ragel.CompileRegionReduction(3, func() *cursorSum { return &cursorSum{passes: &builds} })
	if err != nil {
		t.Fatal(err)
	}
	var prev ragel.RegionOutput
	for _, arena := range []bool{false, true} {
		for _, share := range []bool{false, true} {
			short := []byte("Tea+sugar%20milk")
			rows := [][]byte{short, short, short, short, short, short, short, short, short, short, nil, bytes.Repeat([]byte("a%30\\n+c"), 2000), []byte("blue"), []byte("red"), short}
			kinds := []uint64{1, 1, 2, 0, 1, 2, 1, 1, 1, 1, 2, 1, 1, 0, 2}
			builds = 0
			count := 0
			err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, ragel.RegionLimits{}, func(o ragel.RegionOutput) {
				i := o.Index()
				if i != count {
					t.Fatalf("order %d/%d", i, count)
				}
				count++
				if _, valid := plan.Read(prev); valid {
					t.Fatal("stale result remained readable")
				}
				if _, valid := other.Read(o); valid {
					t.Fatal("different subscription accepted")
				}
				prev = o
				x, ok := plan.Read(o)
				if kinds[i] == 0 {
					if ok {
						t.Fatalf("unsubscribed %d", i)
					}
					return
				}
				want := uint64(0)
				for _, b := range rows[i] {
					want = want*131 + uint64(b)
				}
				if !ok || x.kind != kinds[i] || x.position != len(rows[i]) || x.width != x.position || x.sum != want || x.seals != 1 {
					t.Fatalf("arena %v reuse %v, item %d, result %+v, valid %v", arena, share, i, x, ok)
				}
			})
			if err != nil {
				t.Fatal(err)
			}
			if arena && !rs.EnableArena() {
				t.Fatal("no arena")
			}
			if share && !rs.ReuseEqualRegions() {
				t.Fatal("sharing unavailable")
			}
			if err = plan.SubscribeNext(rs, 4); err == nil {
				t.Fatal("unexpected option")
			}
			for i, row := range rows {
				if kinds[i] != 0 {
					if err = plan.SubscribeNext(rs, kinds[i]); err != nil {
						t.Fatal(err)
					}
					if e := plan.SubscribeNext(rs, 1); e == nil {
						t.Fatal("ambiguous binding")
					}
				}
				if ok, e := rs.Push(i, row); !ok || e != nil {
					t.Fatal(e)
				}
			}
			if _, err = rs.Finish(); err != nil {
				t.Fatal(err)
			}
			if _, ok := plan.Read(prev); ok || count != len(rows) {
				t.Fatalf("stale or missing results %d", count)
			}
			if share && builds >= len(rows)-2 || !share && builds != len(rows)-2 {
				t.Fatalf("builds=%d sharing=%v", builds, share)
			}
		}
	}
}

func TestRegionReductionSkipped(t *testing.T) {
	p, _ := regionProgram(t)
	rs, err := p.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	builds := 0
	plan, err := ragel.CompileRegionReduction(1, func() *cursorSum { return &cursorSum{passes: &builds} })
	if err != nil {
		t.Fatal(err)
	}
	for _, cancel := range []bool{true, false} {
		err = rs.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{MaxBytes: 2}, func(out ragel.RegionOutput) {
			if _, ok := plan.Read(out); ok {
				t.Error("leaked subscription")
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if !cancel {
			if _, e := rs.Push(0, []byte("x")); e != nil {
				t.Fatal(e)
			}
		}
		if e := plan.SubscribeNext(rs, 1); e != nil {
			t.Fatal(e)
		}
		if cancel {
			rs.Cancel()
			continue
		}
		if ok, e := rs.Push(1, []byte("blue")); ok || e != nil {
			t.Fatal("expected whole-field rejection")
		}
		if ok, e := rs.Push(2, []byte("y")); !ok || e != nil {
			t.Fatal("tail not delivered")
		}
		if _, err = rs.Finish(); err != nil {
			t.Fatal(err)
		}
	}
	if builds != 0 {
		t.Fatalf("built %d products", builds)
	}
}
