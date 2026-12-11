package minirehs

import (
	"bytes"
	"errors"
	"math/rand"
	"os"
	"regexp/syntax"
	"slices"
	"strings"
	"testing"
)

func TestOrderedChainJoin(t *testing.T) {
	rng := rand.New(rand.NewSource(32))
	for i := 0; i < 3000; i++ {
		ends := func() []int32 {
			e := make([]int32, rng.Intn(32)+1)
			for j := range e {
				e[j] = int32(8 + rng.Intn(65))
			}
			slices.Sort(e)
			return e
		}
		a, b := ends(), ends()
		width := 1 + rng.Intn(8)
		low := int32(rng.Intn(12))
		high := low + int32(rng.Intn(9))
		if i%3 == 0 {
			high = -1
		}
		first, last := int32(100), int32(-1)
		for _, x := range a {
			for _, y := range b {
				gap := y - int32(width) - x
				if gap >= low && (high < 0 || gap <= high) {
					first = min(first, x)
					last = max(last, y)
				}
			}
		}
		x, y, ok := chainPair(a, b, width, low, high)
		if ok != (last >= 0) || ok && (x != first || y != last) {
			t.Fatalf("bad join %v/%v width=%d gap=[%d,%d]: %d %d %t vs %d %d", a, b, width, low, high, x, y, ok, first, last)
		}
	}
}

func TestRoseChainCompileLoadParity(t *testing.T) {
	pats := []Pattern{
		{ID: 1, Expr: `.*start.{2,5}finish.*`},
		{ID: 2, Expr: `\bstart\s+finish\b`},
		{ID: 3, Expr: `start(?=!).{1,3}finish`},
		{ID: 4, Expr: `^(start|other).{2,5}finish$`},
		{ID: 5, Expr: `(?:first|other|third).*[☃中]?(?:last|finish)`},
		{ID: 6, Expr: `(?i)prefix.{1,4}suffix`},
		{ID: 7, Expr: `.*begin(?:[中😀]key){1,3}end.*`},
		{ID: 8, Expr: `z+start.{0,3}finishq+`},
		{ID: 9, Expr: `.*(start)?solo.*`},
		{ID: 10, Expr: `.*start.\x{fffd}finish.*`},
	}
	inputs := [][]byte{nil, []byte("start"), []byte("finish start"), []byte("___startxxfinish___"), []byte("other😀😀finish"), []byte("start!finish"), []byte("start finish"), []byte("prefix中ſuffix"), []byte("first☃last third\nfinish"), []byte("zstart☃finishqq"), []byte("begin中key😀keyend"), []byte("solo"), []byte("startx\xfffinish"),
		[]byte(strings.Repeat("start", 100) + "XXfinish" + strings.Repeat("finish", 100)), []byte("start" + strings.Repeat("!", 256) + "finish")}
	for _, loc := range []bool{false, true} {
		db, err := Compile(pats, WithBackend(BackendMVS), WithReportLocation(loc), WithLogger(silentLogger{}))
		if err != nil {
			t.Fatal(err)
		}
		m := db.(*database).imageMVS()
		for _, idx := range []int{0, 1, 2, 3, 4} {
			if m.chains.byPattern[idx] == 0 {
				t.Fatalf("pattern %d lacks a chain", idx)
			}
		}
		if !m.gate[2] || !m.nfas[1].hasAssert || m.chains.byPattern[8] != 0 {
			t.Fatal("incorrect PCRE/assert/optional qualification")
		}
		for _, packed := range []bool{false, true} {
			img, err := db.(*database).marshalCompilationImage(packed)
			if err != nil {
				t.Fatal(err)
			}
			func() {
				imageParseHook = func() { t.Fatal("LoadImage parsed a regex") }
				defer func() { imageParseHook = nil }()
				loaded, err := LoadImage(img)
				if err != nil {
					t.Fatal(err)
				}
				defer loaded.Close()
				lm := loaded.(*database).imageMVS()
				if len(lm.chains.plans) != len(m.chains.plans) {
					t.Fatal("lost chain plans")
				}
				original := lm.pf
				defer func() { lm.pf = original }()
				for _, desc := range []bool{false, true} {
					lm.pf = programOrderedHits{prefilter: original, descending: desc}
					sc, _ := loaded.NewScratch()
					sc.(*scratch).chain.gen = ^uint32(0) - 1
					for _, data := range inputs {
						want := programOracle(pats, data, BackendMVS, loc, 0)
						got := systemScan(t, loaded, sc, data, 0)
						if err := programCompare(got, want, false); err != nil {
							t.Fatalf("%q: %v", data, err)
						}
						if err := programCompare(systemScan(t, loaded, sc, data, 1), systemPrefix(got, 1), true); err != nil {
							t.Fatal(err)
						}
					}
					sc.Close()
				}
			}()
		}
		db.Close()
	}
}

func TestRoseChainImageRejectsInvalidPlans(t *testing.T) {
	db, err := Compile([]Pattern{{ID: 1, Expr: `.*first.{1,4}second.*`}}, WithBackend(BackendMVS), WithLogger(silentLogger{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := db.(*database).imageMVS()
	table := appendImageChains(nil, nil, &m.chains)
	if len(m.chains.plans) != 1 {
		t.Fatal("expected persisted chain")
	}
	raw, err := db.(*database).marshalUncompressedImage()
	if err != nil {
		t.Fatal(err)
	}
	off := len(raw) - 4 - len(table)
	for _, pos := range []int{0, 4, 8, 9, 13, 17, 21, 25, 26} {
		broken := bytes.Clone(raw)
		broken[off+pos] = 0xfe
		imageFixCRC(broken)
		d, err := LoadImage(broken)
		if d != nil {
			d.Close()
		}
		if !errors.Is(err, ErrCorruptImage) {
			t.Fatalf("offset %d: %v", pos, err)
		}
	}
	legacy, err := os.ReadFile("testdata/compile-image-v6.rehs")
	if err != nil {
		t.Fatal(err)
	}
	old, err := LoadImage(legacy)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if len(old.(*database).imageMVS().chains.plans) != 0 {
		t.Fatal("legacy image gained chain gates")
	}
}

func TestRoseChainWindowAndAllocations(t *testing.T) {
	db, err := Compile([]Pattern{{ID: 1, Expr: `.*common-literal.{2,8}end-token.*`}}, WithBackend(BackendMVS), WithReportLocation(false), WithLogger(silentLogger{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := db.(*database).imageMVS()
	sc, _ := db.NewScratch()
	defer sc.Close()
	data := bytes.Repeat([]byte{'_'}, 16<<10)
	copy(data[8000:], "end-token__common-literal__end-token")
	root := sc.(*scratch)
	root.chain.collect(&m.chains, m.pf.scanHits(data, root))
	bound := root.chain.check(&m.chains, 0, data)
	if bound.lo != 8011 || bound.hi != 8036 {
		t.Fatalf("infix envelope %+v", bound)
	}
	hit := false
	callback := func(Match) bool { hit = true; return true }
	allocs := testing.AllocsPerRun(50, func() {
		hit = false
		if err := db.Scan(data, sc, callback); err != nil || !hit {
			t.Fatalf("scan %v %v", hit, err)
		}
	})
	if allocs != 0 {
		t.Fatalf("hot CGO scan allocs/op = %g", allocs)
	}
}

func TestRepeatContextBounds(t *testing.T) {
	const expr = `(?:(?:[中😀]token){1,3}){2,4}`
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		t.Fatal(err)
	}
	w := computeLitWindowTree(re, []string{"token"})
	c := computeLitBiCover(expr, []string{"token"})["token"]
	if w.head != 108 || w.tail != 99 || !c.ok || c.headF != w.head || c.tailR != w.tail {
		t.Fatal(w, c)
	}
	for _, s := range []string{`(?:token.*){2,5}`, `(?:token){2,}`} {
		if w := computeLitWindow(s, []string{"token"}); w.head >= 0 || w.tail >= 0 {
			t.Fatal(s, w)
		}
	}
	huge := &syntax.Regexp{Op: syntax.OpRepeat, Max: litWindowCap + 2, Sub: []*syntax.Regexp{{Op: syntax.OpLiteral, Rune: []rune("x")}}}
	if _, ok := repeatContext(huge); ok {
		t.Fatal("oversized repeat admitted")
	}
}

func TestRoseChainUnboundedGapRetainsOnlyExtrema(t *testing.T) {
	db, err := Compile([]Pattern{{ID: 1, Expr: ".*alpha.*omega.*"}}, WithBackend(BackendMVS), WithReportLocation(false), WithLogger(silentLogger{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := db.(*database).imageMVS()
	c := &m.chains
	if len(c.plans) != 1 || c.histories != 0 {
		t.Fatal("expected an extrema-only plan")
	}
	sc, err := db.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	s := &sc.(*scratch).chain
	var hits []litHit
	data := bytes.Repeat([]byte{'x'}, 8192)
	for i := 8000; i > 20; i-- {
		hits = append(hits, litHit{litID: 0, end: int32(i)}, litHit{litID: 1, end: int32(i - 5)})
	}
	hits = append(hits, litHit{litID: -1}, litHit{litID: 2000})
	// Both literals have length five; distinguish the slot order from the
	// primary/auxiliary index order to check the exact envelope.
	left, right := int32(0), int32(1)
	if c.byLiteral[left] != c.slots[0]+1 {
		left, right = right, left
	}
	earliest, latest := int32(len(data)), int32(0)
	for _, h := range hits {
		if h.litID == left {
			earliest = min(earliest, h.end-5)
		}
		if h.litID == right {
			latest = max(latest, h.end)
		}
	}
	if allocs := testing.AllocsPerRun(30, func() {
		s.collect(c, hits)
		r := s.check(c, 0, data)
		if r.lo != earliest || r.hi != latest {
			t.Fatalf("got %d..%d, want %d..%d", r.lo, r.hi, earliest, latest)
		}
	}); allocs != 0 || s.endCapacity != 0 {
		t.Fatalf("extrema-only gate allocated: %g allocs/op, capacity %d", allocs, s.endCapacity)
	}
}
