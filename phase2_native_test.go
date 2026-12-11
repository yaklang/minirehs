//go:build cgo

package minirehs

import (
	"bytes"
	"math"
	"math/rand"
	"runtime"
	"testing"
)

func TestPhase2NativeReplay(t *testing.T) {
	var pats []Pattern
	for i, expr := range []string{`token[0-9]+`, `\bword[[:alpha:]]+\b`, `foo(?=!)`, `.*begin.{1,8}finish.*`, `abc.{0,4}xyz`, `^(start).{1,12}middle`, `(?:left[ab]+|[ab]+right)`, `ab`, `foo`, `.+needle[0-9]{68}.+`} {
		pats = append(pats, Pattern{ID: PatternID(100 - i), Expr: expr})
	}
	open := func(mode string) Database {
		phase2Mode(t, mode)
		db, err := Compile(pats, WithBackend(BackendMVS), WithReportLocation(false), WithLogger(silentLogger{}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	base, fast := open("off"), open("on")
	if fast.(*database).imageMVS().fusion == nil {
		t.Fatal("fixture must use native fusion")
	}
	image, err := fast.MarshalImage()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadImage(image)
	if err != nil {
		t.Fatal(err)
	}
	defer loaded.Close()
	again, err := loaded.MarshalImage()
	if err != nil || !bytes.Equal(again, image) {
		t.Fatal("image export changed", err)
	}
	for _, db := range []Database{fast, loaded} {
		m := db.(*database).imageMVS()
		thin := m.nfas[len(pats)-1]
		if thin == nil || thin.packed == nil || len(thin.follow) != 0 || len(thin.reach) != 0 {
			t.Fatal("native-owned rule retains Go rows")
		}
		sample := append([]byte("xneedle"), bytes.Repeat([]byte{'3'}, 68)...)
		sample = append(sample, '!')
		if !thin.existsIn(sample) || thin.existsIn(nil) {
			t.Fatal("cold Go fallback mismatch")
		}
		a, _ := base.NewScratch()
		b, _ := db.NewScratch()
		t.Cleanup(func() { a.Close(); b.Close() })
		rng := rand.New(rand.NewSource(7331))
		inputs := [][]byte{nil, sample, []byte("start😀middle foo! token42 begin__finish abcrxyz wordz leftaaa aabright"), bytes.Repeat([]byte("ab"), 9000)}
		for i := 0; i < 64; i++ {
			inputs = append(inputs, randCorpusWith(rng, []string{"token23", "foo!", "foo", "begin", "finish", "start", "middle", "worda", "leftaa", "aaright"}, rng.Intn(1024)))
		}
		for _, procs := range []int{1, 4} {
			prior := runtime.GOMAXPROCS(procs)
			for i, data := range inputs {
				for _, stop := range []int{0, 1, 3} {
					got := systemScan(t, db, b, data, stop)
					want := systemScan(t, base, a, data, stop)
					if err := programCompare(got, want, true); err != nil {
						t.Fatalf("P%d input %d stop %d: %v", procs, i, stop, err)
					}
				}
				if i == 2 {
					b.(*scratch).trigger.gen = math.MaxUint32
				}
			}
			runtime.GOMAXPROCS(prior)
		}
		if len(b.(*scratch).trigger.next) < 9000 {
			t.Fatal("dense input missed overflow/retry path")
		}
	}
}

func TestPhase2SparseFollowParity(t *testing.T) {
	pats := []Pattern{{ID: 1, Expr: `[ab]{193}[cd]{2}`}, {ID: 2, Expr: `\b[ab]{193}\b`}, {ID: 3, Expr: `[xy]{4}`}}
	var dbs []Database
	for _, mode := range []string{"off", "sparse"} {
		phase2Mode(t, mode)
		db, err := Compile(pats, WithBackend(BackendMVS), WithReportLocation(true), WithLogger(silentLogger{}))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		dbs = append(dbs, db)
	}
	arena := func(db Database, idx int) uint64 {
		_, b, ok := db.(*database).imageMVS().kernel.baseArenaLayout(idx)
		if !ok {
			t.Fatal("missing arena")
		}
		return b
	}
	if arena(dbs[0], 0) <= arena(dbs[1], 0) || arena(dbs[0], 2) != arena(dbs[1], 2) {
		t.Fatal("sparse/dense selection")
	}
	a, _ := dbs[0].NewScratch()
	defer a.Close()
	b, _ := dbs[1].NewScratch()
	defer b.Close()
	for n := 186; n < 205; n++ {
		data := append(bytes.Repeat([]byte{'a'}, n), []byte("cd "+string(bytes.Repeat([]byte{'b'}, n))+" xyxy \xff")...)
		if err := programCompare(systemScan(t, dbs[1], b, data, 0), systemScan(t, dbs[0], a, data, 0), true); err != nil {
			t.Fatal(err)
		}
	}
}
