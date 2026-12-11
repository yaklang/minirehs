//go:build cgo

package minirehs

import (
	"fmt"
	"math/rand"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestRoseChainNativeConfirmation(t *testing.T) {
	// Enough primary literals to cross the indexed-confirmation threshold.
	// Both slots share a Teddy fingerprint, with different lengths, embedded
	// NUL, non-ASCII bytes, mixed input case and partial suffixes at EOF.
	pats := []Pattern{{ID: 1000, Expr: "root999"}}
	var source strings.Builder
	for i := 0; i < 300; i++ {
		a := fmt.Sprintf("root%03d:%s", i, strings.Repeat("a", i%15))
		b := fmt.Sprintf("root%03d", i)
		pats = append(pats, Pattern{ID: PatternID(i), Expr: a + ".{0,4}" + b})
		fmt.Fprintf(&source, "ROOT%03d:%s\x00雪%s! ", i, strings.Repeat("a", i%15), b)
	}
	db, err := Compile(pats, WithBackend(BackendMVS), WithReportLocation(false), WithLogger(silentLogger{}))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := db.(*database).imageMVS()
	pf, ok := m.pf.(*cgoPrefilter)
	if !ok || len(m.chains.plans) == 0 || !pf.indexedConfirm() || !pf.li.chainPrefixes {
		t.Fatal("native chain confirmation was not selected")
	}
	scalar := newScalarPrefilter(pf.li)
	byIDEnd := func(a, b litHit) int {
		if a.litID != b.litID {
			return int(a.litID - b.litID)
		}
		return int(a.end - b.end)
	}
	for _, s := range []string{source.String(), source.String()[:31], "root299:AAAA", "root", "\x80root007雪ROOT001\x00", strings.Repeat("root", 500)} {
		in := []byte(s)
		ref := scalar.scanHits(in, &scratch{})
		slices.SortFunc(ref, byIDEnd)
		for _, hits := range [][]litHit{pf.scanHits(in, &scratch{}), pf.scanHitsScalar(in, &scratch{})} {
			slices.SortFunc(hits, byIDEnd)
			if !slices.Equal(ref, hits) {
				t.Fatalf("native/scalar confirmation mismatch: %d vs %d events", len(ref), len(hits))
			}
		}
	}
}

func TestRoseChainBoundedRepeatOracle(t *testing.T) {
	pats := []Pattern{{ID: 1, Expr: `(?:(?:[中😀]token){1,3}){2,4}.{0,3}finish`}, {ID: 2, Expr: `.*start.{2,5}finish.*`}, {ID: 3, Expr: `^head.{2,5}finish$`}}
	rng := rand.New(rand.NewSource(487))
	for _, loc := range []bool{false, true} {
		old := roseChainEnabled
		roseChainEnabled = false
		ref, err := Compile(pats, WithBackend(BackendMVS), WithReportLocation(loc), WithLogger(silentLogger{}))
		roseChainEnabled = old
		if err != nil {
			t.Fatal(err)
		}
		fast, err := Compile(pats, WithBackend(BackendMVS), WithReportLocation(loc), WithLogger(silentLogger{}))
		if err != nil {
			t.Fatal(err)
		}
		a, _ := ref.NewScratch()
		b, _ := fast.NewScratch()
		for i := 0; i < 160; i++ {
			var s strings.Builder
			s.WriteString(strings.Repeat("_", rng.Intn(1600)))
			for j := rng.Intn(16); j > 0; j-- {
				if rng.Intn(2) == 0 {
					s.WriteString("中token")
				} else {
					s.WriteString("😀token")
				}
			}
			if i%3 == 0 {
				s.WriteString("start")
			}
			s.WriteString(strings.Repeat("😀", rng.Intn(8)))
			s.WriteString("finish")
			s.WriteString(strings.Repeat("!", rng.Intn(1600)))
			data := []byte(s.String())
			x, y := systemScan(t, ref, a, data, 0), systemScan(t, fast, b, data, 0)
			if !reflect.DeepEqual(x, y) {
				t.Fatalf("A/B callback order differs on case %d", i)
			}
			if err := programCompare(y, programOracle(pats, data, BackendMVS, loc, 0), false); err != nil {
				t.Fatal(i, err)
			}
		}
		a.Close()
		b.Close()
		ref.Close()
		fast.Close()
	}
}
