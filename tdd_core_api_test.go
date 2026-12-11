package minirehs

import (
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
)

// TestTDD_CoreCompileScanBackendsImageAndGroupAPIs verifies minirehs low-level APIs
// (Compile, Database.Scan, ScanBatch, Scratch reuse & 0-alloc guarantee, MarshalImage/LoadImage,
// and BuildGroup high-level exports) across BackendMVS, BackendEngine, and BackendStdlib
// under both CGO_ENABLED=1 and CGO_ENABLED=0.
func TestTDD_CoreCompileScanBackendsImageAndGroupAPIs(t *testing.T) {
	pats := []Pattern{
		{ID: 10, Expr: `union\s+(?:all\s+)?select`, Flags: FlagCaseless},
		{ID: 20, Expr: `<script[^>]*>.*?</script>`, Flags: FlagCaseless | FlagDotAll},
		{ID: 30, Expr: `^Host:\s+[a-z0-9.-]+$`, Flags: FlagCaseless | FlagMultiline},
		{ID: 40, Expr: `0x[0-9a-f]{4,8}`, Flags: FlagCaseless},
		{ID: 50, Expr: `中文(?:测试|语料)-[0-9]{2}`},
	}

	inputs := [][]byte{
		[]byte(""),
		[]byte("clean benign text with nothing matching at all 123456"),
		[]byte("id=1 UNION ALL SELECT username,password FROM users"),
		[]byte("GET / HTTP/1.1\r\nHost: api.example.com\n\n<script type='text/javascript'>\nalert(0xdeadbeef)\n</script>"),
		[]byte("prefix 中文语料-42 and 0xCAFE1234 suffix"),
	}

	type hitKey struct {
		id       PatternID
		from, to int
	}

	collectScan := func(db Database, sc Scratch, data []byte, exactLoc bool) []hitKey {
		var out []hitKey
		err := db.Scan(data, sc, func(m Match) bool {
			if exactLoc {
				out = append(out, hitKey{id: m.ID, from: int(m.From), to: int(m.To)})
			} else {
				out = append(out, hitKey{id: m.ID, from: -1, to: -1})
			}
			return true
		})
		if err != nil {
			t.Fatalf("Scan error: %v", err)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].id != out[j].id {
				return out[i].id < out[j].id
			}
			if out[i].from != out[j].from {
				return out[i].from < out[j].from
			}
			return out[i].to < out[j].to
		})
		if !exactLoc && len(out) > 1 {
			dedup := out[:1]
			for i := 1; i < len(out); i++ {
				if out[i] != dedup[len(dedup)-1] {
					dedup = append(dedup, out[i])
				}
			}
			out = dedup
		}
		return out
	}

	for _, reportLoc := range []bool{false, true} {
		var oracle [][]hitKey
		for _, backend := range []BackendKind{BackendStdlib, BackendEngine, BackendMVS} {
			db, err := Compile(pats, WithBackend(backend), WithReportLocation(reportLoc), WithMinLiteralLen(2), WithLogger(silentLogger{}))
			if err != nil {
				t.Fatalf("Compile(backend=%v, loc=%v): %v", backend, reportLoc, err)
			}
			sc, err := db.NewScratch()
			if err != nil {
				db.Close()
				t.Fatalf("NewScratch: %v", err)
			}

			var gotAll [][]hitKey
			for _, in := range inputs {
				gotAll = append(gotAll, collectScan(db, sc, in, reportLoc))
			}

			if oracle == nil {
				oracle = gotAll
			} else if !reflect.DeepEqual(gotAll, oracle) {
				sc.Close()
				db.Close()
				t.Fatalf("backend=%v loc=%v diverged from stdlib oracle:\ngot =%v\nwant=%v", backend, reportLoc, gotAll, oracle)
			}

			// Verify ScanBatch record ordering & early termination
			var batchRecs []int
			err = db.ScanBatch(inputs, sc, func(recIdx int, _ Match) bool {
				batchRecs = append(batchRecs, recIdx)
				return len(batchRecs) < 2
			})
			if err != nil {
				sc.Close()
				db.Close()
				t.Fatalf("ScanBatch: %v", err)
			}
			if len(batchRecs) != 2 || batchRecs[0] > batchRecs[1] {
				sc.Close()
				db.Close()
				t.Fatalf("ScanBatch early stop unexpected records: %v", batchRecs)
			}

			// Verify zero heap allocations on steady-state production BackendMVS existence Scan
			if backend == BackendMVS && !reportLoc && mvsKernelAvailable() {
				sample := inputs[2]
				noop := func(_ Match) bool { return true }
				allocs := testing.AllocsPerRun(100, func() {
					_ = db.Scan(sample, sc, noop)
				})
				if allocs != 0 {
					sc.Close()
					db.Close()
					t.Fatalf("backend=%v loc=%v allocated %.2f objects/op on steady-state Scan, want 0", backend, reportLoc, allocs)
				}
			}

			// Verify MarshalImage + LoadImage round-trip when BackendMVS is active under CGO
			if backend == BackendMVS && mvsKernelAvailable() {
				img, err := db.MarshalImage()
				if err != nil {
					sc.Close()
					db.Close()
					t.Fatalf("MarshalImage: %v", err)
				}
				loaded, err := LoadImage(img)
				if err != nil {
					sc.Close()
					db.Close()
					t.Fatalf("LoadImage: %v", err)
				}
				lsc, err := loaded.NewScratch()
				if err != nil {
					loaded.Close()
					sc.Close()
					db.Close()
					t.Fatalf("loaded.NewScratch: %v", err)
				}
				for idx, in := range inputs {
					gotImg := collectScan(loaded, lsc, in, reportLoc)
					if !reflect.DeepEqual(gotImg, oracle[idx]) {
						lsc.Close()
						loaded.Close()
						sc.Close()
						db.Close()
						t.Fatalf("LoadImage sample %d loc=%v mismatch: got=%v want=%v", idx, reportLoc, gotImg, oracle[idx])
					}
				}
				lsc.Close()
				loaded.Close()
			}

			sc.Close()
			db.Close()
		}
	}

	// Verify high-level BuildGroup concurrent safety & API surface
	g, err := BuildGroup([]string{`admin`, `token=[a-z0-9]+`, `0x[0-9a-f]{4}`}, WithGroupCaseInsensitive(true))
	if err != nil {
		t.Fatalf("BuildGroup: %v", err)
	}
	defer g.Close()

	if !g.Match("User=ADMIN token=xyz987") {
		t.Fatalf("expected Group.Match true")
	}
	if g.Match("completely unrelated payload") {
		t.Fatalf("expected Group.Match false")
	}
	idxs := append([]int(nil), g.MatchedIndexes("token=abc123 and 0xBEEF")...)
	sort.Ints(idxs)
	if !reflect.DeepEqual(idxs, []int{1, 2}) {
		t.Fatalf("MatchedIndexes = %v, want [1 2]", idxs)
	}
	matches := g.Find("see ADMIN and token=xyz9")
	sort.Slice(matches, func(i, j int) bool { return matches[i].From < matches[j].From })
	if len(matches) != 2 || !strings.EqualFold(matches[0].Value, "ADMIN") || matches[1].Value != "token=xyz9" {
		t.Fatalf("Group.Find unexpected matches: %+v", matches)
	}

	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; k < 50; k++ {
				if cnt, err := g.CountErr("admin token=a1 0x1234"); err != nil || cnt != 3 {
					t.Errorf("concurrent CountErr=(%d, %v), want (3, nil)", cnt, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
