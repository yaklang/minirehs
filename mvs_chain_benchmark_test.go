//go:build cgo && (darwin || linux || windows)

package minirehs

import (
	"bytes"
	"fmt"
	"slices"
	"testing"
	"unsafe"
)

// One iteration scans every record in the workload, in corpus order. Measure
// process CPU (including C) during that loop, and latency in a separate pass.
func BenchmarkRoseChain(b *testing.B) {
	benchmarkNativeCorpus(b, []string{"MITM", "GetRequest", "Missing", "Infix"}, false)
}

func BenchmarkNativePhase2(b *testing.B) {
	benchmarkNativeCorpus(b, []string{"MITM", "GetRequest", "Missing", "Infix", "ShortMITM", "ShortGetRequest"}, true)
}

func benchmarkNativeCorpus(b *testing.B, names []string, phase2 bool) {
	for _, name := range names {
		b.Run(name, func(b *testing.B) {
			var pats []Pattern
			var records [][]byte
			switch name {
			case "MITM", "ShortMITM":
				pats, _ = compilableMITMPatterns(b)
				records, _ = loadCorpus(b)
			case "GetRequest", "ShortGetRequest":
				pats = getRequestImagePatterns(b)
				records, _ = loadCorpus(b)
			default:
				for i := 0; i < 24; i++ {
					pats = append(pats, Pattern{ID: PatternID(i), Expr: fmt.Sprintf(".*common-literal.{0,32}end-%03d.*", i)})
				}
				data := bytes.Repeat([]byte{'_'}, 16<<10)
				copy(data[len(data)/2:], "common-literal")
				if name == "Infix" {
					copy(data[len(data)/2+16:], "end-010")
				}
				records = [][]byte{data}
			}
			if name == "ShortMITM" || name == "ShortGetRequest" {
				var short [][]byte
				for _, data := range records {
					if len(data) < 512 {
						short = append(short, data)
					}
				}
				records = short
			}
			if phase2 && (name == "GetRequest" || name == "MITM") && len(records) != 1332 {
				b.Skip("set MINIREHS_FULL_CORPUS=1")
			}
			var size int64
			for _, data := range records {
				size += int64(len(data))
			}
			variants := []bool{false, true}
			if phase2 {
				variants = []bool{true}
			}
			for _, enabled := range variants {
				label := "Off"
				if enabled {
					label = "On"
				}
				if phase2 {
					label = selectedPhase2Mode(b)
				}
				b.Run(label, func(b *testing.B) {
					old := roseChainEnabled
					roseChainEnabled = enabled
					db, err := Compile(pats, WithBackend(BackendMVS), WithReportLocation(false), WithLogger(silentLogger{}))
					roseChainEnabled = old
					if err != nil {
						b.Fatal(err)
					}
					defer db.Close()
					sc, err := db.NewScratch()
					if err != nil {
						b.Fatal(err)
					}
					defer sc.Close()
					m := db.(*database).imageMVS()
					if m.kernel == nil {
						b.Fatal("expected native scan")
					}
					scan := func(data []byte) {
						if err := db.Scan(data, sc, nil); err != nil {
							b.Fatal(err)
						}
					}
					for _, data := range records {
						scan(data)
					}
					b.SetBytes(size)
					b.ReportAllocs()
					b.ResetTimer()
					cpu := roseCPU(b)
					for i := 0; i < b.N; i++ {
						for _, data := range records {
							scan(data)
						}
					}
					elapsedCPU := roseCPU(b) - cpu
					b.StopTimer()
					b.ReportMetric(float64(elapsedCPU)/(float64(size)*float64(b.N)), "cpu-ns/B")
					latency := make([]int64, max(128, len(records)))
					now := roseClock(b)
					for i := range latency {
						start := now()
						scan(records[i%len(records)])
						latency[i] = now() - start
					}
					slices.Sort(latency)
					b.ReportMetric(float64(latency[(len(latency)-1)*50/100]), "p50-ns")
					b.ReportMetric(float64(latency[(len(latency)-1)*99/100]), "p99-ns")
					c := &m.chains
					s := &sc.(*scratch).chain
					b.ReportMetric(float64(len(c.plans)), "plans")
					dbBytes := uintptr(cap(c.plans))*unsafe.Sizeof(chainPlan{}) + uintptr(cap(c.byPattern)+cap(c.byLiteral)+cap(c.slots)+cap(c.historyFor))*4 + uintptr(cap(c.literals))*unsafe.Sizeof("")
					b.ReportMetric(float64(dbBytes), "chain-table-B")
					b.ReportMetric(float64(dbBytes+roseIndexBytes(m)), "routing-index-B")
					scratchBytes := uintptr(cap(s.ranges))*unsafe.Sizeof(chainHitRange{}) + uintptr(cap(s.results))*unsafe.Sizeof(chainResult{}) + uintptr(cap(s.lists))*unsafe.Sizeof(chainEnds{}) + uintptr(s.endCapacity)*4
					b.ReportMetric(float64(scratchBytes), "chain-scratch-B")
				})
			}
		})
	}
}

// Account for the variable-sized routing tables affected by added literals,
// including Go's AC transition arrays or the native Teddy allocations. The
// base literal table can share its backing array with the augmented index.
func roseIndexBytes(m *mvsDB) uintptr {
	var li *literalIndex
	var size uintptr
	switch p := m.pf.(type) {
	case *scalarPrefilter:
		li = p.li
		a := p.ac
		size = uintptr(cap(a.next)+cap(a.fail)+cap(a.outOff)+cap(a.outFlat)) * 4
	case *cgoPrefilter:
		li = p.li
		h := p.handle
		size = unsafe.Sizeof(*h) + uintptr(2*len(li.literals)+1)*4
		for _, lit := range li.literals {
			size += uintptr(len(lit))
		}
		if h.confirmHeads != nil {
			size += uintptr(h.confirmMask+1)*12 + uintptr(len(li.literals))*4
		}
		if h.triggerLengths != nil {
			size += 16384 * 4
		}
		if h.prefixLengths != nil {
			size += 1024 * 4
		}
	default:
		return 0
	}
	size += uintptr(cap(li.literals))*unsafe.Sizeof("") + uintptr(cap(li.litToPat))*unsafe.Sizeof([]int32{})
	if unsafe.SliceData(m.literals) != unsafe.SliceData(li.literals) {
		size += uintptr(cap(m.literals)) * unsafe.Sizeof("")
	}
	if unsafe.SliceData(m.litToPat) != unsafe.SliceData(li.litToPat) {
		size += uintptr(cap(m.litToPat)) * unsafe.Sizeof([]int32{})
	}
	return size
}
