//go:build cgo && (darwin || linux || windows)

package minirehs

import (
	"encoding/json"
	"os"
	"runtime"
	"runtime/debug"
	"testing"
	"time"
)

func TestPhase2Memory(t *testing.T) {
	set := os.Getenv("MINIREHS_RESOURCE_SET")
	if set == "" {
		t.Skip("select a corpus for the fresh-process memory experiment")
	}
	mode := selectedPhase2Mode(t)
	var pats []Pattern
	switch set {
	case "GetRequest":
		pats = getRequestImagePatterns(t)
	case "MITM":
		pats, _ = compilableMITMPatterns(t)
	default:
		t.Fatal(set)
	}
	type sample struct {
		Stage                                      string
		Private, RSS, Heap, ArenaBytes, ArenaCount uint64
	}
	var rows []sample
	snap := func(stage string, dbs ...Database) {
		runtime.GC()
		debug.FreeOSMemory()
		private, rss := phase2ProcessMemory(t)
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		x := sample{Stage: stage, Private: private, RSS: rss, Heap: mem.HeapAlloc}
		for _, db := range dbs {
			m := db.(*database).imageMVS()
			for idx := -1; idx < m.n; idx++ {
				_, b, ok := m.kernel.baseArenaLayout(idx)
				if ok {
					x.ArenaBytes += b
					x.ArenaCount++
				}
			}
		}
		rows = append(rows, x)
	}
	start := time.Now()
	db, err := Compile(pats, WithBackend(BackendMVS), WithReportLocation(false), WithLogger(silentLogger{}))
	if err != nil {
		t.Fatal(err)
	}
	compile := time.Since(start)
	snap("compiled_post_gc", db)
	b, err := db.MarshalImage()
	if err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	loaded, err := LoadImage(b)
	if err != nil {
		t.Fatal(err)
	}
	load := time.Since(start)
	b = nil
	snap("old_and_new_db", db, loaded)
	db.Close()
	db = nil
	snap("loaded_post_gc", loaded)
	loaded.Close()
	loaded = nil
	pats = nil
	snap("closed_post_gc")
	line, err := json.Marshal(map[string]any{"set": set, "mode": mode, "samples": rows, "compile_ns": compile.Nanoseconds(), "load_ns": load.Nanoseconds()})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("PHASE2_MEM %s", line)
}
