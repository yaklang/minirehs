package morpheme

import (
	"reflect"
	"strings"
	"testing"
)

func TestCommittedSemanticFacts(t *testing.T) {
	var f SemanticFacts
	var check func(reflect.Type)
	check = func(typ reflect.Type) {
		switch typ.Kind() {
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				check(typ.Field(i).Type)
			}
		case reflect.Array:
			if typ.Len() == 128 && typ.Elem().Kind() == reflect.Float32 {
				t.Fatal("stored semantic vector")
			}
			check(typ.Elem())
		case reflect.String, reflect.Slice, reflect.Interface, reflect.Map, reflect.Uintptr, reflect.Pointer, reflect.UnsafePointer, reflect.Func:
			t.Fatalf("live state %v", typ)
		}
	}
	check(reflect.TypeOf(f))
	w := NewWorkspace()
	if f.Capture(nil) || f.Capture(w) {
		t.Fatal("unfinished facts")
	}
	if _, ok := f.Vector(); ok {
		t.Fatal("uncommitted vector")
	}
	for _, raw := range []string{"", "one + two", "one%20two+three%2Bfour", "全角　Ａβ０", "x\\u003d1", strings.Repeat("value = 42, ", 200), "broken\xff\xe8\xbf"} {
		src := []byte(raw)
		cfg := DefaultConfig()
		cfg.Mode = ModeQuery
		w.Reset(cfg)
		w.FeedChunk(src[:len(src)/2])
		if f.Capture(w) || w.finished {
			t.Fatal("capture finished input early")
		}
		if _, ok := f.ContentCoreVector(); ok {
			t.Fatal("stale credit from previous field")
		}
		w.FeedChunk(src[len(src)/2:])
		w.Finish()
		if !f.Capture(w) {
			t.Fatal("missing committed facts")
		}
		a, b, c, d := w.ProjectVector(), w.ProjectContentVector(), w.ProjectCoreVector(), w.ProjectContentCoreVector()
		status := w.Status
		clear(src)
		w.Scan([]byte("another record"), DefaultConfig())
		if n := testing.AllocsPerRun(16, func() {
			aa, ok1 := f.Vector()
			bb, ok2 := f.ContentVector()
			cc, ok3 := f.CoreVector()
			dd, ok4 := f.ContentCoreVector()
			if !ok1 || !ok2 || !ok3 || !ok4 || a != aa || b != bb || c != cc || d != dd || f.Status() != status {
				t.Fatal("lost typed evidence")
			}
		}); n != 0 {
			t.Fatalf("projection allocated %g", n)
		}
	}
	if n := testing.AllocsPerRun(100, func() {
		if !f.Capture(w) {
			t.Fatal("lost input")
		}
	}); n != 0 {
		t.Fatalf("capture allocated %g", n)
	}
}
